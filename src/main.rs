mod automatic;
mod config;
mod portal;
mod protocol;
mod scheduler;
mod usage;
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use config::{Config, variable};
use portal::Client;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use time::OffsetDateTime;

#[derive(Parser)]
#[command(version, about = "BIT SRun campus login")]
struct Cli {
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    #[arg(short, long, global = true)]
    username: Option<String>,
    #[arg(long, global = true)]
    host: Option<String>,
    #[arg(long, global = true)]
    ip: Option<String>,
    #[arg(long, global = true)]
    acid: Option<String>,
    #[arg(long, global = true)]
    portal_path: Option<String>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Write an example without overwriting existing files
    InitConfig,
    /// Validate TOML and policy without network access
    Validate,
    /// Show current portal session
    Check,
    /// Log in with the configured account
    Login,
    Logout,
    /// Check once and apply the configured login or switching policy
    Ensure,
    /// Repeat ensure without a systemd timer
    Keepalive {
        #[arg(long)]
        interval: Option<u64>,
    },
    /// Show local quota for the expected username
    Report,
    /// Preview scheduling without switching
    Plan,
    /// Refresh all enabled accounts (temporarily disconnects the server)
    Refresh,
}

fn default_path() -> PathBuf {
    let home = variable("HOME")
        .or_else(|| variable("USERPROFILE"))
        .unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".config/srun-login/config.toml")
}
fn clear_mark(mark: &Path) -> Result<()> {
    match fs::symlink_metadata(mark) {
        Ok(meta) => ensure!(
            meta.is_file() && meta.len() == 0,
            "refusing to remove non-marker file"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    match fs::remove_file(mark) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => Ok(r?),
    }
}
fn selected<'a>(cli: &Cli, c: &'a Config) -> Result<Option<&'a config::Budget>> {
    if c.accounts.is_empty() {
        return Ok(None);
    }
    let mut options = c
        .accounts
        .values()
        .filter(|b| b.enabled && cli.username.as_ref().is_none_or(|u| u == &b.username));
    let first = options.next().context("no matching enabled account")?;
    ensure!(
        options.next().is_none(),
        "select a login with -u or enable auto_switch"
    );
    Ok(Some(first))
}
fn username(cli: &Cli, c: &Config) -> Result<String> {
    if let Some(b) = selected(cli, c)? {
        return Ok(b.username.clone());
    }
    cli.username
        .clone()
        .or_else(|| variable("SRUN_USERNAME"))
        .context("missing username")
}
fn password(cli: &Cli, c: &Config) -> Result<String> {
    if let Some(b) = selected(cli, c)? {
        return Ok(b.password.clone());
    }
    variable("SRUN_PASSWORD").context("missing password")
}
fn ensure_online(client: &Client, c: &Config, cli: &Cli, mark: &Path) -> Result<()> {
    if client.check()?.is_some() {
        clear_mark(mark)?;
        println!("online: existing session");
        return Ok(());
    }
    match fs::metadata(mark) {
        Ok(meta)
            if meta.modified()?.elapsed().unwrap_or_default().as_secs()
                < c.service.cooldown_secs =>
        {
            println!("cooldown");
            return Ok(());
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let user = username(cli, c)?;
    let secret = password(cli, c)?;
    // Persist before attempting authentication, including when a request times out.
    if let Some(parent) = mark.parent() {
        fs::create_dir_all(parent)?;
    }
    clear_mark(mark)?;
    fs::File::create_new(mark)?;
    let attempt = client.login(&user, &secret);
    if let Some(session) = client.check()?
        && session.user == user
    {
        clear_mark(mark)?;
        println!("success");
        return Ok(());
    }
    attempt?;
    bail!("login could not be verified")
}
fn main() -> Result<()> {
    let cli = Cli::parse();
    let path = cli.config.clone().unwrap_or_else(default_path);
    if matches!(cli.command, Command::InitConfig) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::OpenOptions::new();
        file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
        }
        file.open(&path)?.write_all(config::EXAMPLE.as_bytes())?;
        println!("created {}", path.display());
        return Ok(());
    }
    let mut c = Config::load(&path, cli.config.is_some())?;
    for (opt, field) in [
        (&cli.host, &mut c.portal.host),
        (&cli.ip, &mut c.portal.ip),
        (&cli.acid, &mut c.portal.acid),
        (&cli.portal_path, &mut c.portal.portal_path),
    ] {
        if let Some(v) = opt {
            field.clone_from(v);
        }
    }
    if let Command::Keepalive { interval: Some(n) } = cli.command {
        c.service.interval_secs = n;
    }
    c.validate()?;
    let client = Client::new(&c);
    let mark = c
        .service
        .fail_mark
        .clone()
        .unwrap_or_else(|| path.with_extension("last_fail"));
    ensure!(mark != path, "cooldown marker conflicts with config");
    let tick = || {
        if c.scheduler.auto_switch {
            ensure!(
                cli.username.is_none(),
                "automatic mode uses per-account credentials"
            );
            automatic::run(&client, &c, &path, automatic::Mode::Ensure)
        } else if c.accounts.len() == 1 && cli.username.is_none() {
            automatic::run(&client, &c, &path, automatic::Mode::Single)
        } else {
            ensure_online(&client, &c, &cli, &mark)
        }
    };
    match cli.command {
        Command::InitConfig => unreachable!(),
        Command::Validate => println!("valid configuration, {} account policies", c.accounts.len()),
        Command::Check => match client.check()? {
            Some(s) => {
                let mut message = s.display();
                if s.remaining().is_none()
                    && let Some(left) = usage::quota(&s, c.scheduler.quota_gib)
                {
                    message += &format!(" @ 估算剩余高速流量 {left:.2} GiB");
                }
                println!("{message}");
            }
            None => println!("offline: no active user"),
        },
        Command::Login => {
            client.login(&username(&cli, &c)?, &password(&cli, &c)?)?;
            println!("success");
        }
        Command::Logout => {
            client.logout(&username(&cli, &c)?)?;
            println!("success");
        }
        Command::Ensure => tick()?,
        Command::Keepalive { .. } => loop {
            if let Err(e) = tick() {
                eprintln!("ensure: {e}");
            }
            std::thread::sleep(Duration::from_secs(c.service.interval_secs));
        },
        Command::Report => {
            let s = client.check()?.context("offline")?;
            ensure!(s.user == username(&cli, &c)?, "user mismatch");
            let remaining = usage::quota(&s, c.scheduler.quota_gib).context("quota unavailable")?;
            println!(
                "{}",
                serde_json::json!({"observed_at":OffsetDateTime::now_utc().unix_timestamp(),"remaining":remaining})
            );
        }
        Command::Plan => automatic::run(&client, &c, &path, automatic::Mode::Plan)?,
        Command::Refresh => automatic::run(&client, &c, &path, automatic::Mode::Refresh)?,
    }
    Ok(())
}
