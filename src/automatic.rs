//! Apply one scheduling decision while holding a cross-process lock.
use crate::{
    clear_mark,
    config::Config,
    portal::{Client, Session},
    scheduler::{Action, decide, month},
    usage::Usage,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use time::OffsetDateTime;

struct Account {
    user: String,
    password: Option<String>,
    marker: PathBuf,
}

impl Account {
    fn cooling(&self, c: &Config) -> Result<bool> {
        match fs::metadata(&self.marker) {
            Ok(m) => {
                Ok(m.modified()?.elapsed().unwrap_or_default().as_secs() < c.service.cooldown_secs)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    fn mark(&self) -> Result<()> {
        clear_mark(&self.marker)?;
        fs::File::create_new(&self.marker)?;
        Ok(())
    }
    // A timeout can occur after the portal has already accepted the login.
    fn try_login(&self, client: &Client) -> Result<Option<Session>> {
        let password = self
            .password
            .as_deref()
            .context("missing account password")?;
        let _attempt = client.login(&self.user, password);
        match verify(client)? {
            Some(s) if s.user == self.user => {
                clear_mark(&self.marker)?;
                Ok(Some(s))
            }
            Some(_) => bail!("session changed unexpectedly; leaving it untouched"),
            None => Ok(None),
        }
    }
}

// A transient status error is not proof that the last request failed.
fn verify(client: &Client) -> Result<Option<Session>> {
    client.check().or_else(|_| client.check())
}

fn ip_of(session: &Session) -> Result<&str> {
    let ip = session.data["online_ip"]
        .as_str()
        .or(session.data["ip"].as_str())
        .context("missing online IP")?;
    ensure!(ip.parse::<std::net::IpAddr>().is_ok(), "invalid online IP");
    Ok(ip)
}

#[derive(PartialEq, Clone, Copy)]
pub enum Mode<'a> {
    ForceRefresh {
        from: Option<&'a str>,
        to: Option<&'a str>,
    },
    Takeover {
        from: &'a str,
        to: &'a str,
        force: bool,
    },
    Plan,
    Ensure,
    Refresh,
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

struct Manager<'a> {
    client: &'a Client<'a>,
    c: &'a Config,
    dir: &'a Path,
    accounts: BTreeMap<String, Account>,
    active: Option<(String, Session)>,
    usage: Usage,
}

impl Manager<'_> {
    fn alias(&self) -> Option<&str> {
        self.active.as_ref().map(|(name, _)| name.as_str())
    }
    fn leave(&mut self) -> Result<()> {
        let Some((name, first)) = &self.active else {
            return Ok(());
        };
        let second = self
            .client
            .check()?
            .context("session disappeared before switch")?;
        ensure!(
            first.user == second.user && ip_of(first)? == ip_of(&second)?,
            "session changed before switch"
        );
        let ip = ip_of(&second)?;
        ensure!(
            self.c.portal.ip.is_empty() || self.c.portal.ip == ip,
            "configured IP differs from active IP"
        );
        self.usage.observe(self.c, name, &second, now())?;
        self.usage.save(self.dir)?;
        let _attempt = self.client.logout_at(&second.user, ip);
        ensure!(
            verify(self.client)?.is_none(),
            "logout unconfirmed; stopping"
        );
        self.active = None;
        self.usage.disconnect();
        Ok(())
    }
    fn connect(&mut self, name: &str) -> Result<bool> {
        if self.alias() == Some(name) {
            return Ok(true);
        }
        let a = &self.accounts[name];
        ensure!(a.password.is_some(), "account disabled");
        if a.cooling(self.c)? {
            return Ok(false);
        }
        self.leave()?;
        let a = &self.accounts[name];
        a.mark()?;
        if let Some(session) = a.try_login(self.client)? {
            self.active = Some((name.into(), session));
            let session = &self.active.as_ref().unwrap().1;
            self.usage.observe(self.c, name, session, now())?;
            self.usage.save(self.dir)?;
            return Ok(true);
        }
        Ok(false)
    }
    fn decision(&self, original: Option<&str>) -> Result<crate::scheduler::Decision> {
        let mut input = self.usage.snapshot.clone();
        input.current = serde_json::json!(original);
        for (name, report) in &mut input.accounts {
            if Some(name.as_str()) != original && self.accounts[name].cooling(self.c)? {
                report.enabled = Some(false);
            }
        }
        decide(self.c, input, now())
    }
    fn execute(&mut self, mode: Mode<'_>) -> Result<()> {
        // A budget limits sharing, not a single account's own connectivity.
        let mut enabled = self.c.accounts.iter().filter(|(_, b)| b.enabled);
        if mode != Mode::Refresh
            && let Some((name, _)) = enabled.next()
            && enabled.next().is_none()
        {
            let online = self.alias() == Some(name.as_str());
            let cooling = !online && self.accounts[name].cooling(self.c)?;
            if mode == Mode::Plan {
                let action = if online {
                    "keep"
                } else if cooling {
                    "idle"
                } else if self.active.is_some() {
                    "switch"
                } else {
                    "login"
                };
                println!(
                    "{}",
                    serde_json::json!({"action":action,"target":name,"reason":"single enabled account"})
                );
                return Ok(());
            }
            if online {
                println!("online: existing session");
            } else if cooling {
                self.leave()?;
                println!("cooldown");
            } else {
                ensure!(self.connect(name)?, "login failed; cooling down");
                println!("success");
            }
            return Ok(());
        }
        let original = self.alias().map(str::to_owned);
        let restore = original
            .as_deref()
            .filter(|name| self.c.accounts[*name].enabled);
        if mode == Mode::Plan {
            println!(
                "{}",
                serde_json::to_string(&self.decision(original.as_deref())?)?
            );
            return Ok(());
        }
        let mut pending = Vec::new();
        for (name, a) in &self.accounts {
            if self.alias() == Some(name) || a.password.is_none() || a.cooling(self.c)? {
                continue;
            }
            let stale = self.usage.snapshot.accounts[name]
                .observed_at
                .is_none_or(|t| {
                    let age = now() - t as i64;
                    age < 0
                        || age >= self.c.scheduler.max_age_secs
                        || month(t as i64) != month(now())
                });
            if mode == Mode::Refresh || stale {
                pending.push(name.clone());
            }
        }
        if self.active.is_none() && (!pending.is_empty() || self.decision(None)?.target.is_some()) {
            ensure!(
                self.client.check()?.is_none(),
                "session changed before login"
            );
        }
        for name in pending {
            if !self.connect(&name)? {
                eprintln!("refresh failed: {name}; cooling down");
            }
        }
        if mode == Mode::Refresh {
            match restore {
                Some(name) => ensure!(self.connect(name)?, "failed to restore original session"),
                None => self.leave()?,
            }
            for (alias, r) in &self.usage.snapshot.accounts {
                if self.c.accounts[alias].enabled {
                    let status = if self.accounts[alias].cooling(self.c)? {
                        "cooldown"
                    } else if r.remaining.is_none() {
                        "unknown"
                    } else {
                        "ok"
                    };
                    println!(
                        "{}",
                        serde_json::json!({"account":alias,"status":status,"remaining_gib":r.remaining,"server_used_gib":r.server_used,"observed_at":r.observed_at})
                    );
                }
            }
            return Ok(());
        }
        let d = self.decision(original.as_deref())?;
        if let Some(target) = d.target.as_deref() {
            if !self.connect(target)? {
                if let Some(old) = restore
                    && old != target
                    && self.connect(old)?
                {
                    bail!("switch failed; previous account restored, target cooling down");
                }
                bail!("login failed; cooling down");
            }
            // Cached balances may have dropped since the last poll.
            if matches!(d.action, Action::Switch | Action::Login)
                && self.decision(original.as_deref())?.target.as_deref() != Some(target)
            {
                if let Some(old) = restore {
                    ensure!(self.connect(old)?, "restore failed");
                } else {
                    self.leave()?;
                }
                bail!("candidate balance changed; scheduling again next tick");
            }
        } else if matches!(d.action, Action::Release | Action::Idle) {
            self.leave()?;
        }
        println!("{}", serde_json::to_string(&d)?);
        Ok(())
    }
}

pub fn run(client: &Client, c: &Config, config_path: &Path, mode: Mode<'_>) -> Result<()> {
    ensure!(
        !c.accounts.is_empty(),
        "no accounts configured in {}; add [accounts.A] first",
        config_path.display()
    );
    let dir = c
        .scheduler
        .state_dir
        .clone()
        .unwrap_or_else(|| config_path.with_extension("state"));
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("lock"))?;
    lock.try_lock().context("another scheduler is active")?;
    let mut accounts = BTreeMap::new();
    for (alias, b) in &c.accounts {
        accounts.insert(
            alias.clone(),
            Account {
                user: b.username.clone(),
                password: b.enabled.then(|| b.password.clone()),
                marker: dir.join(format!("{alias}.failed")),
            },
        );
    }
    let mut usage = Usage::load(&dir, c, now())?;
    let mut session = client.check()?;
    let takeover = match mode {
        Mode::Takeover { from, to, force } => Some((from.to_owned(), to.to_owned(), force)),
        Mode::ForceRefresh { from, to } => {
            if let Some(first) = session.as_ref()
                && !accounts.values().any(|a| a.user == first.user)
            {
                ensure!(
                    from.is_none_or(|u| u == first.user),
                    "online username differs from --from"
                );
                let alias = if let Some(name) = to {
                    name.to_owned()
                } else {
                    let mut available = None;
                    for (name, a) in &accounts {
                        if a.password.is_some() && !a.cooling(c)? {
                            available = Some(name.clone());
                            break;
                        }
                    }
                    available
                        .context("no enabled account outside cooldown; keeping current session")?
                };
                Some((first.user.clone(), alias, true))
            } else {
                ensure!(
                    from.is_none() && to.is_none(),
                    "expected an unmanaged session; stopped before login"
                );
                None
            }
        }
        _ => None,
    };
    if let Some((from, to, force)) = takeover {
        let first = session.context("no active session; use ensure")?;
        ensure!(first.user == from, "online username differs from --from");
        ensure!(
            !accounts.values().any(|a| a.user == first.user),
            "already managed; use ensure"
        );
        let target = accounts.get(&to).context("unknown target alias")?;
        ensure!(
            target.password.is_some() && !target.cooling(c)?,
            "target disabled or cooling down"
        );
        let ip = ip_of(&first)?;
        ensure!(
            c.portal.ip.is_empty() || c.portal.ip == ip,
            "configured IP differs from active IP"
        );
        if !force {
            println!(
                "preview: replace unmanaged session on {ip} with {to}; --force may disconnect SSH. No rollback credentials."
            );
            return Ok(());
        }
        // Preflight accounting and disk writes before the irreversible step.
        crate::usage::counter(c, &first)?;
        usage.disconnect();
        usage.save(&dir)?;
        let second = client
            .check()?
            .context("session disappeared before takeover")?;
        ensure!(
            second.user == from && ip_of(&second)? == ip,
            "session changed before takeover"
        );
        target.mark()?;
        let _logout = client.logout_at(&from, ip);
        if verify(client)?.is_some() {
            clear_mark(&target.marker)?;
            bail!("logout unconfirmed; stopped before login");
        }
        let Some(online) = target.try_login(client)? else {
            bail!("target login failed; previous unmanaged account cannot be restored");
        };
        usage.observe(c, &to, &online, now())?;
        usage.save(&dir)?;
        if matches!(mode, Mode::Takeover { .. }) {
            println!("takeover: verified {to}");
            return Ok(());
        }
        eprintln!("takeover: verified {to}; refreshing other accounts");
        session = Some(online);
    }
    let active = if let Some(session) = session {
        let Some((name, _)) = accounts.iter().find(|(_, a)| a.user == session.user) else {
            usage.disconnect();
            usage.save(&dir)?;
            println!(
                "hold: unmanaged session; current username is not listed in {}. Connection preserved. Run bit-login check to identify it; no accounts were refreshed or switched.",
                config_path.display()
            );
            return Ok(());
        };
        usage.observe(c, name, &session, now())?;
        Some((name.clone(), session))
    } else {
        usage.disconnect();
        None
    };
    usage.save(&dir)?;
    let mut m = Manager {
        client,
        c,
        dir: &dir,
        accounts,
        active,
        usage,
    };
    m.execute(if matches!(mode, Mode::ForceRefresh { .. }) {
        Mode::Refresh
    } else {
        mode
    })
}
