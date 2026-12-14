use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

pub const EXAMPLE: &str = include_str!("../config.example.toml");

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub portal: Portal,
    pub service: Service,
    pub scheduler: Policy,
    pub accounts: BTreeMap<String, Budget>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Portal {
    pub protocol: String,
    pub host: String,
    pub ip: String,
    pub acid: String,
    pub portal_path: String,
    pub n: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub enc_ver: String,
}
impl Default for Portal {
    fn default() -> Self {
        Self {
            protocol: "http".into(),
            host: "10.0.0.55".into(),
            ip: String::new(),
            acid: "auto".into(),
            portal_path: String::new(),
            n: "200".into(),
            kind: "1".into(),
            enc_ver: "srun_bx1".into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Service {
    pub interval_secs: u64,
    pub cooldown_secs: u64,
    pub check_timeout_secs: u64,
    pub login_timeout_secs: u64,
    pub fail_mark: Option<PathBuf>,
}
impl Default for Service {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            cooldown_secs: 1800,
            check_timeout_secs: 8,
            login_timeout_secs: 20,
            fail_mark: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub auto_switch: bool,
    pub interface: Option<String>,
    pub quota_gib: f64,
    pub state_dir: Option<PathBuf>,
    pub buffer: f64,
    pub max_age_secs: i64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            auto_switch: true,
            interface: None,
            quota_gib: 300.,
            state_dir: None,
            buffer: 5.,
            max_age_secs: 86400,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "reserve")]
    pub reserve: f64,
    #[serde(default = "cap")]
    pub server_cap: f64,
}
fn yes() -> bool {
    true
}
fn reserve() -> f64 {
    180.
}
fn cap() -> f64 {
    40.
}

pub fn variable(name: &str) -> Option<String> {
    env::var(name).ok().filter(|s| !s.is_empty())
}
impl Config {
    pub fn load(path: &Path, explicit: bool) -> Result<Self> {
        let c: Self = match fs::read_to_string(path) {
            Ok(s) => toml::from_str(s.trim_start_matches('\u{feff}')).map_err(|e| {
                anyhow::anyhow!("invalid TOML in {} at bytes {:?}", path.display(), e.span())
            })?,
            Err(e) if !explicit && e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => return Err(e).context(format!("cannot read {}", path.display())),
        };
        #[cfg(unix)]
        if c.accounts.values().any(|a| !a.password.is_empty()) {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                fs::metadata(path)?.permissions().mode() & 0o077 == 0,
                "private config required: chmod 600 {}",
                path.display()
            );
        }
        Ok(c)
    }
    pub fn validate(&self) -> Result<()> {
        let p = &self.portal;
        ensure!(
            matches!(p.protocol.as_str(), "http" | "https")
                && !p.host.is_empty()
                && !p.host.contains(['/', '\\', '@', '?', '#'])
                && !p.host.contains(char::is_whitespace),
            "invalid portal"
        );
        ensure!(
            p.acid == "auto" || p.acid.parse::<u32>().is_ok(),
            "invalid acid"
        );
        let s = &self.service;
        ensure!(
            [s.interval_secs, s.check_timeout_secs, s.login_timeout_secs]
                .into_iter()
                .all(|v| (1..=86400).contains(&v)),
            "invalid interval or timeout"
        );
        ensure!(
            self.scheduler.buffer.is_finite()
                && self.scheduler.buffer > 0.
                && self.scheduler.max_age_secs > 0,
            "invalid scheduler policy"
        );
        ensure!(
            self.scheduler.quota_gib.is_finite() && self.scheduler.quota_gib > 0.,
            "invalid quota"
        );
        if let Some(iface) = &self.scheduler.interface {
            ensure!(
                !iface.is_empty() && !iface.contains('/') && iface != "." && iface != "..",
                "invalid interface"
            );
        }
        ensure!(
            self.scheduler.auto_switch || self.accounts.values().filter(|b| b.enabled).count() <= 1,
            "set scheduler.auto_switch=true for multiple accounts"
        );
        let mut seen = std::collections::BTreeSet::new();
        for (name, b) in &self.accounts {
            ensure!(
                name.bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == b'_'),
                "invalid alias"
            );
            ensure!(
                !b.username.trim().is_empty() && seen.insert(&b.username),
                "missing or duplicate username"
            );
            ensure!(
                !b.enabled || !b.password.is_empty(),
                "missing password for {name}"
            );
            ensure!(
                !name.trim().is_empty()
                    && [b.reserve, b.server_cap]
                        .into_iter()
                        .all(|v| v.is_finite() && v >= 0.),
                "invalid account budget"
            );
        }
        Ok(())
    }
}

// A protected system config must not look like an empty account list.
// Basic status checks in /etc/bash.bashrc can still use portal defaults.
#[cfg(any(target_os = "linux", test))]
pub fn resolve_path(
    personal: PathBuf,
    system: PathBuf,
    root: bool,
    check: bool,
) -> Result<PathBuf> {
    if !root && personal.try_exists()? {
        return Ok(personal);
    }
    match fs::File::open(&system) {
        Ok(_) => Ok(system),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(personal),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && check && !root => {
            Ok(personal)
        }
        Err(e) => Err(e).with_context(|| {
            format!(
                "cannot read {}; use sudo bit-login validate or specify -c",
                system.display()
            )
        }),
    }
}

#[test]
fn config_discovery_preserves_priority() {
    let personal = PathBuf::from("Cargo.toml");
    let system = PathBuf::from("config.example.toml");
    let absent = PathBuf::from("target/no-user-config-here.toml");
    for (user, global, root, expected) in [
        (&personal, &system, false, &personal),
        (&personal, &system, true, &system),
        (&absent, &system, false, &system),
        (&personal, &absent, true, &personal),
    ] {
        assert_eq!(
            &resolve_path(user.clone(), global.clone(), root, false).unwrap(),
            expected
        );
    }
}
