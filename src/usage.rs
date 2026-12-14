//! Local runtime state. No credentials or raw portal replies are persisted.
use crate::{
    config::Config,
    portal::Session,
    scheduler::{Snapshot, month},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::{collections::BTreeMap, fs, io::Write, path::Path};

const GIB: f64 = 1073741824.;
#[derive(Default, Serialize, Deserialize)]
pub struct Usage {
    pub snapshot: Snapshot,
    identities: BTreeMap<String, String>,
    period: i64,
    last: Option<Sample>,
}
#[derive(Serialize, Deserialize)]
struct Sample {
    owner: String,
    source: String,
    rx: u64,
}

pub fn quota(session: &Session, limit: f64) -> Option<f64> {
    if let Some(n) = session.remaining() {
        return Some(n as f64 / GIB);
    }
    let v = &session.data["sum_bytes"];
    let used = v.as_u64().or_else(|| v.as_str()?.parse().ok())?;
    Some((limit - used as f64 / GIB).max(0.))
}

pub(crate) fn counter(c: &Config, s: &Session) -> Result<(String, u64)> {
    #[cfg(target_os = "linux")]
    {
        let iface = match &c.scheduler.interface {
            Some(v) => v.clone(),
            None => fs::read_to_string("/proc/net/route")?
                .lines()
                .filter_map(|line| {
                    let mut fields = line.split_whitespace();
                    let name = fields.next()?;
                    (fields.next()? == "00000000").then(|| name.to_owned())
                })
                .next()
                .context("set scheduler.interface for campus traffic")?,
        };
        let rx = fs::read_to_string(format!("/sys/class/net/{iface}/statistics/rx_bytes"))?
            .trim()
            .parse()?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let _ = s;
        Ok((format!("{iface}:{}", boot.trim()), rx))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = c;
        Ok((
            format!("portal:{}", s.data["add_time"]),
            s.data["bytes_in"]
                .as_u64()
                .context("missing session counter")?,
        ))
    }
}

impl Usage {
    pub fn load(dir: &Path, c: &Config, now: i64) -> Result<Self> {
        let mut state: Self = match fs::read(dir.join("usage.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("cannot read usage state")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => return Err(e.into()),
        };
        if month(state.period) != month(now) {
            state = Self::default();
        }
        state.period = now;
        state
            .snapshot
            .accounts
            .retain(|k, _| c.accounts.contains_key(k));
        for (name, a) in &c.accounts {
            let id = format!("{:x}", Sha1::digest(a.username.as_bytes()));
            if state.identities.insert(name.clone(), id.clone()).as_ref() != Some(&id) {
                state.snapshot.accounts.remove(name);
                if state.last.as_ref().is_some_and(|s| s.owner == *name) {
                    state.last = None;
                }
            }
            let r = state.snapshot.accounts.entry(name.clone()).or_default();
            r.server_used.get_or_insert(0.);
            r.session_ok = Some(a.enabled);
            r.enabled = Some(a.enabled);
        }
        Ok(state)
    }
    pub fn observe(&mut self, c: &Config, owner: &str, s: &Session, now: i64) -> Result<()> {
        ensure!(c.accounts[owner].username == s.user, "unexpected account");
        let (source, rx) = counter(c, s)?;
        self.record(owner, source, rx);
        let r = self.snapshot.accounts.get_mut(owner).unwrap();
        r.observed_at = Some(now as f64);
        r.remaining = quota(s, c.scheduler.quota_gib);
        Ok(())
    }
    fn record(&mut self, owner: &str, source: String, rx: u64) {
        if let Some(last) = &self.last
            && last.owner == owner
            && last.source == source
        {
            let report = self.snapshot.accounts.entry(owner.to_owned()).or_default();
            *report.server_used.get_or_insert(0.) += rx.saturating_sub(last.rx) as f64 / GIB;
        }
        self.last = Some(Sample {
            owner: owner.into(),
            source,
            rx,
        });
    }
    pub fn disconnect(&mut self) {
        self.last = None;
    }
    pub fn save(&self, dir: &Path) -> Result<()> {
        let temp = dir.join("usage.tmp");
        let mut f = fs::File::create(&temp)?;
        f.write_all(&serde_json::to_vec(self)?)?;
        f.sync_all()?;
        drop(f);
        fs::rename(temp, dir.join("usage.json"))?;
        Ok(())
    }
}

#[test]
fn delta_resets_and_switches() {
    let mut u = Usage::default();
    for (name, count) in [
        ("A", 1),
        ("A", 1 + (1 << 30)),
        ("A", 0),
        ("B", 1 << 30),
        ("B", 2 << 30),
    ] {
        u.record(name, "eno1".into(), count)
    }
    for name in ["A", "B"] {
        assert_eq!(u.snapshot.accounts[name].server_used, Some(1.));
    }
}

#[test]
fn persisted_usage_survives_restart_and_resets_at_month_boundary() {
    let dir = std::env::temp_dir().join(format!("bit-month-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let c: Config = toml::from_str("[accounts.A]\nusername='abc'\npassword='sample'").unwrap();
    let mut u = Usage::load(&dir, &c, 1735660780).unwrap();
    u.record("A", "eno1".into(), 0);
    u.record("A", "eno1".into(), 1 << 30);
    u.save(&dir).unwrap();
    assert_eq!(
        Usage::load(&dir, &c, 1735660799).unwrap().snapshot.accounts["A"].server_used,
        Some(1.)
    );
    assert_eq!(
        Usage::load(&dir, &c, 1735660800).unwrap().snapshot.accounts["A"].server_used,
        Some(0.)
    );
    fs::remove_file(dir.join("usage.json")).unwrap();
    fs::remove_dir(dir).unwrap();
}
