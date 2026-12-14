use crate::config::Config;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use time::OffsetDateTime;

#[derive(Deserialize, Default, Clone, Serialize)]
pub(crate) struct Snapshot {
    #[serde(default)]
    pub(crate) current: Value,
    pub(crate) accounts: BTreeMap<String, Report>,
    buffer: Option<f64>,
}
#[derive(Default, Deserialize, Clone, Serialize)]
pub(crate) struct Report {
    pub(crate) enabled: Option<bool>,
    pub(crate) session_ok: Option<bool>,
    pub(crate) observed_at: Option<f64>,
    pub(crate) remaining: Option<f64>,
    reserve: Option<f64>,
    server_cap: Option<f64>,
    pub(crate) server_used: Option<f64>,
}
pub(crate) fn month(ts: i64) -> Option<(i32, time::Month)> {
    let d = OffsetDateTime::from_unix_timestamp(ts.checked_add(8 * 3600)?).ok()?;
    Some((d.year(), d.month()))
}
impl Report {
    fn room(&self, now: i64, age: i64, buffer: f64) -> Option<f64> {
        let ts = self.observed_at?.floor() as i64;
        if self.enabled != Some(true)
            || self.session_ok != Some(true)
            || ts < now.saturating_sub(age)
            || ts > now
            || month(ts) != month(now)
        {
            return None;
        }
        let values = [
            self.remaining?,
            self.reserve?,
            self.server_cap?,
            self.server_used?,
        ];
        if values.iter().any(|v| *v < 0.) {
            return None;
        }
        let [remaining, reserve, cap, used] = values;
        Some(((remaining - reserve).min(cap - used) - buffer).max(0.))
    }
}

#[derive(Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Keep,
    KeepWarn,
    Hold,
    Switch,
    Login,
    Release,
    Idle,
}
#[derive(Serialize)]
pub struct Decision {
    pub action: Action,
    pub target: Option<String>,
    pub reason: &'static str,
}

#[cfg(test)]
pub fn plan(c: &Config, input: &str, now: i64) -> Result<Value> {
    let snapshot: Snapshot = serde_json::from_str(input.trim_start_matches('\u{feff}'))?;
    Ok(serde_json::to_value(decide(c, snapshot, now)?)?)
}

pub fn decide(c: &Config, mut snapshot: Snapshot, now: i64) -> Result<Decision> {
    use Action::*;
    ensure!(
        snapshot.current.is_null() || snapshot.current.is_string(),
        "invalid current"
    );
    let current = snapshot.current.as_str();
    let accounts = &mut snapshot.accounts;
    ensure!(accounts.keys().all(|s| !s.trim().is_empty()), "empty alias");
    let buffer = if c.accounts.is_empty() {
        snapshot.buffer.unwrap_or(c.scheduler.buffer)
    } else {
        // When policy is configured, reports may not grant consent or raise limits.
        accounts.retain(|name, _| c.accounts.contains_key(name));
        for (name, b) in &c.accounts {
            let a = accounts.entry(name.clone()).or_default();
            a.enabled = Some(b.enabled && a.enabled != Some(false));
            a.reserve = Some(b.reserve);
            a.server_cap = Some(b.server_cap);
        }
        c.scheduler.buffer
    };
    ensure!(buffer > 0., "invalid buffer");
    let room = |a: &Report| a.room(now, c.scheduler.max_age_secs, buffer);
    let result = |action, target: Option<&str>, reason| Decision {
        action,
        target: target.map(str::to_owned),
        reason,
    };
    let mut revoked = false;
    if let Some(name) = current {
        let Some(active) = accounts.get(name) else {
            return Ok(result(Hold, None, "unmanaged session"));
        };
        revoked = active.enabled == Some(false) || active.session_ok == Some(false);
        if !revoked {
            match room(active) {
                None => return Ok(result(KeepWarn, current, "current status unknown")),
                Some(n) if n > 0. => return Ok(result(Keep, current, "within budget")),
                _ => {}
            }
        }
    }
    let mut best = None;
    let mut highest = 0.;
    for (name, a) in accounts.iter() {
        if let Some(n) = room(a)
            && n >= buffer
            && n > highest
        {
            highest = n;
            best = Some(name.as_str());
        }
    }
    Ok(if best.is_some() {
        result(
            if current.is_some() { Switch } else { Login },
            best,
            "largest usable budget",
        )
    } else if current.is_none() {
        result(Idle, None, "no eligible account")
    } else if revoked {
        result(Release, None, "permission withdrawn")
    } else {
        result(KeepWarn, current, "personal reserve at risk")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn run(c: &Config, current: Value, a: Value, b: Value) -> Value {
        plan(
            c,
            &json!({"current":current,"accounts":{"A":a,"B":b}}).to_string(),
            1735660860,
        )
        .unwrap()
    }
    #[test]
    fn decisions() {
        let c = Config::default();
        let b = json!({"enabled":true,"session_ok":true,"observed_at":1735660860,"remaining":230,"reserve":180,"server_cap":40,"server_used":10});
        let mut a = b.clone();
        let check =
            |a: &Value, b: &Value| run(&c, json!("A"), a.clone(), b.clone())["action"].clone();
        assert_eq!(check(&a, &b), "keep");
        a["remaining"] = json!(185);
        assert_eq!(check(&a, &b), "switch");
        assert_eq!(check(&a, &a), "keep_warn");
        assert_eq!(run(&c, Value::Null, a.clone(), a.clone())["action"], "idle");
        assert_eq!(run(&c, Value::Null, a.clone(), b.clone())["target"], "B");
        a["enabled"] = json!(false);
        assert_eq!(check(&a, &a), "release");
        a = b.clone();
        a["server_used"] = json!(35);
        assert_eq!(check(&a, &b), "switch");
        for stamp in [1735660861, 1735660600, 1735660770] {
            a["observed_at"] = json!(stamp);
            assert_eq!(check(&a, &b), "keep_warn");
            assert_eq!(run(&c, Value::Null, a.clone(), a.clone())["action"], "idle");
        }
        let c: Config =
            toml::from_str("[accounts.A]\nenabled=false\nreserve=5\nserver_cap=40").unwrap();
        assert_eq!(run(&c, json!("A"), b.clone(), b)["action"], "release");
    }
}
