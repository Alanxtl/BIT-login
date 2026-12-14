use crate::{config::Config, protocol::Info};
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use serde_json::Value;
use std::time::{Duration, Instant};

pub struct Client<'a> {
    cfg: &'a Config,
    agent: ureq::Agent,
    base: String,
}

pub struct Session {
    pub user: String,
    pub data: Value,
}
impl Session {
    pub fn remaining(&self) -> Option<u64> {
        let v = &self.data["remain_bytes"];
        v.as_u64().or_else(|| v.as_str()?.parse().ok())
    }
    pub fn display(&self) -> String {
        let d = &self.data;
        let ip = d["online_ip"]
            .as_str()
            .or(d["ip"].as_str())
            .unwrap_or("unknown-ip");
        let mut msg = format!("online: {} @ {ip}", self.user);
        if let Some(product) = d["products_name"].as_str() {
            msg += &format!(" @ {product}");
        }
        if let Some(n) = self.remaining() {
            msg += &format!(" @ 剩余流量 {:.2} GiB", n as f64 / 1073741824.);
        }
        if let Some(t) = d["remain_seconds"].as_u64() {
            if t == 0 {
                msg += " @ 剩余时长 不限时";
            } else {
                msg += &format!(" @ 剩余时长 {}h{}m{}s", t / 3600, t / 60 % 60, t % 60);
            }
        }
        msg.chars().filter(|c| !c.is_control()).collect()
    }
}

fn parse(body: &str) -> Result<Value> {
    let text = body.trim().trim_end_matches(';').trim();
    let json = if text.starts_with('{') {
        text
    } else {
        text.split_once('(')
            .and_then(|(_, s)| s.strip_suffix(')'))
            .context("invalid JSONP")?
    };
    let v: Value = serde_json::from_str(json).context("invalid portal JSON")?;
    ensure!(v.is_object(), "invalid portal response");
    Ok(v)
}

fn capture(page: &str, patterns: &[&str]) -> Option<String> {
    patterns.iter().find_map(|p| {
        Regex::new(p)
            .unwrap()
            .captures(page)
            .map(|m| m[1].to_owned())
    })
}
fn context(page: &str) -> (Option<String>, Option<String>) {
    (
        capture(
            page,
            &[
                r#"id=["']user_ip["']\s+value=["']([^"']+)["']"#,
                r#"ip\s*:\s*["']([^"']+)["']\s*,\s*nas\s*:\s*["']["']"#,
            ],
        ),
        capture(
            page,
            &[r#"acid\s*:\s*["'](\d+)["']"#, r"/index_(\d+)\.html"],
        ),
    )
}

impl<'a> Client<'a> {
    pub fn new(cfg: &'a Config) -> Self {
        let p = &cfg.portal;
        Self {
            cfg,
            base: format!("{}://{}", p.protocol, p.host),
            agent: ureq::AgentBuilder::new().redirects(0).build(),
        }
    }
    fn get(&self, path: &str, params: &[(&str, &str)], deadline: Instant) -> Result<String> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .context("portal timeout")?;
        let mut req = self
            .agent
            .get(&format!("{}{}", self.base, path))
            .timeout(remaining);
        for (k, v) in params {
            req = req.query(k, v);
        }
        // Never include request URLs or response bodies in errors.
        let response = req
            .call()
            .map_err(|_| anyhow::anyhow!("portal request failed"))?;
        ensure!(
            response.status() == 200,
            "unexpected portal status {}",
            response.status()
        );
        response
            .into_string()
            .context("cannot read portal response")
    }
    pub fn check(&self) -> Result<Option<Session>> {
        let deadline = Instant::now() + Duration::from_secs(self.cfg.service.check_timeout_secs);
        let data = parse(&self.get(
            "/cgi-bin/rad_user_info",
            &[("callback", "jsonp_srun_info")],
            deadline,
        )?)?;
        let name = data["user_name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or(data["username"].as_str())
            .filter(|s| !s.is_empty());
        match (data["error"].as_str(), name) {
            (Some("ok"), Some(user)) => Ok(Some(Session {
                user: user.to_owned(),
                data,
            })),
            (Some("not_online_error"), None) => Ok(None),
            (None | Some("ok"), None) if data["online_ip"].as_str().is_some() => Ok(None),
            _ => bail!("portal status unknown"),
        }
    }
    pub fn login(&self, user: &str, password: &str) -> Result<()> {
        let p = &self.cfg.portal;
        let deadline = Instant::now() + Duration::from_secs(self.cfg.service.login_timeout_secs);
        let mut ip = p.ip.clone();
        let mut acid = if p.acid == "auto" {
            "1".to_owned()
        } else {
            p.acid.clone()
        };
        if ip.is_empty() || p.acid == "auto" {
            let paths = if p.portal_path.is_empty() {
                vec![
                    "/srun_portal_pc.php".into(),
                    format!("/srun_portal_pc?ac_id={acid}&theme=bit"),
                    "/index.html".into(),
                    "/".into(),
                ]
            } else {
                vec![format!("/{}", p.portal_path.trim_start_matches('/'))]
            };
            for path in paths {
                if let Ok(page) = self.get(&path, &[], deadline) {
                    let (found_ip, found_acid) = context(&page);
                    if ip.is_empty() {
                        ip = found_ip.unwrap_or_default();
                    }
                    if p.acid == "auto"
                        && let Some(id) = found_acid
                    {
                        acid = id;
                    }
                    if !ip.is_empty() {
                        break;
                    }
                }
            }
        }
        ensure!(
            ip.parse::<std::net::IpAddr>().is_ok(),
            "cannot resolve portal IP"
        );
        let challenge = parse(&self.get(
            "/cgi-bin/get_challenge",
            &[
                ("callback", "jsonp_srun_challenge"),
                ("username", user),
                ("ip", &ip),
            ],
            deadline,
        )?)?;
        let token = challenge["challenge"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("missing challenge")?;
        let (md5, info, checksum) = Info {
            username: user,
            password,
            ip: &ip,
            acid: &acid,
            enc_ver: &p.enc_ver,
        }
        .sign(token, &p.n, &p.kind);
        let data = parse(&self.get(
            "/cgi-bin/srun_portal",
            &[
                ("callback", "jsonp_srun_login"),
                ("action", "login"),
                ("username", user),
                ("password", &md5),
                ("ac_id", &acid),
                ("ip", &ip),
                ("info", &info),
                ("chksum", &checksum),
                ("n", &p.n),
                ("type", &p.kind),
            ],
            deadline,
        )?)?;
        ensure!(
            data["error"] == "ok" || data["res"] == "ok",
            "login rejected"
        );
        Ok(())
    }
    pub fn logout(&self, user: &str) -> Result<()> {
        self.logout_at(user, &self.cfg.portal.ip)
    }
    pub fn logout_at(&self, user: &str, ip: &str) -> Result<()> {
        let p = &self.cfg.portal;
        let mut params = vec![
            ("callback", "jsonp_srun_logout"),
            ("action", "logout"),
            ("username", user),
        ];
        if !ip.is_empty() {
            params.push(("ip", ip));
        }
        if p.acid != "auto" {
            params.push(("ac_id", &p.acid));
        }
        let deadline = Instant::now() + Duration::from_secs(self.cfg.service.login_timeout_secs);
        let data = parse(&self.get("/cgi-bin/srun_portal", &params, deadline)?)?;
        ensure!(
            data["error"] == "ok" || data["res"] == "ok",
            "logout rejected"
        );
        Ok(())
    }
}

#[test]
fn portal_variants() {
    assert_eq!(
        context(r#"<input id="user_ip" value="10.0.0.1"> /index_4.html"#),
        (Some("10.0.0.1".into()), Some("4".into()))
    );
    assert_eq!(
        context("ip: '10.1.2.3', nas: '', acid: '8'"),
        (Some("10.1.2.3".into()), Some("8".into()))
    );
    assert_eq!(parse(r#"cb({"error":"ok"});"#).unwrap()["error"], "ok");
    assert!(parse("unknown").is_err());
}
