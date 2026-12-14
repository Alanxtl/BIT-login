use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Command, Output},
    thread,
    time::Duration,
};

const OFF: &str = r#"{"error":"not_online_error"}"#;
const ON: &str = r#"cb({"error":"ok","user_name":"abc","online_ip":"10.1.2.3","bytes_in":0,"remain_bytes":1073741824})"#;
const PAGE: &str = r#"<input id="user_ip" value="10.1.2.3">"#;
const TOKEN: &str = r#"cb({"challenge":"token"})"#;

struct Fixture(PathBuf);
impl Fixture {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("bit-login-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::write(
            path.join("config.toml"),
            include_str!("../config.example.toml"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path.join("config.toml"), fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        Self(path)
    }
    fn run(&self, args: &[&str], responses: &[&'static str]) -> (Output, Vec<String>) {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap().to_string();
        let replies = responses.to_vec();
        let handle = thread::spawn(move || {
            let mut paths = Vec::new();
            server.set_nonblocking(true).unwrap();
            let start = std::time::Instant::now();
            for body in replies {
                let mut conn = loop {
                    if let Ok((stream, _)) = server.accept() {
                        break stream;
                    }
                    if start.elapsed() > Duration::from_secs(5) {
                        return paths;
                    }
                    thread::sleep(Duration::from_millis(5));
                };
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut lines = BufReader::new(&conn).lines();
                paths.push(lines.next().unwrap().unwrap());
                for line in lines {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
            paths
        });
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bit-login"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("SRUN_") {
                cmd.env_remove(name);
            }
        }
        let out = cmd
            .current_dir(&self.0)
            .args(["-c", "config.toml", "--host", &addr])
            .args(args)
            .env("SRUN_USERNAME", "abc")
            .env("SRUN_PASSWORD", "demo")
            .env("TEST_B_USER", "xyz")
            .env("TEST_B_PASS", "demob")
            .env_remove("TEST_MISSING")
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&out.stderr).contains("demo"));
        (out, handle.join().unwrap())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn verified_login() {
    let f = Fixture::new("login");
    let (out, paths) = f.run(&["ensure"], &[OFF, PAGE, TOKEN, r#"{"error":"ok"}"#, ON]);
    assert!(out.status.success(), "{:?}", out);
    assert_eq!(paths.len(), 5);
    assert!(paths[3].contains("chksum=de69b56846a62aeca5ce6376c93b59a119aadf84"));
    assert!(!paths[3].contains("demo"));
    assert!(!f.0.join("config.last_fail").exists());
}
#[test]
fn cooldown_and_recovery() {
    let f = Fixture::new("cooldown");
    let (out, _) = f.run(
        &["ensure"],
        &[OFF, PAGE, TOKEN, r#"{"error":"failed"}"#, OFF],
    );
    assert!(!out.status.success());
    assert!(f.0.join("config.last_fail").exists());
    let (out, paths) = f.run(&["ensure"], &[OFF]);
    assert!(out.status.success());
    assert_eq!(paths.len(), 1);
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "cooldown");
    assert!(f.run(&["ensure"], &[ON]).0.status.success());
    assert!(!f.0.join("config.last_fail").exists());
}
#[test]
fn unknown_status_never_attempts_login() {
    let f = Fixture::new("unknown");
    assert!(!f.run(&["ensure"], &["{}"]).0.status.success());
    assert!(!f.0.join("config.last_fail").exists());
}
#[test]
fn status_and_report() {
    let f = Fixture::new("check");
    let (out, _) = f.run(&["check"], &[ON]);
    assert!(out.stdout.starts_with(b"online: abc"));
    let (out, _) = f.run(&["report"], &[ON]);
    let data: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(data["remaining"], 1.);
    assert_eq!(data.as_object().unwrap().len(), 2);
    assert!(!f.run(&["report", "-u", "other"], &[ON]).0.status.success());
}
#[test]
fn config_validation() {
    let f = Fixture::new("config");
    assert!(!f.run(&["init-config"], &[]).0.status.success());
    assert!(f.run(&["validate"], &[]).0.status.success());
    fs::write(f.0.join("config.toml"), "[auth]\npassword='demo'").unwrap();
    assert!(!f.run(&["validate"], &[]).0.status.success());
}
#[test]
fn logout() {
    let f = Fixture::new("logout");
    let (out, paths) = f.run(&["logout"], &[r#"{"error":"ok"}"#]);
    assert!(out.status.success());
    assert!(paths[0].contains("action=logout"));
}

const ON_B: &str = r#"{"error":"ok","user_name":"xyz","online_ip":"10.1.2.3","bytes_in":0,"remain_bytes":246960619520}"#;
const OK: &str = r#"{"error":"ok"}"#;
const REJECT: &str = r#"{"error":"failed"}"#;
fn automatic(name: &str) -> Fixture {
    let f = Fixture::new(name);
    fs::write(
        f.0.join("config.toml"),
        r#"
[scheduler]
auto_switch = true
[accounts]
A = { username = "abc", password = "demo", reserve = 180, server_cap = 40 }
B = { username = "xyz", password = "demob", reserve = 180, server_cap = 40 }
"#,
    )
    .unwrap();
    f
}
#[test]
fn auto_switch_verifies_both_sessions() {
    let f = automatic("swap");
    let (out, paths) = f.run(&["ensure"], &[ON, ON, OK, OFF, PAGE, TOKEN, OK, ON_B]);
    assert!(out.status.success(), "{out:?}");
    assert!(
        paths[2].contains("action=logout")
            && paths[2].contains("username=abc")
            && paths[2].contains("ip=10.1.2.3")
    );
    assert!(paths[6].contains("action=login") && paths[6].contains("username=xyz"));
    let decision: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(decision["target"], "B");
    assert_eq!(decision["action"], "switch");
    assert!(f.run(&["ensure"], &[ON_B]).0.status.success());
}
#[test]
fn auto_rollback_and_cooldown() {
    let f = automatic("rollback");
    let (out, paths) = f.run(
        &["ensure"],
        &[
            ON, ON, OK, OFF, PAGE, TOKEN, REJECT, OFF, PAGE, TOKEN, OK, ON,
        ],
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("refresh failed"));
    assert!(paths[10].contains("username=abc"));
    let (out, paths) = f.run(&["ensure"], &[ON]);
    assert!(out.status.success() && paths.len() == 1);
    assert!(String::from_utf8_lossy(&out.stdout).contains("keep_warn"));
}
#[test]
fn auto_offline_selects_largest_budget() {
    let f = automatic("offline");
    let (out, paths) = f.run(
        &["ensure"],
        &[
            OFF, OFF, PAGE, TOKEN, OK, ON, ON, OK, OFF, PAGE, TOKEN, OK, ON_B,
        ],
    );
    assert!(out.status.success());
    assert!(paths[11].contains("username=xyz"));
}
#[test]
fn auto_does_not_replace_unknown_or_changed_session() {
    let f = automatic("changed");
    let (out, paths) = f.run(&["ensure"], &[ON, ON_B]);
    assert!(!out.status.success());
    assert_eq!(paths.len(), 2);
    let (out, _) = f.run(&["ensure"], &[r#"{"error":"ok","user_name":"other"}"#]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("unmanaged"));
    assert!(!f.run(&["ensure"], &[ON, ON, REJECT, ON]).0.status.success());
}
#[test]
fn auto_protects_current_when_no_eligible_replacement() {
    let f = automatic("guard");
    let low = r#"{"error":"ok","user_name":"xyz","online_ip":"10.1.2.3","bytes_in":0,"sum_bytes":322122547200}"#;
    let (out, paths) = f.run(
        &["ensure"],
        &[
            ON, ON, OK, OFF, PAGE, TOKEN, OK, low, low, OK, OFF, PAGE, TOKEN, OK, ON,
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(paths[13].contains("username=abc"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("keep_warn"));
    let (out, paths) = f.run(&["ensure"], &[ON]);
    assert!(out.status.success() && paths.len() == 1);
    let p = f.0.join("config.toml");
    fs::write(
        &p,
        fs::read_to_string(&p)
            .unwrap()
            .replace("reserve = 180", "enabled=false, reserve = 180"),
    )
    .unwrap();
    let (out, paths) = f.run(&["ensure"], &[ON, ON, OK, OFF]);
    assert!(out.status.success() && paths[2].contains("action=logout"));
}
#[test]
fn auto_missing_recovery_password_never_logs_out() {
    let f = automatic("missing");
    let p = f.0.join("config.toml");
    fs::write(&p, fs::read_to_string(&p).unwrap().replace("demo\"", "\"")).unwrap();
    let (out, _) = f.run(&["ensure"], &[]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing password"));
}

#[test]
fn auto_rechecks_uncertain_login_without_duplicate_authentication() {
    let f = automatic("uncertain");
    let (out, paths) = f.run(&["ensure"], &[ON, ON, OK, OFF, PAGE, TOKEN, OK, "{}", ON_B]);
    assert!(out.status.success());
    assert_eq!(
        paths.iter().filter(|p| p.contains("action=login")).count(),
        1
    );
}
#[test]
fn auto_concurrent_tick_stops_before_network() {
    let f = automatic("lock");
    let dir = f.0.join("config.state");
    fs::create_dir(&dir).unwrap();
    let locked = fs::File::create(dir.join("lock")).unwrap();
    locked.lock().unwrap();
    let (out, _) = f.run(&["ensure"], &[]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("another scheduler"));
}

#[test]
fn refresh_all_and_restore_without_external_files() {
    let f = automatic("refresh");
    let (out, paths) = f.run(
        &["refresh"],
        &[
            ON, ON, OK, OFF, PAGE, TOKEN, OK, ON_B, ON_B, OK, OFF, PAGE, TOKEN, OK, ON,
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(paths[13].contains("username=abc"));
    let reports: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(reports[0]["remaining_gib"], 1.);
    assert_eq!(reports[1]["remaining_gib"], 230.);
    let state = fs::read_to_string(f.0.join("config.state/usage.json")).unwrap();
    assert!(!state.contains("demo"));
    let (out, paths) = f.run(&["plan"], &[ON]);
    assert_eq!(paths.len(), 1);
    assert!(String::from_utf8_lossy(&out.stdout).contains("switch"));
}
#[test]
fn sum_bytes_is_an_estimate() {
    let f = Fixture::new("estimate");
    let (out, _) = f.run(
        &["report"],
        &[r#"{"user_name":"abc","error":"ok","sum_bytes":"1073741824"}"#],
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["remaining"], 299.);
}

#[test]
fn single_toml_credentials_and_cooldown() {
    let f = Fixture::new("single_toml");
    fs::write(
        f.0.join("config.toml"),
        "[accounts.one]\nusername='xyz'\npassword='local'",
    )
    .unwrap();
    let (out, paths) = f.run(&["ensure"], &[OFF, PAGE, TOKEN, OK, ON_B]);
    assert!(out.status.success(), "{out:?}");
    assert!(paths[3].contains("username=xyz"));
}
#[cfg(unix)]
#[test]
fn private_config_required() {
    use std::os::unix::fs::PermissionsExt;
    let f = automatic("mode");
    fs::set_permissions(f.0.join("config.toml"), fs::Permissions::from_mode(0o644)).unwrap();
    let (out, _) = f.run(&["validate"], &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("chmod 600"));
}
#[test]
fn cached_switch_failure_restores_original() {
    let f = automatic("cached");
    assert!(
        f.run(
            &["refresh"],
            &[
                ON, ON, OK, OFF, PAGE, TOKEN, OK, ON_B, ON_B, OK, OFF, PAGE, TOKEN, OK, ON
            ]
        )
        .0
        .status
        .success()
    );
    let (out, paths) = f.run(
        &["ensure"],
        &[
            ON, ON, OK, OFF, PAGE, TOKEN, REJECT, OFF, PAGE, TOKEN, OK, ON,
        ],
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("restored"));
    assert!(paths[10].contains("username=abc"));
}

#[test]
fn multi_account_template_accepts_one_account() {
    let f = Fixture::new("template");
    let path = f.0.join("config.toml");
    fs::remove_file(&path).unwrap();
    assert!(f.run(&["init-config"], &[]).0.status.success());
    let mut cfg = fs::read_to_string(&path).unwrap();
    assert!(cfg.contains("auto_switch = true"));
    for prefix in ["[accounts.A]", "username = '学号'", "password = '密码'"] {
        cfg = cfg.replacen(&format!("# {prefix}"), prefix, 1);
    }
    cfg = cfg.replace("学号", "abc").replace("密码", "demo");
    fs::write(&path, cfg).unwrap();
    let (out, paths) = f.run(&["ensure"], &[OFF, PAGE, TOKEN, OK, ON]);
    assert!(out.status.success(), "{out:?}");
    assert!(paths[3].contains("username=abc"));
}

#[test]
fn disabled_first_account_is_not_used_in_single_mode() {
    let f = automatic("one_enabled");
    let path = f.0.join("config.toml");
    let cfg = fs::read_to_string(&path).unwrap().replacen(
        "username = \"abc\"",
        "enabled = false, username = \"abc\"",
        1,
    );
    fs::write(&path, cfg).unwrap();
    let (out, paths) = f.run(&["ensure"], &[OFF, PAGE, TOKEN, OK, ON_B]);
    assert!(out.status.success(), "{out:?}");
    assert!(paths[3].contains("username=xyz"));
    let (out, paths) = f.run(&["ensure"], &[ON_B]);
    assert!(out.status.success() && paths.len() == 1);
}
#[test]
fn adding_second_account_activates_default_scheduling() {
    let f = automatic("two_enabled");
    let path = f.0.join("config.toml");
    let cfg = fs::read_to_string(&path)
        .unwrap()
        .replace("auto_switch = true", "");
    fs::write(&path, cfg).unwrap();
    let (out, paths) = f.run(&["ensure"], &[ON, ON, OK, OFF, PAGE, TOKEN, OK, ON_B]);
    assert!(out.status.success(), "{out:?}");
    assert!(paths[6].contains("username=xyz"));
}

const OTHER: &str = r#"{"error":"ok","user_name":"other","online_ip":"10.1.2.3","bytes_in":0}"#;
#[test]
fn takeover_preview_and_identity_guards() {
    let f = automatic("takeover-preview");
    let args = ["takeover", "--from", "other", "--to", "A"];
    let (out, paths) = f.run(&args, &[OTHER]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("preview"));
    assert_eq!(paths.len(), 1);
    let force = ["takeover", "--from", "other", "--to", "A", "--force"];
    for seq in [
        vec![OFF],
        vec![ON],
        vec![OTHER, ON],
        vec![
            OTHER,
            r#"{"error":"ok","user_name":"other","online_ip":"10.1.2.4"}"#,
        ],
    ] {
        let (out, paths) = f.run(&force, &seq);
        assert!(!out.status.success());
        assert!(paths.iter().all(|path| path.contains("rad_user_info")));
    }
}
#[test]
fn takeover_verifies_target_and_stops_if_logout_fails() {
    let f = automatic("takeover");
    let args = ["takeover", "--from", "other", "--to", "B", "--force"];
    let (out, paths) = f.run(&args, &[OTHER, OTHER, REJECT, OTHER]);
    assert!(!out.status.success());
    assert_eq!(paths.len(), 4);
    let (out, paths) = f.run(&args, &[OTHER, OTHER, OK, OFF, PAGE, TOKEN, OK, ON_B]);
    assert!(out.status.success(), "{out:?}");
    assert!(paths[2].contains("username=other") && paths[2].contains("ip=10.1.2.3"));
    assert!(paths[6].contains("username=xyz"));
}

#[test]
fn validate_names_config_and_counts_without_credentials() {
    let f = automatic("validate_path");
    let p = f.0.join("config.toml");
    fs::write(
        &p,
        fs::read_to_string(&p)
            .unwrap()
            .replace("username = \"abc\"", "enabled=false, username = \"abc\""),
    )
    .unwrap();
    let (out, _) = f.run(&["validate"], &[]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains(&p.canonicalize().unwrap().display().to_string()));
    assert!(stdout.contains("2 total, 1 enabled"));
    assert!(!stdout.contains("demo") && !stdout.contains("abc"));
}

#[test]
fn refresh_explains_unmanaged_and_preserves_it() {
    let f = automatic("hold_message");
    let (out, paths) = f.run(&["refresh"], &[OTHER]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("not listed in config.toml") && stdout.contains("Connection preserved")
    );
    assert_eq!(paths.len(), 1);
}

#[test]
fn forced_refresh_keeps_selected_alias() {
    let f = automatic("force_alias");
    let (out, paths) = f.run(
        &["refresh", "--force", "--from", "other", "--to", "B"],
        &[
            OTHER, OTHER, OK, OFF, PAGE, TOKEN, OK, ON_B, ON_B, OK, OFF, PAGE, TOKEN, OK, ON, ON,
            OK, OFF, PAGE, TOKEN, OK, ON_B,
        ],
    );
    assert!(out.status.success(), "{out:?}");
    for (index, user) in [(6, "xyz"), (13, "abc"), (20, "xyz")] {
        assert!(paths[index].contains(&format!("username={user}")));
    }
    assert_eq!(String::from_utf8(out.stdout).unwrap().lines().count(), 2);
}
#[test]
fn force_still_stops_on_mismatch_or_unknown_target() {
    let f = automatic("force_guard");
    for (args, replies) in [
        (
            vec!["refresh", "--force", "--from", "different"],
            vec![OTHER],
        ),
        (vec!["refresh", "--force", "--to", "missing"], vec![OTHER]),
        (vec!["refresh", "--force"], vec![OTHER, ON]),
        (vec!["refresh", "--to", "B"], vec![]),
        (vec!["refresh", "--force", "--to", "B"], vec![ON]),
    ] {
        let (out, paths) = f.run(&args, &replies);
        assert!(!out.status.success());
        assert!(paths.iter().all(|p| p.contains("rad_user_info")));
    }
}
#[test]
fn force_selects_first_eligible_alias_and_skips_disabled() {
    let f = automatic("force_default");
    let p = f.0.join("config.toml");
    fs::write(
        &p,
        fs::read_to_string(&p)
            .unwrap()
            .replace("username = \"abc\"", "enabled=false, username = \"abc\""),
    )
    .unwrap();
    let (out, paths) = f.run(
        &["refresh", "--force"],
        &[OTHER, OTHER, OK, OFF, PAGE, TOKEN, OK, ON_B],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(paths[6].contains("username=xyz"));
}
