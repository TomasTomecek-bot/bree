//! CLI integration tests for keeper profiles: `bree profile show`,
//! `bree export quadlet` refusal, and `bree run` / `bree run --dry-run`
//! refusal.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_root(tag: &str, profile_yaml: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("bree-kp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("profiles")).unwrap();
    std::fs::write(root.join("profiles/p.yaml"), profile_yaml).unwrap();
    root
}

fn bree(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bree"))
        .arg("--root")
        .arg(root)
        .args(args)
        .current_dir(std::env::temp_dir())
        .env_clear()
        .env("HOME", "/home/alice")
        .env("USER", "alice")
        .output()
        .expect("run bree")
}

const KEEPER_PROFILE: &str = "\
harness: claude
keeper:
  egress: proxy
  proxy:
    allow:
      - host: api.example.com
secrets:
  claude:
    source: file
    path: /run/tok/claude
    keeper:
      route: anthropic
  git:
    source: file
    path: /run/tok/git
    keeper:
      route: git-http
      upstream: https://forge.example.com
      user: alice
      relay: 18081
  corp:
    source: env
    var: CORP_KEY
    env: [CORP_KEY]
    keeper:
      exception: \"corporate CLI reads env\"
";

#[test]
fn profile_show_prints_keeper_routes_and_exceptions() {
    let root = temp_root("show", KEEPER_PROFILE);
    let out = bree(&root, &["-p", "p", "profile", "show"]);
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("keeper      egress proxy\n"), "{stdout}");
    assert!(
        stdout.contains("claude  anthropic  /run/keeper/anthropic.sock  https://api.anthropic.com"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "git     git-http   /run/keeper/git-http.sock   https://forge.example.com  relay 18081"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("-       proxy      /run/keeper/proxy.sock"),
        "{stdout}"
    );
    assert!(stdout.contains("relay 3128"), "{stdout}");
    assert!(
        stdout.contains("exceptions  corp  corporate CLI reads env\n"),
        "{stdout}"
    );
    assert!(stderr.contains("not implemented"), "{stderr}");
}

#[test]
fn profile_show_stays_not_implemented_without_keeper_and_with_json() {
    let plain = temp_root("show-plain", "harness: claude\n");
    let out = bree(&plain, &["-p", "p", "profile", "show"]);
    let _ = std::fs::remove_dir_all(&plain);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not implemented"));

    let keeper = temp_root("show-json", KEEPER_PROFILE);
    let out = bree(&keeper, &["-p", "p", "profile", "show", "--json"]);
    let _ = std::fs::remove_dir_all(&keeper);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not implemented"));
}

#[test]
fn export_quadlet_refuses_a_keeper_profile() {
    let root = temp_root(
        "quadlet",
        "command: [x]\nstate:\n  home: image\nkeeper: {}\nsecrets:\n  gh:\n    source: env\n    var: GH\n    keeper: {route: github}\n",
    );
    let out = bree(&root, &["-p", "p", "export", "quadlet"]);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("keeper"), "{stderr}");
}

#[test]
fn run_and_dry_run_refuse_a_keeper_profile() {
    let root = temp_root("run", KEEPER_PROFILE);
    for args in [
        &["-p", "p", "run"][..],
        &["-p", "p", "run", "--dry-run"][..],
    ] {
        let out = bree(&root, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("keeper"), "{args:?}: {stderr}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
