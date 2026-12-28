//! `bree keeper --dir DIR` through the built binary: records on stdin, the log
//! on stderr, and the exit status.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const CONFIG: &str = "bree-keeper 1\n\
    route github 47\n\
    {\"type\":\"github\",\"name\":\"github\",\"secret\":\"gh\"}\n\
    secret gh 10\n\
    ghp_abc123\n\
    ready - 0\n\
    \n";

fn keeper(dir: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bree"));
    cmd.args(["keeper", "--dir", dir])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Runs the keeper on `input` and closes its stdin.
fn run(input: &str) -> Output {
    let dir = std::env::temp_dir();
    let mut child = keeper(dir.to_str().unwrap()).spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// The log's lines without `ts`, whose form is checked here.
fn log(stderr: &str) -> Vec<Value> {
    let line = |l: &str| {
        let mut v: Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}"));
        let ts = v.as_object_mut().unwrap().remove("ts").unwrap();
        let ts = ts.as_str().unwrap();
        assert!(ts.len() == 20 && ts.ends_with('Z'), "{ts}");
        v
    };
    stderr.lines().map(line).collect()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

#[test]
fn it_starts_on_ready_and_stops_when_stdin_closes() {
    let mut child = keeper("/").spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut log_lines = BufReader::new(child.stderr.take().unwrap());
    stdin.write_all(CONFIG.as_bytes()).unwrap();
    let mut first = String::new();
    log_lines.read_line(&mut first).unwrap();
    assert_eq!(
        log(&first),
        [serde_json::json!({"event": "keeper_start", "routes": ["github"]})]
    );
    stdin.write_all(b"refresh gh 10\nghp_def456\n").unwrap();
    assert!(child.try_wait().unwrap().is_none(), "it runs until EOF");
    drop(stdin);
    let mut rest = String::new();
    log_lines.read_to_string(&mut rest).unwrap();
    assert_eq!(
        log(&rest),
        [serde_json::json!({"event": "keeper_stop", "reason": "eof"})]
    );
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

#[test]
fn stdin_that_closes_before_ready_is_a_clean_end() {
    for end in [0, 5, 20, CONFIG.len() - 1] {
        let o = run(&CONFIG[..end]);
        assert_eq!(o.status.code(), Some(0), "{end}: {}", stderr(&o));
        assert_eq!(log(&stderr(&o)).len(), 1, "{end}");
        assert_eq!(log(&stderr(&o))[0]["event"], "keeper_stop", "{end}");
    }
}

/// The reason, record and kind are logged, and no byte of a body or of a
/// header that did not parse.
#[test]
fn a_broken_protocol_exits_2_and_logs_no_input() {
    let bad_route = CONFIG.replace("\"type\":\"github\"", "\"ghp_\":\"github\"");
    for (input, reason, record, kind) in [
        ("ghp_abc123\n".to_string(), "bad_version", 0, Value::Null),
        (bad_route, "bad_route", 1, "route".into()),
        // The body is one byte longer than LENGTH says.
        (
            CONFIG.replace("secret gh 10", "secret gh 9"),
            "missing_newline",
            2,
            "secret".into(),
        ),
        // The secret's rest is where the next header should be.
        (
            CONFIG.replace("ghp_abc123", "123456789\nghp_abc123"),
            "missing_newline",
            2,
            "secret".into(),
        ),
        (
            CONFIG.replace("ghp_abc123", "1234567890\nghp_abc123 a 1"),
            "unknown_kind",
            3,
            Value::Null,
        ),
        (
            format!("{CONFIG}refresh ghp_x 0\n\n"),
            "bad_header",
            4,
            "refresh".into(),
        ),
    ] {
        let o = run(&input);
        let text = stderr(&o);
        assert_eq!(o.status.code(), Some(2), "{input}: {text}");
        let want = serde_json::json!({
            "event": "keeper_protocol", "reason": reason, "record": record, "kind": kind,
        });
        assert_eq!(log(&text).last(), Some(&want), "{input}");
        assert!(!text.contains("ghp_"), "{text}");
        assert!(o.stdout.is_empty());
    }
}

#[test]
fn the_directory_must_exist() {
    let o = keeper("/nonexistent").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(
        stderr(&o),
        "bree: keeper: /nonexistent is not a directory\n"
    );
}

#[test]
fn help_lists_it_under_internal_commands() {
    let o = Command::new(env!("CARGO_BIN_EXE_bree"))
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8(o.stdout).unwrap();
    let (commands, internal) = help.split_once("Internal commands:").unwrap();
    assert!(!commands.contains("keeper"), "{help}");
    assert!(internal.contains("\n  keeper  "), "{help}");
}
