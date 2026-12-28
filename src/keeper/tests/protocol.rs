use std::io::{BufReader, Cursor};

use super::*;

const GITHUB: &str = r#"{"type":"github","name":"github","secret":"gh"}"#;
const PROXY: &str = r#"{"type":"proxy","name":"proxy","allow":[]}"#;

/// One framed record.
fn record(kind: &str, name: &str, body: &str) -> String {
    format!("{kind} {name} {}\n{body}\n", body.len())
}

/// The version line and these records.
fn input(records: &[String]) -> String {
    format!("bree-keeper 1\n{}", records.concat())
}

fn session(input: impl Into<Vec<u8>>) -> Session<BufReader<Cursor<Vec<u8>>>> {
    Session::new(BufReader::new(Cursor::new(input.into())))
}

/// Reads to the end or the first error.
fn stop(session: &mut Session<impl BufRead>) -> Stop {
    if let Err(e) = session.read_config() {
        return e;
    }
    loop {
        if let Err(e) = session.read_record() {
            return e;
        }
    }
}

/// The routes up to `ready`, for the tests of what comes after it.
fn ready() -> Vec<String> {
    vec![
        record("route", "github", GITHUB),
        record("secret", "gh", "old"),
        record("ready", "-", ""),
    ]
}

#[test]
fn the_design_example_and_its_refresh() {
    let text = "bree-keeper 1\n\
        route github 83\n\
        {\"type\":\"github\",\"name\":\"github\",\"secret\":\"gh\",\"upstream\":\"https://api.github.com\"}\n\
        secret gh 10\n\
        ghp_abc123\n\
        ready - 0\n\
        \n\
        refresh gh 10\n\
        ghp_def456\n";
    let mut s = session(text);
    s.read_config().unwrap();
    assert_eq!(s.record, 3);
    assert_eq!(s.routes.len(), 1);
    assert_eq!(s.routes[0].name, "github");
    assert_eq!(s.secrets["gh"].as_deref(), Some(&b"ghp_abc123"[..]));
    s.read_record().unwrap();
    assert_eq!(s.secrets["gh"].as_deref(), Some(&b"ghp_def456"[..]));
    assert_eq!(s.read_record(), Err(Stop::Eof));
}

#[test]
fn a_secret_is_bytes_and_may_serve_two_routes() {
    let two = GITHUB.replace(r#""name":"github""#, r#""name":"two""#);
    let mut text = input(&[
        record("route", "github", GITHUB),
        record("route", "two", &two),
        record("route", "proxy", PROXY),
    ])
    .into_bytes();
    text.extend(b"secret gh 6\n\n\xff\0\n\n\n\nready - 0\n\n");
    let mut s = session(text);
    s.read_config().unwrap();
    assert_eq!(s.routes.len(), 3);
    assert_eq!(s.secrets.len(), 1);
    assert_eq!(s.secrets["gh"].as_deref(), Some(&b"\n\xff\0\n\n\n"[..]));
}

#[test]
fn limits_are_inclusive() {
    let body = "x".repeat(1_048_576);
    let route = record("route", "github", GITHUB);
    let mut s = session(input(&[
        route.clone(),
        record("secret", "gh", &body),
        record("ready", "-", ""),
    ]));
    s.read_config().unwrap();
    let mut s = session(input(&[route, record("secret", "gh", &(body + "x"))]));
    assert_eq!(s.read_config(), Err(Stop::Bad("too_long")));
    // A header line of 200 bytes is read; the name in it is too long.
    let header = |n: usize| format!("secret {} 0\n\n", "a".repeat(n - 9));
    for n in [200, 201] {
        let mut s = session(input(&[header(n)]));
        assert_eq!(s.read_config(), Err(Stop::Bad("bad_header")));
        assert_eq!(s.kind, (n == 200).then_some("secret"));
    }
}

#[test]
fn version_lines() {
    for text in [
        "\n",
        "bree-keeper 2\n",
        "bree-keeper 10\n",
        "bree-keeper 1 \n",
        "bree-keeper 1\r\n",
        "Bree-keeper 1\n",
        "route github 0\n\n",
        "a first line without an end",
    ] {
        let mut s = session(text);
        assert_eq!(stop(&mut s), Stop::Bad("bad_version"), "{text:?}");
        assert_eq!((s.record, s.kind), (0, None));
    }
}

/// Each input after the version line, the reason, and the record's number and
/// kind in the log.
#[test]
fn broken_records() {
    let route = || record("route", "github", GITHUB);
    let after = |r: String| [ready(), vec![r]].concat();
    let ssh = r#"{"type":"ssh-agent","name":"key","secret":"k"}"#;
    for (records, reason, number, kind) in [
        (vec!["\n".to_string()], "bad_header", 1, None),
        (vec!["route\n".to_string()], "bad_header", 1, None),
        (vec!["route  github 0\n\n".into()], "bad_header", 1, None),
        (vec!["route github 0 \n\n".into()], "bad_header", 1, None),
        (vec!["route\tgithub\t0\n\n".into()], "bad_header", 1, None),
        (vec!["x".repeat(300)], "bad_header", 1, None),
        (vec!["routes github 0\n\n".into()], "unknown_kind", 1, None),
        (vec!["ROUTE github 0\n\n".into()], "unknown_kind", 1, None),
        (
            vec!["secret A 0\n\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a/b 0\n\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a \n\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a +1\nx\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a -1\nx\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a 01\nx\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a 00\n\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a 0x1\nx\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a 1\r\nx\n".into()],
            "bad_header",
            1,
            Some("secret"),
        ),
        (
            vec!["secret a 1048577\n".into()],
            "too_long",
            1,
            Some("secret"),
        ),
        (
            vec![format!("secret a {}\n", "9".repeat(30))],
            "too_long",
            1,
            Some("secret"),
        ),
        (
            vec!["ready - 1\nx\n".into()],
            "bad_header",
            1,
            Some("ready"),
        ),
        (vec!["ready x 0\n\n".into()], "bad_header", 1, Some("ready")),
        // A body longer and one shorter than its LENGTH.
        (
            vec![route(), "secret gh 2\nabc\n".into()],
            "missing_newline",
            2,
            Some("secret"),
        ),
        (
            vec![route(), "secret gh 4\nabc\nready - 0\n\n".into()],
            "missing_newline",
            2,
            Some("secret"),
        ),
        (
            vec![record("route", "x", "")],
            "bad_route",
            1,
            Some("route"),
        ),
        (
            vec![record("route", "x", "[]")],
            "bad_route",
            1,
            Some("route"),
        ),
        (
            vec![record("route", "x", "{}")],
            "bad_route",
            1,
            Some("route"),
        ),
        (
            vec![record("route", "github", &format!("{GITHUB}{GITHUB}"))],
            "bad_route",
            1,
            Some("route"),
        ),
        // NAME is not the route's name.
        (
            vec![record("route", "x", GITHUB)],
            "bad_route",
            1,
            Some("route"),
        ),
        (vec![route(), route()], "duplicate_route", 2, Some("route")),
        (
            vec![record("route", "key", ssh)],
            "unsupported_route",
            1,
            Some("route"),
        ),
        (
            vec![record("secret", "gh", "x"), route()],
            "unknown_secret",
            1,
            Some("secret"),
        ),
        (
            vec![
                route(),
                record("secret", "gh", "x"),
                record("secret", "gh", "x"),
            ],
            "duplicate_secret",
            3,
            Some("secret"),
        ),
        (
            vec![
                route(),
                record("secret", "gh", "x"),
                record("refresh", "gh", "y"),
            ],
            "before_ready",
            3,
            Some("refresh"),
        ),
        (
            vec![route(), record("ready", "-", "")],
            "missing_secret",
            2,
            Some("ready"),
        ),
        (
            after(record("ready", "-", "")),
            "after_ready",
            4,
            Some("ready"),
        ),
        (
            after(record("route", "proxy", PROXY)),
            "after_ready",
            4,
            Some("route"),
        ),
        (
            after(record("secret", "gh", "x")),
            "after_ready",
            4,
            Some("secret"),
        ),
        (
            after(record("refresh", "other", "x")),
            "unknown_secret",
            4,
            Some("refresh"),
        ),
    ] {
        let mut s = session(input(&records));
        assert_eq!(stop(&mut s), Stop::Bad(reason), "{records:?}");
        assert_eq!((s.record, s.kind), (number, kind), "{records:?}");
    }
}

/// Every prefix of a good input ends in `Eof`: bree is gone, and that is no
/// error, wherever it happens.
#[test]
fn eof_anywhere_is_a_clean_end() {
    let records = [ready(), vec![record("refresh", "gh", "new")]].concat();
    let text = input(&records);
    for end in 0..=text.len() {
        let mut s = session(&text[..end]);
        assert_eq!(stop(&mut s), Stop::Eof, "{:?}", &text[..end]);
        if end >= input(&ready()).len() {
            // A refresh counts only once it is whole.
            let want = if end == text.len() { "new" } else { "old" };
            assert_eq!(s.secrets["gh"].as_deref(), Some(want.as_bytes()), "{end}");
        }
    }
}

#[test]
fn a_read_error_stops_the_keeper() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::Other.into())
        }
    }
    let mut s = Session::new(BufReader::new(Broken));
    assert_eq!(s.read_config(), Err(Stop::Bad("read_error")));
}
