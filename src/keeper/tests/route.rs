use serde_json::json;

use super::*;

fn route(value: Value) -> Result<Route, String> {
    match value {
        Value::Object(keys) => Route::from_json(keys),
        _ => panic!("not an object"),
    }
}

/// A route of type `kind` with the common keys and `keys`.
fn typed(kind: &str, keys: Value) -> Result<Route, String> {
    let mut all = json!({"type": kind, "name": "n"});
    let map = all.as_object_mut().unwrap();
    if kind != "proxy" {
        map.insert("secret".to_string(), "s".into());
    }
    map.extend(keys.as_object().unwrap().clone());
    route(all)
}

fn kind(name: &str, keys: Value) -> Kind {
    typed(name, keys).unwrap().kind
}

fn url(text: &str) -> Upstream {
    Upstream(text.to_string())
}

fn pattern(segments: &[&str]) -> Pattern {
    Pattern(segments.iter().map(|s| s.to_string()).collect())
}

fn every(segments: &[&str]) -> Vec<Line> {
    vec![Line {
        methods: METHODS.to_vec(),
        pattern: pattern(segments),
    }]
}

#[test]
fn defaults_are_those_of_the_design() {
    assert_eq!(
        kind("anthropic", json!({})),
        Kind::Anthropic {
            upstream: url("https://api.anthropic.com"),
            auth: Auth::SetupToken,
            header: None,
            set_headers: BTreeMap::new(),
        }
    );
    let upstream = "https://h.example";
    assert_eq!(
        kind("http", json!({"upstream": upstream, "allow": ["GET /a"]})),
        Kind::Http {
            upstream: url(upstream),
            header: "Authorization".to_string(),
            value: None,
            basic_user: None,
            allow: vec![Line {
                methods: vec!["GET"],
                pattern: pattern(&["a"]),
            }],
            deny: Vec::new(),
        }
    );
    assert_eq!(
        kind("forgejo", json!({"upstream": upstream})),
        Kind::Forgejo {
            upstream: url(upstream),
            allow: every(&["api", "v1", "*", "**"]),
            deny: Vec::new(),
        }
    );
    assert_eq!(
        kind("github", json!({})),
        Kind::Github {
            upstream: url("https://api.github.com"),
            allow: every(&["**"]),
            deny: Vec::new(),
        }
    );
    assert_eq!(
        kind("git-http", json!({"upstream": upstream, "user": "alice"})),
        Kind::GitHttp {
            upstream: url(upstream),
            user: "alice".to_string(),
            push: false,
            repos: vec![pattern(&["**"])],
        }
    );
    assert_eq!(kind("ssh-agent", json!({})), Kind::SshAgent {});
    assert_eq!(
        kind("gws", json!({})),
        Kind::Gws {
            scopes: Vec::new(),
            token_url: url("https://oauth2.googleapis.com/token"),
        }
    );
    assert_eq!(
        kind("proxy", json!({"allow": [{"host": "h.example"}]})),
        Kind::Proxy {
            allow: vec![HostRule {
                host: "h.example".to_string(),
                ports: None,
                private: false,
            }],
        }
    );
}

#[test]
fn common_keys() {
    let r = typed("github", json!({})).unwrap();
    assert_eq!((r.name.as_str(), r.secret.as_deref()), ("n", Some("s")));
    assert_eq!((r.timeout, r.relay), (120, None));
    assert_eq!(typed("anthropic", json!({})).unwrap().timeout, 600);
    let r = typed("anthropic", json!({"timeout": 5, "relay": 1024})).unwrap();
    assert_eq!((r.timeout, r.relay), (5, Some(1024)));
    let r = typed("proxy", json!({"allow": [], "relay": 3128})).unwrap();
    assert_eq!((r.secret, r.relay), (None, Some(3128)));
}

#[test]
fn every_key_of_every_type_is_read() {
    let u = "https://h.example/base/";
    for (name, keys) in [
        (
            "anthropic",
            json!({"upstream": u, "auth": "header", "header": "X-Api-Key",
                   "set-headers": {"Authorization": "Bearer x", "Cookie": ""}}),
        ),
        ("anthropic", json!({"auth": "api-key"})),
        (
            "http",
            json!({"upstream": u, "header": "X-Key", "value": "k={secret}",
                   "allow": ["GET|POST /a/*", "* /"], "deny": ["DELETE /a/**"]}),
        ),
        (
            "http",
            json!({"upstream": u, "basic-user": "a@b", "allow": ["* /**"]}),
        ),
        (
            "forgejo",
            json!({"upstream": u, "allow": [], "deny": ["* /x"]}),
        ),
        (
            "github",
            json!({"upstream": u, "allow": ["* /x"], "deny": ["* /x"]}),
        ),
        (
            "git-http",
            json!({"upstream": u, "user": "a", "push": true, "repos": ["/a/*"]}),
        ),
        ("gws", json!({"scopes": ["a", "b"], "token-url": u})),
        (
            "proxy",
            json!({"allow": [{"host": "*.h.example", "ports": [1, 65535], "private": true},
                             {"host": "192.0.2.1"}, {"host": "2001:db8::1"}]}),
        ),
    ] {
        typed(name, keys.clone()).unwrap_or_else(|e| panic!("{name} {keys}: {e}"));
        let mut more = keys;
        more["x-unknown"] = 1.into();
        let e = typed(name, more).unwrap_err();
        assert!(e.contains("unknown field `x-unknown`"), "{name}: {e}");
    }
    let e = typed("ssh-agent", json!({"upstream": u})).unwrap_err();
    assert!(e.contains("unknown field"), "{e}");
}

#[test]
fn bad_routes() {
    let u = "https://h.example";
    let http = |mut keys: Value| {
        for (key, default) in [("upstream", json!(u)), ("allow", json!(["* /**"]))] {
            if keys.get(key).is_none() {
                keys[key] = default;
            }
        }
        keys
    };
    let host = |h: &str| json!({"allow": [{"host": h}]});
    for (name, keys, want) in [
        ("", json!({}), "unknown variant"),
        ("ftp", json!({}), "unknown variant"),
        ("github", json!({"type": 1}), "`type` must be"),
        ("github", json!({"name": "A"}), "a name must match"),
        ("github", json!({"name": ""}), "a name must match"),
        (
            "github",
            json!({"name": "a".repeat(65)}),
            "a name must match",
        ),
        ("github", json!({"name": "../x"}), "a name must match"),
        ("github", json!({"secret": "a_b"}), "a name must match"),
        (
            "proxy",
            json!({"allow": [], "secret": "s"}),
            "`secret` is for",
        ),
        ("github", json!({"timeout": 0}), "`timeout` must be above 0"),
        ("github", json!({"timeout": -1}), "invalid value"),
        ("github", json!({"timeout": "5"}), "invalid type"),
        ("github", json!({"timeout": null}), "must not be null"),
        ("github", json!({"relay": 80}), "`relay` must be a port"),
        ("github", json!({"relay": 65536}), "invalid value"),
        ("github", json!({"exception": "x"}), "unknown field"),
        ("github", json!({"concurrency": 2}), "unknown field"),
        // Per type.
        ("anthropic", json!({"auth": "oauth"}), "unknown variant"),
        ("anthropic", json!({"auth": "header"}), "needs `header`"),
        ("anthropic", json!({"header": "X-Key"}), "needs `header`"),
        (
            "anthropic",
            json!({"set-headers": {"A": "b"}}),
            "`set-headers` needs",
        ),
        (
            "anthropic",
            json!({"auth": "header", "header": "X-Key", "set-headers": {"x-key": "b"}}),
            "named twice",
        ),
        (
            "anthropic",
            json!({"auth": "header", "header": "X-Key", "set-headers": {"A": "b\r\nC: d"}}),
            "control character",
        ),
        (
            "anthropic",
            json!({"auth": "header", "header": "X-Key", "set-headers": {"Host": "b"}}),
            "the keeper drops",
        ),
        (
            "http",
            json!({"allow": ["* /**"]}),
            "missing field `upstream`",
        ),
        ("http", json!({"upstream": u}), "missing field `allow`"),
        ("http", http(json!({"allow": []})), "must not be empty"),
        (
            "http",
            http(json!({"value": "Bearer"})),
            "must have `{secret}`",
        ),
        (
            "http",
            http(json!({"value": "{secret}\n"})),
            "control character",
        ),
        (
            "http",
            http(json!({"value": "{secret}", "basic-user": "a"})),
            "goes instead of",
        ),
        ("http", http(json!({"basic-user": "a:b"})), "a user must"),
        ("http", http(json!({"basic-user": ""})), "a user must"),
        ("http", http(json!({"header": "X Key"})), "a header must"),
        ("http", http(json!({"header": ""})), "a header must"),
        (
            "http",
            http(json!({"header": "Transfer-Encoding"})),
            "keeper drops",
        ),
        ("http", http(json!({"header": "te"})), "keeper drops"),
        (
            "http",
            http(json!({"header": "X-Forwarded-For"})),
            "keeper drops",
        ),
        ("forgejo", json!({}), "missing field `upstream`"),
        (
            "forgejo",
            json!({"upstream": u, "deny": "* /x"}),
            "invalid type",
        ),
        ("git-http", json!({"upstream": u}), "missing field `user`"),
        (
            "git-http",
            json!({"upstream": u, "user": "a\n"}),
            "a user must",
        ),
        (
            "git-http",
            json!({"upstream": u, "user": "a", "push": "yes"}),
            "invalid type",
        ),
        (
            "git-http",
            json!({"upstream": u, "user": "a", "repos": ["a"]}),
            "a pattern starts with",
        ),
        ("gws", json!({"scopes": "a"}), "invalid type"),
        (
            "gws",
            json!({"token-url": "x"}),
            "must be https:// or http://",
        ),
        ("proxy", json!({}), "missing field `allow`"),
        ("proxy", json!({"allow": [{}]}), "missing field `host`"),
        (
            "proxy",
            json!({"allow": [{"host": "a", "port": 1}]}),
            "unknown field",
        ),
        (
            "proxy",
            json!({"allow": [{"host": "a", "ports": [0]}]}),
            "nonzero",
        ),
        ("proxy", host("*"), "a host must be"),
        ("proxy", host("a.*.b"), "a host must be"),
        ("proxy", host("a:443"), "a host must be"),
        ("proxy", host("https://a"), "a host must be"),
        ("proxy", host("a..b"), "a host must be"),
    ] {
        let e = typed(name, keys.clone()).expect_err(&format!("{name} {keys}"));
        assert!(e.contains(want), "{name} {keys}: {e}");
    }
    for (keys, want) in [
        (json!({"name": "n", "secret": "s"}), "`type` must be"),
        (
            json!({"type": "github", "secret": "s"}),
            "missing field `name`",
        ),
        (json!({"type": "github", "name": "n"}), "`secret` is for"),
    ] {
        let e = route(keys.clone()).unwrap_err();
        assert!(e.contains(want), "{keys}: {e}");
    }
}

#[test]
fn upstream_urls() {
    for (text, want) in [
        ("https://h.example", "https://h.example"),
        ("https://h.example/", "https://h.example"),
        (
            "https://h.example:8443/base/",
            "https://h.example:8443/base",
        ),
        ("https://[2001:db8::1]:443", "https://[2001:db8::1]:443"),
        ("http://127.0.0.1:9000", "http://127.0.0.1:9000"),
        ("http://127.9.9.9", "http://127.9.9.9"),
        ("http://[::1]:9000/x", "http://[::1]:9000/x"),
        ("http://10.0.0.1", "http://10.0.0.1"),
        ("http://172.31.0.1", "http://172.31.0.1"),
        ("http://192.168.1.2", "http://192.168.1.2"),
        ("http://100.64.0.1", "http://100.64.0.1"),
        ("http://[fd00::1]", "http://[fd00::1]"),
        ("http://[::ffff:10.0.0.1]", "http://[::ffff:10.0.0.1]"),
    ] {
        assert_eq!(Upstream::try_from(text.to_string()), Ok(url(want)));
    }
    for (text, want) in [
        ("", "must be https:// or http://"),
        ("h.example", "must be https:// or http://"),
        ("HTTPS://h.example", "must be https:// or http://"),
        ("unix:///run/x", "must be https:// or http://"),
        ("https://", "must name a host"),
        ("https:///path", "must name a host"),
        ("https://a..b", "must name a host"),
        ("https://h:0", "must name a host"),
        ("https://h:65536", "must name a host"),
        ("https://h:+1", "must name a host"),
        ("https://h:", "must name a host"),
        ("https://[::1", "must name a host"),
        ("https://[h]", "must name a host"),
        ("https://[::1]x", "must name a host"),
        ("https://h/?q", "must have no query"),
        ("https://h/#f", "must have no query"),
        ("https://u:p@h", "must have no query"),
        ("https://h/a b", "must have no query"),
        ("https://h/\\a", "must have no query"),
        ("https://h/\r\nX: y", "must have no query"),
        ("https://hé", "must have no query"),
        ("http://h.example", "loopback or private"),
        ("http://localhost", "loopback or private"),
        ("http://8.8.8.8", "loopback or private"),
        ("http://172.32.0.1", "loopback or private"),
        ("http://100.128.0.1", "loopback or private"),
        ("http://169.254.169.254", "loopback or private"),
        ("http://0.0.0.0", "loopback or private"),
        ("http://[fe80::1]", "loopback or private"),
        ("http://[2001:db8::1]", "loopback or private"),
        ("http://[::ffff:8.8.8.8]", "loopback or private"),
    ] {
        let e = Upstream::try_from(text.to_string()).expect_err(text);
        assert!(e.contains(want), "{text}: {e}");
    }
}

#[test]
fn allow_and_deny_lines() {
    for (text, methods, segments) in [
        ("* /", &METHODS[..], &[][..]),
        ("* /**", &METHODS, &["**"]),
        ("GET /a/*/B", &["GET"], &["a", "*", "b"]),
        (
            "POST|PUT|PATCH|DELETE /api/v1/repos/Acme/*/hooks/**",
            &["POST", "PUT", "PATCH", "DELETE"],
            &["api", "v1", "repos", "acme", "*", "hooks", "**"],
        ),
        // Only a whole segment is a wildcard.
        ("GET /a*/**b", &["GET"], &["a*", "**b"]),
    ] {
        let line = Line::try_from(text.to_string()).expect(text);
        assert_eq!(line.methods, methods, "{text}");
        assert_eq!(line.pattern, pattern(segments), "{text}");
    }
    for (text, want) in [
        ("", "METHODS PATTERN"),
        ("/a", "METHODS PATTERN"),
        ("GET", "METHODS PATTERN"),
        ("get /a", "unknown method"),
        ("CONNECT /a", "unknown method"),
        ("GET| /a", "unknown method"),
        ("GET|* /a", "unknown method"),
        (" /a", "unknown method"),
        ("GET a", "starts with /"),
        ("GET  /a", "starts with /"),
        ("GET /**/a", "only at its end"),
        ("GET /**/**", "only at its end"),
        ("GET //a", "no path matches"),
        ("GET /a/", "no path matches"),
        ("GET /a/../b", "no path matches"),
        ("GET /./b", "no path matches"),
        ("GET /a b", "no path matches"),
        ("GET /a\n", "no path matches"),
        ("GET /a\\b", "no path matches"),
    ] {
        let e = Line::try_from(text.to_string()).expect_err(text);
        assert!(e.contains(want), "{text}: {e}");
    }
}

#[test]
fn policy_patterns_and_deny_precedence() {
    let pat = |p: &str| Pattern::try_from(p.to_string()).unwrap();
    assert!(pat("/").matches("/"));
    assert!(!pat("/").matches("/a"));
    assert!(pat("/**").matches("/"));
    assert!(pat("/**").matches("/a/b/c"));
    assert!(!pat("/*").matches("/"));
    assert!(pat("/*").matches("/a"));
    assert!(pat("/*").matches("/a/"));
    assert!(!pat("/*").matches("/a/b"));
    assert!(pat("/api/v1/*/**").matches("/api/v1/repos"));
    assert!(pat("/api/v1/*/**").matches("/API/V1/Repos/"));
    assert!(pat("/api/v1/*/**").matches("/api/v1/repos/acme/hooks"));
    assert!(!pat("/api/v1/*/**").matches("/api/v1"));

    let line = |l: &str| Line::try_from(l.to_string()).unwrap();
    let allow = vec![line("GET|POST /api/v1/*/**")];
    let deny = vec![
        line("* /api/v1/admin/**"),
        line("POST /api/v1/repos/acme/*"),
    ];
    assert_eq!(check_policy(&allow, &deny, "GET", "/api/v1/repos"), Ok(()));
    assert_eq!(
        check_policy(&allow, &deny, "POST", "/api/v1/repos/"),
        Ok(())
    );
    assert_eq!(
        check_policy(&allow, &deny, "DELETE", "/api/v1/repos"),
        Err("not_allowed")
    );
    assert_eq!(
        check_policy(&allow, &deny, "GET", "/other"),
        Err("not_allowed")
    );
    assert_eq!(
        check_policy(&allow, &deny, "GET", "/api/v1/ADMIN/users"),
        Err("denied")
    );
    assert_eq!(
        check_policy(&allow, &deny, "POST", "/api/v1/repos/Acme/one/"),
        Err("denied")
    );
    assert_eq!(
        check_policy(&allow, &deny, "GET", "/api/v1/repos/Acme/one"),
        Ok(())
    );
}
