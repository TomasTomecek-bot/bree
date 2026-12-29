use super::*;
use crate::config::testutil::env;
use crate::keeper::route::{Auth, Kind};

fn parse(text: &str) -> Result<Profile> {
    let raw: RawProfile = yaml::from_str(text, "p.yaml")?;
    validate(raw, "p", "p.yaml", &env())
}

fn fails(text: &str, needle: &str) {
    match parse(text) {
        Ok(_) => panic!("accepted:\n{text}"),
        Err(e) => assert!(e.0.contains(needle), "`{}` lacks `{needle}`", e.0),
    }
}

fn with(extra: &str) -> String {
    format!("harness: claude\n{extra}")
}

fn keeper(extra: &str) -> String {
    format!("harness: claude\nkeeper: {{}}\n{extra}")
}

const ALL_SEVEN: &str = "\
harness: claude
keeper:
  egress: open
  stored-logins: [claude]
secrets:
  claude:
    source: file
    path: ~/.config/bree/claude-token
    keeper:
      route: anthropic
      auth: header
      header: X-Api-Key
      set-headers:
        Authorization: Bearer placeholder
  jira:
    source: file
    path: ~/.config/bree/jira-token
    keeper:
      route: http
      upstream: https://jira.example.com
      basic-user: alice@example.com
      allow:
        - \"GET /rest/api/2/**\"
      relay: 18082
      timeout: 45
  forgejo:
    source: file
    path: ~/.config/bree/forgejo-token
    keeper:
      route: forgejo
      upstream: https://forge.example.com
      deny:
        - \"* /api/v1/admin/**\"
  github:
    source: file
    path: ~/.config/bree/github-token
    keeper:
      route: github
  git:
    source: file
    path: ~/.config/bree/git-token
    keeper:
      route: git-http
      upstream: https://forge.example.com
      user: alice
      push: true
      repos: [\"/org/**\"]
      relay: 18081
  key:
    source: file
    path: ~/.ssh/id_ed25519
    keeper:
      route: ssh-agent
  google:
    source: file
    path: ~/.config/bree/gws.json
    keeper:
      route: gws
      scopes: [\"https://www.googleapis.com/auth/drive.readonly\"]
      token-url: http://127.0.0.1:9000/token
  corp:
    source: env
    var: CORP_KEY
    env: [CORP_KEY, GITHUB_TOKEN]
    keeper:
      exception: \"the corporate CLI reads it from its environment\"
";

#[test]
fn valid_profile_with_all_seven_routes_and_an_exception() {
    let p = parse(ALL_SEVEN).unwrap();
    let k = p.keeper.as_ref().unwrap();
    assert_eq!(k.egress, Egress::Open);
    assert_eq!(k.stored_logins, [StoredLogin::Claude]);
    assert_eq!(k.proxy, None);
    assert_eq!(p.secrets.len(), 8);

    let route = |i: usize| match p.secrets[i].keeper.as_ref().unwrap() {
        SecretKeeper::Route(r) => r,
        other => panic!("secret {i}: expected route, got {other:?}"),
    };
    let r0 = route(0);
    assert_eq!(
        (r0.name.as_str(), r0.secret.as_deref(), r0.timeout, r0.relay),
        ("anthropic", Some("claude"), 600, None)
    );
    assert!(matches!(
        &r0.kind,
        Kind::Anthropic { auth: Auth::Header, header: Some(h), .. } if h == "X-Api-Key"
    ));
    let r1 = route(1);
    assert_eq!(
        (r1.name.as_str(), r1.secret.as_deref(), r1.timeout, r1.relay),
        ("jira", Some("jira"), 45, Some(18082))
    );
    assert!(matches!(&r1.kind, Kind::Http { .. }));
    assert_eq!(route(2).name, "forgejo");
    assert_eq!(route(3).name, "github");
    assert_eq!(
        (route(4).name.as_str(), route(4).relay),
        ("git-http", Some(18081))
    );
    assert_eq!(route(5).name, "ssh-agent");
    assert_eq!(route(6).name, "gws");
    assert_eq!(
        p.secrets[7].keeper,
        Some(SecretKeeper::Exception(
            "the corporate CLI reads it from its environment".into()
        ))
    );

    let shown = show_keeper(&p).unwrap();
    assert!(shown.starts_with("keeper      egress open\n"), "{shown}");
    for expected in [
        "claude   anthropic  /run/keeper/anthropic.sock  https://api.anthropic.com",
        "jira     http       /run/keeper/jira.sock       https://jira.example.com   relay 18082",
        "forgejo  forgejo    /run/keeper/forgejo.sock    https://forge.example.com",
        "github   github     /run/keeper/github.sock     https://api.github.com",
        "git      git-http   /run/keeper/git-http.sock   https://forge.example.com  relay 18081",
        "key      ssh-agent  /run/keeper/ssh-agent.sock",
        "google   gws        /run/keeper/gws.sock",
        "exceptions  corp  the corporate CLI reads it from its environment",
    ] {
        assert!(
            shown.contains(expected),
            "missing `{expected}` in:\n{shown}"
        );
    }
}

#[test]
fn empty_keeper_map_is_valid_open_egress() {
    let p = parse(&keeper("")).unwrap();
    let k = p.keeper.as_ref().unwrap();
    assert_eq!(k.egress, Egress::Open);
    assert!(k.stored_logins.is_empty());
    assert!(k.proxy.is_none());
    assert_eq!(
        show_keeper(&p).as_deref(),
        Some("keeper      egress open\nroutes      none\n")
    );
    assert_eq!(show_keeper(&parse(&with("")).unwrap()), None);
}

#[test]
fn egress_proxy_parses_typed_allow_and_default_relay() {
    let p = parse(
        "\
harness: claude
container:
  network: host
keeper:
  egress: proxy
  proxy:
    allow:
      - host: api.example.com
      - host: \"*.internal.example\"
        ports: [443, 8443]
        private: true
secrets:
  git:
    source: file
    path: /run/tok
    keeper:
      route: git-http
      upstream: https://forge.example.com
      user: alice
      relay: 18081
",
    )
    .unwrap();
    let proxy = p.keeper.as_ref().unwrap().proxy.as_ref().unwrap();
    assert_eq!(proxy.name, "proxy");
    assert_eq!(proxy.secret, None);
    assert_eq!(proxy.relay, Some(3128));
    let shown = show_keeper(&p).unwrap();
    assert!(shown.contains("keeper      egress proxy\n"), "{shown}");
    assert!(
        shown.contains("-    proxy     /run/keeper/proxy.sock"),
        "{shown}"
    );
    assert!(shown.contains("relay 3128"), "{shown}");
}

#[test]
fn null_keeper_sections_and_orphan_secret_keeper_are_errors() {
    fails(&with("keeper:\n"), "keeper: expected a mapping, found null");
    fails(
        &with("keeper: null\n"),
        "keeper: expected a mapping, found null",
    );
    fails(
        &keeper("secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n"),
        "secrets.k.keeper: expected a mapping, found null",
    );
    fails(
        &with("keeper:\n  egress: proxy\n  proxy:\n"),
        "keeper.proxy: expected a mapping, found null",
    );
    fails(
        &with("secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n      route: github\n"),
        "only allowed in a profile with a `keeper:` section",
    );
}

#[test]
fn forbidden_internal_route_keys_and_proxy_as_secret_route_fail() {
    let base = "secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n      route: github\n";
    fails(
        &keeper(&format!("{base}      type: http\n")),
        "`type` is not a profile key; use `route`",
    );
    fails(
        &keeper(&format!("{base}      name: x\n")),
        "`name` is not a profile key; use `socket`",
    );
    fails(
        &keeper(&format!("{base}      secret: x\n")),
        "`secret` is not a profile key",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n      route: proxy\n      allow: []\n",
        ),
        "`proxy` is for keeper.egress: proxy",
    );
    fails(
        &keeper("secrets:\n  k:\n    source: env\n    var: K\n    keeper: {}\n"),
        "needs `route` or `exception`",
    );
}

#[test]
fn typed_fields_reject_wrong_types_and_bounds() {
    let gh = "secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n      route: github\n";
    fails(
        &keeper(&format!("{gh}      relay: \"18081\"\n")),
        "expected an integer",
    );
    fails(
        &keeper(&format!("{gh}      relay: 80\n")),
        "`relay` must be a port from 1024 to 65535",
    );
    fails(
        &keeper(&format!("{gh}      relay: 70000\n")),
        "invalid value",
    );
    fails(
        &keeper(&format!("{gh}      timeout: \"30\"\n")),
        "expected an integer",
    );
    fails(
        &keeper(&format!("{gh}      timeout: 0\n")),
        "`timeout` must be above 0",
    );
    fails(
        &with("keeper:\n  egress: proxy\n  proxy:\n    relay: \"3128\"\n    allow: []\n"),
        "expected an integer",
    );
    fails(
        &with("keeper:\n  egress: proxy\n  proxy:\n    relay: 80\n    allow: []\n"),
        "`relay` must be a port from 1024 to 65535",
    );
    fails(
        &with(
            "keeper:\n  egress: proxy\n  proxy:\n    allow:\n      - host: a.example\n        ports: [0]\n",
        ),
        "nonzero",
    );
    fails(
        &with(
            "keeper:\n  egress: proxy\n  proxy:\n    allow:\n      - host: a.example\n        ports: [\"443\"]\n",
        ),
        "expected an integer",
    );
    fails(
        &with(
            "keeper:\n  egress: proxy\n  proxy:\n    allow:\n      - host: a.example\n        private: yes\n",
        ),
        "expected true or false",
    );
    fails(
        &with("keeper:\n  egress: proxy\n  proxy:\n    allow:\n      - host: https://a.example\n"),
        "a host must be",
    );
    fails(
        &with(
            "keeper:\n  egress: proxy\n  proxy:\n    allow:\n      - host: a.example\n        port: 443\n",
        ),
        "unknown field `port`",
    );
    fails(
        &with("keeper:\n  stored-logins: [pi]\n"),
        "unknown variant `pi`",
    );
}

#[test]
fn route_validation_from_json_and_git_http_relay_rule() {
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n      route: git-http\n      upstream: https://forge.example.com\n      user: alice\n",
        ),
        "git-http route needs `relay`",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n      route: http\n      upstream: https://h.example\n      allow: []\n",
        ),
        "`allow` must not be empty",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n      route: github\n      bogus: 1\n",
        ),
        "unknown field `bogus`",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    keeper:\n      route: github\n      socket: Bad_Name\n",
        ),
        "a name must match [a-z0-9-]{1,64}",
    );
    fails(
        &keeper(
            "secrets:\n  bad_name:\n    source: env\n    var: K\n    keeper:\n      route: github\n",
        ),
        "a name must match [a-z0-9-]{1,64}",
    );
}

#[test]
fn proxy_section_matches_egress_mode() {
    fails(
        &with("keeper:\n  egress: open\n  proxy:\n    allow: []\n"),
        "only allowed with keeper.egress: proxy",
    );
    fails(
        &with("keeper:\n  egress: proxy\n"),
        "requires keeper.proxy.allow",
    );
    fails(
        &with("keeper:\n  egress: proxy\n  proxy:\n    relay: 3128\n"),
        "requires keeper.proxy.allow",
    );
}

#[test]
fn duplicate_sockets_and_relays_fail_including_proxy() {
    fails(
        &keeper(
            "secrets:\n  a:\n    source: env\n    var: A\n    keeper: {route: anthropic}\n  b:\n    source: env\n    var: B\n    keeper: {route: anthropic}\n",
        ),
        "socket `anthropic` is already used by secret a",
    );
    fails(
        &with(
            "keeper:\n  egress: proxy\n  proxy:\n    allow: []\nsecrets:\n  proxy:\n    source: env\n    var: A\n    keeper:\n      route: http\n      upstream: https://h.example\n      allow: [\"GET /a\"]\n",
        ),
        "socket `proxy` is already used by secret proxy",
    );
    fails(
        &keeper(
            "secrets:\n  a:\n    source: env\n    var: A\n    keeper: {route: github, socket: gh1, relay: 18081}\n  b:\n    source: env\n    var: B\n    keeper: {route: github, socket: gh2, relay: 18081}\n",
        ),
        "relay port 18081 is already used by secret a",
    );
    fails(
        &with(
            "keeper:\n  egress: proxy\n  proxy:\n    allow: []\nsecrets:\n  a:\n    source: env\n    var: A\n    keeper: {route: github, relay: 3128}\n",
        ),
        "relay port 3128 is already used by secret a",
    );
}

#[test]
fn fail_closed_secret_and_exception_rules() {
    // Plain env, harness-env or mount without keeper.exception.
    fails(
        &keeper("secrets:\n  k:\n    source: env\n    var: K\n    env: [K]\n"),
        "needs `keeper:` on every secret",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    harness-env:\n      claude: [K]\n",
        ),
        "needs `keeper:` on every secret",
    );
    fails(
        &keeper("secrets:\n  k:\n    source: file\n    path: /x\n    mount: /run/x\n"),
        "needs `keeper:` on every secret",
    );
    // keeper.route takes none of env, harness-env or mount.
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    env: [K]\n    keeper: {route: github}\n",
        ),
        "cannot set env, harness-env or mount",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    harness-env:\n      claude: [K]\n    keeper: {route: github}\n",
        ),
        "cannot set env, harness-env or mount",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: file\n    path: /x\n    mount: /run/x\n    keeper: {route: github}\n",
        ),
        "cannot set env, harness-env or mount",
    );
    // Blank exception, exception with another key, exception going nowhere.
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    env: [K]\n    keeper: {exception: \"\"}\n",
        ),
        "exception must not be blank",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    env: [K]\n    keeper: {exception: \"   \"}\n",
        ),
        "exception must not be blank",
    );
    fails(
        &keeper(
            "secrets:\n  k:\n    source: env\n    var: K\n    env: [K]\n    keeper: {exception: why, timeout: 10}\n",
        ),
        "exception takes no other keeper key",
    );
    fails(
        &keeper("secrets:\n  k:\n    source: env\n    var: K\n    keeper: {exception: why}\n"),
        "goes nowhere",
    );
    // Broker secret is refused even with an exception.
    fails(
        &keeper(
            "secrets:\n  b:\n    source: broker\n    url: https://b.example\n    token: /t\n    route: anthropic\n    keeper: {exception: why}\n",
        ),
        "source broker is not allowed in a keeper profile",
    );
}

#[test]
fn fail_closed_ssh_network_host_and_command_rules() {
    fails(
        &keeper("container:\n  ssh: ro\n"),
        "container.ssh: ro is not allowed in a keeper profile",
    );
    fails(
        &keeper(
            "container:\n  network: host\nsecrets:\n  k:\n    source: env\n    var: K\n    keeper: {route: github, relay: 18081}\n",
        ),
        "relay port 18081 is not allowed with container.network: host",
    );
    fails(
        "command: [x]\nstate:\n  home: image\nkeeper: {}\nsecrets:\n  k:\n    source: env\n    var: K\n    keeper: {route: github, relay: 18081}\n",
        "relay port 18081 is not allowed in a profile with command",
    );
    fails(
        "command: [x]\nstate:\n  home: image\nkeeper:\n  egress: proxy\n  proxy:\n    allow: []\n",
        "relay port 3128 is not allowed in a profile with command",
    );
    // Without any relay port, a command profile with keeper validates.
    assert!(
        parse("command: [x]\nstate:\n  home: image\nkeeper: {}\nsecrets:\n  k:\n    source: env\n    var: K\n    keeper: {route: github}\n").is_ok()
    );
}

#[test]
fn fail_closed_reserved_env_names_in_container_env_and_pass_env() {
    let mut reserved: Vec<&str> = KEEPER_RESERVED_ENV.to_vec();
    reserved.extend([
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_CONFIG_KEY_99",
    ]);
    for name in reserved {
        fails(
            &keeper(&format!("container:\n  env:\n    {name}: x\n")),
            &format!("`{name}` is reserved in a keeper profile"),
        );
        fails(
            &keeper(&format!("container:\n  pass-env: [{name}]\n")),
            &format!("`{name}` is reserved in a keeper profile"),
        );
    }
    assert!(
        parse(&keeper(
            "container:\n  env:\n    FOO: bar\n  pass-env: [TERM, FOO]\n"
        ))
        .is_ok()
    );
}
