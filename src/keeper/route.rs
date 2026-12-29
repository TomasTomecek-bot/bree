//! The keeper's route configuration (docs/design.md, "Routes" and "Profile
//! format"): one type per route, with its keys, defaults and checks.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU16;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The methods the request rules let through, and what `*` in a line means.
pub const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// The default keys of a route type, from the design's tables.
fn defaults(kind: &str) -> &'static str {
    match kind {
        "anthropic" => {
            r#"{"timeout":600,"upstream":"https://api.anthropic.com","auth":"setup-token","set-headers":{}}"#
        }
        "http" => r#"{"header":"Authorization","deny":[]}"#,
        "forgejo" => r#"{"allow":["* /api/v1/*/**"],"deny":[]}"#,
        "github" => r#"{"upstream":"https://api.github.com","allow":["* /**"],"deny":[]}"#,
        "git-http" => r#"{"push":false,"repos":["/**"]}"#,
        "gws" => r#"{"scopes":[],"token-url":"https://oauth2.googleapis.com/token"}"#,
        _ => "{}",
    }
}

/// One route: a socket, the secret it uses and what it does with a request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Route {
    pub name: String,
    /// The secret's name; only `proxy` has none.
    pub secret: Option<String>,
    /// Upstream timeout per read, in seconds.
    pub timeout: u32,
    /// The port of the relay in the agent's container; not the keeper's.
    pub relay: Option<u16>,
    #[serde(flatten)]
    pub kind: Kind,
}

/// The route types with their own keys.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
#[serde(rename_all = "kebab-case", rename_all_fields = "kebab-case")]
pub enum Kind {
    Anthropic {
        upstream: Upstream,
        auth: Auth,
        header: Option<String>,
        set_headers: BTreeMap<String, String>,
    },
    Http {
        upstream: Upstream,
        header: String,
        /// `Bearer {secret}` when `basic-user` is missing too.
        value: Option<String>,
        basic_user: Option<String>,
        allow: Vec<Line>,
        deny: Vec<Line>,
    },
    Forgejo {
        upstream: Upstream,
        allow: Vec<Line>,
        deny: Vec<Line>,
    },
    Github {
        upstream: Upstream,
        allow: Vec<Line>,
        deny: Vec<Line>,
    },
    GitHttp {
        upstream: Upstream,
        user: String,
        push: bool,
        repos: Vec<Pattern>,
    },
    SshAgent {},
    Gws {
        scopes: Vec<String>,
        token_url: Upstream,
    },
    Proxy {
        allow: Vec<HostRule>,
    },
}

/// What the `anthropic` route sends its secret as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Auth {
    SetupToken,
    ApiKey,
    Header,
}

pub fn ensure<E>(ok: bool, error: E) -> Result<(), E> {
    if ok { Ok(()) } else { Err(error) }
}

impl Route {
    /// Reads and checks a route object. The error can quote the object, so it
    /// is for the user who wrote the route and never for the log.
    pub fn from_json(keys: Map<String, Value>) -> Result<Route, String> {
        ensure(!keys.values().any(Value::is_null), "a key must not be null")?;
        // serde would take a number as the type's index.
        let kind = keys.get("type").and_then(Value::as_str);
        let kind = kind.ok_or("`type` must be a route type")?;
        let mut all: Map<_, _> = serde_json::from_str(defaults(kind)).expect("JSON defaults");
        all.entry("timeout").or_insert(120.into());
        all.extend(keys);
        let route = serde_json::from_value::<Route>(all.into()).map_err(|e| e.to_string())?;
        let names = valid_name(&route.name) && route.secret.iter().all(|s| valid_name(s));
        let has_secret = route.secret.is_some() != matches!(route.kind, Kind::Proxy { .. });
        let relay = route.relay.is_none_or(|port| port >= 1024);
        ensure(names, "a name must match [a-z0-9-]{1,64}")?;
        ensure(has_secret, "`secret` is for every type but `proxy`")?;
        ensure(route.timeout > 0, "`timeout` must be above 0")?;
        ensure(relay, "`relay` must be a port from 1024 to 65535")?;
        route.kind.check()?;
        Ok(route)
    }
}

impl Kind {
    /// The route type name as written in profiles and the stdin protocol.
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Anthropic { .. } => "anthropic",
            Kind::Http { .. } => "http",
            Kind::Forgejo { .. } => "forgejo",
            Kind::Github { .. } => "github",
            Kind::GitHttp { .. } => "git-http",
            Kind::SshAgent {} => "ssh-agent",
            Kind::Gws { .. } => "gws",
            Kind::Proxy { .. } => "proxy",
        }
    }

    /// The route's upstream URL, for the forwarding routes that have one.
    pub fn upstream(&self) -> Option<&str> {
        match self {
            Kind::Anthropic { upstream, .. }
            | Kind::Http { upstream, .. }
            | Kind::Forgejo { upstream, .. }
            | Kind::Github { upstream, .. }
            | Kind::GitHttp { upstream, .. } => Some(&upstream.0),
            Kind::SshAgent {} | Kind::Gws { .. } | Kind::Proxy { .. } => None,
        }
    }

    /// The rules that the types of the keys do not hold.
    fn check(&self) -> Result<(), &'static str> {
        const BAD_HEADER: &str = "a header must have a valid name, and not one the keeper drops";
        const BAD_USER: &str = "a user must not be empty or have a `:` or control character";
        const BAD_HOST: &str = "a host must be a name, `*.` and a domain, or an address";
        const BAD_VALUE: &str = "a header value must not have a control character";
        match self {
            Kind::Anthropic {
                auth,
                header,
                set_headers,
                ..
            } => {
                let custom = *auth == Auth::Header;
                let names = || header.iter().chain(set_headers.keys());
                let distinct: BTreeSet<_> = names().map(|n| n.to_ascii_lowercase()).collect();
                let extra = !custom && !set_headers.is_empty();
                ensure(custom == header.is_some(), "`auth: header` needs `header`")?;
                ensure(!extra, "`set-headers` needs `auth: header`")?;
                ensure(names().all(|n| valid_header(n)), BAD_HEADER)?;
                ensure(distinct.len() == names().count(), "a header is named twice")?;
                ensure(set_headers.values().all(|v| printable(v)), BAD_VALUE)
            }
            Kind::Http {
                header,
                value,
                basic_user,
                allow,
                ..
            } => {
                let both = value.is_some() && basic_user.is_some();
                ensure(!both, "`basic-user` goes instead of `value`")?;
                ensure(valid_header(header), BAD_HEADER)?;
                let secret = value.iter().all(|v| v.contains("{secret}"));
                ensure(secret, "`value` must have `{secret}` in it")?;
                ensure(value.iter().all(|v| printable(v)), BAD_VALUE)?;
                ensure(basic_user.iter().all(|u| valid_user(u)), BAD_USER)?;
                ensure(!allow.is_empty(), "`allow` must not be empty")
            }
            Kind::GitHttp { user, .. } => ensure(valid_user(user), BAD_USER),
            Kind::Proxy { allow } => ensure(allow.iter().all(HostRule::valid), BAD_HOST),
            _ => Ok(()),
        }
    }
}

/// The name of a socket or a secret.
pub fn valid_name(name: &str) -> bool {
    let ok = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
    (1..=64).contains(&name.len()) && name.bytes().all(ok)
}

fn printable(text: &str) -> bool {
    !text.contains(char::is_control)
}

/// A `:` would end a basic-auth user early.
fn valid_user(user: &str) -> bool {
    !user.is_empty() && !user.contains(':') && printable(user)
}

/// A header a route may set: an HTTP token, and of the headers the routes drop
/// only the four that can carry a credential.
fn valid_header(name: &str) -> bool {
    const DROPPED: &str = " host connection keep-alive proxy-connection proxy-authorization \
        transfer-encoding content-length upgrade te trailer ";
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let lower = name.to_ascii_lowercase();
    !name.is_empty()
        && name.bytes().all(token)
        && !DROPPED.contains(&format!(" {lower} "))
        && !lower.starts_with("x-forwarded-")
}

/// An upstream's URL: `https://`, or `http://` on a loopback or private
/// address, with no query, fragment or user part, and without a `/` at its end,
/// so that a request's target goes right after it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Upstream(pub String);

impl TryFrom<String> for Upstream {
    type Error = &'static str;
    fn try_from(url: String) -> Result<Self, Self::Error> {
        let (scheme, rest) = url.split_once("://").unwrap_or_default();
        let http = scheme == "https" || scheme == "http";
        ensure(http, "a URL must be https:// or http://")?;
        let plain = |b: u8| b.is_ascii_graphic() && !b"?#@\\".contains(&b);
        let plain = rest.bytes().all(plain);
        ensure(plain, "a URL must have no query, fragment, user or space")?;
        let authority = rest.split('/').next().unwrap_or_default();
        let host = host_of(authority).ok_or("a URL must name a host, and a valid port if any")?;
        let safe = scheme == "https" || host.parse().is_ok_and(is_local);
        ensure(safe, "http:// needs a loopback or private address")?;
        Ok(Upstream(url.strip_suffix('/').unwrap_or(&url).to_string()))
    }
}

/// The host of `host[:port]` or `[v6][:port]`, without the brackets.
pub fn host_of(authority: &str) -> Option<&str> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once(']')?;
        host.parse::<Ipv6Addr>().ok()?;
        (host, port)
    } else {
        let (host, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        (valid_host(host).then_some(host)?, port)
    };
    let valid = |p: &str| !p.starts_with('+') && p.parse::<NonZeroU16>().is_ok();
    (port.is_empty() || port.strip_prefix(':').is_some_and(valid)).then_some(host)
}

/// Letters, digits, `-` and `_` between single dots.
fn valid_host(host: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    host.split('.').all(|l| !l.is_empty() && l.bytes().all(ok))
}

/// Loopback, or one of the ranges that `private: true` of the `proxy` route
/// adds: RFC 1918, `100.64.0.0/10` and `fc00::/7`.
fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let [first, second, ..] = a.octets();
            a.is_loopback() || a.is_private() || (first == 100 && second & 0xc0 == 64)
        }
        IpAddr::V6(a) => a.is_loopback() || a.is_unique_local(),
    }
}

/// An `allow` or `deny` line, `METHODS PATTERN`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Line {
    pub methods: Vec<&'static str>,
    pub pattern: Pattern,
}

impl Line {
    pub fn matches(&self, method: &str, decoded_path: &str) -> bool {
        self.methods.contains(&method) && self.pattern.matches(decoded_path)
    }
}

/// Checks `allow` and `deny` lines against a method and decoded path; deny
/// always wins.
pub fn check_policy(
    allow: &[Line],
    deny: &[Line],
    method: &str,
    path: &str,
) -> Result<(), &'static str> {
    ensure(!deny.iter().any(|l| l.matches(method, path)), "denied")?;
    ensure(allow.iter().any(|l| l.matches(method, path)), "not_allowed")
}

impl TryFrom<String> for Line {
    type Error = &'static str;
    fn try_from(line: String) -> Result<Self, Self::Error> {
        let (methods, pattern) = line.split_once(' ').ok_or("a line is `METHODS PATTERN`")?;
        let known = |m: &str| METHODS.into_iter().find(|&k| k == m);
        let methods = match methods {
            "*" => Some(METHODS.to_vec()),
            list => list.split('|').map(known).collect(),
        };
        Ok(Line {
            methods: methods.ok_or("a line has an unknown method")?,
            pattern: Pattern::try_from(pattern.to_string())?,
        })
    }
}

/// A path pattern as its lowercase segments (a segment matches without case):
/// `*` is any one segment, and a last `**` is any number of them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Pattern(pub Vec<String>);

impl Pattern {
    /// Whether `decoded_path` (from `/`, no query, no `//`) matches this
    /// pattern. A trailing `/` matches as without it.
    pub fn matches(&self, decoded_path: &str) -> bool {
        let rest = decoded_path.trim_matches('/');
        let req: Vec<_> = rest
            .split('/')
            .filter(|_| !rest.is_empty())
            .map(str::to_lowercase)
            .collect();
        let tail = self.0.last().is_some_and(|s| s == "**");
        let prefix = if tail {
            &self.0[..self.0.len() - 1]
        } else {
            &self.0
        };
        let ok = if tail {
            req.len() >= prefix.len()
        } else {
            req.len() == prefix.len()
        };
        ok && prefix.iter().zip(&req).all(|(p, s)| p == "*" || p == s)
    }
}

impl TryFrom<String> for Pattern {
    type Error = &'static str;
    /// Refuses what no request path can match (an empty, `.` or `..` segment, a
    /// space), because a deny line that never matches denies nothing.
    fn try_from(text: String) -> Result<Self, Self::Error> {
        let path = text.strip_prefix('/').ok_or("a pattern starts with /")?;
        let segments = path.split('/').filter(|_| !path.is_empty());
        let segments: Vec<String> = segments.map(str::to_lowercase).collect();
        let open = segments.iter().position(|s| s == "**");
        let last = open.is_none_or(|i| i + 1 == segments.len());
        ensure(last, "a pattern has `**` only at its end")?;
        let bad = |c: char| c.is_control() || c.is_whitespace() || c == '\\';
        let dead = |s: &String| matches!(s.as_str(), "" | "." | "..") || s.contains(bad);
        ensure(!segments.iter().any(dead), "no path matches a pattern")?;
        Ok(Pattern(segments))
    }
}

/// One rule of the `proxy` route's `allow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRule {
    /// A name, `*.` and a domain, or an address.
    pub host: String,
    /// Port 443 when missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<NonZeroU16>>,
    #[serde(default)]
    pub private: bool,
}

impl HostRule {
    fn valid(&self) -> bool {
        let domain = self.host.strip_prefix("*.").unwrap_or(&self.host);
        self.host.parse::<IpAddr>().is_ok() || valid_host(domain)
    }
}

#[cfg(test)]
#[path = "tests/route.rs"]
mod tests;
