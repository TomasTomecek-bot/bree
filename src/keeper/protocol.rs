//! The stdin protocol of per-run mode (docs/design.md, "The stdin protocol"):
//! a version line, then framed records with the routes and their secrets.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Read};

use super::route::{Kind, Route, ensure, valid_name};

const VERSION: &[u8] = b"bree-keeper 1";
const KINDS: [&str; 4] = ["route", "secret", "ready", "refresh"];
const MAX_HEADER: u64 = 200;
const MAX_BODY: u64 = 1_048_576;

/// Why the keeper stops reading stdin.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// Stdin ended: bree is done, or gone.
    Eof,
    /// The input breaks the protocol, for the reason of the `keeper_protocol`
    /// line. A fixed word, so nothing of the input gets into the log.
    Bad(&'static str),
}

type Result<T> = std::result::Result<T, Stop>;

impl From<io::Error> for Stop {
    fn from(_: io::Error) -> Self {
        Stop::Bad("read_error")
    }
}

impl From<&'static str> for Stop {
    fn from(reason: &'static str) -> Self {
        Stop::Bad(reason)
    }
}

/// The routes and secrets that arrived so far.
pub struct Session<R> {
    input: R,
    /// The number of the record being read, 0 for the version line.
    pub record: u64,
    /// Its kind, once that is known to be one of `KINDS`.
    pub kind: Option<&'static str>,
    pub routes: Vec<Route>,
    /// The secrets the routes name; `None` until the secret's record came.
    pub secrets: BTreeMap<String, Option<Vec<u8>>>,
    ready: bool,
}

impl<R: BufRead> Session<R> {
    pub fn new(input: R) -> Self {
        Session {
            input,
            record: 0,
            kind: None,
            routes: Vec::new(),
            secrets: BTreeMap::new(),
            ready: false,
        }
    }

    /// Reads the version line and every record up to `ready`.
    pub fn read_config(&mut self) -> Result<()> {
        let version = self.line(VERSION.len() as u64, "bad_version")?;
        ensure(version == VERSION, "bad_version")?;
        while !self.ready {
            self.read_record()?;
        }
        Ok(())
    }

    /// Reads and applies one record.
    pub fn read_record(&mut self) -> Result<()> {
        self.record += 1;
        self.kind = None;
        let header = self.line(MAX_HEADER, "bad_header")?;
        let header = String::from_utf8(header).map_err(|_| "bad_header")?;
        let [kind, name, length] = header.split(' ').collect::<Vec<_>>()[..] else {
            return Err("bad_header".into());
        };
        self.kind = KINDS.into_iter().find(|&k| k == kind);
        ensure(self.kind.is_some(), "unknown_kind")?;
        let digits = !length.is_empty() && length.bytes().all(|b| b.is_ascii_digit());
        let canonical = length == "0" || !length.starts_with('0');
        let empty = name == "-" && length == "0";
        ensure(valid_name(name) && digits && canonical, "bad_header")?;
        ensure(kind != "ready" || empty, "bad_header")?;
        // Only a number too big for u64 fails to parse here.
        let length = length.parse().unwrap_or(u64::MAX);
        ensure(length <= MAX_BODY, "too_long")?;
        let mut body = Vec::new();
        (&mut self.input).take(length + 1).read_to_end(&mut body)?;
        ensure(body.len() as u64 > length, Stop::Eof)?;
        ensure(body.pop() == Some(b'\n'), "missing_newline")?;
        self.apply(kind, name, body)
    }

    fn apply(&mut self, kind: &str, name: &str, body: Vec<u8>) -> Result<()> {
        ensure(!self.ready || kind == "refresh", "after_ready")?;
        ensure(self.ready || kind != "refresh", "before_ready")?;
        match kind {
            "route" => {
                let route = serde_json::from_slice(&body).ok();
                let route = route.and_then(|keys| Route::from_json(keys).ok());
                let route = route.ok_or("bad_route")?;
                ensure(route.name == name, "bad_route")?;
                let new = self.routes.iter().all(|r| r.name != route.name);
                ensure(new, "duplicate_route")?;
                // Not an HTTP socket: `ssh-agent` serves it.
                ensure(route.kind != Kind::SshAgent {}, "unsupported_route")?;
                if let Some(secret) = &route.secret {
                    self.secrets.entry(secret.clone()).or_default();
                }
                self.routes.push(route);
            }
            "ready" => {
                let complete = self.secrets.values().all(Option::is_some);
                ensure(complete, "missing_secret")?;
                self.ready = true;
            }
            _ => {
                let value = self.secrets.get_mut(name).ok_or("unknown_secret")?;
                ensure(self.ready || value.is_none(), "duplicate_secret")?;
                *value = Some(body);
            }
        }
        Ok(())
    }

    /// One line of at most `max` bytes, without its newline.
    fn line(&mut self, max: u64, too_long: &'static str) -> Result<Vec<u8>> {
        let mut line = Vec::new();
        let input = self.input.by_ref();
        input.take(max + 1).read_until(b'\n', &mut line)?;
        if line.last() == Some(&b'\n') {
            line.pop();
            return Ok(line);
        }
        ensure(line.len() as u64 <= max, too_long)?;
        Err(Stop::Eof)
    }
}

#[cfg(test)]
#[path = "tests/protocol.rs"]
mod tests;
