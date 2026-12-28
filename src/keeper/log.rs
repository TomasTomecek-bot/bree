//! The keeper's log (docs/design.md, "The log"): one JSON object per line.
//! Callers pass only fields that hold no secret, body or header value.

use std::io::Write;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

pub struct Log(pub Mutex<Box<dyn Write + Send>>);

impl Log {
    /// Writes `{"ts":...,"event":EVENT,FIELDS...}` with one write, so lines of
    /// two threads never mix. `fields` is a `json!({...})` object. A failed
    /// write is ignored: a reader that went away must not stop the keeper.
    pub fn event(&self, event: &str, fields: Value) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut line = Map::new();
        line.insert("ts".to_string(), timestamp(now).into());
        line.insert("event".to_string(), event.into());
        if let Value::Object(fields) = fields {
            line.extend(fields);
        }
        let mut text = Value::Object(line).to_string();
        text.push('\n');
        let mut out = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
    }
}

/// Seconds since the epoch as `YYYY-MM-DDTHH:MM:SSZ`.
fn timestamp(secs: u64) -> String {
    let (days, s) = (secs / 86400, secs % 86400);
    // The civil date of a day count, with years that start on 1 March, so the
    // leap day is the last day of its year.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

#[cfg(test)]
#[path = "tests/log.rs"]
mod tests;
