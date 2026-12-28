//! `bree keeper` (docs/design.md, "The keeper"): the process that holds a run's
//! secrets outside the agent's container. This is per-run mode up to `ready`
//! and the refreshes after it; no socket is served yet.

mod log;
mod protocol;
mod route;

use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;

use serde_json::json;

use crate::error::{Error, Result};
use log::Log;
use protocol::{Session, Stop};

/// Runs the keeper until stdin ends. The routes' sockets belong into `dir`.
pub fn run(dir: &Path) -> Result<ExitCode> {
    if !dir.is_dir() {
        let dir = dir.display();
        return Err(Error::new(format!("keeper: {dir} is not a directory")));
    }
    let log = Log(Mutex::new(Box::new(io::stderr())));
    let mut session = Session::new(io::stdin().lock());
    let mut result = session.read_config();
    if result.is_ok() {
        let routes: Vec<_> = session.routes.iter().map(|r| &r.name).collect();
        log.event("keeper_start", json!({"routes": routes}));
    }
    while result.is_ok() {
        result = session.read_record();
    }
    if let Err(Stop::Bad(reason)) = result {
        let fields = json!({"reason": reason, "record": session.record, "kind": session.kind});
        log.event("keeper_protocol", fields);
        return Ok(ExitCode::from(crate::EXIT_USAGE));
    }
    log.event("keeper_stop", json!({"reason": "eof"}));
    Ok(ExitCode::SUCCESS)
}
