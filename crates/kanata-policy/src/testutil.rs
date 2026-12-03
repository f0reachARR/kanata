//! Helpers shared by the tests of several modules.

use crate::compile::{Effective, Settings, Snapshot, compile};
use crate::config::Config;

/// Compiles a TOML configuration that must be valid.
pub(crate) fn snapshot(text: &str, settings: &Settings) -> Snapshot {
    let (snapshot, report) = compile(&Config::from_toml(text).unwrap(), settings);
    assert!(report.is_ok(), "{:#?}", report.errors);
    snapshot.unwrap()
}

/// The effective rules of a client in a TOML configuration that must be valid.
pub(crate) fn effective(text: &str, settings: &Settings, client: &str) -> Effective {
    Effective::clone(&snapshot(text, settings).client(client).unwrap().effective)
}
