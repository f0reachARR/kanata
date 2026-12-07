//! The decision library of kanata.
//!
//! It does not depend on any HTTP implementation: it receives what a request looks like and
//! decides whether to allow it and which placeholders to replace. Real secret values are applied
//! later by the caller.

pub mod compile;
pub mod config;
pub mod host;
pub mod issue;
pub mod labels;
pub mod path;
pub mod reach;
pub mod route;
#[cfg(test)]
pub(crate) mod testutil;

pub use compile::{
    ClientMatch, CompiledClient, CompiledInject, CompiledRule, DnsMode, Effective, KeySource,
    Settings, Snapshot, compile,
};
pub use config::{Config, Sources};
pub use issue::{Issue, IssueCode, Report};
pub mod eval;

pub use eval::{BlockReason, Blocked, Body, Connection, Head, Placeholder, Plan, Verdict};
