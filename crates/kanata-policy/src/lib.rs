//! The decision library of kanata.
//!
//! It does not depend on any HTTP implementation: it receives what a request looks like and
//! decides whether to allow it and which placeholders to replace. Real secret values are applied
//! later by the caller.

pub mod config;
pub mod host;
pub mod path;
