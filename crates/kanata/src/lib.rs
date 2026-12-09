//! kanata: a transparent egress proxy with allowlists and secret injection.

pub mod admin;
pub mod assertion;
pub mod body;
pub mod ca;
pub mod cli;
pub mod denials;
pub mod dns;
pub mod handler;
pub mod health;
pub mod internal;
pub mod log;
pub mod metrics;
pub mod nft;
pub mod openapi;
pub mod otlp;
pub mod pem;
pub mod proxy;
pub mod rewrite;
pub mod server;
pub mod settings;
pub mod source;
pub mod state;
pub mod upstream;
