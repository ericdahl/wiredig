//! wiredig: a DNS resolver that runs in the browser.
//!
//! It builds DNS messages byte by byte, sends them over DNS-over-HTTPS, decodes
//! the responses with a span for every field, walks the delegation chain from
//! the root, and checks the DNSSEC chain of trust itself.

#![allow(async_fn_in_trait)]

pub mod dnssec;
pub mod doh;
pub mod name;
pub mod resolver;
pub mod types;
pub mod util;
pub mod view;
pub mod wire;

#[cfg(target_arch = "wasm32")]
mod wasm;

pub use name::Name;
pub use wire::{Message, RData, Record};

/// An error with a message meant for people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl Error {
    pub fn new(msg: impl Into<String>) -> Error {
        Error(msg.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
