//! Connect, gRPC, and HTTP/2 serve and dial transport helpers over TCP and Unix domain sockets.
//!
//! [`serve`] is the connection and listener layer for a transport that accepts its own connections
//! (such as a Unix domain socket or a loopback TCP listener) rather than delegating binding to
//! `connectrpc`'s built-in server. It speaks HTTP/1.1 and HTTP/2 with prior knowledge on the same
//! stream, enforces pre-sniff/header/body timeouts and fixed HTTP/2 flow-control budgets, and lets
//! callers mount plain HTTP handlers and custom HTTP/1.1 protocol upgrades alongside Connect RPCs
//! via [`serve::Beside`].
//!
//! [`dial`] is the matching client half for speaking HTTP/2 with prior knowledge on an already
//! opened TCP or Unix stream.
//!
//! [`connectrpc`] is re-exported so callers share the exact wire, router, dispatcher, and error
//! types without pinning `connectrpc` separately.

#![forbid(unsafe_code)]

pub mod dial;
pub mod serve;

pub use connectrpc;
