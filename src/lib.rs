//! A client for LDK's Versioned Storage Service (VSS). It runs on wasm32 and natively behind
//! [`HttpTransport`]. It takes bytes and returns bytes. The feature `backup` adds an encrypted
//! backup layer.
#![cfg_attr(all(doctest, feature = "native", feature = "backup"), doc = include_str!("../README.md"))]

pub mod auth;
#[cfg(feature = "backup")]
pub mod backup;
pub mod error;
pub mod http;
pub mod kv;
pub mod proto;
pub mod store;

pub use auth::auth_token;
pub use error::Error;
#[cfg(feature = "native")]
pub use futures_executor::block_on;
#[cfg(feature = "fetch")]
pub use http::FetchTransport;
#[cfg(feature = "native")]
pub use http::NativeTransport;
pub use http::{HttpRequest, HttpResponse, HttpTransport};
pub use kv::*;
pub use secp256k1::SecretKey;
pub use store::{Timeouts, VssStore};
