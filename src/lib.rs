//! VSS backup client: one implementation of the blob format, SigsAuth, the versioned store and
//! the upload rules. It takes bytes and returns bytes.

pub mod auth;
pub mod blob;
pub mod error;
pub mod http;
pub mod kv;
pub mod proto;
pub mod store;
pub mod upload;

pub use auth::auth_token;
pub use blob::{SealedBlob, blob_id, open, seal, seal_with};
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
pub use upload::{Backup, PreparedUpload, TargetState, target_label};
