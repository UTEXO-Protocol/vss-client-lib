//! The versioned key-value store that a backup goes through.

use std::future::Future;
use std::pin::Pin;

use crate::Error;

/// Namespace of the wallet backup.
pub const BACKUP_NAMESPACE: &str = "backup";
/// Maximum size, in bytes, of a backup blob.
pub const MAX_BLOB_LEN: usize = 256 * 1024 * 1024;
/// Maximum number of keys that `list` accepts.
pub const MAX_LIST_KEYS: usize = 10_000;
/// Maximum number of pages that `list` reads.
pub const MAX_LIST_PAGES: usize = 1_000;
/// Maximum length, in bytes, of a key.
pub const MAX_KEY_LEN: usize = 1024;
/// The largest version: each consumer reads a version as a JS number.
pub const MAX_VERSION: i64 = (1 << 53) - 1;
/// Maximum size, in bytes, of a `getObject` response.
pub const MAX_GET_RESPONSE: usize = MAX_BLOB_LEN + 4096;
/// Maximum size, in bytes, of one `listKeyVersions` page.
pub const MAX_LIST_RESPONSE: usize = 256 * 1024;
/// Maximum size, in bytes, of any other response and of an error body.
pub const MAX_OTHER_RESPONSE: usize = 64 * 1024;

/// The future that a [`KvStore`] method returns. It is not `Send`.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + 'a>>;

/// A value and its version, as a store returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredValue {
    /// The stored bytes.
    pub value: Vec<u8>,
    /// The version of the stored bytes.
    pub version: i64,
}

/// A versioned key-value store. A version is 1 or more. `read` of an absent key is `None`.
/// A write with no expected version only creates. A write or remove at a version other than
/// the stored one is [`Error::Conflict`]. A remove with no version accepts an absent key.
pub trait KvStore {
    /// Read the value and version of a key.
    fn read<'a>(&'a self, namespace: &'a str, key: &'a str)
    -> StoreFuture<'a, Option<StoredValue>>;
    /// Write a value when the stored version is the expected one. Return the new version.
    fn write<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        value: Vec<u8>,
        expected_version: Option<i64>,
    ) -> StoreFuture<'a, i64>;
    /// Remove a key, only at `version` when it is set.
    fn remove<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        version: Option<i64>,
    ) -> StoreFuture<'a, ()>;
    /// List the keys of a namespace.
    fn list<'a>(&'a self, namespace: &'a str) -> StoreFuture<'a, Vec<String>>;
}

/// Accept a new version only when it is greater than the expected one and at most
/// [`MAX_VERSION`].
pub fn check_new_version(new: i64, expected: Option<i64>) -> Result<i64, Error> {
    if new > MAX_VERSION {
        return Err(Error::InvalidResponse {
            status: 200,
            details: "backup store version overflow".to_string(),
        });
    }
    if new > expected.unwrap_or(0) {
        Ok(new)
    } else {
        Err(Error::InvalidResponse {
            status: 200,
            details: "backup store returned no new version: versioned writes are required"
                .to_string(),
        })
    }
}

/// Return the key of a wallet backup: `wallet/{fingerprint}/{network}`.
pub fn backup_key(fingerprint: &str, network: &str) -> String {
    format!("wallet/{fingerprint}/{network}")
}
