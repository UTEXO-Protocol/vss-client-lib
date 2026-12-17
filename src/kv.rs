//! A versioned key-value store and its limits.

use std::future::Future;
use std::pin::Pin;

use crate::Error;

/// Maximum size, in bytes, of a stored value.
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
    /// Read the version of a key. The default reads the value.
    fn version<'a>(&'a self, namespace: &'a str, key: &'a str) -> StoreFuture<'a, Option<i64>> {
        Box::pin(async move { Ok(self.read(namespace, key).await?.map(|v| v.version)) })
    }
    /// Return the SHA-256 of the key that signs the requests of this store. A store that
    /// forwards to another store returns that store's answer. A store that signs nothing
    /// returns `None`.
    fn signing_key_digest(&self) -> Option<[u8; 32]>;
}

/// Accept a new version only when it is greater than the expected one and at most
/// [`MAX_VERSION`].
pub fn check_new_version(new: i64, expected: Option<i64>) -> Result<i64, Error> {
    let details = if new > MAX_VERSION {
        "store version overflow"
    } else if new > expected.unwrap_or(0) {
        return Ok(new);
    } else {
        "store returned no new version: versioned writes are required"
    };
    Err(Error::InvalidResponse {
        status: 200,
        details: details.to_string(),
    })
}
