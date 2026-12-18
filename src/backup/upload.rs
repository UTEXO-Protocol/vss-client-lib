//! The upload rules: a wallet saves its attempt ids before it writes, so it recognises its
//! own earlier write after a lost response.

use secp256k1::{Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{BACKUP_NAMESPACE, blob_id, open, seal};
use crate::{Error, KvStore, MAX_VERSION, StoredValue, check_new_version};

/// Number of attempt ids that a state keeps.
const MAX_ATTEMPTS: usize = 16;

/// What a platform keeps per target: the known version and the ids of unsettled attempts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    pub attempts: Vec<String>,
}

impl TargetState {
    fn is_own(&self, value: &[u8]) -> bool {
        blob_id(value).is_some_and(|id| self.attempts.contains(&id))
    }
}

/// One wallet backup in one store. `key` is [`super::backup_key`].
pub struct Backup<'a> {
    pub store: &'a dyn KvStore,
    pub key: String,
    pub fingerprint: &'a str,
    /// Seals and opens the blobs. It must differ from the signing key of `store`.
    pub encryption_key: &'a [u8; 32],
}

/// A sealed upload. The caller saves [`PreparedUpload::state`] before [`PreparedUpload::commit`].
pub struct PreparedUpload<'b> {
    backup: &'b Backup<'b>,
    blob: Vec<u8>,
    state: TargetState,
}

fn invalid_version() -> Error {
    Error::InvalidResponse {
        status: 200,
        details: "backup store returned an invalid version".to_string(),
    }
}

impl Backup<'_> {
    fn check_keys(&self) -> Result<(), Error> {
        let digest: [u8; 32] = Sha256::digest(self.encryption_key).into();
        if self.store.signing_key_digest() == Some(digest) {
            return Err(Error::InvalidRequest {
                details: "encryption key equals the signing key".to_string(),
            });
        }
        Ok(())
    }

    /// Read the stored value. A version outside 1..=MAX_VERSION is refused.
    async fn read(&self) -> Result<Option<StoredValue>, Error> {
        match self.store.read(BACKUP_NAMESPACE, &self.key).await? {
            Some(v) if !(1..=MAX_VERSION).contains(&v.version) => Err(invalid_version()),
            v => Ok(v),
        }
    }

    /// Settle earlier attempts, then seal the payload as a new attempt.
    pub async fn prepare(
        &self,
        payload: &[u8],
        mut state: TargetState,
    ) -> Result<PreparedUpload<'_>, Error> {
        self.check_keys()?;
        if !state.attempts.is_empty() {
            match self.read().await? {
                Some(v) if state.is_own(&v.value) => {
                    state.version = Some(v.version);
                    state.attempts.clear();
                }
                Some(v) if Some(v.version) != state.version => {
                    return Err(Error::Conflict {
                        details: "stored version is not the known version".to_string(),
                    });
                }
                _ => {}
            }
        }
        let sealed = seal(payload, self.fingerprint, self.encryption_key)?;
        state.attempts.push(sealed.id);
        let extra = state.attempts.len().saturating_sub(MAX_ATTEMPTS);
        state.attempts.drain(..extra);
        Ok(PreparedUpload {
            backup: self,
            blob: sealed.bytes,
            state,
        })
    }

    /// Read and open the backup. Return the payload and its version.
    pub async fn download(&self) -> Result<Option<(Vec<u8>, i64)>, Error> {
        self.check_keys()?;
        match self.read().await? {
            Some(v) => Ok(Some((
                open(&v.value, self.fingerprint, self.encryption_key)?,
                v.version,
            ))),
            None => Ok(None),
        }
    }

    /// Return the stored version.
    pub async fn version(&self) -> Result<Option<i64>, Error> {
        self.check_keys()?;
        match self.store.version(BACKUP_NAMESPACE, &self.key).await? {
            Some(v) if !(1..=MAX_VERSION).contains(&v) => Err(invalid_version()),
            v => Ok(v),
        }
    }
}

impl PreparedUpload<'_> {
    /// The state to save before the commit.
    pub fn state(&self) -> &TargetState {
        &self.state
    }

    /// Write the blob at the known version. Return the new version.
    pub async fn commit(self) -> Result<i64, Error> {
        let b = self.backup;
        let expected = self.state.version;
        let blob = &self.blob;
        // A write whose new version exceeds MAX_VERSION is refused before it is sent.
        let write = |version: Option<i64>| async move {
            if version.is_some_and(|v| v >= MAX_VERSION) {
                return Err(Error::InvalidRequest {
                    details: "backup store version overflow".to_string(),
                });
            }
            b.store
                .write(BACKUP_NAMESPACE, &b.key, blob.clone(), version)
                .await
        };
        match write(expected).await {
            Ok(v) => check_new_version(v, expected),
            Err(Error::Conflict { details }) => match b.read().await? {
                None if expected.is_some() => check_new_version(write(None).await?, None),
                Some(v) if v.value == self.blob => Ok(v.version),
                Some(v) if self.state.is_own(&v.value) => {
                    check_new_version(write(Some(v.version)).await?, Some(v.version))
                }
                _ => Err(Error::Conflict { details }),
            },
            Err(e) => Err(e),
        }
    }
}

/// A backup that owns its store and keys. It is `Send + 'static` when `S` is.
pub struct OwnedBackup<S> {
    pub store: S,
    pub key: String,
    pub fingerprint: String,
    pub encryption_key: Zeroizing<[u8; 32]>,
}

impl<S: KvStore> OwnedBackup<S> {
    /// Borrow it as a [`Backup`].
    pub fn backup(&self) -> Backup<'_> {
        Backup {
            store: &self.store,
            key: self.key.clone(),
            fingerprint: &self.fingerprint,
            encryption_key: &self.encryption_key,
        }
    }

    /// As [`Backup::prepare`], with an upload that owns the backup.
    pub async fn prepare(
        self,
        payload: &[u8],
        state: TargetState,
    ) -> Result<OwnedUpload<S>, Error> {
        let PreparedUpload { blob, state, .. } = self.backup().prepare(payload, state).await?;
        Ok(OwnedUpload {
            backup: Box::new(self),
            blob,
            state,
        })
    }
}

/// A sealed upload that owns its backup. The caller saves [`OwnedUpload::state`] before
/// [`OwnedUpload::commit`].
pub struct OwnedUpload<S> {
    /// Boxed: a move of the upload copies no key, and the drop wipes the keys in place.
    backup: Box<OwnedBackup<S>>,
    blob: Vec<u8>,
    state: TargetState,
}

impl<S: KvStore> OwnedUpload<S> {
    /// The state to save before the commit.
    pub fn state(&self) -> &TargetState {
        &self.state
    }

    /// Write the blob at the known version. Return the new version.
    pub async fn commit(self) -> Result<i64, Error> {
        PreparedUpload {
            backup: &self.backup.backup(),
            blob: self.blob,
            state: self.state,
        }
        .commit()
        .await
    }
}

/// Return the hex SHA-256 of the JSON array `[url, store id, pubkey hex, full key]`.
/// The url loses its trailing slashes.
pub fn target_label(server_url: &str, store_id: &str, pubkey_hex: &str, full_key: &str) -> String {
    let json = serde_json::to_string(&[
        server_url.trim_end_matches('/'),
        store_id,
        pubkey_hex,
        full_key,
    ])
    .expect("strings serialize");
    hex::encode(Sha256::digest(json.as_bytes()))
}

/// Return the hex of the compressed public key of `secret`.
pub fn pubkey_hex(secret: &SecretKey) -> String {
    hex::encode(secret.public_key(&Secp256k1::signing_only()).serialize())
}
