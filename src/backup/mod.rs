//! The backup layer: blob v1 and the upload rules over a [`crate::KvStore`].

mod blob;
mod upload;

pub use blob::{SealedBlob, blob_id, open, seal, seal_with};
pub use upload::{
    Backup, OwnedBackup, OwnedUpload, PreparedUpload, TargetState, pubkey_hex, target_label,
};

/// Namespace of the wallet backup.
pub const BACKUP_NAMESPACE: &str = "backup";

/// Return the key of a wallet backup: `wallet/{fingerprint}/{network}`.
pub fn backup_key(fingerprint: &str, network: &str) -> String {
    format!("wallet/{fingerprint}/{network}")
}
