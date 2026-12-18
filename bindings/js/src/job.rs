//! The input of one call. The addon links only into a JS runtime, so tests/keys.rs includes
//! this file alone.
use vss_client_lib::backup::OwnedUpload;
use vss_client_lib::{NativeTransport, VssStore};
use zeroize::Zeroizing;

pub type Upload = OwnedUpload<VssStore<NativeTransport>>;

/// Boxed in each job: a move then copies no key, and the drop wipes the keys in place.
pub struct Config {
    pub url: String,
    pub store_id: String,
    pub fingerprint: String,
    pub network: String,
    pub signing: Zeroizing<[u8; 32]>,
    pub encryption: Zeroizing<[u8; 32]>,
    pub plain: bool,
}

/// `None` is a refused argument.
pub enum Job {
    Target(Option<Box<Config>>),
    Prepare(Option<(Box<Config>, i64, Vec<u8>, String)>),
    Commit(Option<Upload>),
    Release(Option<Upload>),
    Read(Option<(Box<Config>, String)>),
    Version(Option<Box<Config>>),
}
