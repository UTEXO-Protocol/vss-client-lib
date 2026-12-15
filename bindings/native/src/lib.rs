//! The C library over rgb-lib-vss. Header: `include/rgb_vss.h`.
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use zeroize::Zeroizing;

use rgb_lib_vss::upload::pubkey_hex;
use rgb_lib_vss::*;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RvssSlice {
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
pub struct RvssConfig {
    pub server_url: RvssSlice,
    pub store_id: RvssSlice,
    pub signing_key: RvssSlice,
    pub fingerprint: RvssSlice,
    pub network: RvssSlice,
}

const OK: i32 = 0;
const NOT_FOUND: i32 = 1;
const OTHER: i32 = 6;

pub struct RvssReply {
    code: i32,
    version: i64,
    /// Cleared on free: it can hold a payload.
    data: Zeroizing<Vec<u8>>,
    prepared: Option<Prepared>,
}

/// The owned inputs of one call.
struct Owner {
    url: String,
    store_id: String,
    secret: SecretKey,
    fingerprint: String,
    key: String,
    store: VssStore<NativeTransport>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.secret.non_secure_erase();
    }
}

/// A preparation. It owns the store and the backup that its upload borrows.
struct Prepared {
    upload: Option<PreparedUpload<'static>>,
    backup: *mut Backup<'static>,
    owner: *mut Owner,
}

impl Drop for Prepared {
    fn drop(&mut self) {
        self.upload = None;
        // SAFETY: both come from Box::into_raw, and nothing borrows them now.
        unsafe {
            drop(Box::from_raw(self.backup));
            drop(Box::from_raw(self.owner));
        }
    }
}

/// Borrow the bytes of a slice. A null pointer is refused.
///
/// # Safety
/// A non-null `s.ptr` points to `s.len` bytes that stay readable and unchanged for `'a`.
unsafe fn borrow<'a>(s: RvssSlice) -> Option<&'a [u8]> {
    // SAFETY: the pointer is not null, and the caller gives `len` readable bytes.
    (!s.ptr.is_null()).then(|| unsafe { std::slice::from_raw_parts(s.ptr, s.len) })
}

/// # Safety
/// As [`borrow`].
unsafe fn text(s: RvssSlice) -> Option<String> {
    // SAFETY: the caller keeps the contract of `borrow`.
    Some(std::str::from_utf8(unsafe { borrow(s) }?).ok()?.to_string())
}

/// # Safety
/// `c` is null or points to an [`RvssConfig`] whose slices follow [`borrow`].
unsafe fn owner(c: *const RvssConfig) -> Option<Owner> {
    // SAFETY: the caller gives a valid config and valid slices.
    unsafe {
        let c = c.as_ref()?;
        let secret = SecretKey::from_slice(borrow(c.signing_key)?).ok()?;
        let (url, store_id) = (text(c.server_url)?, text(c.store_id)?);
        let (fingerprint, network) = (text(c.fingerprint)?, text(c.network)?);
        let transport = NativeTransport::new().ok()?;
        Some(Owner {
            store: VssStore::new(url.clone(), store_id.clone(), secret, transport),
            key: backup_key(&fingerprint, &network),
            fingerprint,
            url,
            store_id,
            secret,
        })
    }
}

fn reply(code: i32, version: i64, data: Vec<u8>) -> RvssReply {
    RvssReply {
        code,
        version,
        data: Zeroizing::new(data),
        prepared: None,
    }
}

fn error_reply(e: &Error) -> RvssReply {
    let code = match e {
        Error::Conflict { .. } => 2,
        Error::Auth { .. } => 3,
        Error::InvalidResponse {
            status: 401 | 403, ..
        } => 3,
        Error::Network { .. } => 4,
        Error::InvalidBlob
        | Error::UnsupportedVersion { .. }
        | Error::FingerprintMismatch
        | Error::Decryption => 5,
        _ => OTHER,
    };
    reply(code, 0, e.to_string().into_bytes())
}

/// Run `f`; a refused input or a panic gives code 6.
fn guard(f: impl FnOnce() -> Option<RvssReply>) -> *mut RvssReply {
    let r = catch_unwind(AssertUnwindSafe(f)).ok().flatten();
    Box::into_raw(Box::new(r.unwrap_or_else(|| reply(OTHER, 0, vec![]))))
}

/// Return the target label.
///
/// # Safety
/// `c` is null or points to a config. Each non-null slice pointer has `len` readable bytes.
/// The caller frees the reply once, with [`rvss_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rvss_target(c: *const RvssConfig) -> *mut RvssReply {
    guard(|| {
        // SAFETY: the caller keeps the contract of this call.
        let o = unsafe { owner(c) }?;
        let full_key = format!("{BACKUP_NAMESPACE}/{}", o.key);
        let label = target_label(&o.url, &o.store_id, &pubkey_hex(&o.secret), &full_key);
        Some(reply(OK, 0, label.into_bytes()))
    })
}

/// Seal the archive as a new attempt. The reply holds the known version and the new attempts.
///
/// # Safety
/// As [`rvss_target`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rvss_prepare(
    c: *const RvssConfig,
    known: i64,
    attempts: RvssSlice,
    archive_path: RvssSlice,
) -> *mut RvssReply {
    guard(|| {
        // SAFETY: the caller keeps the contract of this call, here and below.
        let ids = unsafe { borrow(attempts) }?;
        if ids.len() % 32 != 0 || !(0..=MAX_VERSION).contains(&known) {
            return None;
        }
        let path = unsafe { text(archive_path) }?;
        let state = TargetState {
            version: (known > 0).then_some(known),
            attempts: ids.chunks(32).map(hex::encode).collect(),
        };
        let owner = Box::into_raw(Box::new(unsafe { owner(c) }?));
        // SAFETY: `owner` lives until Prepared drops it.
        let o: &'static Owner = unsafe { &*owner };
        let backup = Box::into_raw(Box::new(Backup {
            store: &o.store,
            key: o.key.clone(),
            fingerprint: &o.fingerprint,
            secret: &o.secret,
        }));
        // From here Prepared frees both on every exit.
        let mut prepared = Prepared {
            upload: None,
            backup,
            owner,
        };
        let payload = match std::fs::read(&path) {
            Ok(p) => p,
            Err(e) => return Some(reply(OTHER, 0, e.to_string().into_bytes())),
        };
        // SAFETY: `backup` lives until Prepared drops it, after the upload.
        let b: &'static Backup<'static> = unsafe { &*backup };
        let upload = match block_on(b.prepare(&payload, state)) {
            Ok(u) => u,
            Err(e) => return Some(error_reply(&e)),
        };
        let version = upload.state().version.unwrap_or(0);
        let data = upload
            .state()
            .attempts
            .iter()
            .flat_map(|id| hex::decode(id).unwrap())
            .collect();
        prepared.upload = Some(upload);
        Some(RvssReply {
            prepared: Some(prepared),
            ..reply(OK, version, data)
        })
    })
}

/// Send a preparation once.
///
/// # Safety
/// `prepared` is null or a live reply of this library. No other call uses it at the same time.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rvss_commit(prepared: *mut RvssReply) -> *mut RvssReply {
    guard(|| {
        // SAFETY: a non-null reply comes from this library and is not freed.
        let r = unsafe { prepared.as_mut() }?;
        let upload = r.prepared.as_mut()?.upload.take()?;
        Some(match block_on(upload.commit()) {
            Ok(version) => reply(OK, version, vec![]),
            Err(e) => error_reply(&e),
        })
    })
}

/// Read the backup. Write the payload to `out_path` when it is set; else the data holds it.
///
/// # Safety
/// As [`rvss_target`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rvss_read(c: *const RvssConfig, out_path: RvssSlice) -> *mut RvssReply {
    guard(|| {
        // SAFETY: the caller keeps the contract of this call.
        let (o, out) = unsafe { (owner(c)?, text(out_path)?) };
        let b = Backup {
            store: &o.store,
            key: o.key.clone(),
            fingerprint: &o.fingerprint,
            secret: &o.secret,
        };
        Some(match block_on(b.download()) {
            Ok(None) => reply(NOT_FOUND, 0, vec![]),
            Ok(Some((payload, version))) => {
                if out.is_empty() {
                    return Some(reply(OK, version, payload));
                }
                if let Err(e) = std::fs::write(&out, payload) {
                    return Some(reply(OTHER, 0, e.to_string().into_bytes()));
                }
                reply(OK, version, vec![])
            }
            Err(e) => error_reply(&e),
        })
    })
}

/// # Safety
/// `r` is null or a live reply of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rvss_code(r: *const RvssReply) -> i32 {
    // SAFETY: a non-null reply comes from this library.
    unsafe { r.as_ref() }.map_or(OTHER, |r| r.code)
}

/// # Safety
/// `r` is null or a live reply of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rvss_version(r: *const RvssReply) -> i64 {
    // SAFETY: a non-null reply comes from this library.
    unsafe { r.as_ref() }.map_or(0, |r| r.version)
}

/// # Safety
/// `r` is null or a live reply of this library. The slice lives as long as `r`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rvss_data(r: *const RvssReply) -> RvssSlice {
    // SAFETY: a non-null reply comes from this library.
    match unsafe { r.as_ref() } {
        Some(r) => RvssSlice {
            ptr: r.data.as_ptr(),
            len: r.data.len(),
        },
        None => RvssSlice {
            ptr: ptr::null(),
            len: 0,
        },
    }
}

/// Free a reply.
///
/// # Safety
/// `r` is null or a live reply of this library. No call uses it after this one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rvss_free(r: *mut RvssReply) {
    if !r.is_null() {
        // SAFETY: `r` comes from Box::into_raw in this library.
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(r) })));
    }
}
