//! The C library over vss-client-lib. Header: `include/vss_client.h`.
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use vss_client_lib::backup::*;
use vss_client_lib::*;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VssSlice {
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
pub struct VssConfig {
    pub server_url: VssSlice,
    pub store_id: VssSlice,
    pub signing_key: VssSlice,
    pub encryption_key: VssSlice,
    pub fingerprint: VssSlice,
    pub network: VssSlice,
    pub allow_plain_http: u8,
    pub post: Option<VssPost>,
    pub post_ctx: *mut c_void,
}

#[repr(C)]
pub struct VssRequest {
    pub url: VssSlice,
    pub authorization: VssSlice,
    pub body: VssSlice,
    pub timeout_ms: u64,
    pub max_response_len: usize,
}

pub type VssPost =
    unsafe extern "C" fn(*mut c_void, *const VssRequest, *mut u16, *mut VssBody) -> i32;

/// The response body that `post` writes. Opaque to C.
pub struct VssBody {
    data: Vec<u8>,
    max: usize,
    status: *const u16,
}

enum Transport {
    Native(NativeTransport),
    Custom { post: VssPost, ctx: *mut c_void },
}

impl HttpTransport for Transport {
    fn post(&self, request: HttpRequest) -> StoreFuture<'_, HttpResponse> {
        match self {
            Transport::Native(t) => t.post(request),
            Transport::Custom { post, ctx } => {
                let slice = |b: &[u8]| VssSlice {
                    ptr: b.as_ptr(),
                    len: b.len(),
                };
                let req = VssRequest {
                    url: slice(request.url.as_bytes()),
                    authorization: slice(request.authorization.as_bytes()),
                    body: slice(&request.body),
                    timeout_ms: u64::try_from(request.timeout.as_millis()).unwrap_or(u64::MAX),
                    max_response_len: request.max_response_len,
                };
                let mut status: u16 = 0;
                let sp: *mut u16 = &raw mut status;
                let mut body = VssBody {
                    data: vec![],
                    max: request.max_response_len,
                    status: sp,
                };
                // SAFETY: the caller of the vss_ call keeps `post` and `ctx` valid, and every
                // pointer here is live until `post` returns.
                let rc = unsafe { post(*ctx, &req, sp, &raw mut body) };
                let r = if rc == 0 {
                    Ok(HttpResponse {
                        status,
                        body: body.data,
                    })
                } else {
                    Err(Error::Network {
                        details: "transport error".into(),
                    })
                };
                Box::pin(async move { r })
            }
        }
    }

    fn unix_secs(&self) -> Result<u64, Error> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| Error::Network {
                details: format!("clock error: {e}"),
            })
    }
}

const OK: i32 = 0;
const NOT_FOUND: i32 = 1;
const OTHER: i32 = 6;

pub struct VssReply {
    code: i32,
    version: i64,
    /// Cleared on free: it can hold a payload.
    data: Zeroizing<Vec<u8>>,
    prepared: Option<OwnedUpload<VssStore<Transport>>>,
}

/// The owned inputs of one call.
struct Owner {
    url: String,
    store_id: String,
    pubkey: String,
    backup: OwnedBackup<VssStore<Transport>>,
}

/// Borrow the bytes of a slice. A null pointer is refused.
///
/// # Safety
/// A non-null `s.ptr` points to `s.len` bytes that stay readable and unchanged for `'a`.
unsafe fn borrow<'a>(s: VssSlice) -> Option<&'a [u8]> {
    // SAFETY: the pointer is not null, and the caller gives `len` readable bytes.
    (!s.ptr.is_null()).then(|| unsafe { std::slice::from_raw_parts(s.ptr, s.len) })
}

/// # Safety
/// As [`borrow`].
unsafe fn text(s: VssSlice) -> Option<String> {
    // SAFETY: the caller keeps the contract of `borrow`.
    Some(std::str::from_utf8(unsafe { borrow(s) }?).ok()?.to_string())
}

/// # Safety
/// `c` is null or points to an [`VssConfig`] whose slices follow [`borrow`].
unsafe fn owner(c: *const VssConfig) -> Option<Owner> {
    // SAFETY: the caller gives a valid config and valid slices.
    unsafe {
        let c = c.as_ref()?;
        let signing = borrow(c.signing_key)?;
        let encryption = Zeroizing::new(<[u8; 32]>::try_from(borrow(c.encryption_key)?).ok()?);
        if encryption.as_slice() == signing {
            return None;
        }
        let (url, store_id) = (text(c.server_url)?, text(c.store_id)?);
        let (fingerprint, network) = (text(c.fingerprint)?, text(c.network)?);
        let transport = match c.post {
            Some(post) => Transport::Custom {
                post,
                ctx: c.post_ctx,
            },
            None => Transport::Native(NativeTransport::new().ok()?),
        };
        let mut secret = SecretKey::from_slice(signing).ok()?;
        let mut store = VssStore::new(url.clone(), store_id.clone(), secret, transport);
        if c.allow_plain_http == 1 {
            store = store.allow_plain_http();
        }
        let pubkey = pubkey_hex(&secret);
        secret.non_secure_erase();
        Some(Owner {
            url,
            store_id,
            pubkey,
            backup: OwnedBackup {
                store,
                key: backup_key(&fingerprint, &network),
                fingerprint,
                encryption_key: encryption,
            },
        })
    }
}

fn reply(code: i32, version: i64, data: Vec<u8>) -> VssReply {
    VssReply {
        code,
        version,
        data: Zeroizing::new(data),
        prepared: None,
    }
}

fn error_reply(e: &Error) -> VssReply {
    reply(e.code(), 0, e.to_string().into_bytes())
}

/// Run `f`; a refused input or a panic gives code 6.
fn guard(f: impl FnOnce() -> Option<VssReply>) -> *mut VssReply {
    let r = catch_unwind(AssertUnwindSafe(f)).ok().flatten();
    Box::into_raw(Box::new(r.unwrap_or_else(|| reply(OTHER, 0, vec![]))))
}

/// Return the target label.
///
/// # Safety
/// `c` is null or points to a config. Each non-null slice pointer has `len` readable bytes.
/// The caller frees the reply once, with [`vss_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_target(c: *const VssConfig) -> *mut VssReply {
    guard(|| {
        // SAFETY: the caller keeps the contract of this call.
        let o = unsafe { owner(c) }?;
        let full_key = format!("{BACKUP_NAMESPACE}/{}", o.backup.key);
        let label = target_label(&o.url, &o.store_id, &o.pubkey, &full_key);
        Some(reply(OK, 0, label.into_bytes()))
    })
}

/// Seal the archive as a new attempt. The reply holds the known version and the new attempts.
///
/// # Safety
/// As [`vss_target`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_prepare(
    c: *const VssConfig,
    known: i64,
    attempts: VssSlice,
    archive_path: VssSlice,
) -> *mut VssReply {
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
        let o = unsafe { owner(c) }?;
        let payload = match std::fs::read(&path) {
            Ok(p) => p,
            Err(e) => return Some(reply(OTHER, 0, e.to_string().into_bytes())),
        };
        let upload = match block_on(o.backup.prepare(&payload, state)) {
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
        Some(VssReply {
            prepared: Some(upload),
            ..reply(OK, version, data)
        })
    })
}

/// Send a preparation once.
///
/// # Safety
/// `prepared` is null or a live reply of this library. No other call uses it at the same time.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_commit(prepared: *mut VssReply) -> *mut VssReply {
    guard(|| {
        // SAFETY: a non-null reply comes from this library and is not freed.
        let r = unsafe { prepared.as_mut() }?;
        let upload = r.prepared.take()?;
        Some(match block_on(upload.commit()) {
            Ok(version) => reply(OK, version, vec![]),
            Err(e) => error_reply(&e),
        })
    })
}

/// Read the backup. Write the payload to `out_path` when it is set; else the data holds it.
///
/// # Safety
/// As [`vss_target`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_read(c: *const VssConfig, out_path: VssSlice) -> *mut VssReply {
    guard(|| {
        // SAFETY: the caller keeps the contract of this call.
        let (o, out) = unsafe { (owner(c)?, text(out_path)?) };
        Some(match block_on(o.backup.backup().download()) {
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

/// Return the stored version of the backup. Send no `getObject`.
///
/// # Safety
/// As [`vss_target`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_stored_version(c: *const VssConfig) -> *mut VssReply {
    guard(|| {
        // SAFETY: the caller keeps the contract of this call.
        let o = unsafe { owner(c) }?;
        Some(match block_on(o.backup.backup().version()) {
            Ok(None) => reply(NOT_FOUND, 0, vec![]),
            Ok(Some(v)) => reply(OK, v, vec![]),
            Err(e) => error_reply(&e),
        })
    })
}

/// # Safety
/// `r` is null or a live reply of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_code(r: *const VssReply) -> i32 {
    // SAFETY: a non-null reply comes from this library.
    unsafe { r.as_ref() }.map_or(OTHER, |r| r.code)
}

/// # Safety
/// `r` is null or a live reply of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_version(r: *const VssReply) -> i64 {
    // SAFETY: a non-null reply comes from this library.
    unsafe { r.as_ref() }.map_or(0, |r| r.version)
}

/// # Safety
/// `r` is null or a live reply of this library. The slice lives as long as `r`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_data(r: *const VssReply) -> VssSlice {
    // SAFETY: a non-null reply comes from this library.
    match unsafe { r.as_ref() } {
        Some(r) => VssSlice {
            ptr: r.data.as_ptr(),
            len: r.data.len(),
        },
        None => VssSlice {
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
pub unsafe extern "C" fn vss_free(r: *mut VssReply) {
    if !r.is_null() {
        // SAFETY: `r` comes from Box::into_raw in this library.
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(r) })));
    }
}

/// Add bytes to the body of the running `post`. Return 1 to read on, 0 to stop.
///
/// # Safety
/// `body` is null or the pointer given to the running `post`. `bytes` follows [`borrow`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vss_body_write(body: *mut VssBody, bytes: VssSlice) -> i32 {
    // SAFETY: a non-null body is the live body of the running `post`, and its status is live.
    let Some(b) = (unsafe { body.as_mut() }) else {
        return 0;
    };
    // The cut of `HttpRequest::max_response_len`, plus one.
    let cap = if unsafe { *b.status } == 200 {
        b.max
    } else {
        b.max.min(MAX_OTHER_RESPONSE)
    };
    let lim = cap.saturating_add(1);
    // SAFETY: the caller keeps the contract of `borrow`.
    let Some(bytes) = (unsafe { borrow(bytes) }) else {
        return 0;
    };
    let take = bytes.len().min(lim.saturating_sub(b.data.len()));
    b.data.extend_from_slice(&bytes[..take]);
    i32::from(b.data.len() < lim)
}
