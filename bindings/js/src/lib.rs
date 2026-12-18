//! The napi-rs addon for Node.js and Bare. Every call runs as async work on a libuv worker.
mod job;

use std::ffi::{CStr, c_void};
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::null_mut;
use std::thread;

use job::{Config, Job, Upload};
use napi::bindgen_prelude::{
    AsyncTask, FromNapiValue, Null, Object, ToNapiValue, Uint8ArraySlice, ValidateNapiValue,
};
use napi::{Env, JsValue, ScopedTask, Unknown, check_status, sys};
use napi_derive::napi;
use vss_client_lib::backup::*;
use vss_client_lib::*;
use zeroize::Zeroizing;

#[repr(C)]
struct TypeTag {
    lower: u64,
    upper: u64,
}

unsafe extern "C" {
    fn napi_type_tag_object(
        env: sys::napi_env,
        v: sys::napi_value,
        tag: *const TypeTag,
    ) -> sys::napi_status;
    fn napi_check_object_type_tag(
        env: sys::napi_env,
        v: sys::napi_value,
        tag: *const TypeTag,
        out: *mut bool,
    ) -> sys::napi_status;
}

/// No other object carries this tag, so no foreign or copied value is unwrapped.
static TAG: TypeTag = TypeTag {
    lower: 0x5c3e_91a7_d24b_08f6,
    upper: 0xb1e0_6d4a_73c9_2f85,
};

/// Bare does not export this function. napi-rs links it, and nothing here calls it.
#[unsafe(no_mangle)]
pub extern "C" fn napi_get_node_version(
    _: sys::napi_env,
    _: *mut *const sys::napi_node_version,
) -> sys::napi_status {
    sys::Status::napi_generic_failure
}

pub enum Out {
    Label(Option<String>),
    Reply(i32, i64, Vec<u8>),
    Prepared(i64, Vec<u8>, Box<Upload>),
    Done,
}

pub struct Work(Option<Job>);

unsafe fn kind(env: sys::napi_env, v: sys::napi_value) -> i32 {
    let mut t = sys::ValueType::napi_undefined;
    unsafe { sys::napi_typeof(env, v, &mut t) };
    t
}

/// A value with the JS type of `T`, else `None`. `&[u8]` takes a Uint8Array only.
unsafe fn arg<T: FromNapiValue + ValidateNapiValue>(
    env: sys::napi_env,
    v: sys::napi_value,
) -> Option<T> {
    unsafe {
        T::validate(env, v).ok()?;
        T::from_napi_value(env, v).ok()
    }
}

/// The bytes of a Uint8Array. Shared memory is refused: another thread can write it during the borrow.
unsafe fn bytes<'a>(env: sys::napi_env, v: sys::napi_value) -> Option<&'a [u8]> {
    let mut buffer = null_mut();
    let mut unshared = false;
    unsafe {
        <&[u8]>::validate(env, v).ok()?;
        check_status!(sys::napi_get_typedarray_info(
            env,
            v,
            &mut 0,
            &mut 0,
            &mut null_mut(),
            &mut buffer,
            &mut 0,
        ))
        .ok()?;
        // A SharedArrayBuffer is not an ArrayBuffer.
        check_status!(sys::napi_is_arraybuffer(env, buffer, &mut unshared)).ok()?;
        if !unshared {
            return None;
        }
        arg(env, v)
    }
}

unsafe fn key(env: sys::napi_env, v: sys::napi_value) -> Option<Zeroizing<[u8; 32]>> {
    let b = unsafe { bytes(env, v) }.filter(|b| b.len() == 32)?;
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(b);
    Some(k)
}

/// Read the config on the JS thread. A throwing getter refuses the call, and nothing is thrown.
unsafe fn config(env: sys::napi_env, v: sys::napi_value, plain: bool) -> Option<Box<Config>> {
    if unsafe { kind(env, v) } != sys::ValueType::napi_object {
        return None;
    }
    let get = |name: &CStr| {
        let mut out = null_mut();
        let s = unsafe { sys::napi_get_named_property(env, v, name.as_ptr(), &mut out) };
        if s != sys::Status::napi_ok {
            let mut e = null_mut();
            unsafe { sys::napi_get_and_clear_last_exception(env, &mut e) };
            return None;
        }
        Some(out)
    };
    unsafe {
        Some(Box::new(Config {
            url: arg(env, get(c"serverUrl")?)?,
            store_id: arg(env, get(c"storeId")?)?,
            signing: key(env, get(c"signingKey")?)?,
            encryption: key(env, get(c"encryptionKey")?)?,
            fingerprint: arg(env, get(c"fingerprint")?)?,
            network: arg(env, get(c"network")?)?,
            plain,
        }))
    }
}

/// An integer from 0 to MAX_VERSION. NaN fails each comparison.
unsafe fn known(env: sys::napi_env, v: sys::napi_value) -> Option<i64> {
    unsafe { arg::<f64>(env, v) }
        .filter(|x| (0.0..=MAX_VERSION as f64).contains(x) && x.fract() == 0.0)
        .map(|x| x as i64)
}

/// Take the upload of a handle, so a later commit or release finds none.
/// Nothing is unwrapped before the tag check.
unsafe fn take(env: sys::napi_env, v: sys::napi_value) -> Option<Upload> {
    if unsafe { kind(env, v) } != sys::ValueType::napi_object {
        return None;
    }
    let mut tagged = false;
    let s = unsafe { napi_check_object_type_tag(env, v, &TAG, &mut tagged) };
    if s != sys::Status::napi_ok || !tagged {
        return None;
    }
    let mut slot = null_mut();
    check_status!(unsafe { sys::napi_unwrap(env, v, &mut slot) }).ok()?;
    // SAFETY: only `handle` tags an object, and it wraps an `Option<Upload>`.
    unsafe { (*slot.cast::<Option<Upload>>()).take() }
}

/// Wrap the upload in a tagged object. GC releases an unsent upload off the event loop.
unsafe fn handle(env: sys::napi_env, u: Upload) -> napi::Result<sys::napi_value> {
    let mut obj = null_mut();
    check_status!(unsafe { sys::napi_create_object(env, &mut obj) })?;
    let slot = Box::into_raw(Box::new(Some(u)));
    let s = unsafe {
        sys::napi_wrap(
            env,
            obj,
            slot.cast(),
            Some(finalize),
            null_mut(),
            null_mut(),
        )
    };
    if let Err(e) = check_status!(s) {
        // SAFETY: the wrap failed, so this call still owns the slot.
        drop(unsafe { Box::from_raw(slot) });
        return Err(e);
    }
    check_status!(unsafe { napi_type_tag_object(env, obj, &TAG) })?;
    Ok(obj)
}

unsafe extern "C" fn finalize(_: sys::napi_env, data: *mut c_void, _: *mut c_void) {
    // SAFETY: `data` is the slot of `handle`, and the engine finalizes it once.
    if let Some(u) = *unsafe { Box::from_raw(data.cast::<Option<Upload>>()) } {
        // No Node-API call: the env can be shutting down. The drop joins the HTTP client thread,
        // so it runs on its own thread. If none can start, the upload drops here.
        let _ = thread::Builder::new().spawn(move || drop(u));
    }
}

/// Return `{code, version, data}`. `data` is a copy.
fn reply<'a>(env: &'a Env, code: i32, version: i64, data: &[u8]) -> napi::Result<Object<'a>> {
    let mut o = Object::new(env)?;
    o.set("code", code)?;
    o.set("version", version)?;
    let mut copy = Uint8ArraySlice::copy_from(env, data)?;
    // napi 3.9.0 `copy_from` allocates and copies nothing.
    // SAFETY: the array is new, and no other reference to it exists.
    unsafe { copy.as_mut() }.copy_from_slice(data);
    o.set("data", copy)?;
    Ok(o)
}

/// Return the backup and the public key hex. The parsed key is erased before the return.
fn owner(c: &Config) -> Option<(OwnedBackup<VssStore<NativeTransport>>, String)> {
    if *c.encryption == *c.signing {
        return None;
    }
    let transport = NativeTransport::new().ok()?;
    let mut secret = SecretKey::from_slice(&*c.signing).ok()?;
    let mut store = VssStore::new(c.url.clone(), c.store_id.clone(), secret, transport);
    if c.plain {
        store = store.allow_plain_http();
    }
    let pubkey = pubkey_hex(&secret);
    secret.non_secure_erase();
    let backup = OwnedBackup {
        store,
        key: backup_key(&c.fingerprint, &c.network),
        fingerprint: c.fingerprint.clone(),
        encryption_key: c.encryption.clone(),
    };
    Some((backup, pubkey))
}

fn error(e: Error) -> Out {
    Out::Reply(e.code(), 0, e.to_string().into_bytes())
}

/// Write `data` to a new temporary file beside `out`, then rename it to `out`.
/// The short name fits beside any output name. On failure, only that file is removed.
fn write_exclusive(out: &str, data: &[u8]) -> std::io::Result<()> {
    let dir = out.rfind('/').map_or(".", |i| &out[..=i]);
    let mut f = tempfile::Builder::new().prefix(".vss-").tempfile_in(dir)?;
    f.write_all(data)?;
    f.persist(out)?;
    Ok(())
}

/// Run a job on the worker. `None` is a refused input.
fn run(job: Job) -> Option<Out> {
    Some(match job {
        Job::Target(c) => {
            let c = c?;
            let (b, pubkey) = owner(&c)?;
            let full_key = format!("{BACKUP_NAMESPACE}/{}", b.key);
            Out::Label(Some(target_label(&c.url, &c.store_id, &pubkey, &full_key)))
        }
        Job::Prepare(p) => {
            let (c, known, ids, path) = p?;
            if ids.len() % 32 != 0 {
                return None;
            }
            let (b, _) = owner(&c)?;
            let payload = match std::fs::read(&path) {
                Ok(p) => p,
                Err(e) => return Some(Out::Reply(6, 0, e.to_string().into_bytes())),
            };
            let state = TargetState {
                version: (known > 0).then_some(known),
                attempts: ids.chunks(32).map(hex::encode).collect(),
            };
            match block_on(b.prepare(&payload, state)) {
                Ok(u) => {
                    let ids = u.state().attempts.iter();
                    let data = ids.flat_map(|id| hex::decode(id).unwrap()).collect();
                    Out::Prepared(u.state().version.unwrap_or(0), data, Box::new(u))
                }
                Err(e) => error(e),
            }
        }
        Job::Commit(u) => match block_on(u?.commit()) {
            Ok(v) => Out::Reply(0, v, vec![]),
            Err(e) => error(e),
        },
        Job::Release(u) => {
            drop(u);
            Out::Done
        }
        Job::Read(r) => {
            let (c, out) = r?;
            if out.contains('\0') {
                return None;
            }
            let (b, _) = owner(&c)?;
            match block_on(b.backup().download()) {
                Ok(None) => Out::Reply(1, 0, vec![]),
                // The worker writes and frees the payload. JS gets only the code and the version.
                Ok(Some((p, v))) => {
                    let p = Zeroizing::new(p);
                    if out.is_empty() || write_exclusive(&out, &p).is_ok() {
                        Out::Reply(0, v, vec![])
                    } else {
                        Out::Reply(6, 0, vec![])
                    }
                }
                Err(e) => error(e),
            }
        }
        Job::Version(c) => {
            let (b, _) = owner(&*c?)?;
            match block_on(b.backup().version()) {
                Ok(None) => Out::Reply(1, 0, vec![]),
                Ok(Some(v)) => Out::Reply(0, v, vec![]),
                Err(e) => error(e),
            }
        }
    })
}

impl<'a> ScopedTask<'a> for Work {
    type Output = Out;
    type JsValue = Unknown<'a>;

    /// A refused input or a panic gives null for target, undefined for release, else code 6.
    fn compute(&mut self) -> napi::Result<Out> {
        let job = self.0.take();
        let refused = match job {
            Some(Job::Target(_)) => Out::Label(None),
            Some(Job::Release(_)) => Out::Done,
            _ => Out::Reply(6, 0, vec![]),
        };
        let out = catch_unwind(AssertUnwindSafe(|| job.and_then(run)));
        Ok(out.ok().flatten().unwrap_or(refused))
    }

    fn resolve(&mut self, env: &'a Env, out: Out) -> napi::Result<Unknown<'a>> {
        match out {
            Out::Label(Some(s)) => s.into_unknown(env),
            Out::Label(None) => Null.into_unknown(env),
            Out::Done => ().into_unknown(env),
            Out::Reply(code, version, data) => reply(env, code, version, &data)?.into_unknown(env),
            Out::Prepared(version, data, u) => {
                // The handle owns the upload first, so GC releases it on a later failure.
                let h = unsafe { handle(env.raw(), *u) }?;
                let mut r = reply(env, 0, version, &data)?;
                r.set("handle", h)?;
                r.into_unknown(env)
            }
        }
    }
}

fn task(job: Job) -> AsyncTask<Work> {
    AsyncTask::new(Work(Some(job)))
}

// SAFETY, for each export: the values belong to this call on the JS thread.

#[napi]
pub fn target(env: Env, config: Unknown, plain: bool) -> AsyncTask<Work> {
    task(Job::Target(unsafe {
        self::config(env.raw(), config.raw(), plain)
    }))
}

#[napi]
pub fn prepare(
    env: Env,
    config: Unknown,
    known: Unknown,
    attempts: Unknown,
    archive_path: Unknown,
    plain: bool,
) -> AsyncTask<Work> {
    let env = env.raw();
    let input = (|| unsafe {
        Some((
            self::config(env, config.raw(), plain)?,
            self::known(env, known.raw())?,
            bytes(env, attempts.raw())?.to_vec(),
            arg(env, archive_path.raw())?,
        ))
    })();
    task(Job::Prepare(input))
}

#[napi]
pub fn commit(env: Env, handle: Unknown) -> AsyncTask<Work> {
    task(Job::Commit(unsafe { take(env.raw(), handle.raw()) }))
}

#[napi]
pub fn release(env: Env, handle: Unknown) -> AsyncTask<Work> {
    task(Job::Release(unsafe { take(env.raw(), handle.raw()) }))
}

#[napi]
pub fn read(env: Env, config: Unknown, out_path: Unknown, plain: bool) -> AsyncTask<Work> {
    let env = env.raw();
    let input = (|| unsafe {
        Some((
            self::config(env, config.raw(), plain)?,
            arg(env, out_path.raw())?,
        ))
    })();
    task(Job::Read(input))
}

#[napi]
pub fn version(env: Env, config: Unknown, plain: bool) -> AsyncTask<Work> {
    task(Job::Version(unsafe {
        self::config(env.raw(), config.raw(), plain)
    }))
}
