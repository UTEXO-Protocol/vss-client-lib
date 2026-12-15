//! The C API. The smoke test needs the tests/server stack:
//! `cargo test -p vss-client-native -- --ignored`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use prost::Message;
use vss_client::*;
use vss_client_lib::backup::{blob_id, seal};
use vss_client_lib::proto::{ErrorCode, ErrorResponse, GetObjectResponse, KeyValue};
use vss_client_lib::{MAX_VERSION, SecretKey};

fn slice(b: &[u8]) -> VssSlice {
    VssSlice {
        ptr: b.as_ptr(),
        len: b.len(),
    }
}

fn config<'a>(url: &'a str, key: &'a [u8]) -> VssConfig {
    VssConfig {
        server_url: slice(url.as_bytes()),
        store_id: slice(b"store"),
        signing_key: slice(key),
        fingerprint: slice(b"73c5da0a"),
        network: slice(b"regtest"),
    }
}

/// The system allocator. It records if the watched block is all zero when it is freed.
struct Watch;
static WATCHED: AtomicUsize = AtomicUsize::new(0);
static FREED_ZERO: AtomicBool = AtomicBool::new(false);

unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let watched = WATCHED.compare_exchange(p as usize, 0, Ordering::SeqCst, Ordering::SeqCst);
        if watched.is_ok() {
            let block = unsafe { std::slice::from_raw_parts(p, layout.size()) };
            FREED_ZERO.store(block.iter().all(|b| *b == 0), Ordering::SeqCst);
        }
        unsafe { System.dealloc(p, layout) }
    }
}

#[global_allocator]
static ALLOC: Watch = Watch;

#[test]
fn free_clears_data() {
    let key = [1u8; 32];
    let c = config("http://127.0.0.1:1/vss", &key);
    let r = unsafe { vss_target(&c) };
    let d = unsafe { vss_data(r) };
    assert_eq!(d.len, 64);
    WATCHED.store(d.ptr as usize, Ordering::SeqCst);
    unsafe { vss_free(r) };
    assert_eq!(WATCHED.load(Ordering::SeqCst), 0);
    assert!(FREED_ZERO.load(Ordering::SeqCst));
}

// Each call below passes a live config, live slices and replies of this library.

fn take(r: *mut VssReply) -> (i32, i64, Vec<u8>) {
    let out = unsafe {
        let d = vss_data(r);
        let data = std::slice::from_raw_parts(d.ptr, d.len).to_vec();
        (vss_code(r), vss_version(r), data)
    };
    unsafe { vss_free(r) };
    out
}

fn target(c: *const VssConfig) -> (i32, i64, Vec<u8>) {
    take(unsafe { vss_target(c) })
}

fn read(c: *const VssConfig, out: VssSlice) -> (i32, i64, Vec<u8>) {
    take(unsafe { vss_read(c, out) })
}

fn prepare(c: &VssConfig, known: i64, attempts: &[u8], path: VssSlice) -> *mut VssReply {
    unsafe { vss_prepare(c, known, slice(attempts), path) }
}

fn commit(r: *mut VssReply) -> (i32, i64, Vec<u8>) {
    take(unsafe { vss_commit(r) })
}

/// Answer every request with `status` and `body`. Count the requests.
fn serve(status: u16, body: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/vss", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let mut reply = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend(body);
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = conn.read(&mut [0u8; 65536]);
            let _ = conn.write_all(&reply);
        }
    });
    (url, count)
}

fn refusal(code: ErrorCode) -> Vec<u8> {
    ErrorResponse {
        error_code: code as i32,
        message: "m".into(),
    }
    .encode_to_vec()
}

/// A `getObject` reply that holds `value` at version 2.
fn object(value: Vec<u8>) -> Vec<u8> {
    let kv = KeyValue {
        key: "backup/wallet/73c5da0a/regtest".into(),
        version: 2,
        value,
    };
    GetObjectResponse { value: Some(kv) }.encode_to_vec()
}

fn archive(name: &str, len: usize) -> String {
    let path = format!("{}/{name}", env!("CARGO_TARGET_TMPDIR"));
    let data: Vec<u8> = (0..len).map(|i| (i * 31 % 256) as u8).collect();
    std::fs::write(&path, data).unwrap();
    path
}

#[test]
fn refused_inputs_return_6() {
    let key = [5u8; 32];
    let empty = slice(b"");
    let path = archive("refused", 10);
    assert_eq!(target(ptr::null()).0, 6);
    assert_eq!(read(ptr::null(), empty).0, 6);
    assert_eq!(commit(ptr::null_mut()).0, 6);
    let c = config("http://127.0.0.1:1", &key);
    assert_eq!(
        take(prepare(&c, 0, &[0u8; 33], slice(path.as_bytes()))).0,
        6
    );
    // A known version above MAX_VERSION is refused before any state returns.
    let over = take(prepare(&c, MAX_VERSION + 1, &[], slice(path.as_bytes())));
    assert_eq!((over.0, over.1, over.2.len()), (6, 0, 0));
    let missing = slice(b"/nonexistent/archive");
    assert_eq!(take(prepare(&c, 0, &[], missing)).0, 6);
    let null = |len| VssSlice {
        ptr: ptr::null(),
        len,
    };
    let attempts = take(unsafe { vss_prepare(&c, 0, null(4), slice(path.as_bytes())) });
    assert_eq!(attempts.0, 6);
    // The label of RN's derived row is the key in its captured state file.
    let key = hex::decode("e3b51053c130876d0672c8536fb9b9af4243c7af00c70317883322e56cb7ed59");
    let key = key.unwrap();
    let mut rn = config("http://127.0.0.1:8080/vss", &key);
    rn.store_id = slice(b"wallet_73c5da0a_regtest_taproot_rn");
    let state = include_str!("../../../tests/fixtures/rn/rgb-sdk-vss.json");
    let (code, _, label) = target(&rn);
    assert_eq!(code, 0);
    assert!(state.contains(&format!("\"{}\"", String::from_utf8(label).unwrap())));
}

#[test]
fn null_config_slice_sends_nothing() {
    let (url, requests) = serve(409, refusal(ErrorCode::NoSuchKeyException));
    let key = [5u8; 32];
    let null = VssSlice {
        ptr: ptr::null(),
        len: 0,
    };
    assert_eq!(read(&config(&url, &[5u8; 31]), slice(b"")).0, 6);
    for field in 0..5 {
        let mut c = config(&url, &key);
        *[
            &mut c.server_url,
            &mut c.store_id,
            &mut c.signing_key,
            &mut c.fingerprint,
            &mut c.network,
        ][field] = null;
        assert_eq!(read(&c, slice(b"")).0, 6, "field {field}");
    }
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

#[test]
fn read_codes() {
    let key = [5u8; 32];
    let secret = SecretKey::from_slice(&key).unwrap();
    let foreign = seal(b"p", "00000000", &secret).unwrap().bytes;
    for (status, body, code) in [
        (409, refusal(ErrorCode::NoSuchKeyException), 1),
        (409, refusal(ErrorCode::ConflictException), 2),
        (401, refusal(ErrorCode::AuthException), 3),
        (401, b"\xff".to_vec(), 3),
        (403, b"\xff".to_vec(), 3),
        (200, object(b"not a blob".to_vec()), 5),
        (200, object(foreign), 5),
    ] {
        let (url, _) = serve(status, body);
        assert_eq!(read(&config(&url, &key), slice(b"")).0, code, "{status}");
    }
}

#[test]
fn version_over_the_limit_writes_nothing() {
    let key = [5u8; 32];
    let blob = seal(b"p", "73c5da0a", &SecretKey::from_slice(&key).unwrap()).unwrap();
    let kv = KeyValue {
        key: "backup/wallet/73c5da0a/regtest".into(),
        version: MAX_VERSION + 1,
        value: blob.bytes,
    };
    let (url, _) = serve(200, GetObjectResponse { value: Some(kv) }.encode_to_vec());
    let out = format!("{}/over-limit.out", env!("CARGO_TARGET_TMPDIR"));
    let _ = std::fs::remove_file(&out);
    assert_eq!(read(&config(&url, &key), slice(out.as_bytes())).0, 6);
    assert!(!std::path::Path::new(&out).exists());
}

/// `prepare` settles an earlier attempt. The platform saves what it returns and stops before
/// the commit. The next `prepare` accepts the saved state.
#[test]
fn prepare_returns_the_recovered_version() {
    let key = [5u8; 32];
    let secret = SecretKey::from_slice(&key).unwrap();
    let own = seal(b"p", "73c5da0a", &secret).unwrap().bytes;
    let id = hex::decode(blob_id(&own).unwrap()).unwrap();
    let (url, _) = serve(200, object(own));
    let c = config(&url, &key);
    let path = archive("recovered", 10);
    let (code, version, saved) = take(prepare(&c, 1, &id, slice(path.as_bytes())));
    assert_eq!((code, version, saved.len()), (0, 2, 32));
    let again = take(prepare(&c, version, &saved, slice(path.as_bytes())));
    assert_eq!((again.0, again.1), (0, 2));
    // With no output path the reply holds the payload.
    assert_eq!(read(&c, slice(b"")), (0, 2, b"p".to_vec()));
}

#[test]
fn second_commit_returns_6_and_sends_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // The URL holds a credential: no reply may show it.
    let url = format!("http://{}/s3cr3t", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let _ = conn.read(&mut [0u8; 4096]);
        }
    });
    let key = [5u8; 32];
    let path = archive("commit", 100);
    let prepared = prepare(&config(&url, &key), 0, &[], slice(path.as_bytes()));
    assert_eq!(unsafe { vss_code(prepared) }, 0);
    assert_eq!(unsafe { vss_data(prepared) }.len, 32);
    let (code, _, message) = commit(prepared);
    assert_eq!(code, 4);
    let message = String::from_utf8(message).unwrap();
    assert!(!message.contains("s3cr3t"), "{message}");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(commit(prepared).0, 6);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    unsafe { vss_free(prepared) };
}

#[test]
#[ignore = "needs the tests/server stack"]
fn smoke_backs_up_and_reads_1_mib() {
    let mut key = [0u8; 32];
    key[..8].copy_from_slice(&std::process::id().to_be_bytes().repeat(2));
    key[31] = 1;
    let c = config("http://127.0.0.1:8080/vss", &key);
    let path = archive("smoke", 1024 * 1024);
    assert_eq!(read(&c, slice(b"")).0, 1);
    let prepared = prepare(&c, 0, &[], slice(path.as_bytes()));
    assert_eq!(unsafe { vss_code(prepared) }, 0);
    assert_eq!(commit(prepared).0, 0);
    unsafe { vss_free(prepared) };
    let out = format!("{}/smoke.out", env!("CARGO_TARGET_TMPDIR"));
    let (code, version, _) = read(&c, slice(out.as_bytes()));
    assert_eq!((code, version), (0, 1));
    assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(&path).unwrap());
}
