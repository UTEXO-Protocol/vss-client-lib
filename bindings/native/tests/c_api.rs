//! The C API. The smoke test needs the tests/server stack:
//! `cargo test -p vss-client-native -- --ignored`.

#[path = "../../../tests/common/socket.rs"]
mod socket;

use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use prost::Message;
use vss_client::*;
use vss_client_lib::backup::{blob_id, seal};
use vss_client_lib::proto::{
    ErrorCode, ErrorResponse, GetObjectResponse, KeyValue, ListKeyVersionsResponse,
};
use vss_client_lib::{Error, MAX_VERSION};

static ENC: [u8; 32] = [6; 32];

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
        encryption_key: slice(&ENC),
        fingerprint: slice(b"73c5da0a"),
        network: slice(b"regtest"),
        allow_plain_http: 0,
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

fn stored(c: *const VssConfig) -> (i32, i64, Vec<u8>) {
    take(unsafe { vss_stored_version(c) })
}

fn prepare(c: &VssConfig, known: i64, attempts: &[u8], path: VssSlice) -> *mut VssReply {
    unsafe { vss_prepare(c, known, slice(attempts), path) }
}

fn commit(r: *mut VssReply) -> (i32, i64, Vec<u8>) {
    take(unsafe { vss_commit(r) })
}

/// Answer every request with `status` and `body`. Record the request lines.
fn serve(status: u16, body: Vec<u8>) -> (String, Arc<Mutex<Vec<String>>>) {
    let mut reply = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend(body);
    socket::listen("/vss", 65536, Some(reply))
}

fn refusal(code: ErrorCode) -> Vec<u8> {
    ErrorResponse {
        error_code: code as i32,
        message: "m".into(),
    }
    .encode_to_vec()
}

/// A `getObject` reply that holds `value` at `version`.
fn object(value: Vec<u8>, version: i64) -> Vec<u8> {
    let kv = KeyValue {
        key: "backup/wallet/73c5da0a/regtest".into(),
        version,
        value,
    };
    GetObjectResponse { value: Some(kv) }.encode_to_vec()
}

/// A `listKeyVersions` page of keys under `backup/wallet/73c5da0a/`.
fn listed(entries: &[(&str, i64)], token: &str) -> Vec<u8> {
    let key_versions = entries.iter().map(|(name, version)| KeyValue {
        key: format!("backup/wallet/73c5da0a/{name}"),
        version: *version,
        value: vec![],
    });
    ListKeyVersionsResponse {
        key_versions: key_versions.collect(),
        next_page_token: Some(token.into()),
        global_version: None,
    }
    .encode_to_vec()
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
    assert_eq!(stored(ptr::null()).0, 6);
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
fn refused_config_sends_nothing() {
    let (url, requests) = serve(409, refusal(ErrorCode::NoSuchKeyException));
    let key = [5u8; 32];
    let null = VssSlice {
        ptr: ptr::null(),
        len: 0,
    };
    assert_eq!(read(&config(&url, &[5u8; 31]), slice(b"")).0, 6);
    for field in 0..6 {
        let mut c = config(&url, &key);
        *[
            &mut c.server_url,
            &mut c.store_id,
            &mut c.signing_key,
            &mut c.encryption_key,
            &mut c.fingerprint,
            &mut c.network,
        ][field] = null;
        assert_eq!(read(&c, slice(b"")).0, 6, "field {field}");
        assert_eq!(stored(&c).0, 6, "field {field}");
    }
    let (short, long) = ([6u8; 31], [6u8; 33]);
    for enc in [&short[..], &long[..]] {
        let mut c = config(&url, &key);
        c.encryption_key = slice(enc);
        assert_eq!(read(&c, slice(b"")).0, 6, "{}", enc.len());
        assert_eq!(stored(&c).0, 6, "{}", enc.len());
    }
    // The encryption key equals the signing key.
    let eq = config(&url, &ENC);
    assert_eq!(read(&eq, slice(b"")).0, 6);
    assert_eq!(target(&eq).0, 6);
    assert_eq!(stored(&eq).0, 6);
    let path = archive("equal", 10);
    assert_eq!(
        take(prepare(&eq, 1, &[0u8; 32], slice(path.as_bytes()))).0,
        6
    );
    assert_eq!(requests.lock().unwrap().len(), 0);
}

#[test]
fn only_the_encryption_key_opens() {
    let (e, s, w) = ([5u8; 32], [7u8; 32], [8u8; 32]);
    let blob = seal(b"p", "73c5da0a", &e).unwrap().bytes;
    let (url, _) = serve(200, object(blob, 2));
    let d = (5, 0, Error::Decryption.to_string().into_bytes());
    for (signing, enc, want) in [
        (&s, &e, (0, 2, b"p".to_vec())),
        (&w, &s, d.clone()),
        (&s, &w, d),
    ] {
        let mut c = config(&url, signing);
        c.encryption_key = slice(enc);
        assert_eq!(read(&c, slice(b"")), want);
    }
}

#[test]
fn read_codes() {
    let key = [5u8; 32];
    let foreign = seal(b"p", "00000000", &ENC).unwrap().bytes;
    for (status, body, code) in [
        (409, refusal(ErrorCode::NoSuchKeyException), 1),
        (409, refusal(ErrorCode::ConflictException), 2),
        (401, refusal(ErrorCode::AuthException), 3),
        (401, b"\xff".to_vec(), 3),
        (403, b"\xff".to_vec(), 3),
        (200, object(b"not a blob".to_vec(), 2), 5),
        (200, object(foreign, 2), 5),
    ] {
        let (url, _) = serve(status, body);
        assert_eq!(read(&config(&url, &key), slice(b"")).0, code, "{status}");
    }
}

#[test]
fn stored_version_lists_one_key() {
    let key = [5u8; 32];
    let last = "backup/wallet/73c5da0a/regtest2";
    for (entries, token, want) in [
        (&[("regtest", 4), ("regtest2", 9)][..], last, (0, 4)),
        (&[("regtest2", 9)], last, (1, 0)),
        (&[], "", (1, 0)),
        (&[("regtest", MAX_VERSION + 1)], "", (6, 0)),
    ] {
        let (url, lines) = serve(200, listed(entries, token));
        let (code, version, _) = stored(&config(&url, &key));
        assert_eq!((code, version), want);
        assert_eq!(
            *lines.lock().unwrap(),
            ["POST /vss/listKeyVersions HTTP/1.1"]
        );
    }
}

#[test]
fn version_over_the_limit_writes_nothing() {
    let key = [5u8; 32];
    let blob = seal(b"p", "73c5da0a", &ENC).unwrap().bytes;
    let (url, _) = serve(200, object(blob, MAX_VERSION + 1));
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
    let own = seal(b"p", "73c5da0a", &ENC).unwrap().bytes;
    let id = hex::decode(blob_id(&own).unwrap()).unwrap();
    let (url, _) = serve(200, object(own, 2));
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
fn plain_http_returns_6_and_sends_nothing() {
    let (url, requests) = serve(409, refusal(ErrorCode::NoSuchKeyException));
    let remote = url.replace("127.0.0.1", "0.0.0.0");
    let key = [5u8; 32];
    let mut c = config(&remote, &key);
    assert_eq!(read(&c, slice(b"")).0, 6);
    assert_eq!(stored(&c).0, 6);
    let path = archive("plain", 10);
    let prepared = prepare(&c, 0, &[], slice(path.as_bytes()));
    assert_eq!(unsafe { vss_code(prepared) }, 0);
    assert_eq!(commit(prepared).0, 6);
    unsafe { vss_free(prepared) };
    for flag in [2, 255] {
        c.allow_plain_http = flag;
        assert_eq!(read(&c, slice(b"")).0, 6, "flag {flag}");
    }
    assert_eq!(requests.lock().unwrap().len(), 0);
    c.allow_plain_http = 1;
    assert_eq!(read(&c, slice(b"")).0, 1);
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[test]
fn second_commit_returns_6_and_sends_nothing() {
    // The URL holds a credential: no reply may show it.
    let (url, accepted) = socket::listen("/s3cr3t", 4096, None);
    let key = [5u8; 32];
    let path = archive("commit", 100);
    let prepared = prepare(&config(&url, &key), 0, &[], slice(path.as_bytes()));
    assert_eq!(unsafe { vss_code(prepared) }, 0);
    assert_eq!(unsafe { vss_data(prepared) }.len, 32);
    let (code, _, message) = commit(prepared);
    assert_eq!(code, 4);
    let message = String::from_utf8(message).unwrap();
    assert!(!message.contains("s3cr3t"), "{message}");
    assert_eq!(accepted.lock().unwrap().len(), 1);
    assert_eq!(commit(prepared).0, 6);
    assert_eq!(accepted.lock().unwrap().len(), 1);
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
    let mut sibling = config("http://127.0.0.1:8080/vss", &key);
    sibling.network = slice(b"regtest2");
    let prepared = prepare(&sibling, 0, &[], slice(path.as_bytes()));
    assert_eq!(commit(prepared).0, 0);
    unsafe { vss_free(prepared) };
    assert_eq!(stored(&c), (1, 0, vec![]));
    assert_eq!(read(&c, slice(b"")).0, 1);
    let prepared = prepare(&c, 0, &[], slice(path.as_bytes()));
    assert_eq!(unsafe { vss_code(prepared) }, 0);
    assert_eq!(commit(prepared).0, 0);
    unsafe { vss_free(prepared) };
    let out = format!("{}/smoke.out", env!("CARGO_TARGET_TMPDIR"));
    let (code, version, _) = read(&c, slice(out.as_bytes()));
    assert_eq!((code, version), (0, 1));
    assert_eq!(stored(&c), (0, 1, vec![]));
    assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(&path).unwrap());
}
