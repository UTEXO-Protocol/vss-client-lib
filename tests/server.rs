//! The crate against a real vss-server. Start `tests/server` first, then run
//! `cargo test --features native,backup --test server -- --ignored`.
#![cfg(all(feature = "native", feature = "backup"))]

mod common;

use common::{FP, backup, upload};
use serde_json::Value;
use std::cell::RefCell;
use vss_client_lib::backup::*;
use vss_client_lib::*;

const URL: &str = "http://127.0.0.1:8080/vss";

fn store_for(id: &str, secret: SecretKey) -> VssStore<NativeTransport> {
    VssStore::new(
        URL.into(),
        id.into(),
        secret,
        NativeTransport::new().unwrap(),
    )
}

/// A store with a fresh signing key, so each test has its own partition.
fn store() -> (VssStore<NativeTransport>, SecretKey) {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).unwrap();
    let secret = SecretKey::from_slice(&bytes).unwrap();
    (store_for("store", secret), secret)
}

/// Records the endpoint of each request.
struct Counted(NativeTransport, RefCell<Vec<String>>);

impl HttpTransport for &Counted {
    fn post(&self, request: HttpRequest) -> StoreFuture<'_, HttpResponse> {
        let endpoint = request.url.rsplit('/').next().unwrap_or_default();
        self.1.borrow_mut().push(endpoint.to_string());
        self.0.post(request)
    }
    fn unix_secs(&self) -> Result<u64, Error> {
        self.0.unix_secs()
    }
}

#[test]
#[ignore = "needs the tests/server stack"]
fn payloads_round_trip() {
    let (_, secret) = store();
    let counted = Counted(NativeTransport::new().unwrap(), RefCell::default());
    let s = VssStore::new(URL.into(), "store".into(), secret, &counted);
    let b = backup(&s, &secret, "regtest");
    let mut state = TargetState::default();
    // A longer key is not the backup. The miss is one request.
    let longer = backup(&s, &secret, "regtest2");
    upload(&longer, b"p", &mut TargetState::default()).unwrap();
    counted.1.take();
    assert_eq!(block_on(b.version()).unwrap(), None);
    assert_eq!(counted.1.take(), ["listKeyVersions"]);
    for (len, version) in [0, 1, 238, 239, 240, 478, 600, 1024 * 1024]
        .into_iter()
        .zip(1..)
    {
        let mut payload = vec![0u8; len];
        getrandom::getrandom(&mut payload).unwrap();
        assert_eq!(upload(&b, &payload, &mut state).unwrap(), version);
        assert_eq!(block_on(b.download()).unwrap().unwrap(), (payload, version));
        counted.1.take();
        assert_eq!(block_on(b.version()).unwrap(), Some(version));
        assert_eq!(counted.1.take(), ["listKeyVersions"]);
    }
}

#[test]
#[ignore = "needs the tests/server stack"]
fn stale_writer_and_new_install_conflict() {
    let (s, secret) = store();
    let b = backup(&s, &secret, "regtest");
    let mut device = TargetState::default();
    upload(&b, b"one", &mut device).unwrap();
    let mut stale = device.clone();
    upload(&b, b"two", &mut device).unwrap();
    let before = block_on(s.read(BACKUP_NAMESPACE, &b.key)).unwrap().unwrap();
    assert!(matches!(
        upload(&b, b"stale", &mut stale),
        Err(Error::Conflict { .. })
    ));
    assert!(matches!(
        upload(&b, b"new", &mut TargetState::default()),
        Err(Error::Conflict { .. })
    ));
    assert_eq!(
        block_on(s.read(BACKUP_NAMESPACE, &b.key)).unwrap().unwrap(),
        before
    );
}

#[test]
#[ignore = "needs the tests/server stack"]
fn keys_list_and_remove_independently() {
    let (s, _) = store();
    assert_eq!(block_on(s.read("ns", "a")).unwrap(), None);
    for (key, value, known, new) in [
        ("a", b"1", None, 1),
        ("b", b"2", None, 1),
        ("b", b"3", Some(1), 2),
    ] {
        assert_eq!(
            block_on(s.write("ns", key, value.to_vec(), known)).unwrap(),
            new
        );
    }
    let mut keys = block_on(s.list("ns")).unwrap();
    keys.sort();
    assert_eq!(keys, ["a", "b"]);
    assert!(matches!(
        block_on(s.remove("ns", "b", Some(1))),
        Err(Error::Conflict { .. })
    ));
    block_on(s.remove("ns", "b", Some(2))).unwrap();
    assert_eq!(block_on(s.list("ns")).unwrap(), ["a"]);
    block_on(s.remove("ns", "a", None)).unwrap();
    block_on(s.remove("ns", "a", None)).unwrap();
    assert!(block_on(s.list("ns")).unwrap().is_empty());
    // `\`, `_` and `%` are literal in a key.
    for key in ["reg\\test", "reg_test", "reg%test"] {
        block_on(s.write("ns", key, b"x".to_vec(), None)).unwrap();
    }
    for key in ["reg\\test", "reg_test", "reg%test"] {
        assert_eq!(block_on(s.version("ns", key)).unwrap(), Some(1), "{key}");
    }
}

#[test]
#[ignore = "needs the tests/server stack"]
fn wrong_key_reads_nothing() {
    let (s, secret) = store();
    let b = backup(&s, &secret, "regtest");
    upload(&b, b"p", &mut TargetState::default()).unwrap();
    let (other, other_secret) = store();
    let b2 = backup(&other, &other_secret, "regtest");
    assert_eq!(block_on(b2.download()).unwrap(), None);
}

/// The row that rgb-lib-wasm `b99ebfb` wrote: a wallet snapshot, at its store id and key.
/// The store id is verbatim: run it on a fresh stack.
#[test]
#[ignore = "needs the tests/server stack"]
fn wasm_row_restores_and_commits() {
    let row: Value = serde_json::from_str(include_str!("fixtures/wasm/row.json")).unwrap();
    let secret = SecretKey::from_slice(&std::array::from_fn::<u8, 32, _>(|i| i as u8 + 1)).unwrap();
    assert_eq!(pubkey_hex(&secret), row["pubkey"]);
    let store_id = row["store_id"].as_str().unwrap();
    let s = store_for(store_id, secret);
    let (namespace, key) = row["key"].as_str().unwrap().split_once('/').unwrap();
    assert_eq!(namespace, BACKUP_NAMESPACE);
    assert_eq!(key, backup_key(FP, "Regtest"));
    let value = include_bytes!("fixtures/wasm/row-value.bin").to_vec();
    assert_eq!(block_on(s.write(namespace, key, value, None)).unwrap(), 1);
    let b = backup(&s, &secret, "Regtest");
    let (payload, version) = block_on(b.download()).unwrap().unwrap();
    assert_eq!(payload, include_bytes!("fixtures/wasm/payload.bin"));
    assert_eq!(version, 1);
    let mut state = TargetState {
        version: Some(1),
        attempts: vec![],
    };
    assert_eq!(upload(&b, b"next", &mut state).unwrap(), 2);
}

/// The rows that rgb-sdk-rn `f9d3102` writes in derived and explicit mode, and its state file.
/// The store ids are verbatim: run it on a fresh stack.
#[test]
#[ignore = "needs the tests/server stack"]
fn rn_rows_restore_and_commit() {
    let rows: Value = serde_json::from_str(include_str!("fixtures/rn/rows.json")).unwrap();
    let state: Value = serde_json::from_str(include_str!("fixtures/rn/rgb-sdk-vss.json")).unwrap();
    let derived = hex::decode("e3b51053c130876d0672c8536fb9b9af4243c7af00c70317883322e56cb7ed59");
    let cases = [
        (
            "derived",
            derived.unwrap(),
            &include_bytes!("fixtures/rn/derived-value.bin")[..],
        ),
        (
            "explicit",
            (0x21..=0x40).collect(),
            &include_bytes!("fixtures/rn/explicit-value.bin")[..],
        ),
    ];
    for (mode, key, value) in cases {
        let row = &rows[mode];
        let secret = SecretKey::from_slice(&key).unwrap();
        assert_eq!(pubkey_hex(&secret), row["pubkey"]);
        let store_id = row["store_id"].as_str().unwrap();
        let full_key = row["key"].as_str().unwrap();
        let s = store_for(store_id, secret);
        let (namespace, key) = full_key.split_once('/').unwrap();
        assert_eq!(namespace, BACKUP_NAMESPACE);
        assert_eq!(key, backup_key(FP, "regtest"));
        let written = block_on(s.write(namespace, key, value.to_vec(), None)).unwrap();
        assert_eq!(written, row["version"].as_i64().unwrap());
        let b = backup(&s, &secret, "regtest");
        let (payload, version) = block_on(b.download()).unwrap().unwrap();
        assert_eq!(payload, include_bytes!("fixtures/rn/archive.bin"));
        assert_eq!(version, 1);
        // The captured state file names the derived target at the capture URL.
        let label = target_label(URL, store_id, &pubkey_hex(&secret), full_key);
        let mut target = match mode {
            "derived" => serde_json::from_value(state["targets"][&label].clone()).unwrap(),
            _ => TargetState {
                version: Some(1),
                attempts: vec![],
            },
        };
        assert_eq!(upload(&b, b"next", &mut target).unwrap(), 2);
    }
}
