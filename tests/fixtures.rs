//! Blobs captured from rgb-lib-wasm `b99ebfb` and from rgb-sdk-rn `f9d3102` (its TS
//! `encodeBackupBlob` over a real rgb-lib archive). `wasm/payload.bin` is the wallet snapshot
//! inside `wasm/row-value.bin`.

#![cfg(feature = "backup")]

use vss_client_lib::SecretKey;
use vss_client_lib::backup::{open, seal_with};

const FP: &str = "73c5da0a";

fn key() -> SecretKey {
    SecretKey::from_slice(&std::array::from_fn::<u8, 32, _>(|i| i as u8 + 1)).unwrap()
}

/// The fixed salt and nonce of the captures give `blob` again.
fn check(payload: &[u8], blob: &[u8]) {
    let salt = std::array::from_fn(|i| 0xa0 + i as u8);
    let nonce = std::array::from_fn(|i| 0x10 + i as u8);
    assert_eq!(
        seal_with(payload, FP, &key(), salt, nonce).unwrap().bytes,
        blob
    );
    assert_eq!(open(blob, FP, &key()).unwrap(), payload);
}

#[test]
fn seal_reproduces_wasm_blob() {
    let payload = include_bytes!("fixtures/wasm/payload.bin");
    let snapshot: serde_json::Value = serde_json::from_slice(payload).unwrap();
    assert!(snapshot["db"].is_object() && snapshot["rgb_store"].is_string());
    check(payload, include_bytes!("fixtures/wasm/blob.bin"));
}

#[test]
fn seal_reproduces_rn_blob() {
    check(
        include_bytes!("fixtures/rn/archive.bin"),
        include_bytes!("fixtures/rn/blob.bin"),
    );
}
