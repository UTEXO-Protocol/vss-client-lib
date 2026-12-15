//! RN's primitive vectors and the target label of RN's tests. The SigsAuth vector runs
//! without `backup`.

use serde_json::Value;
#[cfg(feature = "backup")]
use sha2::Digest;
#[cfg(feature = "backup")]
use vss_client_lib::Error;
#[cfg(feature = "backup")]
use vss_client_lib::backup::{open, pubkey_hex, seal_with, target_label};
use vss_client_lib::{SecretKey, auth_token};

fn vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/vss-vectors.json")).unwrap()
}

fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[cfg(feature = "backup")]
#[test]
fn blob_matches_rn_vectors() {
    // The file is RN's vectors file.
    let file = include_bytes!("fixtures/vss-vectors.json");
    assert_eq!(
        hex::encode(sha2::Sha256::digest(file)),
        "32392d986ff8d9b01e893f48f180c81603265a66e5ace59a3d47c01a3ca3bd38"
    );
    let v = vectors();
    let key = SecretKey::from_slice(&bytes::<32>(&v["signingKey"])).unwrap();
    let (salt, nonce) = (bytes::<32>(&v["salt"]), bytes::<19>(&v["nonce"]));
    let lengths: Vec<u64> = v["encrypt"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["length"].as_u64().unwrap())
        .collect();
    assert_eq!(lengths, [0, 1, 238, 239, 240, 478, 600]);
    for e in v["encrypt"].as_array().unwrap() {
        let len = e["length"].as_u64().unwrap() as usize;
        let data: Vec<u8> = (0..len).map(|j| (j * 7 % 251) as u8).collect();
        let mut blob = vec![1u8];
        blob.extend(salt);
        blob.extend(nonce);
        blob.extend(hex::decode(e["ciphertext"].as_str().unwrap()).unwrap());
        // The vector plaintext starts with 0: an empty fingerprint, then the payload.
        if len == 0 {
            assert!(matches!(open(&blob, "", &key), Err(Error::InvalidBlob)));
            continue;
        }
        assert_eq!(
            seal_with(&data[1..], "", &key, salt, nonce).unwrap().bytes,
            blob,
            "{len}"
        );
        assert_eq!(open(&blob, "", &key).unwrap(), data[1..], "{len}");
    }
}

#[test]
fn auth_token_matches_rn_vector() {
    let v = vectors();
    let key = SecretKey::from_slice(&bytes::<32>(&v["signingKey"])).unwrap();
    let now = v["authToken"]["now"].as_u64().unwrap();
    assert_eq!(
        auth_token(&key, now),
        v["authToken"]["token"].as_str().unwrap()
    );
}

#[cfg(feature = "backup")]
#[test]
fn target_label_matches_rn() {
    let key = SecretKey::from_slice(&bytes::<32>(&vectors()["signingKey"])).unwrap();
    let pk = pubkey_hex(&key);
    let full = "backup/wallet/73c5da0a/regtest";
    let label = target_label("http://vss.test/vss", "store", &pk, full);
    assert_eq!(
        label,
        "50b7e3303752de2542431d6e1c0791fd998f3ac7464ff7138a4004139b775816"
    );
    assert_eq!(
        target_label("http://vss.test/vss///", "store", &pk, full),
        label
    );
    assert_ne!(
        target_label("http://vss.test/other", "store", &pk, full),
        label
    );
    // JSON.stringify keeps non-ASCII and escapes control characters as \u0001.
    assert_eq!(
        target_label("http://vss.test/vss", "störe\u{2028}\u{1}", &pk, full),
        "03d8ece13ba74f8f4ad45d93bae99fb847dc7c595eb4da3b135fa72386da2028"
    );
}
