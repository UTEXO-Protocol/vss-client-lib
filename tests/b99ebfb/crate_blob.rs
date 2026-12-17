
// CI appends this to rgb-lib-wasm `b99ebfb` `src/wallet/backup_store.rs`.
#[cfg(test)]
mod crate_blob {
    #[test]
    fn opens_blobs_sealed_by_vss_client_lib() {
        let key =
            super::SecretKey::from_slice(&core::array::from_fn::<u8, 32, _>(|i| i as u8 + 1)).unwrap();
        let snapshot = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vss-client-lib/tests/fixtures/wasm/payload.bin"
        ));
        let generated = [0, 1, 230, 238, 239, 240, 469, 478, 600, 1 << 20]
            .map(|len| (0..len).map(|i| (i * 7 % 251) as u8).collect::<Vec<u8>>());
        for payload in generated.into_iter().chain([snapshot.to_vec()]) {
            let blob = vss_client_lib::backup::seal(&payload, "73c5da0a", &key.secret_bytes()).unwrap().bytes;
            assert_eq!(super::decode_backup_blob(&blob, "73c5da0a", &key).unwrap(), payload);
        }
    }
}
