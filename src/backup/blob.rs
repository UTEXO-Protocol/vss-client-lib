//! Blob v1: `0x01 ‖ salt[32] ‖ nonce[19] ‖ ciphertext` over `u8 len(fp) ‖ fp ‖ payload`.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, MAX_BLOB_LEN};

const BLOB_VERSION: u8 = 1;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 19;
const HEADER_LEN: usize = 1 + SALT_LEN + NONCE_LEN;
const BLOCK_PLAIN: usize = 239;
const BLOCK_SEALED: usize = BLOCK_PLAIN + 16;
const HKDF_INFO: &[u8] = b"rgb-lib-vss-backup-encryption-v1";

/// A sealed blob and its id, the hex of its salt.
pub struct SealedBlob {
    pub bytes: Vec<u8>,
    pub id: String,
}

fn cipher(key: &[u8; 32], salt: &[u8]) -> XChaCha20Poly1305 {
    let hk = Hkdf::<Sha256>::new(Some(salt), key);
    let mut key = [0u8; 32];
    hk.expand(HKDF_INFO, &mut key)
        .expect("32 bytes is a valid length");
    XChaCha20Poly1305::new(&key.into())
}

fn block_nonce(nonce: &[u8], index: usize, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..NONCE_LEN].copy_from_slice(nonce);
    n[NONCE_LEN..23].copy_from_slice(&(index as u32).to_be_bytes());
    n[23] = last as u8;
    n.into()
}

/// Seal a payload with a fresh salt and nonce.
pub fn seal(payload: &[u8], fingerprint: &str, key: &[u8; 32]) -> Result<SealedBlob, Error> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    let rng = |e: getrandom::Error| Error::Rng {
        details: e.to_string(),
    };
    getrandom::getrandom(&mut salt).map_err(rng)?;
    getrandom::getrandom(&mut nonce).map_err(rng)?;
    seal_with(payload, fingerprint, key, salt, nonce)
}

/// Seal a payload with the given salt and nonce.
pub fn seal_with(
    payload: &[u8],
    fingerprint: &str,
    key: &[u8; 32],
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<SealedBlob, Error> {
    let fp_len = u8::try_from(fingerprint.len()).map_err(|_| Error::InvalidRequest {
        details: "fingerprint is too long".to_string(),
    })?;
    let plain_len = 1 + fingerprint.len() + payload.len();
    let sealed_len = HEADER_LEN + plain_len + (plain_len / BLOCK_PLAIN + 1) * 16;
    if sealed_len > MAX_BLOB_LEN {
        return Err(Error::TooLarge {
            details: format!("backup is larger than {MAX_BLOB_LEN} bytes"),
        });
    }
    let mut plain = Vec::with_capacity(plain_len);
    plain.push(fp_len);
    plain.extend_from_slice(fingerprint.as_bytes());
    plain.extend_from_slice(payload);
    let aead = cipher(key, &salt);
    let mut bytes = Vec::with_capacity(sealed_len);
    bytes.push(BLOB_VERSION);
    bytes.extend_from_slice(&salt);
    bytes.extend_from_slice(&nonce);
    let (blocks, last) = plain.as_chunks::<BLOCK_PLAIN>();
    let blocks = blocks.iter().map(|b| (b.as_slice(), false));
    for (i, (block, is_last)) in blocks.chain([(last, true)]).enumerate() {
        let sealed = aead
            .encrypt(&block_nonce(&nonce, i, is_last), block)
            .map_err(|_| Error::InvalidBlob)?;
        bytes.extend(sealed);
    }
    Ok(SealedBlob {
        bytes,
        id: hex::encode(salt),
    })
}

/// Check and open a blob. Return the payload.
pub fn open(blob: &[u8], fingerprint: &str, key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    if blob.len() > MAX_BLOB_LEN || blob.len() < HEADER_LEN {
        return Err(Error::InvalidBlob);
    }
    if blob[0] != BLOB_VERSION {
        return Err(Error::UnsupportedVersion { version: blob[0] });
    }
    let (salt, rest) = blob[1..].split_at(SALT_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    // The final block is always short.
    if ciphertext.len() % BLOCK_SEALED == 0 {
        return Err(Error::InvalidBlob);
    }
    let aead = cipher(key, salt);
    let (blocks, last) = ciphertext.as_chunks::<BLOCK_SEALED>();
    let blocks = blocks.iter().map(|b| (b.as_slice(), false));
    // Capacity covers the plaintext, so `plain` does not reallocate.
    let mut plain = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    for (i, (block, is_last)) in blocks.chain([(last, true)]).enumerate() {
        let opened = Zeroizing::new(
            aead.decrypt(&block_nonce(nonce, i, is_last), block)
                .map_err(|_| Error::Decryption)?,
        );
        plain.extend_from_slice(&opened);
    }
    let (&fp_len, rest) = plain.split_first().ok_or(Error::InvalidBlob)?;
    let (fp, payload) = rest
        .split_at_checked(fp_len as usize)
        .ok_or(Error::InvalidBlob)?;
    if fp != fingerprint.as_bytes() {
        return Err(Error::FingerprintMismatch);
    }
    Ok(payload.to_vec())
}

/// Return the id of a v1 blob, the hex of its salt.
pub fn blob_id(blob: &[u8]) -> Option<String> {
    (blob.len() >= HEADER_LEN && blob[0] == BLOB_VERSION)
        .then(|| hex::encode(&blob[1..1 + SALT_LEN]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "73c5da0a";

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn round_trip_and_id() {
        for len in [0, 1, 230, 231, 232, 478, 1000] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let sealed = seal(&payload, FP, &key(1)).unwrap();
            assert_eq!(blob_id(&sealed.bytes), Some(sealed.id));
            assert_eq!(open(&sealed.bytes, FP, &key(1)).unwrap(), payload);
        }
    }

    #[test]
    fn fail_closed() {
        let blob = seal(&[7u8; 600], FP, &key(1)).unwrap().bytes;
        assert!(matches!(open(&blob, FP, &key(2)), Err(Error::Decryption)));
        assert!(matches!(
            open(&blob, "00000000", &key(1)),
            Err(Error::FingerprintMismatch)
        ));
        // a cut at a block boundary
        let cut = &blob[..HEADER_LEN + BLOCK_SEALED];
        assert!(matches!(open(cut, FP, &key(1)), Err(Error::InvalidBlob)));
        // an altered block
        let mut altered = blob.clone();
        altered[HEADER_LEN + 3] ^= 1;
        assert!(matches!(
            open(&altered, FP, &key(1)),
            Err(Error::Decryption)
        ));
        // reordered blocks
        let mut reordered = blob.clone();
        let (a, b) = reordered[HEADER_LEN..].split_at_mut(BLOCK_SEALED);
        a.swap_with_slice(&mut b[..BLOCK_SEALED]);
        assert!(matches!(
            open(&reordered, FP, &key(1)),
            Err(Error::Decryption)
        ));
        // a cut that drops the final block
        let dropped = &blob[..HEADER_LEN + 2 * BLOCK_SEALED + 1];
        assert!(open(dropped, FP, &key(1)).is_err());
        assert!(matches!(
            open(&blob[..HEADER_LEN - 1], FP, &key(1)),
            Err(Error::InvalidBlob)
        ));
        let mut version = blob.clone();
        version[0] = 2;
        assert!(matches!(
            open(&version, FP, &key(1)),
            Err(Error::UnsupportedVersion { version: 2 })
        ));
        assert_eq!(blob_id(&version), None);
        let over = vec![1u8; MAX_BLOB_LEN + 1];
        assert!(matches!(open(&over, FP, &key(1)), Err(Error::InvalidBlob)));
    }

    #[test]
    fn seal_over_limit_is_too_large() {
        let payload = vec![0u8; MAX_BLOB_LEN];
        assert!(matches!(
            seal(&payload, FP, &key(1)),
            Err(Error::TooLarge { .. })
        ));
    }
}
