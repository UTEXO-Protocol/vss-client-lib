//! SigsAuth: the `Authorization` header of vss-server.

use secp256k1::{Message, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

const SIGNING_CONSTANT: &[u8] = b"VSS Signature Authorizer Signing Salt Constant..................";

/// Return `hex(pubkey33) ‖ hex(compact sig64) ‖ decimal seconds`.
pub fn auth_token(secret: &SecretKey, unix_secs: u64) -> String {
    let secp = Secp256k1::signing_only();
    let pubkey = secret.public_key(&secp).serialize();
    let now = unix_secs.to_string();
    let hash: [u8; 32] = Sha256::new()
        .chain_update(SIGNING_CONSTANT)
        .chain_update(pubkey)
        .chain_update(now.as_bytes())
        .finalize()
        .into();
    let sig = secp.sign_ecdsa(&Message::from_digest(hash), secret);
    hex::encode(pubkey) + &hex::encode(sig.serialize_compact()) + &now
}
