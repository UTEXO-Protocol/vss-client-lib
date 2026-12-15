//! NativeTransport against a local socket: no redirect, bodies cut at their cap.
#![cfg(feature = "native")]

#[path = "common/socket.rs"]
mod socket;

use std::sync::atomic::Ordering;

use vss_client_lib::*;

fn store(url: String) -> VssStore<NativeTransport> {
    let secret = SecretKey::from_slice(&[2; 32]).unwrap();
    VssStore::new(url, "s".into(), secret, NativeTransport::new().unwrap())
}

#[test]
fn redirect_is_not_followed() {
    let (target, target_count) = socket::listen(
        "/vss",
        65536,
        Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
    );
    let reply = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target}/getObject\r\nContent-Length: 0\r\n\r\n"
    );
    let (url, count) = socket::listen("/vss", 65536, Some(reply.into_bytes()));
    let e = block_on(store(url).read("backup", "k")).unwrap_err();
    assert!(
        matches!(e, Error::InvalidResponse { status: 307, .. }),
        "{e}"
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(target_count.load(Ordering::SeqCst), 0);
}

#[test]
fn large_error_body_is_cut() {
    let mut reply =
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 10485760\r\n\r\n".to_vec();
    reply.resize(reply.len() + 10 * 1024 * 1024, 0);
    let (url, _) = socket::listen("/vss", 65536, Some(reply));
    let post = |url: &str, max_response_len| {
        let request = HttpRequest {
            url: url.into(),
            authorization: String::new(),
            body: vec![],
            timeout: std::time::Duration::from_secs(30),
            max_response_len,
        };
        block_on(NativeTransport::new().unwrap().post(request)).unwrap()
    };
    let resp = post(&url, usize::MAX);
    assert_eq!(resp.status, 500);
    assert_eq!(resp.body.len(), MAX_OTHER_RESPONSE + 1);
    let e = block_on(store(url).read("backup", "k")).unwrap_err();
    assert!(matches!(e, Error::TooLarge { .. }), "{e}");

    let mut reply = b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n".to_vec();
    reply.resize(reply.len() + 1024, 0);
    let (url, _) = socket::listen("/vss", 65536, Some(reply));
    assert_eq!(post(&url, 100).body.len(), 101);
}
