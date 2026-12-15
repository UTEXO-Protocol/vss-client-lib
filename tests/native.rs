//! NativeTransport against a local socket: no redirect, bodies cut at their cap.
#![cfg(feature = "native")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use vss_client_lib::*;

/// Serve `reply` to each connection and count the connections.
fn serve(reply: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/vss", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = conn.read(&mut [0u8; 65536]);
            let _ = conn.write_all(&reply);
        }
    });
    (url, count)
}

fn store(url: String) -> VssStore<NativeTransport> {
    let secret = SecretKey::from_slice(&[2; 32]).unwrap();
    VssStore::new(url, "s".into(), secret, NativeTransport::new().unwrap())
}

#[test]
fn redirect_is_not_followed() {
    let (target, target_count) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec());
    let reply = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target}/getObject\r\nContent-Length: 0\r\n\r\n"
    );
    let (url, count) = serve(reply.into_bytes());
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
    let (url, _) = serve(reply);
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
    let (url, _) = serve(reply);
    assert_eq!(post(&url, 100).body.len(), 101);
}
