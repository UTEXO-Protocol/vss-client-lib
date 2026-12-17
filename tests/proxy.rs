//! NativeTransport sends plain http direct, and https through the env proxy.
#![cfg(feature = "native")]

#[path = "common/socket.rs"]
mod socket;

use std::sync::atomic::Ordering;
use std::time::Duration;

use vss_client_lib::*;

fn store(url: String) -> VssStore<NativeTransport> {
    let secret = SecretKey::from_slice(&[2; 32]).unwrap();
    VssStore::new(url, "s".into(), secret, NativeTransport::new().unwrap())
        .with_timeouts(Timeouts::fixed(Duration::from_secs(10)))
}

#[test]
fn plain_http_skips_the_env_proxy() {
    let (proxy, proxied) = socket::listen("", 4096, None);
    let (url, served) = socket::listen(
        "/vss",
        4096,
        Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()),
    );
    // This test is alone in its process, so no other thread reads the env.
    unsafe {
        for name in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
        ] {
            std::env::set_var(name, &proxy);
        }
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
    }
    block_on(store(url).remove("backup", "k", None)).unwrap();
    assert_eq!(
        (
            served.load(Ordering::SeqCst),
            proxied.load(Ordering::SeqCst)
        ),
        (1, 0)
    );
    let e = block_on(store("https://vss.test/vss".into()).remove("backup", "k", None)).unwrap_err();
    assert!(matches!(e, Error::Network { .. }), "{e}");
    assert_eq!(proxied.load(Ordering::SeqCst), 1);
}
