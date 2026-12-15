//! A local HTTP listener for the transport tests.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Listen on a free port. Return the URL with `path` and the count of connections.
/// Each connection reads up to `read` bytes, then gets `reply` when it is set.
pub fn listen(path: &str, read: usize, reply: Option<Vec<u8>>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}{path}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = conn.read(&mut vec![0u8; read]);
            if let Some(reply) = &reply {
                let _ = conn.write_all(reply);
            }
        }
    });
    (url, count)
}
