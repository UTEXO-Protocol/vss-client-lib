//! A local HTTP listener for the transport tests.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// Listen on a free port. Return the URL with `path` and the first request line of each
/// connection. Each connection reads up to `read` bytes, then gets `reply` when it is set.
pub fn listen(
    path: &str,
    read: usize,
    reply: Option<Vec<u8>>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}{path}", listener.local_addr().unwrap());
    let lines = Arc::new(Mutex::new(vec![]));
    let seen = lines.clone();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            // Read the whole first line, so it is recorded before the reply.
            let mut line = vec![];
            let _ = BufReader::with_capacity(read, &conn)
                .take(read as u64)
                .read_until(b'\n', &mut line);
            let line = String::from_utf8_lossy(&line).trim_end().to_string();
            seen.lock().unwrap().push(line);
            if let Some(reply) = &reply {
                let _ = conn.write_all(reply);
            }
        }
    });
    (url, lines)
}
