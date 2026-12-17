//! VssStore on a recording transport.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::num::NonZeroU16;
use std::time::Duration;

use futures_executor::block_on;
use prost::Message;
use vss_client_lib::proto::*;
use vss_client_lib::*;

const NOW: u64 = 1_700_000_000;

#[derive(Default)]
struct Recorder {
    sent: RefCell<Vec<HttpRequest>>,
    replies: RefCell<VecDeque<HttpResponse>>,
}

impl HttpTransport for &Recorder {
    fn post(&self, request: HttpRequest) -> StoreFuture<'_, HttpResponse> {
        self.sent.borrow_mut().push(request);
        let reply = self
            .replies
            .borrow_mut()
            .pop_front()
            .expect("a reply is queued");
        Box::pin(async move { Ok(reply) })
    }
    fn unix_secs(&self) -> Result<u64, Error> {
        Ok(NOW)
    }
}

impl Recorder {
    fn reply(&self, status: u16, body: Vec<u8>) -> &Self {
        self.replies
            .borrow_mut()
            .push_back(HttpResponse { status, body });
        self
    }
    fn error(&self, code: ErrorCode, message: &str) -> &Self {
        let body = ErrorResponse {
            error_code: code as i32,
            message: message.into(),
        }
        .encode_to_vec();
        self.reply(409, body)
    }
}

fn key() -> SecretKey {
    SecretKey::from_slice(&[7; 32]).unwrap()
}

fn store(rec: &Recorder) -> VssStore<&Recorder> {
    VssStore::new("https://vss.test/vss/".into(), "store".into(), key(), rec)
}

fn kv(key: &str, version: i64, value: impl Into<Vec<u8>>) -> KeyValue {
    KeyValue {
        key: key.into(),
        version,
        value: value.into(),
    }
}

fn object(key: &str, version: i64, value: impl Into<Vec<u8>>) -> Vec<u8> {
    GetObjectResponse {
        value: Some(kv(key, version, value)),
    }
    .encode_to_vec()
}

/// Each request in order: its endpoint and the rgb-lib-wasm `b99ebfb` fixture of its body.
const SENT: [(&str, Option<&str>); 7] = [
    ("getObject", Some("getObject")),
    ("putObjects", Some("putCreate")),
    ("putObjects", Some("putReplace")),
    ("putObjects", Some("putDelete")),
    ("deleteObject", Some("deleteObject")),
    ("listKeyVersions", None),
    ("listKeyVersions", Some("listKeyVersions")),
];

#[test]
fn requests_and_headers() {
    let rec = Recorder::default();
    let s = store(&rec).with_list_page_size(NonZeroU16::new(2).unwrap());
    let name = "wallet/73c5da0a/Regtest";
    let full = format!("backup/{name}");
    rec.reply(200, object(&full, 3, b"v"));
    let got = block_on(s.read("backup", name)).unwrap().unwrap();
    assert_eq!((got.value, got.version), (b"v".to_vec(), 3));
    rec.reply(200, vec![])
        .reply(200, vec![])
        .reply(200, vec![])
        .reply(200, vec![]);
    assert_eq!(
        block_on(s.write("backup", name, b"v".to_vec(), None)).unwrap(),
        1
    );
    assert_eq!(
        block_on(s.write("backup", name, b"v".to_vec(), Some(4))).unwrap(),
        5
    );
    block_on(s.remove("backup", name, Some(5))).unwrap();
    block_on(s.remove("backup", name, None)).unwrap();
    rec.reply(200, page(0, "t")).reply(200, page(0, ""));
    block_on(s.list("backup")).unwrap();
    let sent = rec.sent.borrow();
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/wasm/requests.json")).unwrap();
    assert_eq!(sent.len(), SENT.len());
    for (r, (endpoint, name)) in sent.iter().zip(SENT) {
        assert_eq!(r.url, format!("https://vss.test/vss/{endpoint}"));
        if let Some(name) = name {
            let want = hex::decode(fixtures[name].as_str().unwrap()).unwrap();
            assert_eq!(r.body, want, "{name}");
        }
        // The header holds the pubkey, the signature and the time, nothing else.
        assert_eq!(r.authorization, auth_token(&key(), NOW));
    }
    assert_eq!(sent[0].max_response_len, MAX_GET_RESPONSE);
    assert_eq!(sent[1].max_response_len, MAX_OTHER_RESPONSE);
}

#[test]
fn refuses_before_sending() {
    let rec = Recorder::default();
    let s = store(&rec);
    for v in [0, -1, MAX_VERSION, i64::MAX] {
        assert!(matches!(
            block_on(s.write("backup", "k", vec![], Some(v))),
            Err(Error::InvalidRequest { .. })
        ));
    }
    for v in [0, -1, MAX_VERSION + 1, i64::MAX] {
        assert!(matches!(
            block_on(s.remove("backup", "k", Some(v))),
            Err(Error::InvalidRequest { .. })
        ));
    }
    // A write that reaches MAX_VERSION is sent.
    rec.reply(200, vec![]);
    assert_eq!(
        block_on(s.write("backup", "k", vec![], Some(MAX_VERSION - 1))).unwrap(),
        MAX_VERSION
    );
    // A conditional removal at MAX_VERSION is sent.
    rec.reply(200, vec![]);
    block_on(s.remove("backup", "k", Some(MAX_VERSION))).unwrap();
    rec.sent.borrow_mut().clear();
    let long = "k".repeat(MAX_KEY_LEN);
    assert!(matches!(
        block_on(s.read("backup", &long)),
        Err(Error::InvalidRequest { .. })
    ));
    assert!(rec.sent.borrow().is_empty());
}

#[test]
fn server_errors() {
    let rec = Recorder::default();
    let s = store(&rec);
    rec.error(ErrorCode::NoSuchKeyException, "");
    assert!(block_on(s.read("backup", "k")).unwrap().is_none());
    let msg = || "m".into();
    for (code, want) in [
        (
            ErrorCode::ConflictException,
            Error::Conflict { details: msg() },
        ),
        (
            ErrorCode::InvalidRequestException,
            Error::InvalidRequest { details: msg() },
        ),
        (
            ErrorCode::InternalServerException,
            Error::Server { details: msg() },
        ),
        (ErrorCode::AuthException, Error::Auth { details: msg() }),
    ] {
        rec.error(code, "m");
        let got = block_on(s.read("backup", "k")).unwrap_err();
        assert_eq!(
            std::mem::discriminant(&got),
            std::mem::discriminant(&want),
            "{code:?}"
        );
        assert_eq!(got.to_string(), want.to_string());
    }
    rec.reply(401, b"\xff\xff".to_vec());
    let e = block_on(s.read("backup", "k")).unwrap_err();
    assert!(
        matches!(e, Error::InvalidResponse { status: 401, .. }),
        "{e}"
    );
    assert!(e.to_string().starts_with("HTTP 401, decode error:"));
    rec.reply(
        500,
        ErrorResponse {
            error_code: 9,
            message: "m".into(),
        }
        .encode_to_vec(),
    );
    assert!(matches!(
        block_on(s.read("backup", "k")),
        Err(Error::InvalidResponse { status: 500, .. })
    ));
    // A malformed 200, an empty one included, is never absence.
    for body in [
        vec![],
        b"\xff".to_vec(),
        object("backup/other", 1, b""),
        object("backup/k", 0, b""),
        object("backup/k", MAX_VERSION + 1, b""),
    ] {
        rec.reply(200, body);
        assert!(matches!(
            block_on(s.read("backup", "k")),
            Err(Error::InvalidResponse { status: 200, .. })
        ));
    }
    // A server message never carries the token.
    let token = auth_token(&key(), NOW);
    rec.error(ErrorCode::ConflictException, &format!("echo {token}"));
    let shown = block_on(s.read("backup", "k")).unwrap_err().to_string();
    assert!(
        !shown.contains(&token) && shown.contains("[token]"),
        "{shown}"
    );
}

#[track_caller]
fn too_large<T>(rec: &Recorder, status: u16, cap: usize, call: StoreFuture<'_, T>) {
    rec.reply(status, vec![0; cap + 1]);
    assert!(matches!(block_on(call), Err(Error::TooLarge { .. })));
}

#[test]
fn response_caps() {
    let rec = Recorder::default();
    let s = store(&rec);
    too_large(
        &rec,
        200,
        MAX_OTHER_RESPONSE,
        s.write("backup", "k", vec![], None),
    );
    too_large(&rec, 500, MAX_OTHER_RESPONSE, s.read("backup", "k"));
    too_large(&rec, 200, MAX_LIST_RESPONSE, s.list("backup"));
    too_large(&rec, 200, MAX_GET_RESPONSE, s.read("backup", "k"));
    // Within the response cap, over the blob limit.
    let body = object("backup/k", 1, vec![0; MAX_BLOB_LEN + 1]);
    assert!(body.len() <= MAX_GET_RESPONSE);
    rec.reply(200, body);
    assert!(matches!(
        block_on(s.read("backup", "k")),
        Err(Error::InvalidResponse { status: 200, .. })
    ));
}

#[test]
fn malformed_acknowledgement_is_not_success() {
    let rec = Recorder::default();
    let s = store(&rec);
    let bad = || rec.reply(200, b"\xff".to_vec());
    let refused = |r: Result<(), Error>| {
        assert!(matches!(r, Err(Error::InvalidResponse { status: 200, .. })))
    };
    bad();
    refused(block_on(s.write("backup", "k", vec![], None)).map(drop));
    bad();
    refused(block_on(s.remove("backup", "k", Some(1))));
    bad();
    refused(block_on(s.remove("backup", "k", None)));
}

fn page(n: usize, token: &str) -> Vec<u8> {
    ListKeyVersionsResponse {
        key_versions: (0..n).map(|i| kv(&format!("backup/{i}"), 1, b"")).collect(),
        next_page_token: Some(token.into()),
        global_version: None,
    }
    .encode_to_vec()
}

#[test]
fn list_pages_and_limits() {
    let rec = Recorder::default();
    let s = store(&rec).with_list_page_size(NonZeroU16::new(2).unwrap());
    rec.reply(200, page(2, "t")).reply(200, page(1, ""));
    assert_eq!(block_on(s.list("backup")).unwrap(), ["0", "1", "0"]);
    let sent = rec
        .sent
        .borrow()
        .iter()
        .map(|r| ListKeyVersionsRequest::decode(&r.body[..]).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(sent[0].page_size, Some(2));
    assert_eq!(sent[1].page_token.as_deref(), Some("t"));
    assert_eq!(sent[0].key_prefix.as_deref(), Some("backup/"));

    // Exactly MAX_LIST_KEYS keys decode; one more fails.
    rec.reply(200, page(MAX_LIST_KEYS - 1, "t"))
        .reply(200, page(1, ""));
    assert_eq!(block_on(s.list("backup")).unwrap().len(), MAX_LIST_KEYS);
    rec.reply(200, page(MAX_LIST_KEYS, "t"))
        .reply(200, page(1, ""));
    let e = block_on(s.list("backup")).unwrap_err();
    assert_eq!(e.to_string(), "store list has too many keys");

    rec.reply(200, vec![0x0a, 0x05]);
    assert!(matches!(
        block_on(s.list("backup")),
        Err(Error::InvalidResponse { status: 200, .. })
    ));

    for _ in 0..MAX_LIST_PAGES {
        rec.reply(200, page(0, "t"));
    }
    let e = block_on(s.list("backup")).unwrap_err();
    assert_eq!(e.to_string(), "store list has too many pages");
}

#[test]
fn timeouts() {
    let rec = Recorder::default();
    rec.reply(200, vec![]).reply(200, vec![]).reply(200, vec![]);
    let s = store(&rec);
    block_on(s.write("backup", "k", vec![0; 6400], None)).unwrap();
    let fixed = store(&rec).with_timeouts(Timeouts::fixed(Duration::from_secs(10)));
    block_on(fixed.write("backup", "k", vec![0; 6400], None)).unwrap();
    block_on(s.remove("backup", "k", None)).unwrap();
    let sent = rec.sent.borrow();
    // 6400 value bytes at 64 bytes per millisecond. The framing does not count.
    assert_eq!(sent[0].timeout, Duration::from_millis(60_100));
    assert_eq!(sent[1].timeout, Duration::from_secs(10));
    assert_eq!(sent[2].timeout, Duration::from_secs(60));
    assert_eq!(Timeouts::default().read, Duration::from_secs(300));
}

#[test]
fn plain_http_is_refused_before_sending() {
    let rec = Recorder::default();
    let at = |url: &str| VssStore::new(url.into(), "store".into(), key(), &rec);
    let refused = [
        "http://vss.test/vss",
        "HTTP://vss.test/vss",
        "http://10.0.2.2:8080/vss",
        "http://0.0.0.0/vss",
        "http://127.0.0.1.example.com/vss",
        "http://localhost.evil/vss",
        "http://evil.test\\@127.0.0.1/vss",
        "http://127.0.0.1:8080@evil.test/vss",
        "http://[::1]@evil.test/vss",
        "http://[::ffff:127.0.0.1]/vss",
        "http://localhost./vss",
        "http://local host/vss",
        "http:/127.0.0.1/vss",
        "ws://localhost/vss",
        "vss.test/vss",
    ];
    let stores = refused
        .iter()
        .map(|url| at(url))
        .chain([at("ftp://vss.test/vss").allow_plain_http()]);
    for s in stores {
        for r in [
            block_on(s.read("backup", "k")).map(|_| ()),
            block_on(s.write("backup", "k", vec![], None)).map(|_| ()),
            block_on(s.remove("backup", "k", Some(1))),
            block_on(s.remove("backup", "k", None)),
            block_on(s.list("backup")).map(|_| ()),
            block_on(s.version("backup", "k")).map(|_| ()),
        ] {
            let e = r.unwrap_err();
            assert!(matches!(e, Error::InvalidRequest { .. }), "{e}");
            assert!(!e.to_string().contains("vss.test"), "{e}");
        }
    }
    assert!(rec.sent.borrow().is_empty());
}

#[test]
fn loopback_https_and_opt_in_are_sent() {
    let rec = Recorder::default();
    let at = |url: &str| VssStore::new(url.into(), "store".into(), key(), &rec);
    let allowed = [
        "http://localhost/vss",
        "http://LocalHost:8080/vss",
        "http://127.0.0.1:8080/vss",
        "http://127.255.0.9/vss",
        "http://[::1]:8080/vss",
        "http://u:p@127.0.0.1/vss",
        "https://vss.test/vss",
        "HTTPS://vss.test/vss",
        "https:vss.test/vss",
    ]
    .map(|url| (url, at(url)));
    let opted = ["http://vss.test/vss", "HTTP://10.0.2.2:8080/vss"]
        .map(|url| (url, at(url).allow_plain_http()));
    for (url, s) in allowed.into_iter().chain(opted) {
        rec.reply(200, vec![]);
        block_on(s.remove("backup", "k", None)).unwrap();
        let sent = rec.sent.borrow();
        assert_eq!(sent.last().unwrap().url, format!("{url}/deleteObject"));
    }
}

/// A page as vss-server sends it, with empty values.
fn versions(entries: &[(&str, i64)], token: &str) -> Vec<u8> {
    ListKeyVersionsResponse {
        key_versions: entries.iter().map(|(k, v)| kv(k, *v, b"")).collect(),
        next_page_token: Some(token.into()),
        global_version: None,
    }
    .encode_to_vec()
}

#[test]
fn version_reads_one_key_by_list() {
    let rec = Recorder::default();
    let s = store(&rec).with_timeouts(Timeouts {
        read: Duration::from_secs(7),
        write: Duration::from_secs(1),
        write_bytes_per_ms: 0,
        other: Duration::from_secs(3),
    });
    let name = "wallet/73c5da0a/regtest";
    let full = format!("backup/{name}");
    let longer = format!("{full}2");
    let version = |key: &str| block_on(s.version("backup", key));
    let list = |r: &HttpRequest| ListKeyVersionsRequest::decode(&r.body[..]).unwrap();

    // vss-server sends a token with each page that has entries, and "" with an empty page.
    rec.reply(200, versions(&[(&longer, 9), (&full, 4)], &full));
    assert_eq!(version(name).unwrap(), Some(4));
    let sent = rec.sent.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].url, "https://vss.test/vss/listKeyVersions");
    assert_eq!(sent[0].timeout, Duration::from_secs(7));
    assert_eq!(sent[0].max_response_len, MAX_LIST_RESPONSE);
    let request = list(&sent[0]);
    assert_eq!(request.store_id, "store");
    assert_eq!(request.key_prefix.as_deref(), Some(full.as_str()));
    assert_eq!(
        (request.page_token.as_deref(), request.page_size),
        (None, Some(100))
    );

    rec.reply(200, versions(&[], ""));
    assert_eq!(version(name).unwrap(), None);
    assert_eq!(rec.sent.take().len(), 1);

    // A page with fewer than 100 entries is the last page, whatever its token.
    rec.reply(200, versions(&[(&longer, 9)], &longer));
    assert_eq!(version(name).unwrap(), None);
    assert_eq!(rec.sent.take().len(), 1);

    // After a full page the next page is read. The order of a list is not known.
    let others: Vec<String> = (0..100).map(|i| format!("{full}{i}")).collect();
    let others: Vec<(&str, i64)> = others.iter().map(|k| (k.as_str(), 9)).collect();
    rec.reply(200, versions(&others, &longer))
        .reply(200, versions(&[(&full, 4)], &full));
    assert_eq!(version(name).unwrap(), Some(4));
    let sent = rec.sent.take();
    assert_eq!(sent.len(), 2);
    assert_eq!(list(&sent[1]).page_token.as_deref(), Some(longer.as_str()));

    // A server can match `\`, `_` and `%` as a pattern, so such a key is read.
    for name in ["reg\\test", "reg_test", "reg%test"] {
        rec.reply(200, object(&format!("backup/{name}"), 5, "x"));
        assert_eq!(version(name).unwrap(), Some(5));
        let sent = rec.sent.take();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].url, "https://vss.test/vss/getObject");
    }

    for v in [0, -1, MAX_VERSION + 1] {
        rec.reply(200, versions(&[(&full, v)], ""));
        assert!(
            matches!(
                version(name),
                Err(Error::InvalidResponse { status: 200, .. })
            ),
            "{v}"
        );
    }
    rec.sent.take();

    assert!(matches!(
        version(&"k".repeat(MAX_KEY_LEN)),
        Err(Error::InvalidRequest { .. })
    ));
    assert!(rec.sent.borrow().is_empty());

    // `list` keeps the other timeout.
    rec.reply(200, versions(&[], ""));
    block_on(s.list("backup")).unwrap();
    assert_eq!(rec.sent.borrow()[0].timeout, Duration::from_secs(3));
}

#[cfg(feature = "backup")]
#[test]
fn backup_version_sends_one_list() {
    use vss_client_lib::backup::*;
    let rec = Recorder::default();
    let s = store(&rec);
    let secret = key();
    let b = Backup {
        store: &s,
        key: backup_key("73c5da0a", "regtest"),
        fingerprint: "73c5da0a",
        secret: &secret,
    };
    let full = format!("{BACKUP_NAMESPACE}/{}", b.key);
    let longer = format!("{full}2");
    rec.reply(200, versions(&[(&full, 4), (&longer, 9)], &longer));
    assert_eq!(block_on(b.version()).unwrap(), Some(4));
    rec.reply(200, versions(&[], ""));
    assert_eq!(block_on(b.version()).unwrap(), None);
    let sent = rec.sent.borrow();
    assert_eq!(sent.len(), 2);
    for r in sent.iter() {
        assert_eq!(r.url, "https://vss.test/vss/listKeyVersions");
        assert_eq!(r.timeout, Timeouts::default().read);
    }
}
