//! VssStore on a recording transport.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::num::NonZeroU16;
use std::time::Duration;

use futures_executor::block_on;
use prost::Message;
use rgb_lib_vss::proto::*;
use rgb_lib_vss::*;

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
    VssStore::new("http://vss.test/vss/".into(), "store".into(), key(), rec)
}

fn kv(key: &str, version: i64, value: &[u8]) -> KeyValue {
    KeyValue {
        key: key.into(),
        version,
        value: value.into(),
    }
}

/// Request bytes encoded by rgb-lib-wasm `b99ebfb`.
fn fixture(name: &str) -> Vec<u8> {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/wasm/requests.json")).unwrap();
    hex::decode(v[name].as_str().unwrap()).unwrap()
}

#[test]
fn requests_and_headers() {
    let rec = Recorder::default();
    let s = store(&rec).with_list_page_size(NonZeroU16::new(2).unwrap());
    let name = "wallet/73c5da0a/Regtest";
    let full = format!("backup/{name}");
    rec.reply(
        200,
        GetObjectResponse {
            value: Some(kv(&full, 3, b"v")),
        }
        .encode_to_vec(),
    );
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
    let urls: Vec<&str> = sent.iter().map(|r| r.url.as_str()).collect();
    assert_eq!(
        urls,
        [
            "http://vss.test/vss/getObject",
            "http://vss.test/vss/putObjects",
            "http://vss.test/vss/putObjects",
            "http://vss.test/vss/putObjects",
            "http://vss.test/vss/deleteObject",
            "http://vss.test/vss/listKeyVersions",
            "http://vss.test/vss/listKeyVersions",
        ]
    );
    let names = [
        "getObject",
        "putCreate",
        "putReplace",
        "putDelete",
        "deleteObject",
    ];
    for (r, name) in sent.iter().zip(names) {
        assert_eq!(r.body, fixture(name), "{name}");
    }
    assert_eq!(sent[6].body, fixture("listKeyVersions"));
    // The header holds the pubkey, the signature and the time, nothing else.
    for r in sent.iter() {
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
    let d = |details: &str| details.to_string();
    let cases = [
        (
            ErrorCode::ConflictException,
            Error::Conflict { details: d("m") },
        ),
        (
            ErrorCode::InvalidRequestException,
            Error::InvalidRequest { details: d("m") },
        ),
        (
            ErrorCode::InternalServerException,
            Error::Server { details: d("m") },
        ),
        (ErrorCode::AuthException, Error::Auth { details: d("m") }),
    ];
    for (code, want) in cases {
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
        GetObjectResponse {
            value: Some(kv("backup/other", 1, b"")),
        }
        .encode_to_vec(),
        GetObjectResponse {
            value: Some(kv("backup/k", 0, b"")),
        }
        .encode_to_vec(),
        GetObjectResponse {
            value: Some(kv("backup/k", MAX_VERSION + 1, b"")),
        }
        .encode_to_vec(),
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

#[test]
fn response_caps() {
    let rec = Recorder::default();
    let s = store(&rec);
    rec.reply(200, vec![0; MAX_OTHER_RESPONSE + 1]);
    assert!(matches!(
        block_on(s.write("backup", "k", vec![], None)),
        Err(Error::TooLarge { .. })
    ));
    rec.reply(500, vec![0; MAX_OTHER_RESPONSE + 1]);
    assert!(matches!(
        block_on(s.read("backup", "k")),
        Err(Error::TooLarge { .. })
    ));
    rec.reply(200, vec![0; MAX_LIST_RESPONSE + 1]);
    assert!(matches!(
        block_on(s.list("backup")),
        Err(Error::TooLarge { .. })
    ));
    rec.reply(200, vec![0; MAX_GET_RESPONSE + 1]);
    assert!(matches!(
        block_on(s.read("backup", "k")),
        Err(Error::TooLarge { .. })
    ));
    // Within the response cap, over the blob limit.
    let body = GetObjectResponse {
        value: Some(kv("backup/k", 1, &vec![0; MAX_BLOB_LEN + 1])),
    }
    .encode_to_vec();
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
    assert_eq!(e.to_string(), "backup store list has too many keys");

    rec.reply(200, vec![0x0a, 0x05]);
    assert!(matches!(
        block_on(s.list("backup")),
        Err(Error::InvalidResponse { status: 200, .. })
    ));

    for _ in 0..MAX_LIST_PAGES {
        rec.reply(200, page(0, "t"));
    }
    let e = block_on(s.list("backup")).unwrap_err();
    assert_eq!(e.to_string(), "backup store list has too many pages");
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
