//! The upload rules through [`VssStore`], on a recording transport that acts as vss-server
//! and can lose or repeat a request.

#![cfg(feature = "backup")]

mod common;

use std::cell::{Cell, RefCell};
use std::time::Duration;

use common::{FP, backup, upload};
use futures_executor::block_on;
use prost::Message;
use vss_client_lib::backup::*;
use vss_client_lib::proto::*;
use vss_client_lib::*;

enum Fault {
    /// The write is applied and its response is lost.
    DropResponse,
    /// The write is applied twice: the second delivery answers.
    Duplicate,
}

type Recorded = (String, String, Vec<u8>, Duration, usize);

/// A vss-server that holds one object. It records each request.
#[derive(Default)]
struct Server {
    requests: RefCell<Vec<Recorded>>,
    value: RefCell<Option<StoredValue>>,
    fault: Cell<Option<Fault>>,
    offline: Cell<bool>,
    writes: Cell<usize>,
}

/// The request without the blob bytes, which depend on the encryption key.
fn recorded(r: &HttpRequest) -> Recorded {
    let mut body = r.body.clone();
    if r.url.ends_with("/putObjects") {
        let mut put = PutObjectRequest::decode(&body[..]).unwrap();
        put.transaction_items
            .iter_mut()
            .for_each(|i| i.value.clear());
        body = put.encode_to_vec();
    }
    (
        r.url.clone(),
        r.authorization.clone(),
        body,
        r.timeout,
        r.max_response_len,
    )
}

fn answer(status: u16, body: Vec<u8>) -> HttpResponse {
    HttpResponse { status, body }
}

fn refuse(code: ErrorCode) -> HttpResponse {
    answer(
        409,
        ErrorResponse {
            error_code: code as i32,
            message: "refused".into(),
        }
        .encode_to_vec(),
    )
}

impl Server {
    fn put(&self, item: &KeyValue) -> HttpResponse {
        let mut cur = self.value.borrow_mut();
        let version = match cur.as_ref() {
            None if item.version == 0 => 1,
            Some(c) if c.version == item.version => item.version + 1,
            _ => return refuse(ErrorCode::ConflictException),
        };
        let value = item.value.clone();
        *cur = Some(StoredValue { value, version });
        answer(200, vec![])
    }
    fn set(&self, value: Vec<u8>, version: i64) {
        *self.value.borrow_mut() = Some(StoredValue { value, version });
    }
    fn get(&self) -> Option<StoredValue> {
        self.value.borrow().clone()
    }
}

impl HttpTransport for &Server {
    fn post(&self, request: HttpRequest) -> StoreFuture<'_, HttpResponse> {
        self.requests.borrow_mut().push(recorded(&request));
        Box::pin(async move {
            let lost = || Error::Network {
                details: "lost".into(),
            };
            if self.offline.get() {
                return Err(lost());
            }
            if request.url.ends_with("/getObject") {
                let key = GetObjectRequest::decode(&request.body[..]).unwrap().key;
                return Ok(match self.get() {
                    Some(v) => {
                        let value = Some(KeyValue {
                            key,
                            version: v.version,
                            value: v.value,
                        });
                        answer(200, GetObjectResponse { value }.encode_to_vec())
                    }
                    None => refuse(ErrorCode::NoSuchKeyException),
                });
            }
            assert!(request.url.ends_with("/putObjects"));
            let put = PutObjectRequest::decode(&request.body[..]).unwrap();
            let item = &put.transaction_items[0];
            self.writes.set(self.writes.get() + 1);
            let first = self.put(item);
            match self.fault.take() {
                None => Ok(first),
                Some(Fault::DropResponse) => Err(lost()),
                Some(Fault::Duplicate) => Ok(self.put(item)),
            }
        })
    }
    fn unix_secs(&self) -> Result<u64, Error> {
        Ok(1_700_000_000)
    }
}

const ENC: [u8; 32] = [4; 32];

fn secret() -> SecretKey {
    SecretKey::from_slice(&[3; 32]).unwrap()
}

/// Prepare and commit on `store` from the known version.
fn commit(store: &Stuck, known: Option<i64>) -> Result<i64, Error> {
    let b = backup(store, &ENC, "regtest");
    let state = TargetState {
        version: known,
        attempts: vec![],
    };
    block_on(block_on(b.prepare(b"p", state)).unwrap().commit())
}

fn setup(server: &Server) -> (TargetState, Backup<'_>) {
    let store = VssStore::new(
        "https://vss.test/vss".into(),
        "store".into(),
        secret(),
        server,
    );
    let b = backup(Box::leak(Box::new(store)), &ENC, "regtest");
    let mut state = TargetState::default();
    assert_eq!(upload(&b, b"p1", &mut state).unwrap(), 1);
    (state, b)
}

#[test]
fn dropped_response_then_next_upload() {
    let mem = Server::default();
    let (mut state, b) = setup(&mem);
    // A crash after the commit and before the final save leaves this same state and stored value.
    mem.fault.set(Some(Fault::DropResponse));
    assert!(matches!(
        upload(&b, b"p2", &mut state),
        Err(Error::Network { .. })
    ));
    assert_eq!(state.attempts.len(), 1);
    assert_eq!(state.version, Some(1));
    // Retries while offline keep the state.
    mem.offline.set(true);
    let kept = state.clone();
    for _ in 0..2 {
        assert!(matches!(
            upload(&b, b"p3", &mut state),
            Err(Error::Network { .. })
        ));
    }
    assert_eq!(state, kept);
    mem.offline.set(false);
    assert_eq!(upload(&b, b"p3", &mut state).unwrap(), 3);
    assert_eq!(
        block_on(b.download()).unwrap().unwrap(),
        (b"p3".to_vec(), 3)
    );
}

#[cfg(feature = "native")]
#[test]
fn owned_upload_is_send_static() {
    fn send<T: Send + 'static>() {}
    send::<OwnedUpload<VssStore<NativeTransport>>>();
}

#[test]
fn duplicate_delivery_counts_as_done() {
    let mem = Server::default();
    let (mut state, b) = setup(&mem);
    mem.fault.set(Some(Fault::Duplicate));
    assert_eq!(upload(&b, b"p2", &mut state).unwrap(), 2);
    assert_eq!(upload(&b, b"p3", &mut state).unwrap(), 3);
}

#[test]
fn late_earlier_attempt_is_overwritten() {
    let mem = Server::default();
    let (mut state, b) = setup(&mem);
    // Attempt A is saved and its write is held back.
    let a = block_on(b.prepare(b"a", state)).unwrap();
    state = a.state().clone();
    // Attempt B is saved, then A arrives.
    let up = block_on(b.prepare(b"b", state)).unwrap();
    assert_eq!(up.state().attempts.len(), 2);
    assert_eq!(block_on(a.commit()).unwrap(), 2);
    // B conflicts at 1, finds the own attempt A and writes once at 2.
    assert_eq!(block_on(up.commit()).unwrap(), 3);
    assert_eq!(block_on(b.download()).unwrap().unwrap(), (b"b".to_vec(), 3));
}

#[test]
fn late_attempt_at_max_version_sends_nothing() {
    let mem = Server::default();
    let (state, b) = setup(&mem);
    let a = block_on(b.prepare(b"a", state)).unwrap();
    let up = block_on(b.prepare(b"b", a.state().clone())).unwrap();
    block_on(a.commit()).unwrap();
    // The own attempt A is stored at MAX_VERSION: B's retry has no next version.
    mem.set(mem.get().unwrap().value, MAX_VERSION);
    let writes = mem.writes.get();
    assert!(matches!(
        block_on(up.commit()),
        Err(Error::InvalidRequest { .. })
    ));
    assert_eq!(mem.writes.get(), writes + 1);
}

#[test]
fn failed_save_before_commit_sends_nothing() {
    let mem = Server::default();
    let (mut state, b) = setup(&mem);
    let writes = mem.writes.get();
    // The platform cannot save the new state, so it drops the preparation.
    drop(block_on(b.prepare(b"p2", state.clone())).unwrap());
    assert_eq!(mem.writes.get(), writes);
    assert_eq!(upload(&b, b"p3", &mut state).unwrap(), 2);
}

/// A store that holds one version and returns it from every write. It counts the writes.
struct Stuck(i64, Cell<usize>);

impl KvStore for Stuck {
    fn read<'a>(&'a self, _: &'a str, _: &'a str) -> StoreFuture<'a, Option<StoredValue>> {
        let version = self.0;
        Box::pin(async move {
            Ok(Some(StoredValue {
                value: vec![],
                version,
            }))
        })
    }
    fn write<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: Vec<u8>,
        _: Option<i64>,
    ) -> StoreFuture<'a, i64> {
        self.1.set(self.1.get() + 1);
        Box::pin(async { Ok(self.0) })
    }
    fn remove<'a>(&'a self, _: &'a str, _: &'a str, _: Option<i64>) -> StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn list<'a>(&'a self, _: &'a str) -> StoreFuture<'a, Vec<String>> {
        Box::pin(async { Ok(vec![]) })
    }
    fn signing_key_digest(&self) -> Option<[u8; 32]> {
        None
    }
}

#[test]
fn write_without_a_new_version_is_refused() {
    // Zero on a create, then the known version unchanged and decreased.
    for (returned, known) in [(0, None), (3, Some(3)), (2, Some(3))] {
        assert!(
            matches!(
                commit(&Stuck(returned, Cell::new(0)), known),
                Err(Error::InvalidResponse { .. })
            ),
            "{returned} after {known:?}"
        );
    }
}

#[test]
fn custom_store_at_max_version() {
    // A write that reaches MAX_VERSION is sent and accepted.
    let store = Stuck(MAX_VERSION, Cell::new(0));
    assert_eq!(commit(&store, Some(MAX_VERSION - 1)).unwrap(), MAX_VERSION);
    // A write past MAX_VERSION is refused before it is sent.
    let store = Stuck(MAX_VERSION + 1, Cell::new(0));
    assert!(matches!(
        commit(&store, Some(MAX_VERSION)),
        Err(Error::InvalidRequest { .. })
    ));
    assert_eq!(store.1.get(), 0);
    // A returned version past MAX_VERSION is refused.
    assert!(matches!(
        commit(&store, Some(MAX_VERSION - 1)),
        Err(Error::InvalidResponse { .. })
    ));
    // A store with no `version` method reads the value.
    for version in [1, MAX_VERSION] {
        let store = Stuck(version, Cell::new(0));
        let got = block_on(backup(&store, &ENC, "regtest").version());
        assert_eq!(got.unwrap(), Some(version));
    }
    // A stored version outside 1..=MAX_VERSION is refused.
    for version in [0, MAX_VERSION + 1] {
        let store = Stuck(version, Cell::new(0));
        assert!(
            matches!(
                block_on(backup(&store, &ENC, "regtest").version()),
                Err(Error::InvalidResponse { .. })
            ),
            "{version}"
        );
    }
}

/// A store that refuses each write with a conflict. After the first write it holds `held`.
struct Late {
    held: StoredValue,
    writes: Cell<usize>,
}

impl KvStore for Late {
    fn read<'a>(&'a self, _: &'a str, _: &'a str) -> StoreFuture<'a, Option<StoredValue>> {
        let held = (self.writes.get() > 0).then(|| self.held.clone());
        Box::pin(async move { Ok(held) })
    }
    fn write<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: Vec<u8>,
        _: Option<i64>,
    ) -> StoreFuture<'a, i64> {
        self.writes.set(self.writes.get() + 1);
        Box::pin(async {
            Err(Error::Conflict {
                details: "held".into(),
            })
        })
    }
    fn remove<'a>(&'a self, _: &'a str, _: &'a str, _: Option<i64>) -> StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn list<'a>(&'a self, _: &'a str) -> StoreFuture<'a, Vec<String>> {
        Box::pin(async { Ok(vec![]) })
    }
    fn signing_key_digest(&self) -> Option<[u8; 32]> {
        None
    }
}

#[test]
fn own_attempt_at_max_version_is_refused_before_the_retry() {
    let a = seal(b"a", FP, &ENC).unwrap();
    let store = Late {
        held: StoredValue {
            value: a.bytes,
            version: MAX_VERSION,
        },
        writes: Cell::new(0),
    };
    let b = backup(&store, &ENC, "regtest");
    // prepare reads nothing, so attempt A stays unsettled.
    let state = TargetState {
        version: Some(1),
        attempts: vec![a.id],
    };
    let up = block_on(b.prepare(b"b", state)).unwrap();
    // The write at 1 conflicts and finds A at MAX_VERSION: the retry has no next version.
    assert!(matches!(
        block_on(up.commit()),
        Err(Error::InvalidRequest { .. })
    ));
    assert_eq!(store.writes.get(), 1);
}

#[test]
fn own_attempt_that_does_not_open() {
    let mem = Server::default();
    let (mut state, b) = setup(&mem);
    let up = block_on(b.prepare(b"p2", state)).unwrap();
    state = up.state().clone();
    let id = hex::decode(&state.attempts[0]).unwrap();
    let mut damaged = vec![1u8];
    damaged.extend(id);
    damaged.extend([0u8; 40]);
    mem.set(damaged, 5);
    assert_eq!(upload(&b, b"p3", &mut state).unwrap(), 6);
}

#[test]
fn foreign_value_and_stale_writers_conflict() {
    let mem = Server::default();
    let (mut state, b) = setup(&mem);
    let foreign = seal(b"other", FP, &ENC).unwrap().bytes;
    mem.set(foreign.clone(), 2);
    let writes = mem.writes.get();
    // A stale device without attempts.
    assert!(matches!(
        upload(&b, b"p2", &mut state.clone()),
        Err(Error::Conflict { .. })
    ));
    // A new install that has not restored.
    assert!(matches!(
        upload(&b, b"p2", &mut TargetState::default()),
        Err(Error::Conflict { .. })
    ));
    // A stale device with attempts: prepare refuses and sends nothing.
    state.attempts = vec!["00".repeat(32)];
    let w = mem.writes.get();
    assert!(matches!(
        block_on(b.prepare(b"p2", state)),
        Err(Error::Conflict { .. })
    ));
    assert_eq!(mem.writes.get(), w);
    assert_eq!(
        mem.get().unwrap(),
        StoredValue {
            value: foreign,
            version: 2
        }
    );
    assert_eq!(mem.writes.get(), writes + 2);
}

#[test]
fn plain_http_backup_sends_nothing() {
    let mem = Server::default();
    // Any post fails with a Network error.
    mem.offline.set(true);
    let store = VssStore::new("http://vss.test/vss".into(), "store".into(), secret(), &mem);
    let b = backup(&store, &ENC, "regtest");
    assert!(matches!(
        block_on(b.version()),
        Err(Error::InvalidRequest { .. })
    ));
}

#[test]
fn absent_with_known_version_creates_again() {
    let mem = Server::default();
    let (mut state, b) = setup(&mem);
    *mem.value.borrow_mut() = None;
    // An unsettled attempt makes prepare read the absent object.
    state.attempts = vec!["00".repeat(32)];
    let up = block_on(b.prepare(b"p2", state)).unwrap();
    assert_eq!(up.state().version, Some(1));
    assert_eq!(block_on(up.commit()).unwrap(), 1);
}

#[test]
fn attempts_keep_newest_sixteen() {
    let mem = Server::default();
    let (mut state, b) = setup(&mem);
    let seeds: Vec<String> = (0..16).map(|i| format!("{i:064x}")).collect();
    state.attempts = seeds.clone();
    let mut ids = vec![];
    for _ in 0..20 {
        let up = block_on(b.prepare(b"x", state)).unwrap();
        state = up.state().clone();
        ids.push(state.attempts.last().unwrap().clone());
        if ids.len() == 1 {
            // The oldest id drops and the new id follows the other 15 in order.
            assert_eq!(state.attempts[..15], seeds[1..]);
        }
    }
    assert_eq!(state.attempts, ids[4..]);
}

#[test]
fn state_reads_rn_schema() {
    let json = r#"{"version":3,"attempts":["aa"]}"#;
    let s: TargetState = serde_json::from_str(json).unwrap();
    assert_eq!(
        s,
        TargetState {
            version: Some(3),
            attempts: vec!["aa".into()]
        }
    );
    assert_eq!(
        serde_json::to_string(&TargetState::default()).unwrap(),
        r#"{"attempts":[]}"#
    );
}

fn unsettled() -> TargetState {
    TargetState {
        version: None,
        attempts: vec!["00".repeat(32)],
    }
}

#[test]
fn only_the_encryption_key_opens() {
    let mem = Server::default();
    let (_, mut b) = setup(&mem);
    let blob = mem.get().unwrap().value;
    assert_eq!(open(&blob, FP, &ENC).unwrap(), b"p1");
    assert!(matches!(
        open(&blob, FP, &secret().secret_bytes()),
        Err(Error::Decryption)
    ));
    b.encryption_key = &[6; 32];
    assert!(matches!(block_on(b.download()), Err(Error::Decryption)));
}

/// Upload and download with `enc`. Return the requests.
fn record(enc: &[u8; 32]) -> Vec<Recorded> {
    let mem = Server::default();
    let store = VssStore::new(
        "https://vss.test/vss".into(),
        "store".into(),
        secret(),
        &mem,
    );
    let b = backup(&store, enc, "regtest");
    upload(&b, b"p", &mut unsettled()).unwrap();
    assert_eq!(block_on(b.download()).unwrap().unwrap(), (b"p".to_vec(), 1));
    mem.requests.take()
}

#[test]
fn requests_depend_on_the_signing_key_only() {
    let (a, b) = (record(&[4; 32]), record(&[6; 32]));
    assert_eq!(a.len(), 3);
    assert_eq!(a, b);
    let token = auth_token(&secret(), 1_700_000_000);
    assert!(a.iter().all(|r| r.1 == token));
}

#[test]
fn equal_keys_are_refused_before_sending() {
    let mem = Server::default();
    let store = VssStore::new(
        "https://vss.test/vss".into(),
        "store".into(),
        secret(),
        &mem,
    );
    let same = secret().secret_bytes();
    let b = backup(&store, &same, "regtest");
    // With an unsettled attempt, prepare reads first.
    assert!(matches!(
        block_on(b.prepare(b"p", unsettled())),
        Err(Error::InvalidRequest { .. })
    ));
    assert!(matches!(
        block_on(b.download()),
        Err(Error::InvalidRequest { .. })
    ));
    assert!(matches!(
        block_on(b.version()),
        Err(Error::InvalidRequest { .. })
    ));
    assert!(mem.requests.borrow().is_empty());
}
