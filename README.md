# vss-client-lib

A Rust client for LDK's Versioned Storage Service (VSS). It runs in the browser (wasm32, `fetch`) and natively (`reqwest`) behind the `HttpTransport` trait. It takes bytes and returns bytes.

The optional `backup` feature adds an encrypted backup layer.

## Get 0.1.0

**Rust**, from the git tag. The crate is not on crates.io.

```toml
[dependencies]
vss-client-lib = { git = "https://github.com/UTEXO-Protocol/vss-client-lib.git", tag = "v0.1.0", features = ["native", "backup"] }
```

**Android**, from Maven Central. The library loads through JNA.

```groovy
implementation 'com.utexo:vss-client-lib-android:0.1.0@aar'
implementation 'net.java.dev.jna:jna:5.17.0@aar'
```

**iOS**, from the GitHub release. The checksum is in `VssClient.xcframework.zip.sha256` of the same release.

```swift
.binaryTarget(
    name: "VssClient",
    url: "https://github.com/UTEXO-Protocol/vss-client-lib/releases/download/v0.1.0/VssClient.xcframework.zip",
    checksum: "<checksum>"
)
```

**JavaScript**, for Node.js and Bare, from npm.

```sh
npm install @utexo/vss-client@0.1.0
```

## Layout

| Path | Holds |
|---|---|
| `src/` | the core: `KvStore`, `VssStore`, SigsAuth, the transports and the protobuf messages |
| `src/backup/` | the backup layer: blob v1 and the upload rules |
| `bindings/native/` | the C library `vss_client`, its header `include/vss_client.h`, its package `vss-client-native`, the scripts for the AAR `com.utexo:vss-client-lib-android` and the XCFramework `VssClient` |
| `bindings/js/` | the napi-rs addon `@utexo/vss-client` for Node.js and Bare, over the crate |
| `bindings/scripts/` | the version and ELF checks, the Maven bundle and the publish scripts of the release |
| `tests/` | unit, fixture and real-server tests; `tests/server/` runs vss-server with SigsAuth |

## Features

No feature is on by default.

| Feature | Gives |
|---|---|
| `fetch` | `FetchTransport`, over the browser `fetch` |
| `native` | `NativeTransport`, over `reqwest`, and `block_on` |
| `backup` | the backup layer, `vss_client_lib::backup` |

`fetch` never pulls in `reqwest`, and `native` never pulls in `gloo-net`.

## Core

`KvStore` is a versioned key-value store. A version is 1 or more. `read` of an absent key is `None`. A write with no expected version only creates. A write or remove at a version other than the stored one is `Conflict`. A remove with no version accepts an absent key. `version` reads only the version of a key. By default it reads the value. `VssStore` lists key versions under the key, 100 per page, and takes only the exact key. It asks for the next page only after a full page, because servers sort differently. It reads a key that holds `\`, `_` or `%`: some servers match a prefix with LIKE and some literally, so no escape is right on both. Network names do not hold these characters.

`signing_key_digest` returns the SHA-256 of the key that signs the requests of the store, or `None` when the store signs nothing. Each store must implement it. A store that forwards to another store returns that store's answer.

`VssStore` implements `KvStore` over a VSS server. It signs each request with SigsAuth (`auth_token`). `with_timeouts` sets the `Timeouts` and `with_list_page_size` sets the list page size. A custom transport implements `HttpTransport`.

`VssStore` sends only to an `https` URL, or to `http` on a loopback host: `localhost`, `127.0.0.0/8` or `[::1]`. `allow_plain_http` allows `http` to any host. Use it only for a test host, such as `10.0.2.2` in the Android emulator. Any other URL gives `InvalidRequest`, and nothing is sent. `NativeTransport` sends a plain `http` request direct, never through a proxy. A SigsAuth token signs only the pubkey and the time. The server accepts it for about 24 hours, for every store of that pubkey. An observer of one plain request can read, overwrite and delete the backups for that time.

Limits:

- A value is at most 256 MiB (`MAX_BLOB_LEN`).
- `VssStore` stores a key as `namespace/key`. The namespace is not empty and holds no `/`. The key is not empty. `namespace/key`, the `/` included, is at most 1,024 bytes (`MAX_KEY_LEN`). Any other key is `InvalidRequest`, and nothing is sent.
- A list returns at most 10,000 keys over at most 1,000 pages.
- A version is at most 2^53 − 1, because consumers read it as a JS number.

```rust,no_run
use vss_client_lib::{KvStore, NativeTransport, SecretKey, VssStore, block_on};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let secret = SecretKey::from_slice(&[7; 32])?;
    let store = VssStore::new(
        "https://vss.example.com/vss".into(),
        "my-app".into(),
        secret,
        NativeTransport::new()?,
    );
    let v1 = block_on(store.write("notes", "today", b"hello".to_vec(), None))?;
    let stored = block_on(store.read("notes", "today"))?; // Some(StoredValue)
    let v2 = block_on(store.write("notes", "today", b"hello again".to_vec(), Some(v1)))?;
    block_on(store.remove("notes", "today", Some(v2)))?;
    let keys = block_on(store.list("notes"))?;
    Ok(())
}
```

On wasm32, use `FetchTransport` and `await` the futures.

## Backup layer (feature `backup`)

### Two keys

- The signing key signs every request (SigsAuth). Its pubkey selects the store partition.
- The encryption key seals and opens the backups. A holder of the signing key alone cannot open a backup.
- The caller derives the two keys independently, for example on two separate derivation paths. The crate never derives one from the other.
- `Backup` refuses an encryption key that its store signs with. The result is `InvalidRequest`, and nothing is sent. It compares SHA-256 digests (`KvStore::signing_key_digest`), so the store never receives the encryption key.
- A new encryption key does not open the earlier backups.

### Blob v1

```text
0x01 ‖ salt[32] ‖ nonce[19] ‖ ciphertext
plaintext = u8 len(fingerprint) ‖ fingerprint ‖ payload
```

- The key is HKDF-SHA256 over the salt and the caller's 32-byte encryption key, with the info `rgb-lib-vss-backup-encryption-v1`.
- XChaCha20-Poly1305 seals 239-byte blocks into 255 bytes. The block nonce is `nonce19 ‖ u32 BE index ‖ last flag`. The final block is always present.
- The AEAD binds the fingerprint and the payload. It does not bind the location or the version.
- The salt is the blob id.
- A blob is at most 256 MiB. A 1 MiB payload gives a 1,118,845-byte blob.

The object key is `backup/wallet/<fingerprint>/<network>`. The caller supplies the network spelling.

### Upload rules

A lost response must not put a wallet in conflict with its own backup. So the platform saves the id of each new blob, an *attempt*, before the write.

1. `prepare` reads the object if attempts are recorded. A stored value whose blob id is an attempt is an own write: its version becomes the known version.
2. `prepare` seals the payload with a fresh salt and adds its id to the attempts (the newest 16 are kept).
3. The caller saves `upload.state()`. If this save fails, the caller does not call `commit`, so nothing is written. `prepare` may already have read the object.
4. `commit` writes at the known version, or create-only with no known version. On a conflict it reads once:
   - the same bytes are stored: the request arrived twice, so it is done;
   - an own attempt is stored: one write at that version;
   - the object is absent and a version is known: it creates the object again;
   - anything else: `Conflict`.
5. The caller saves `{version, attempts: []}`.

The crate never writes at a version it learned from a read, unless the value is an own attempt.

These rules protect a backup from honest stale writers. A holder of the signing key, a live token or the server can still write or delete anything.

Each platform keeps five things: where it saves its known version and its attempt ids, its store id and network spelling, its request timeouts, how a restore replaces the local wallet, and what the payload is.

```rust,no_run
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;

use vss_client_lib::backup::{Backup, TargetState, backup_key};
use vss_client_lib::{NativeTransport, SecretKey, VssStore, block_on};

fn load(path: &str) -> Result<TargetState, Box<dyn std::error::Error>> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(TargetState::default()),
        Err(e) => Err(e.into()),
    }
}

fn save(path: &str, state: &TargetState) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = format!("{path}.tmp");
    let mut file = fs::File::create(&tmp)?;
    file.write_all(&serde_json::to_vec(state)?)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    let dir = match Path::new(path).parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let secret = SecretKey::from_slice(&[7; 32])?;
    let store = VssStore::new(
        "https://vss.example.com/vss".into(),
        "my-app".into(),
        secret,
        NativeTransport::new()?,
    );
    let encryption_key = [9u8; 32]; // Derive it apart from the signing key.
    let fingerprint = "73c5da0a";
    let backup = Backup {
        store: &store,
        key: backup_key(fingerprint, "regtest"),
        fingerprint,
        encryption_key: &encryption_key,
    };
    let path = "backup-state.json";

    let upload = block_on(backup.prepare(b"payload", load(path)?))?;
    save(path, upload.state())?; // If this save fails, `?` stops before `commit` writes anything.
    let version = block_on(upload.commit())?;
    save(path, &TargetState { version: Some(version), attempts: vec![] })?;

    let restored = block_on(backup.download())?; // Option<(payload, version)>
    Ok(())
}
```

The save before `commit` must survive power loss: a lost attempt id turns a lost response into a false `Conflict`. The sample keeps the state in a file. It writes a temporary file, syncs it, renames it over the state file and syncs the parent directory. A platform keeps the state wherever it can save it that durably before the write. The sample needs `serde_json = "1"` as a direct dependency.

## C library

The C library enables `backup`.

```c
VssReply *vss_target(const VssConfig *c);
VssReply *vss_prepare(const VssConfig *c, int64_t known, VssSlice attempts, VssSlice archive_path);
VssReply *vss_commit(VssReply *prepared);
VssReply *vss_read(const VssConfig *c, VssSlice out_path);
VssReply *vss_stored_version(const VssConfig *c);
int32_t   vss_code(const VssReply *r);  // 0 ok, 1 not found, 2 conflict, 3 auth, 4 network, 5 invalid backup, 6 other
int64_t   vss_version(const VssReply *r);
VssSlice  vss_data(const VssReply *r);
void      vss_free(VssReply *r);
int32_t   vss_body_write(VssBody *body, VssSlice bytes);
```

- The archive moves by path, so it never passes through JavaScript.
- Call the library from a worker thread. Each call blocks until it is done.
- Bad input returns 6 and sends nothing. A second `vss_commit` of one preparation returns 6.
- `vss_free` frees any reply and clears secret buffers.
- `VssConfig.encryption_key` (32 bytes) seals and opens the backup, and `signing_key` (32 bytes) signs the requests. A missing key, a key that is not 32 bytes, or two equal keys makes each call return 6, and nothing is sent. In JavaScript the keys are `encryptionKey` and `signingKey`, each a 32-byte `Uint8Array`. On such a config, `target` resolves to `null`, and `read`, `prepare` and `version` resolve to code 6.
- `VssConfig.allow_plain_http` set to 1 allows `http://` to any host, as `allow_plain_http` does in Rust. In JavaScript it is an own property `allowPlainHttp: true`. Without it, `http://` to a host that is not loopback returns 6, and nothing is sent.
- `VssConfig.post`, when set, sends every request in place of the built-in client, with `post_ctx` as its first argument. It gets a `VssRequest`: the URL, the `Authorization` header, the body, the timeout in ms and the response limit. It sets the status first, gives the body to `vss_body_write` until that returns 0 or the body ends, and returns 0. It returns nonzero on a network error (code 4). It sends `content-type: application/octet-stream`, follows no redirect and does not retry. The library still refuses plain HTTP to a host that is not loopback, refuses a body over the endpoint's limit, and puts no key or token in its errors. `post_ctx` stays valid until the call returns, and for `vss_prepare` until its reply is committed or freed. NULL uses the built-in client.
- `vss_stored_version` reads only the version and downloads no backup, unless the network holds `\`, `_` or `%`. Code 1: no backup.

## JavaScript addon

`@utexo/vss-client` gives the same calls as promises (`target`, `prepare`, `commit`, `release`, `read`, `version`). Each call runs on a libuv worker, never on the event loop. It is a napi-rs addon over the crate.

One `.bare` file per platform serves both runtimes: Bare loads it with `require.addon`, and Node.js with `process.dlopen`. Prebuilds: Node.js on linux-x64 and linux-arm64 (glibc 2.35 or newer) and darwin-arm64; Bare on darwin-arm64, ios-arm64, ios-arm64-simulator and android-arm64.

The napi crates are pinned to `napi =3.9.0` (feature `napi3` only), `napi-derive =3.5.6` and `napi-sys =3.2.1`. Bare swaps the finalizer arguments of a thread-safe function (holepunchto/libnapi#13). In 3.9.0 an `async fn` creates no thread-safe-function finalizer. Later napi-rs adds one, and any `ThreadsafeFunction` crashes Bare. `bindings/js/check-pin.sh` refuses another version, another napi feature and any thread-safe function. The custom transport comes to JavaScript after that fix.

## Current users

| User | Path | Features |
|---|---|---|
| rgb-lib-wasm | the crate, by git tag | `fetch`, `backup` |
| the React Native RGB SDK | the C library, as an AAR and an XCFramework | `native`, `backup` |
| RGB wallets in WDK, on Bare | the addon `@utexo/vss-client` | `native`, `backup` |

## Test

```sh
cargo test --workspace --all-features
cargo check --target wasm32-unknown-unknown --features fetch
```

Against a real vss-server:

```sh
cargo build -p vss-client-native --release
cargo build -p vss-client-js --release
(cd bindings/js && npm ci && npx bare-make generate && npx bare-make build && npx bare-make install)
docker compose -f tests/server/docker-compose.yml up -d --build --wait
tests/server/wait.sh
cargo test --features native,backup --test server -- --ignored
cargo test -p vss-client-native -- --ignored
(cd bindings/js && rm -rf smoke && mkdir -p smoke/bare smoke/node && npm test -- smoke/bare && npm run test:node -- smoke/node)
docker compose -f tests/server/docker-compose.yml down -v
```

The fixtures in `tests/fixtures/` are blobs and server rows captured from rgb-lib-wasm `b99ebfb` and rgb-sdk-rn `f9d3102`. CI also builds rgb-lib-wasm `b99ebfb` and opens blobs sealed by this crate.

## License

MIT
