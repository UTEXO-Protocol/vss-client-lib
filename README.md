# rgb-lib-vss

One VSS backup client for rgb-lib-wasm, React Native and WDK.

The crate holds the backup protocol once: the blob format, SigsAuth, the versioned store, the upload rules and the protobuf messages. It takes bytes and returns bytes. It does not see a mnemonic and does not touch local wallet data. A transport gives it the HTTP call and the clock, so the same code runs on wasm32 with browser `fetch` and natively with `reqwest`.

No stored byte and no wire byte changes from the clients it replaces. Backups written by rgb-lib-wasm and by rgb-sdk-rn open with this crate, and its blobs open in rgb-lib-wasm.

Status: first version. Nothing is published yet.

## Layout

| Path | Holds |
|---|---|
| `src/` | the crate `rgb-lib-vss` |
| `bindings/native/` | the C library `rgb_vss`, its header `include/rgb_vss.h`, the AAR and XCFramework scripts |
| `bindings/bare/` | the Bare addon `@utexo/vss-bare`, over the C library |
| `tests/` | unit, fixture and real-server tests; `tests/server/` runs vss-server with SigsAuth |

## Who calls what

| Platform | Path | Transport |
|---|---|---|
| rgb-lib-wasm | the crate, by git tag | `FetchTransport` (feature `fetch`) |
| React Native | the C library, as an AAR and an XCFramework | `NativeTransport` (feature `native`) |
| WDK on Bare | the C library, through `@utexo/vss-bare` | `NativeTransport` (feature `native`) |

No feature is on by default. `fetch` never pulls in `reqwest`, and `native` never pulls in `gloo-net`.

Each platform keeps five things: where it saves its known version and its attempt ids, its store id and network spelling, its request timeouts, how a restore replaces the local wallet, and what the payload is.

## Blob v1

```
0x01 ‖ salt[32] ‖ nonce[19] ‖ ciphertext
plaintext = u8 len(fingerprint) ‖ fingerprint ‖ payload
```

- The key is HKDF-SHA256 over the salt and the 32-byte signing secret, with the info `rgb-lib-vss-backup-encryption-v1`.
- XChaCha20-Poly1305 seals 239-byte blocks into 255 bytes. The block nonce is `nonce19 ‖ u32 BE index ‖ last flag`. The final block is always present.
- The AEAD binds the fingerprint and the payload. It does not bind the location or the version.
- The salt is the blob id.
- A blob is at most 256 MiB. A 1 MiB payload gives a 1,118,845-byte blob.

The object key is `backup/wallet/<fingerprint>/<network>`. The caller supplies the network spelling.

## Upload rules

A lost response must not put a wallet in conflict with its own backup. So the platform saves the id of each new blob, an *attempt*, before the write.

1. `prepare` reads the object if attempts are recorded. A stored value whose blob id is an attempt is an own write: its version becomes the known version.
2. `prepare` seals the payload with a fresh salt and adds its id to the attempts (the newest 16 are kept).
3. The caller saves `upload.state()`. If this save fails, nothing is sent.
4. `commit` writes at the known version, or create-only with no known version. On a conflict it reads once:
   - the same bytes are stored: the request arrived twice, so it is done;
   - an own attempt is stored: one write at that version;
   - the object is absent and a version is known: it creates the object again;
   - anything else: `Conflict`.
5. The caller saves `{version, attempts: []}`.

The crate never writes at a version it learned from a read, unless the value is an own attempt. Versions stop at 2^53 − 1, because consumers read them as JS numbers.

These rules protect a backup from honest stale writers. A holder of the signing key, a live token or the server can still write or delete anything.

## Rust

```rust
use rgb_lib_vss::{backup_key, block_on, Backup, NativeTransport, TargetState, VssStore};

let store = VssStore::new(url, store_id, secret, NativeTransport::new()?);
let backup = Backup { store: &store, key: backup_key(fingerprint, network), fingerprint, secret: &secret };

let upload = block_on(backup.prepare(&payload, state))?;
save(upload.state())?;                    // before the write
let version = block_on(upload.commit())?;
save(&TargetState { version: Some(version), attempts: vec![] })?;

let restored = block_on(backup.download())?; // Option<(payload, version)>
```

On wasm32, use `FetchTransport` and `await` the futures.

## C library

```c
RvssReply *rvss_target(const RvssConfig *c);
RvssReply *rvss_prepare(const RvssConfig *c, int64_t known, RvssSlice attempts, RvssSlice archive_path);
RvssReply *rvss_commit(RvssReply *prepared);
RvssReply *rvss_read(const RvssConfig *c, RvssSlice out_path);
int32_t    rvss_code(const RvssReply *r);  // 0 ok, 1 not found, 2 conflict, 3 auth, 4 network, 5 invalid backup, 6 other
int64_t    rvss_version(const RvssReply *r);
RvssSlice  rvss_data(const RvssReply *r);
void       rvss_free(RvssReply *r);
```

- The archive moves by path, so it never passes through JavaScript.
- Call the library from a worker thread. Each call blocks until it is done.
- Bad input returns 6 and sends nothing. A second `rvss_commit` of one preparation returns 6.
- `rvss_free` frees any reply and clears secret buffers.

`@utexo/vss-bare` gives the same calls as promises (`target`, `prepare`, `commit`, `release`, `read`) and runs each one on a worker thread.

## Test

```sh
cargo test --workspace --features rgb-lib-vss/native
cargo check --target wasm32-unknown-unknown --features fetch
```

Against a real vss-server:

```sh
cargo build -p rgb-vss-native --release
(cd bindings/bare && npm ci && npx bare-make generate && npx bare-make build && npx bare-make install)
docker compose -f tests/server/docker-compose.yml up -d --build --wait
tests/server/wait.sh
cargo test --features native --test server -- --ignored
cargo test -p rgb-vss-native -- --ignored
(cd bindings/bare && mkdir -p smoke && npm test -- smoke)
docker compose -f tests/server/docker-compose.yml down -v
```

The fixtures in `tests/fixtures/` are blobs and server rows captured from rgb-lib-wasm `b99ebfb` and rgb-sdk-rn `f9d3102`. CI also builds rgb-lib-wasm `b99ebfb` and opens blobs sealed by this crate.

## License

MIT
