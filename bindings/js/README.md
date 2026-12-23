# @utexo/vss-client

Encrypted backups on a Versioned Storage Service (VSS) server, for Node.js and Bare.

```sh
npm install @utexo/vss-client
```

| Runtime | Platforms |
|---|---|
| Node.js | linux-x64 and linux-arm64 (glibc 2.35 or newer), darwin-arm64 |
| Bare | darwin-arm64, ios-arm64, ios-arm64-simulator, android-arm64 |

## Back up

The two examples are one ES module, for Node.js and for Bare. They use a test server on this machine.

```js
import vss from '@utexo/vss-client'

const config = {
  serverUrl: 'http://127.0.0.1:8080/vss',
  storeId: 'my-app',
  signingKey: new Uint8Array(32).fill(1), // Put your own keys here.
  encryptionKey: new Uint8Array(32).fill(2),
  fingerprint: '73c5da0a',
  network: 'regtest'
}
let version = 0 // The version and the attempt ids that your app holds. These are the values before the first backup.
let attempts = new Uint8Array(0)

console.log('backup location', await vss.target(config))
const prepared = await vss.prepare(config, version, attempts, 'wallet.archive')
if (prepared.code !== 0) throw new Error(`prepare: code ${prepared.code}`)
try {
  // Save prepared.version and prepared.data, the attempt ids, before the next line.
  const done = await vss.commit(prepared.handle)
  if (done.code !== 0) throw new Error(`commit: code ${done.code}`)
  version = done.version // Save it. The attempt ids are now empty again.
} finally {
  await vss.release(prepared.handle)
}
```

A second run starts from version 0 again, so its `commit` gives code 2. Your app starts from the version that it saved.

- The two keys must differ. Derive them independently. The backup opens only with its encryption key.
- `serverUrl` is `https`, or `http` on a loopback host. `allowPlainHttp: true` allows `http` to any host. Use it only for a test host.

## Restore

```js
const stored = await vss.read(config, 'restored.archive')
if (stored.code !== 0) throw new Error(`read: code ${stored.code}`) // Code 1: no backup.
version = stored.version // Save it, with no attempt ids, after you make restored.archive your current data.
```

## What your app must keep

Keep these for each backup location:

- The version that a successful `commit` or `read` returns. Give it to the next `prepare`.
- The attempt ids, saved before each `commit`. If the answer of the server is lost, the next `prepare` uses them to find your own backup. Keep them when `commit` fails.

A wallet that restores without keeping the version cannot back up again. Its next backup gives code 2.

## Calls

| Call | Resolves to |
|---|---|
| `target(config)` | the label of the backup location, or `null` for a bad config |
| `prepare(config, known, attempts, archivePath)` | `{ code, version, data, handle }`. Save `version` and `data`, the attempt ids, before `commit`. There is no `handle` when `code` is not 0 |
| `commit(handle)` | `{ code, version, data }`, with the version of the new backup. A handle works once |
| `release(handle)` | `undefined`. Drops a handle that is not committed |
| `read(config, outPath)` | `{ code, version, data }`. Writes the backup to `outPath`. After you make it your current data, save `version` with no attempt ids, or the next backup fails with code 2 |
| `version(config)` | `{ code, version, data }`. Does not download the backup, unless `fingerprint` or `network` holds `\`, `_` or `%` |

A version is 1 or more, and 0 means none. After a failure, `data` holds the error text as bytes, which can be empty.

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | not found |
| 2 | conflict |
| 3 | auth |
| 4 | network |
| 5 | invalid backup |
| 6 | other, for example a bad argument |

The [main README](https://github.com/UTEXO-Protocol/vss-client-lib#readme) has the upload rules and the backup format.

## License

MIT
