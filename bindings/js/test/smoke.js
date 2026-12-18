// Needs the tests/server stack and the built prebuild. Runs on Bare and on Node.js, each in a fresh directory.
const bare = typeof Bare !== 'undefined'
const assert = require(bare ? 'bare-assert' : 'assert')
const fs = require(bare ? 'bare-fs' : 'fs')
const tcp = require(bare ? 'bare-tcp' : 'net')
const structuredClone = bare ? require('bare-structured-clone') : globalThis.structuredClone
const { spawnSync } = require(bare ? 'bare-subprocess' : 'child_process')
const vss = require('..')

const url = 'http://127.0.0.1:8080/vss'
const key = new Uint8Array(32)
key[0] = 9
key.set(Array.from(String(Date.now()), Number), 1)
const enc = new Uint8Array(32).fill(7)
const config = { serverUrl: url, storeId: 'bare', signingKey: key, encryptionKey: enc, fingerprint: '73c5da0a', network: 'regtest' }
const argv = bare ? Bare.argv : process.argv
const dir = argv[2] || '.'
const archive = dir + '/smoke.archive'
const out = dir + '/smoke.out'

async function slowServer () {
  const server = tcp.createServer((socket) => {
    socket.once('data', () => setTimeout(() => {
      socket.write('HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
      socket.end()
    }, 300))
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return server
}

async function slowProxy () {
  const server = tcp.createServer((socket) => setTimeout(() => {
    const upstream = tcp.createConnection(8080, '127.0.0.1')
    socket.on('error', () => {})
    upstream.on('error', () => {})
    socket.pipe(upstream).pipe(socket)
  }, 300))
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return server
}

// The event loop keeps running until the call settles.
async function ticking (name, call) {
  let ticks = 0
  const timer = setInterval(() => ticks++, 10)
  const value = await call()
  clearInterval(timer)
  assert.ok(ticks > 0, name)
  return value
}

// The test runs with one worker thread, so a call queued behind a slow read settles after it.
async function behind (slow, call) {
  const order = []
  const delayed = vss.read(slow, '').then(() => order.push('read'))
  const value = await call()
  order.push('call')
  await delayed
  assert.deepStrictEqual(order, ['read', 'call'])
  return value
}

async function offLoop () {
  const server = await slowServer()
  const slow = { ...config, serverUrl: `http://127.0.0.1:${server.address().port}/vss` }
  const small = dir + '/small.archive'
  fs.writeFileSync(small, new Uint8Array(10))
  // The inputs and the label of tests/vectors.rs target_label_matches_rn.
  const fixed = { ...config, serverUrl: 'http://vss.test/vss', storeId: 'store', signingKey: new Uint8Array(32).map((_, i) => i + 1) }
  assert.equal(await ticking('target', () => behind(slow, () => vss.target(fixed))),
    '50b7e3303752de2542431d6e1c0791fd998f3ac7464ff7138a4004139b775816')
  let p = await vss.prepare(slow, 0, new Uint8Array(0), small)
  await ticking('commit', () => vss.commit(p.handle))
  await ticking('read', () => vss.read(slow, ''))
  p = await vss.prepare(slow, 0, new Uint8Array(0), small)
  await ticking('release', () => behind(slow, () => vss.release(p.handle)))
  assert.equal((await vss.commit(p.handle)).code, 6)
  server.close()
  // A large read: the worker writes and frees the payload.
  const proxy = await slowProxy()
  const large = { ...config, storeId: 'bare-large' }
  const payload = new Uint8Array(16 * 1024 * 1024).map((_, i) => (i * 31) % 251)
  fs.writeFileSync(dir + '/large.archive', payload)
  p = await vss.prepare(large, 0, new Uint8Array(0), dir + '/large.archive')
  assert.equal((await vss.commit(p.handle)).code, 0)
  const r = await ticking('large read', () =>
    vss.read({ ...large, serverUrl: `http://127.0.0.1:${proxy.address().port}/vss` }, dir + '/large.out'))
  assert.deepStrictEqual([r.code, r.version, r.data.length], [0, 1, 0])
  assert.ok(fs.readFileSync(dir + '/large.out').equals(payload))
  fs.unlinkSync(dir + '/large.archive')
  fs.unlinkSync(dir + '/large.out')
  proxy.close()
}

function varint (n) {
  const out = []
  for (n = BigInt(n); n > 127n; n >>= 7n) out.push(Number(n & 127n) | 128)
  return [...out, Number(n)]
}
const field = (tag, bytes) => [tag, ...varint(bytes.length), ...bytes]

// Only the encryption key opens the fixture blob. A refused key sends nothing.
// A version that a JS number cannot hold is refused.
async function fixtureBlob () {
  const blob = fs.readFileSync(__dirname + '/../../../tests/fixtures/wasm/blob.bin')
  const name = Array.from('backup/wallet/73c5da0a/Regtest', (c) => c.charCodeAt(0))
  let version = 1
  let connections = 0
  const server = tcp.createServer((socket) => {
    connections++
    socket.once('data', () => {
      const kv = [...field(0x0a, name), 0x10, ...varint(version), ...field(0x1a, Array.from(blob))]
      const body = new Uint8Array(field(0x12, kv))
      socket.write(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`)
      socket.end(body)
    })
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const S = new Uint8Array(32).fill(0x42)
  const captured = new Uint8Array(32).map((_, i) => i + 1)
  const base = { serverUrl: `http://127.0.0.1:${server.address().port}/vss`, storeId: 's', signingKey: S, encryptionKey: captured, fingerprint: '73c5da0a', network: 'Regtest' }
  const read = async (keys, out = '') => {
    const r = await vss.read({ ...base, ...keys }, out)
    return [r.code, r.version]
  }
  assert.deepStrictEqual(await read(), [0, 1])
  assert.equal((await read({ signingKey: captured, encryptionKey: S }))[0], 5)
  assert.equal((await read({ encryptionKey: new Uint8Array(32).fill(0x43) }))[0], 5)
  const sent = connections
  for (const encryptionKey of [S, undefined, S.subarray(0, 31), new Uint16Array(32), new Uint8Array(1 << 20)]) {
    assert.equal((await read({ encryptionKey }))[0], 6)
    assert.equal(await vss.target({ ...base, encryptionKey }), null)
    assert.equal((await vss.version({ ...base, encryptionKey })).code, 6)
  }
  assert.equal(connections, sent)
  // Another file beside the output stays.
  version = 9007199254740993n
  const out = dir + '/inexact/out'
  fs.mkdirSync(dir + '/inexact', { recursive: true })
  fs.writeFileSync(out + '.part', 'other')
  assert.deepStrictEqual(await read({}, out), [6, 0])
  assert.deepStrictEqual(fs.readdirSync(dir + '/inexact'), ['out.part'])
  server.close()
}

// A non-loopback http URL is refused and sends nothing, unless allowPlainHttp is an own true.
async function plainHttp () {
  let connections = 0
  const server = tcp.createServer((socket) => {
    connections++
    socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'))
  })
  await new Promise((resolve) => server.listen(0, '0.0.0.0', resolve))
  const remote = { ...config, serverUrl: `http://0.0.0.0:${server.address().port}/vss` }
  let calls = 0
  const refused = [
    remote,
    ...[false, 1, 'true'].map((allowPlainHttp) => ({ ...remote, allowPlainHttp })),
    Object.assign(Object.create({ allowPlainHttp: true }), remote),
    Object.defineProperty({ ...remote }, 'allowPlainHttp', { get () { calls++; return true } })
  ]
  for (const c of refused) {
    assert.equal((await vss.read(c, '')).code, 6)
    assert.equal((await vss.version(c)).code, 6)
    const p = await vss.prepare(c, 0, new Uint8Array(0), archive)
    assert.equal(p.code, 0)
    assert.equal((await vss.commit(p.handle)).code, 6)
  }
  // A getter descriptor inherits this value.
  Object.prototype.value = true // eslint-disable-line no-extend-native
  const polluted = vss.read(refused.at(-1), '')
  delete Object.prototype.value
  assert.equal((await polluted).code, 6)
  assert.equal(calls, 0)
  assert.equal(connections, 0)
  await vss.read({ ...remote, allowPlainHttp: true }, '')
  assert.equal(connections, 1)
  server.close()
}

// A config that cannot be read gives 6 and sends nothing.
async function invalidConfig () {
  let sent = 0
  const server = tcp.createServer((socket) => {
    sent++
    socket.destroy()
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const throwing = { ...config, serverUrl: `http://127.0.0.1:${server.address().port}/vss` }
  Object.defineProperty(throwing, 'network', { get () { throw new Error('no network') } })
  for (const bad of [undefined, null, 'config', {}, throwing]) {
    assert.equal((await vss.version(bad)).code, 6)
  }
  server.close()
  assert.equal(sent, 0)
}

// A runtime ends while it holds an unsent handle. With no attempt ids, `prepare` sends nothing.
async function keepHandle () {
  globalThis.unsent = (await vss.prepare(config, 0, new Uint8Array(0), __filename)).handle
  assert.ok(globalThis.unsent)
}

async function main () {
  const child = spawnSync(argv[0], [__filename, dir, 'keep'], { stdio: 'inherit' })
  assert.deepStrictEqual([child.status, child.signal || null], [0, null])
  const payload = new Uint8Array(1024 * 1024).map((_, i) => (i * 31) % 256)
  fs.writeFileSync(archive, payload)
  await plainHttp()
  await offLoop()
  // A signing key is a Uint8Array of 32 bytes. 16 or 32 elements of 2 bytes are not one.
  // Shared memory is refused: another thread can write it.
  const shared = new Uint8Array(new SharedArrayBuffer(32)).fill(9)
  for (const signingKey of [key.subarray(0, 31), new Uint16Array(32).fill(0x0909), 'k'.repeat(32), shared]) {
    assert.equal(await vss.target({ ...config, signingKey }), null)
  }
  // Attempts are a Uint8Array. A version is an exact integer.
  for (const attempts of [new Uint16Array(32), shared, new Uint8Array(33)]) {
    const bad = await vss.prepare(config, 0, attempts, archive)
    assert.deepStrictEqual([bad.code, bad.handle], [6, undefined])
  }
  const missing = await vss.prepare(config, 0, new Uint8Array(0), dir + '/missing.archive')
  assert.deepStrictEqual([missing.code, missing.handle], [6, undefined])
  assert.equal((await vss.read(config, 1)).code, 6)
  for (const known of [1.5, NaN, -1, 2 ** 53, '1']) {
    const bad = await vss.prepare(config, known, new Uint8Array(0), archive)
    assert.deepStrictEqual([bad.code, bad.handle], [6, undefined], String(known))
  }
  await fixtureBlob()
  await invalidConfig()

  // The key is fresh, so no backup is stored.
  const none = await vss.version(config)
  assert.deepStrictEqual([none.code, none.version, none.data.length], [1, 0, 0])
  const empty = await vss.read(config, out)
  assert.deepStrictEqual([empty.code, empty.version, empty.data.length], [1, 0, 0])
  assert.ok(!fs.existsSync(out))

  // A 1 MiB archive backs up and reads back byte for byte.
  let p = await vss.prepare(config, 0, new Uint8Array(0), archive)
  assert.equal(p.code, 0)
  assert.equal(p.data.length, 32)
  // A foreign object or a copy of the handle is not the handle.
  for (const other of [{}, null, Object.create(p.handle), structuredClone(p.handle)]) {
    assert.equal((await vss.commit(other)).code, 6)
    await vss.release(other)
  }
  assert.equal((await vss.commit(p.handle)).code, 0)
  assert.equal((await vss.commit(p.handle)).code, 6)
  await vss.release(p.handle)
  // The saved attempt ids recover the committed version.
  const again = await vss.prepare(config, 0, p.data, archive)
  assert.deepStrictEqual([again.code, again.version], [0, 1])
  await vss.release(again.handle)
  const r = await vss.read(config, out)
  assert.deepStrictEqual([r.code, r.version], [0, 1])
  const stored = await vss.version(config)
  assert.deepStrictEqual([stored.code, stored.version, stored.data.length], [0, r.version, 0])
  assert.ok(fs.readFileSync(out).equals(payload))
  // An outPath with a NUL is refused, and nothing is created.
  const names = dir + '/names'
  fs.mkdirSync(names, { recursive: true })
  assert.equal((await vss.read(config, names + '/a\0b')).code, 6)
  assert.deepStrictEqual(fs.readdirSync(names), [])
  // An output with a basename of 255 bytes is written, and only that file stays.
  const long = 'a'.repeat(255)
  assert.equal((await vss.read(config, names + '/' + long)).code, 0)
  assert.deepStrictEqual(fs.readdirSync(names), [long])
  // A failed rename gives 6, keeps the directory at the output and leaves no temporary file.
  fs.mkdirSync(names + '/dir')
  fs.writeFileSync(names + '/dir/keep', 'k')
  const failed = await vss.read(config, names + '/dir')
  assert.deepStrictEqual([failed.code, failed.version, failed.data.length], [6, 0, 0])
  assert.deepStrictEqual(fs.readdirSync(names).sort(), [long, 'dir'].sort())
  assert.deepStrictEqual(fs.readdirSync(names + '/dir'), ['keep'])

  // Release during a commit: the commit gives its real code, a later commit gives 6.
  p = await vss.prepare(config, 1, new Uint8Array(0), archive)
  const pending = vss.commit(p.handle)
  await vss.release(p.handle)
  assert.equal((await pending).code, 0)
  assert.equal((await vss.commit(p.handle)).code, 6)

  // Two commits queued at once: one write is sent.
  p = await vss.prepare(config, 2, new Uint8Array(0), archive)
  const [a, b] = await Promise.all([vss.commit(p.handle), vss.commit(p.handle)])
  assert.deepStrictEqual([a.code, a.version, b.code], [0, 3, 6])
  await vss.release(p.handle)
  const last = await vss.read(config, '')
  assert.equal(last.version, 3)
  console.log((bare ? 'bare' : 'node') + ' smoke ok')
}

if (argv[3] === 'keep') keepHandle()
else main()
