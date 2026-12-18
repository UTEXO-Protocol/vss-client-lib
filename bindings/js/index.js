// Bare loads the prebuild with require.addon. Node.js loads the same file.
const binding = typeof Bare !== 'undefined' ? require.addon('.', __filename) : node()

function node () {
  const m = { exports: {} }
  process.dlopen(m, `${__dirname}/prebuilds/${process.platform}-${process.arch}/utexo__vss-client.bare`)
  return m.exports
}

// config: { serverUrl, storeId, signingKey (32 bytes), encryptionKey (32 bytes, not the signing key), fingerprint, network, allowPlainHttp }
// serverUrl is https, or http on localhost, 127.0.0.0/8 or [::1]. An own allowPlainHttp: true allows http to any host.
// Use it only for a test host.

// Only an own data property set to true opts in. A getter is not called.
const plain = (config) => {
  const property = Object.getOwnPropertyDescriptor(Object(config), 'allowPlainHttp') ?? {}
  // A getter descriptor can inherit value from Object.prototype.
  return Object.hasOwn(property, 'value') && property.value === true
}

// Resolves the target label, or null. Each call runs on a libuv worker.
exports.target = async (config) => binding.target(config, plain(config))

// Resolves { code, version, data, handle }. Save version (0 = none) and data, the new attempt
// ids of 32 bytes each, before the commit.
exports.prepare = async (config, known, attempts, archivePath) =>
  binding.prepare(config, known, attempts, archivePath, plain(config))

// Sends once. A second commit, or a commit after release, resolves code 6.
exports.commit = async (handle) => binding.commit(handle)

exports.release = async (handle) => binding.release(handle)

// Resolves { code, version }. Writes the payload to outPath.
exports.read = async (config, outPath) => binding.read(config, outPath, plain(config))

// Resolves { code, version, data }. Code 1: no backup. Downloads no backup.
exports.version = async (config) => binding.version(config, plain(config))
