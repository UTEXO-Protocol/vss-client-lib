const binding = require.addon('.', __filename)

// config: { serverUrl, storeId, signingKey (32 bytes), encryptionKey (32 bytes, not the signing key), fingerprint, network, allowPlainHttp }
// serverUrl is https, or http on localhost, 127.0.0.0/8 or [::1]. An own allowPlainHttp: true allows http to any host.
// Use it only for a test host.

// Only an own data property set to true opts in. A getter is not called.
const plain = (config) => {
  const property = Object.getOwnPropertyDescriptor(Object(config), 'allowPlainHttp') ?? {}
  // A getter descriptor can inherit value from Object.prototype.
  return Object.hasOwn(property, 'value') && property.value === true
}

// Resolves the target label, or null. Each call runs on a worker thread.
exports.target = (config) => new Promise((resolve) => binding.target(config, resolve, plain(config)))

// Resolves { code, version, data, handle }. Save version (0 = none) and data, the new attempt
// ids of 32 bytes each, before the commit.
exports.prepare = (config, known, attempts, archivePath) =>
  new Promise((resolve) => binding.prepare(config, known, attempts, archivePath, resolve, plain(config)))

// Sends once. A second commit, or a commit after release, resolves code 6.
exports.commit = (handle) => new Promise((resolve) => binding.commit(handle, resolve))

exports.release = (handle) => new Promise((resolve) => binding.release(handle, resolve))

// Resolves { code, version }. Writes the payload to outPath.
exports.read = (config, outPath) =>
  new Promise((resolve) => binding.read(config, outPath, resolve, plain(config)))

// Resolves { code, version, data }. Code 1: no backup. Downloads no backup.
exports.version = (config) => new Promise((resolve) => binding.version(config, resolve, plain(config)))
