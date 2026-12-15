const binding = require('require-addon')('.', __filename)

// config: { serverUrl, storeId, signingKey (32 bytes), fingerprint, network }

// Resolves the target label, or null. Each call runs on a worker thread.
exports.target = (config) => new Promise((resolve) => binding.target(config, resolve))

// Resolves { code, version, data, handle }. Save version (0 = none) and data, the new attempt
// ids of 32 bytes each, before the commit.
exports.prepare = (config, known, attempts, archivePath) =>
  new Promise((resolve) => binding.prepare(config, known, attempts, archivePath, resolve))

// Sends once. A second commit, or a commit after release, resolves code 6.
exports.commit = (handle) => new Promise((resolve) => binding.commit(handle, resolve))

exports.release = (handle) => new Promise((resolve) => binding.release(handle, resolve))

// Resolves { code, version }. Writes the payload to outPath.
exports.read = (config, outPath) =>
  new Promise((resolve) => binding.read(config, outPath, resolve))
