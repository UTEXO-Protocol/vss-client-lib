// The prebuild loads, and each of the six calls reaches it and refuses a missing argument.
const assert = require(typeof Bare !== 'undefined' ? 'bare-assert' : 'assert')
const vss = require('..')

async function main () {
  assert.equal(await vss.target(), null)
  assert.equal((await vss.prepare()).code, 6)
  assert.equal((await vss.commit()).code, 6)
  assert.equal(await vss.release(), undefined)
  assert.equal((await vss.read()).code, 6)
  assert.equal((await vss.version()).code, 6)
  console.log('load ok')
}

main()
