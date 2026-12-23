// tsc --strict --noEmit checks index.d.ts with this file. It does not run.
import * as vss from '..'

const config: vss.Config = {
  serverUrl: 'https://vss.example.com/vss',
  storeId: 'my-app',
  signingKey: new Uint8Array(32),
  encryptionKey: new Uint8Array(32),
  fingerprint: '73c5da0a',
  network: 'regtest'
}

export async function calls (): Promise<[string | null, number, Uint8Array]> {
  const label: string | null = await vss.target(config)
  const prepared = await vss.prepare(config, 0, new Uint8Array(0), 'archive')
  // @ts-expect-error A failed prepare has no handle.
  await vss.commit(prepared.handle)
  // @ts-expect-error The handle key is not exported.
  void vss.handle
  // @ts-expect-error A handle comes only from prepare.
  await vss.commit({})
  if (prepared.code === 0) {
    const done: vss.Reply = await vss.commit(prepared.handle)
    const released: void = await vss.release(prepared.handle)
    void [done, released]
  }
  const read = await vss.read({ ...config, allowPlainHttp: true }, 'out')
  const stored = await vss.version(config)
  return [label, read.version, stored.data]
}
