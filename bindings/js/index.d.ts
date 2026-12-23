export interface Config {
  /** https, or http on a loopback host. */
  serverUrl: string
  storeId: string
  /** 32 bytes. Signs the requests. */
  signingKey: Uint8Array
  /** 32 bytes, not the signing key. Seals and opens the backups. */
  encryptionKey: Uint8Array
  fingerprint: string
  network: string
  /** Allows http to any host. Use it only for a test host. */
  allowPlainHttp?: boolean
}

declare const handle: unique symbol

/** A prepared backup. Only `prepare` makes one. */
export interface Handle {
  readonly [handle]: true
}

/** 1 not found, 2 conflict, 3 auth, 4 network, 5 invalid backup, 6 other. */
export type ErrorCode = 1 | 2 | 3 | 4 | 5 | 6

export interface Reply {
  code: 0 | ErrorCode
  /** 0 when there is none. */
  version: number
  /** The error text after a failure, which can be empty. Empty after a success. */
  data: Uint8Array
}

/** After a success, `data` holds the attempt ids, 32 bytes each. After a failure, the error text, which can be empty. */
export type Prepared =
  | { code: 0; version: number; data: Uint8Array; handle: Handle }
  | { code: ErrorCode; version: number; data: Uint8Array; handle?: undefined }

/** Resolves the label of the backup location, or null for a bad config. */
export function target(config: Config): Promise<string | null>

/** Seals the archive. Save `version` and `data` before `commit`. `known` is the saved version, or 0. */
export function prepare(config: Config, known: number, attempts: Uint8Array, archivePath: string): Promise<Prepared>

/** Writes the backup and resolves its version. A handle works once: a second commit resolves code 6. */
export function commit(handle: Handle): Promise<Reply>

/** Drops a handle that is not committed. */
export function release(handle: Handle): Promise<void>

/** Writes the stored backup to `outPath`. Code 1: no backup. */
export function read(config: Config, outPath: string): Promise<Reply>

/** Resolves the version of the stored backup without its content. Code 1: no backup. */
export function version(config: Config): Promise<Reply>

// Without this line, `handle` is an export too.
export {}
