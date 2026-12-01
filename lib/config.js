// Lock-mode preferences: `~/.dsh/secret-vault/config.json`.
//
// This is deliberately separate from vault.json: the mode must be readable
// before the vault is unlocked (the Host uses it to decide whether to unlock
// with the device key at startup). It contains no secret, only:
//
//   { "lockMode": "password" | "device", "protection"?: "dpapi" | "keyfile",
//     "pending"?: true }
//
// A missing file normally means `password`, which is exactly the behavior of
// every version before device mode existed. A corrupt file also falls back to
// `password` for direct readers (fail closed). Startup additionally reconciles
// a missing/corrupt/pending file against the vault document, so a crash during
// a mode switch can still recover the device side.
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { writeJsonAtomicSync } from './atomic.js'

export const LOCK_MODE_FILE = 'config.json'
export const LOCK_MODES = Object.freeze(['password', 'device'])
export const PROTECTIONS = Object.freeze(['dpapi', 'keyfile'])
export const DEFAULT_LOCK_MODE = 'password'

export function lockConfigPath(dir) {
  return path.join(path.resolve(String(dir ?? '')), LOCK_MODE_FILE)
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/** Read the mode config; never throws, missing/corrupt means password mode. */
export function readLockConfig(dir) {
  const file = lockConfigPath(dir)
  if (!existsSync(file)) return { lockMode: DEFAULT_LOCK_MODE }
  let parsed
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return { lockMode: DEFAULT_LOCK_MODE, corrupt: true }
  }
  if (!isPlainObject(parsed)) return { lockMode: DEFAULT_LOCK_MODE, corrupt: true }
  const lockMode = LOCK_MODES.includes(parsed.lockMode) ? parsed.lockMode : DEFAULT_LOCK_MODE
  const config = { lockMode }
  if (lockMode === 'device' && PROTECTIONS.includes(parsed.protection)) config.protection = parsed.protection
  // A transition marker written before the vault is re-encrypted. The next start
  // uses the vault document to decide which side of the transition actually won.
  if (parsed.pending === true) config.pending = true
  return config
}

/** Atomically write the mode config, dropping unknown/invalid fields. */
export function writeLockConfig(dir, config) {
  const source = isPlainObject(config) ? config : {}
  const lockMode = LOCK_MODES.includes(source.lockMode) ? source.lockMode : DEFAULT_LOCK_MODE
  const out = { lockMode }
  if (lockMode === 'device' && PROTECTIONS.includes(source.protection)) out.protection = source.protection
  if (source.pending === true) out.pending = true
  writeJsonAtomicSync(lockConfigPath(dir), out)
  return out
}
