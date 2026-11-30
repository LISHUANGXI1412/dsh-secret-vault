// Pure cryptographic helpers for the vault. No Cordis, no I/O, no global state:
// every function is deterministic apart from the random salt / IV it returns.
//
// Format (version 1):
//   { version: 1,
//     kdf:    { algo: 'scrypt', N, r, p, keyLength, salt },
//     cipher: { algo: 'aes-256-gcm', iv, tag, ciphertext },
//     createdAt, updatedAt }
//
// Every binary field is base64. AAD binds the ciphertext to this format version,
// so a payload encrypted by a future format cannot be opened as version 1 even
// if an attacker rewrites the header.
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync,
} from 'node:crypto'

export const VAULT_FILE_VERSION = 1

// How the vault's master secret is obtained. `password` is the original mode
// (a user-typed master password); `device` means the derived key came from a
// machine-bound device secret, so the Host can unlock without user input.
// A document written before device mode existed simply has no lockMode field
// and is treated as `password` — the field is informational, never a
// precondition for opening a vault.
export const LOCK_MODES = Object.freeze(['password', 'device'])

export const KDF_DEFAULTS = Object.freeze({
  algo: 'scrypt',
  // 2^14 is the minimum accepted on load. Lower values are cheap to brute-force
  // and are rejected instead of silently trusted.
  N: 16384,
  r: 8,
  p: 1,
  keyLength: 32,
  saltBytes: 16,
})

export const CIPHER_DEFAULTS = Object.freeze({
  algo: 'aes-256-gcm',
  ivBytes: 12,
  tagBytes: 16,
})

const AAD = Buffer.from('dsh-secret-vault:v1', 'utf8')
const MIN_N = 16384
const MAX_N = 1 << 20

export class VaultCryptoError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'VaultCryptoError'
    this.code = code
  }
}

function fail(code, message) {
  throw new VaultCryptoError(code, message)
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isBase64(value) {
  return typeof value === 'string' && value.length > 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(value)
}

function decodeBase64(value, field) {
  // Already-decoded values come back from validateVaultDocument(), which
  // normalizes the header to Buffers. Accept both shapes so callers can pass a
  // freshly parsed document or an already validated header.
  if (Buffer.isBuffer(value)) {
    if (value.length === 0) fail('INVALID_FORMAT', `${field} must not be empty`)
    return value
  }
  if (!isBase64(value)) fail('INVALID_FORMAT', `${field} must be base64`)
  const buffer = Buffer.from(value, 'base64')
  if (buffer.length === 0) fail('INVALID_FORMAT', `${field} must not be empty`)
  return buffer
}

function encodeBase64(buffer) {
  return buffer.toString('base64')
}

function normalizeKdf(params) {
  if (!isPlainObject(params)) fail('INVALID_FORMAT', 'kdf must be an object')
  if (params.algo !== KDF_DEFAULTS.algo) fail('UNSUPPORTED_KDF', `unsupported kdf: ${String(params.algo)}`)

  const N = Number(params.N)
  const r = Number(params.r)
  const p = Number(params.p)
  const keyLength = Number(params.keyLength)

  if (!Number.isInteger(N) || N < MIN_N || N > MAX_N || (N & (N - 1)) !== 0) {
    fail('INVALID_KDF', `scrypt N must be a power of two between ${MIN_N} and ${MAX_N}`)
  }
  if (!Number.isInteger(r) || r < 1 || r > 32) fail('INVALID_KDF', 'scrypt r must be an integer between 1 and 32')
  if (!Number.isInteger(p) || p < 1 || p > 16) fail('INVALID_KDF', 'scrypt p must be an integer between 1 and 16')
  if (keyLength !== 32) fail('INVALID_KDF', 'AES-256 requires a 32-byte key')
  // scrypt allocates about 128 * N * r bytes. A vault file is attacker-editable
  // in the threat model of a stolen/damaged file, so reject parameters that
  // would make an unlock attempt exhaust memory instead of trying them.
  const memoryBytes = 128 * N * r
  if (memoryBytes > 256 * 1024 * 1024) {
    fail('INVALID_KDF', 'scrypt parameters require more than 256 MiB of memory')
  }

  const salt = decodeBase64(params.salt, 'kdf.salt')
  if (salt.length < KDF_DEFAULTS.saltBytes) fail('INVALID_KDF', 'kdf.salt must be at least 16 bytes')

  return { algo: KDF_DEFAULTS.algo, N, r, p, keyLength, salt }
}

function validateCipherInfo(cipher) {
  if (!isPlainObject(cipher)) fail('INVALID_FORMAT', 'cipher must be an object')
  if (cipher.algo !== CIPHER_DEFAULTS.algo) fail('UNSUPPORTED_CIPHER', `unsupported cipher: ${String(cipher.algo)}`)

  const iv = decodeBase64(cipher.iv, 'cipher.iv')
  if (iv.length !== CIPHER_DEFAULTS.ivBytes) fail('INVALID_FORMAT', 'cipher.iv must be 12 bytes for GCM')

  const tag = decodeBase64(cipher.tag, 'cipher.tag')
  if (tag.length !== CIPHER_DEFAULTS.tagBytes) fail('INVALID_FORMAT', 'cipher.tag must be 16 bytes for GCM')

  const ciphertext = decodeBase64(cipher.ciphertext, 'cipher.ciphertext')
  return { algo: CIPHER_DEFAULTS.algo, iv, tag, ciphertext }
}

/** A fresh 16-byte salt; one per vault, generated only at creation time. */
export function createSalt() {
  return randomBytes(KDF_DEFAULTS.saltBytes)
}

/** Derive the 32-byte AES key from the master password. */
export function deriveKey(password, salt, params = KDF_DEFAULTS) {
  if (typeof password !== 'string' || password.length === 0) {
    fail('EMPTY_PASSWORD', 'master password is required')
  }
  const normalized = normalizeKdf({
    ...KDF_DEFAULTS,
    ...params,
    salt: Buffer.isBuffer(salt) ? salt.toString('base64') : params?.salt ?? salt,
  })
  const saltBuffer = Buffer.isBuffer(salt) ? salt : Buffer.from(salt, 'base64')
  if (saltBuffer.length < KDF_DEFAULTS.saltBytes) fail('INVALID_KDF', 'kdf.salt must be at least 16 bytes')

  // scrypt needs roughly 128 * N * r bytes; give it twice that so the largest
  // accepted parameters do not fail with a misleading "memory limit" error.
  const maxmem = Math.max(64 * 1024 * 1024, Math.ceil(256 * normalized.N * normalized.r))
  return scryptSync(password, saltBuffer, normalized.keyLength, {
    N: normalized.N,
    r: normalized.r,
    p: normalized.p,
    maxmem,
  })
}

/** Encrypt one JSON-serialisable payload with a fresh IV. */
export function encryptPayload(key, payload) {
  if (!Buffer.isBuffer(key) || key.length !== KDF_DEFAULTS.keyLength) {
    fail('INVALID_KEY', 'encryption key must be a 32-byte Buffer')
  }
  const iv = randomBytes(CIPHER_DEFAULTS.ivBytes)
  const cipher = createCipheriv(CIPHER_DEFAULTS.algo, key, iv)
  cipher.setAAD(AAD)
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8')
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return {
    algo: CIPHER_DEFAULTS.algo,
    iv: encodeBase64(iv),
    tag: encodeBase64(cipher.getAuthTag()),
    ciphertext: encodeBase64(ciphertext),
  }
}

/** Decrypt one payload. Wrong password and tampering are indistinguishable on purpose. */
export function decryptPayload(key, cipherInfo) {
  if (!Buffer.isBuffer(key) || key.length !== KDF_DEFAULTS.keyLength) {
    fail('INVALID_KEY', 'decryption key must be a 32-byte Buffer')
  }
  const { iv, tag, ciphertext } = validateCipherInfo(cipherInfo)
  let plaintext
  try {
    const decipher = createDecipheriv(CIPHER_DEFAULTS.algo, key, iv)
    decipher.setAAD(AAD)
    decipher.setAuthTag(tag)
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  } catch {
    // GCM authentication failure: do not leak whether the password or the file
    // was wrong, and never return partial plaintext.
    fail('WRONG_PASSWORD', 'wrong master password or damaged vault file')
  }
  try {
    return JSON.parse(plaintext.toString('utf8'))
  } catch {
    fail('INVALID_PAYLOAD', 'decrypted payload is not valid JSON')
  }
}

/** Validate the version + KDF + cipher "frontmatter" before any crypto work. */
export function validateVaultDocument(document) {
  if (!isPlainObject(document)) fail('INVALID_FORMAT', 'vault file must be a JSON object')
  if (document.version !== VAULT_FILE_VERSION) {
    fail('UNSUPPORTED_VERSION', `unsupported vault file version: ${String(document.version)}`)
  }
  // Missing lockMode is the pre-device-mode format: treat it as `password`
  // instead of rejecting an otherwise valid vault (backward compatibility).
  const lockMode = document.lockMode ?? 'password'
  if (!LOCK_MODES.includes(lockMode)) fail('INVALID_FORMAT', 'lockMode must be "password" or "device"')
  const kdf = normalizeKdf(document.kdf)
  const cipher = validateCipherInfo(document.cipher)
  if (document.createdAt !== undefined && typeof document.createdAt !== 'string') {
    fail('INVALID_FORMAT', 'createdAt must be a string')
  }
  if (document.updatedAt !== undefined && typeof document.updatedAt !== 'string') {
    fail('INVALID_FORMAT', 'updatedAt must be a string')
  }
  return { version: VAULT_FILE_VERSION, lockMode, kdf, cipher }
}

/** Build a brand-new encrypted document and return the session key with it. */
export function createVaultDocument(password, payload, meta = {}) {
  const salt = createSalt()
  const kdf = {
    algo: KDF_DEFAULTS.algo,
    N: KDF_DEFAULTS.N,
    r: KDF_DEFAULTS.r,
    p: KDF_DEFAULTS.p,
    keyLength: KDF_DEFAULTS.keyLength,
    salt: encodeBase64(salt),
  }
  const key = deriveKey(password, salt, kdf)
  const now = meta.now ?? new Date().toISOString()
  const lockMode = LOCK_MODES.includes(meta.lockMode) ? meta.lockMode : 'password'
  const document = {
    version: VAULT_FILE_VERSION,
    lockMode,
    kdf,
    cipher: encryptPayload(key, payload),
    createdAt: meta.createdAt ?? now,
    updatedAt: now,
  }
  return { document, key }
}

/** Re-encrypt a payload with an existing session key and document header. */
export function sealVaultDocument(key, document, payload, updatedAt) {
  validateVaultDocument(document)
  return {
    ...document,
    cipher: encryptPayload(key, payload),
    updatedAt: updatedAt ?? new Date().toISOString(),
  }
}

/** Open an existing document. Returns the derived key so the session can save again. */
export function openVaultDocument(document, password) {
  const header = validateVaultDocument(document)
  const salt = header.kdf.salt
  const key = deriveKey(password, salt, header.kdf)
  const payload = decryptPayload(key, header.cipher)
  return { key, payload }
}

/** `cred_` + 16 hex chars; collisions are checked by the caller. */
export function randomId(prefix = 'cred') {
  return `${prefix}_${randomBytes(8).toString('hex')}`
}
