import test from 'node:test'
import assert from 'node:assert/strict'
import {
  KDF_DEFAULTS,
  createSalt,
  createVaultDocument,
  decryptPayload,
  deriveKey,
  encryptPayload,
  openVaultDocument,
  validateVaultDocument,
} from '../lib/crypto.js'

const SECRET = 'correct horse battery staple 9f3a'

function key(byte = 7) {
  return Buffer.alloc(32, byte)
}

test('AES-256-GCM round-trips a JSON payload', () => {
  const payload = { version: 1, entries: [{ id: 'cred_1', password: SECRET }] }
  const cipher = encryptPayload(key(), payload)
  assert.equal(cipher.algo, 'aes-256-gcm')
  assert.equal(Buffer.from(cipher.iv, 'base64').length, 12)
  assert.equal(Buffer.from(cipher.tag, 'base64').length, 16)
  assert.ok(!JSON.stringify(cipher).includes(SECRET))
  assert.deepEqual(decryptPayload(key(), cipher), payload)
})

test('a fresh IV is used for every encryption', () => {
  const first = encryptPayload(key(), { a: 1 })
  const second = encryptPayload(key(), { a: 1 })
  assert.notEqual(first.iv, second.iv)
  assert.notEqual(first.ciphertext, second.ciphertext)
})

test('the wrong key fails GCM authentication instead of returning garbage', () => {
  const cipher = encryptPayload(key(1), { a: SECRET })
  assert.throws(
    () => decryptPayload(key(2), cipher),
    (error) => error.code === 'WRONG_PASSWORD' && /wrong master password/.test(error.message),
  )
})

test('tampered ciphertext or tag is rejected', () => {
  const cipher = encryptPayload(key(), { a: SECRET })
  const bytes = Buffer.from(cipher.ciphertext, 'base64')
  bytes[0] ^= 0xff
  assert.throws(() => decryptPayload(key(), { ...cipher, ciphertext: bytes.toString('base64') }), /wrong master password/)

  const tag = Buffer.from(cipher.tag, 'base64')
  tag[0] ^= 0xff
  assert.throws(() => decryptPayload(key(), { ...cipher, tag: tag.toString('base64') }), /wrong master password/)
})

test('scrypt derivation is deterministic per salt and different across salts', () => {
  const saltA = Buffer.alloc(16, 1)
  const saltB = Buffer.alloc(16, 2)
  const a1 = deriveKey('passphrase', saltA)
  const a2 = deriveKey('passphrase', saltA)
  const b = deriveKey('passphrase', saltB)
  assert.equal(a1.length, KDF_DEFAULTS.keyLength)
  assert.equal(a1.toString('hex'), a2.toString('hex'))
  assert.notEqual(a1.toString('hex'), b.toString('hex'))
  assert.notEqual(deriveKey('other', saltA).toString('hex'), a1.toString('hex'))
})

test('a document records per-vault salt and KDF parameters, and opens with the password', () => {
  const payload = { version: 1, entries: [] }
  const created = createVaultDocument('long-enough-password', payload, { now: '2026-01-01T00:00:00.000Z' })
  const document = created.document
  assert.equal(document.version, 1)
  assert.equal(document.kdf.algo, 'scrypt')
  assert.ok(document.kdf.N >= 16384)
  assert.ok(Buffer.from(document.kdf.salt, 'base64').length >= 16)
  assert.equal(document.cipher.algo, 'aes-256-gcm')
  assert.deepEqual(validateVaultDocument(document).version, 1)

  const opened = openVaultDocument(document, 'long-enough-password')
  assert.deepEqual(opened.payload, payload)
  assert.equal(opened.key.toString('hex'), created.key.toString('hex'))
})

test('opening a document with the wrong password fails', () => {
  const { document } = createVaultDocument('long-enough-password', { a: 1 })
  assert.throws(() => openVaultDocument(document, 'wrong-password'), (error) => error.code === 'WRONG_PASSWORD')
})

test('the version/KDF/cipher header is validated before decryption', () => {
  const { document } = createVaultDocument('long-enough-password', { a: 1 })
  assert.throws(() => validateVaultDocument({ ...document, version: 2 }), (error) => error.code === 'UNSUPPORTED_VERSION')
  assert.throws(() => validateVaultDocument({ ...document, kdf: { ...document.kdf, N: 1024 } }), (error) => error.code === 'INVALID_KDF')
  assert.throws(() => validateVaultDocument({ ...document, kdf: { ...document.kdf, N: 1 << 20 } }), (error) => error.code === 'INVALID_KDF')
  assert.throws(() => validateVaultDocument({ ...document, kdf: { ...document.kdf, salt: '' } }), (error) => error.code === 'INVALID_FORMAT')
  assert.throws(() => validateVaultDocument({ ...document, cipher: { ...document.cipher, iv: 'AAAA' } }), (error) => error.code === 'INVALID_FORMAT')
  assert.throws(() => validateVaultDocument(null), (error) => error.code === 'INVALID_FORMAT')
})

test('salt generation is random and 16 bytes', () => {
  const a = createSalt()
  const b = createSalt()
  assert.equal(a.length, 16)
  assert.notEqual(a.toString('hex'), b.toString('hex'))
})
