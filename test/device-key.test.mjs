import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import {
  DEVICE_KEY_BYTES,
  DPAPI_KEY_FILE,
  DEVICE_KEY_FILE,
  DeviceKeyError,
  DeviceKeyStore,
  createDpapiAdapter,
} from '../lib/device-key.js'

function harness(t, options = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'dsh-device-key-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return { dir, store: new DeviceKeyStore({ dir, platform: 'linux', acl: () => {}, ...options }) }
}

/** Reversible fake DPAPI: the stored blob is obviously not the raw key. */
function xorAdapter() {
  const MASK = 0x5a
  const flip = (buffer) => {
    const out = Buffer.from(buffer)
    for (let i = 0; i < out.length; i += 1) out[i] ^= MASK
    return out
  }
  return { protect: flip, unprotect: flip }
}

test('keyfile mode creates a random 32-byte key and reloads it', (t) => {
  const { dir, store } = harness(t)
  const { key, protection } = store.create()
  assert.equal(protection, 'keyfile')
  assert.equal(key.length, DEVICE_KEY_BYTES)
  assert.equal(store.protection(), 'keyfile')
  assert.equal(existsSync(path.join(dir, DEVICE_KEY_FILE)), true)
  assert.equal(existsSync(path.join(dir, DPAPI_KEY_FILE)), false)
  if (process.platform !== 'win32') assert.equal(statSync(path.join(dir, DEVICE_KEY_FILE)).mode & 0o777, 0o600)

  assert.deepEqual(store.load(), key)
  assert.equal(store.secret(), key.toString('hex'))

  // A different store instance (Host restart) loads the same key.
  const reloaded = new DeviceKeyStore({ dir, platform: 'linux', acl: () => {} })
  assert.deepEqual(reloaded.load(), key)
  assert.equal(reloaded.protection(), 'keyfile')

  // A second creation must not reuse the key.
  store.remove()
  const second = store.create()
  assert.notEqual(second.key.toString('hex'), key.toString('hex'))
})

test('DPAPI is preferred on Windows when it works, with no plaintext key left behind', (t) => {
  const { dir, store } = harness(t, { platform: 'win32', dpapi: xorAdapter() })
  const { key, protection } = store.create()
  assert.equal(protection, 'dpapi')
  assert.equal(store.protection(), 'dpapi')
  assert.equal(existsSync(path.join(dir, DPAPI_KEY_FILE)), true)
  assert.equal(existsSync(path.join(dir, DEVICE_KEY_FILE)), false, 'dpapi mode must not leave a plaintext key')
  const blob = readFileSync(path.join(dir, DPAPI_KEY_FILE))
  assert.notDeepEqual(blob, key, 'the stored DPAPI blob is not the raw key')
  assert.deepEqual(store.load(), key)

  const reloaded = new DeviceKeyStore({ dir, platform: 'win32', dpapi: xorAdapter(), acl: () => {} })
  assert.deepEqual(reloaded.load(), key)
})

test('a DPAPI failure falls back to a keyfile and records why', (t) => {
  const broken = {
    protect() {
      throw new Error('Unable to find type [System.Security.Cryptography.ProtectedData]')
    },
    unprotect() {
      throw new Error('unused')
    },
  }
  const { dir, store } = harness(t, { platform: 'win32', dpapi: broken })
  const { key, protection } = store.create()
  assert.equal(protection, 'keyfile')
  assert.equal(store.protection(), 'keyfile')
  assert.equal(existsSync(path.join(dir, DEVICE_KEY_FILE)), true)
  assert.match(store.lastFallbackReason, /Unable to find type/)
  assert.deepEqual(store.load(), key)
})

test('non-Windows never attempts DPAPI', (t) => {
  let called = false
  const adapter = {
    protect() {
      called = true
      return Buffer.alloc(40)
    },
    unprotect() {
      return Buffer.alloc(32)
    },
  }
  const { store } = harness(t, { platform: 'linux', dpapi: adapter })
  assert.equal(store.create().protection, 'keyfile')
  assert.equal(called, false)
})

test('an unreadable DPAPI blob or a damaged keyfile is an explicit error', (t) => {
  const { dir, store } = harness(t, { platform: 'win32', dpapi: xorAdapter() })
  store.create()
  const failingLoad = new DeviceKeyStore({
    dir,
    platform: 'win32',
    acl: () => {},
    dpapi: {
      protect: (key) => key,
      unprotect() {
        throw new Error('DPAPI says no')
      },
    },
  })
  assert.throws(() => failingLoad.load(), (error) => error instanceof DeviceKeyError && error.code === 'DEVICE_KEY_UNREADABLE')

  const { dir: dir2, store: store2 } = harness(t)
  writeFileSync(path.join(dir2, DEVICE_KEY_FILE), Buffer.from('too short'))
  assert.throws(() => store2.load(), (error) => error.code === 'DEVICE_KEY_UNREADABLE')
})

test('missing key returns null instead of throwing', (t) => {
  const { store } = harness(t)
  assert.equal(store.load(), null)
  assert.equal(store.protection(), null)
  assert.equal(store.exists(), false)
})

test('real DPAPI round-trips the key on this Windows host', (t) => {
  if (process.platform !== 'win32') {
    t.skip('DPAPI is Windows-only')
    return
  }
  const adapter = createDpapiAdapter()
  const key = randomBytes(DEVICE_KEY_BYTES)
  let blob
  try {
    blob = adapter.protect(key)
  } catch (error) {
    // A machine without the ProtectedData assembly cannot run this test; the
    // fallback branch above is the contract then.
    if (error.code === 'DPAPI_UNAVAILABLE') {
      t.skip(`DPAPI unavailable here: ${error.message}`)
      return
    }
    throw error
  }
  assert.ok(blob.length > DEVICE_KEY_BYTES, 'DPAPI output is an opaque envelope, not the key')
  assert.deepEqual(adapter.unprotect(blob), key)
})
