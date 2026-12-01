import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { SecretVault } from '../lib/vault.js'
import { DeviceKeyStore, DEVICE_KEY_FILE, DPAPI_KEY_FILE } from '../lib/device-key.js'
import { LockModeController } from '../lib/lock-mode.js'
import { readLockConfig, writeLockConfig } from '../lib/config.js'
import { createVaultDocument } from '../lib/crypto.js'
import { writeJsonAtomicSync } from '../lib/atomic.js'

const MASTER = 'correct-horse-battery-staple'
const NEW_PASSWORD = 'a-brand-new-master-password'

function harness(t, options = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'dsh-lock-mode-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let now = Date.parse('2026-01-01T00:00:00.000Z')
  const vault = new SecretVault({ dir, now: () => now, lockAfterMs: options.lockAfterMs ?? 0 })
  const deviceKeyStore = new DeviceKeyStore({ dir, platform: 'linux', acl: () => {} })
  const controller = new LockModeController({ vault, deviceKeyStore, ...(options.controller || {}) })
  const vaultPath = path.join(dir, 'vault.json')
  return {
    dir,
    vault,
    deviceKeyStore,
    controller,
    vaultPath,
    configPath: path.join(dir, 'config.json'),
    rawVault: () => readFileSync(vaultPath, 'utf8'),
    advance(ms) {
      now += ms
    },
  }
}

function seedPasswordVault(h) {
  h.vault.init(MASTER)
  h.vault.save({ site: 'https://api.example.com', username: 'alice', password: 'secret-one', usage: { what: 'first' } })
  h.vault.save({ site: 'https://other.example', username: 'bob', password: 'secret-two', tags: ['work'] })
  return h.vault.list()
}

function freshVault(dir) {
  return new SecretVault({ dir, lockAfterMs: 0 })
}

test('a missing config means password mode and no auto-unlock', (t) => {
  const h = harness(t)
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'password' })
  const config = h.controller.getConfig()
  assert.equal(config.lockMode, 'password')
  assert.equal(config.protection, null)
  assert.equal(config.exists, false)
  assert.equal(config.autoUnlock, false)
  assert.deepEqual(h.controller.autoUnlock(), { attempted: false, unlocked: false, lockMode: 'password' })
  assert.throws(() => h.vault.list(), (error) => error.code === 'VAULT_LOCKED')
})

test('config.json round-trips and a corrupt config falls back to password', (t) => {
  const h = harness(t)
  assert.deepEqual(writeLockConfig(h.dir, { lockMode: 'device', protection: 'dpapi' }), { lockMode: 'device', protection: 'dpapi' })
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'device', protection: 'dpapi' })

  writeFileSync(h.configPath, '{not json')
  const fallback = readLockConfig(h.dir)
  assert.equal(fallback.lockMode, 'password')
  assert.equal(fallback.corrupt, true)
  h.controller.setMode({ mode: 'password', password: NEW_PASSWORD }) // no vault: just rewrites config
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'password' })
})

test('device mode creates an empty vault that auto-unlocks on startup', (t) => {
  const h = harness(t)
  const config = h.controller.setMode({ mode: 'device' })
  assert.equal(config.lockMode, 'device')
  assert.equal(config.protection, 'keyfile')
  assert.equal(config.unlocked, true)
  assert.equal(config.autoUnlock, true)
  assert.equal(config.lockAfterMinutes, 0)
  assert.equal(existsSync(h.vaultPath), true)
  assert.equal(existsSync(path.join(h.dir, DEVICE_KEY_FILE)), true)
  assert.equal(existsSync(path.join(h.dir, DPAPI_KEY_FILE)), false)
  assert.equal(h.vault.status().lockMode, 'device')
  assert.deepEqual(h.vault.list(), [])

  // Simulate a Host restart: a new vault instance with the same directory.
  const vault = freshVault(h.dir)
  const store = new DeviceKeyStore({ dir: h.dir, platform: 'linux', acl: () => {} })
  const controller = new LockModeController({ vault, deviceKeyStore: store })
  const auto = controller.autoUnlock()
  assert.equal(auto.unlocked, true)
  assert.equal(auto.protection, 'keyfile')
  assert.equal(vault.status().lockMode, 'device')
  assert.deepEqual(vault.list(), [])
})

test('migrating a password vault to device mode keeps every entry and removes the temporary .bak', (t) => {
  const h = harness(t)
  const before = seedPasswordVault(h)
  h.vault.lock()
  const oldRaw = h.rawVault()

  const config = h.controller.setMode({ mode: 'device', password: MASTER })
  assert.equal(config.lockMode, 'device')
  assert.equal(config.protection, 'keyfile')
  assert.equal(config.unlocked, true)

  // Entries (including usage notes) are untouched by re-encryption.
  assert.deepEqual(h.vault.list(), before)
  assert.equal(h.vault.reveal(before[0].id).entry.password, 'secret-one')

  // The document now declares device mode, and the old password no longer opens it.
  const document = JSON.parse(h.rawVault())
  assert.equal(document.lockMode, 'device')
  assert.notEqual(h.rawVault(), oldRaw)
  assert.equal(existsSync(`${h.vaultPath}.bak`), false)
  const reopened = freshVault(h.dir)
  assert.throws(() => reopened.unlock(MASTER), (error) => error.code === 'WRONG_PASSWORD')

  // Host restart path: device key unlocks and list returns the same entries.
  const restartVault = freshVault(h.dir)
  const restartStore = new DeviceKeyStore({ dir: h.dir, platform: 'linux', acl: () => {} })
  const controller = new LockModeController({ vault: restartVault, deviceKeyStore: restartStore })
  assert.equal(controller.autoUnlock().unlocked, true)
  assert.deepEqual(restartVault.list(), before)
})

test('a failed migration leaves the original vault and password mode intact', (t) => {
  const h = harness(t)
  const before = seedPasswordVault(h)
  h.vault.lock()
  const raw = h.rawVault()

  // Wrong master password: fail before any write.
  assert.throws(() => h.controller.setMode({ mode: 'device', password: 'wrong-password' }), (error) => error.code === 'WRONG_PASSWORD')
  assert.equal(h.rawVault(), raw)
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'password' })
  assert.equal(h.deviceKeyStore.protection(), null, 'no device key is left behind')

  // Missing password while locked: refuse instead of silently converting.
  assert.throws(() => h.controller.setMode({ mode: 'device' }), (error) => error.code === 'VAULT_LOCKED')
  assert.equal(h.rawVault(), raw)
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'password' })

  // The original password still opens the untouched file with all entries.
  const reopened = freshVault(h.dir)
  reopened.unlock(MASTER)
  assert.deepEqual(reopened.list(), before)
})

test('a config write failure rolls the re-encryption back (all-or-nothing)', (t) => {
  const h = harness(t, {
    controller: {
      writeConfig() {
        throw new Error('disk full while writing config.json')
      },
    },
  })
  const before = seedPasswordVault(h)
  const raw = h.rawVault()

  assert.throws(() => h.controller.setMode({ mode: 'device', password: MASTER }), /disk full/)
  assert.equal(h.rawVault(), raw, 'the vault file is restored byte for byte')
  assert.equal(h.vault.status().lockMode, 'password')
  assert.equal(readLockConfig(h.dir).lockMode, 'password')
  assert.equal(h.deviceKeyStore.protection(), null, 'the freshly created device key is removed')

  const reopened = freshVault(h.dir)
  reopened.unlock(MASTER)
  assert.deepEqual(reopened.list(), before)
})

test('a failed device init leaves no unlocked session and no orphan vault', (t) => {
  let writes = 0
  const h = harness(t, {
    controller: {
      writeConfig(dir, config) {
        writes += 1
        // Let the pending marker land, then fail the final write after init.
        if (writes >= 2) throw new Error('disk full while writing config.json')
        return writeLockConfig(dir, config)
      },
    },
  })

  assert.throws(() => h.controller.setMode({ mode: 'device' }), /disk full/)
  assert.ok(writes >= 2, 'the final config write (after init) failed')
  assert.equal(h.vault.status().exists, false)
  assert.equal(h.vault.status().unlocked, false)
  assert.equal(existsSync(h.vaultPath), false)
  assert.equal(existsSync(path.join(h.dir, DEVICE_KEY_FILE)), false)
  // The old bug let this save re-create a device-encrypted vault whose key was
  // already deleted. It must fail while locked instead.
  assert.throws(() => h.vault.save({ site: 'https://later.example', username: 'u', password: 'later-secret' }), (error) => error.code === 'VAULT_LOCKED')
  assert.equal(existsSync(h.vaultPath), false)
})

test('startup heals a pending device switch from the vault document', (t) => {
  const h = harness(t)
  const before = seedPasswordVault(h)
  h.vault.lock()
  const key = h.deviceKeyStore.create().key
  const protection = h.deviceKeyStore.protection()
  // Simulate the crash after `switchMasterKey` but before the final config
  // write: config still says pending, the vault document already says device.
  writeLockConfig(h.dir, { lockMode: 'device', protection, pending: true })
  h.vault.unlock(MASTER)
  const switched = h.vault.switchMasterKey(key.toString('hex'), 'device')
  switched.finalize()

  const vault = freshVault(h.dir)
  const controller = new LockModeController({
    vault,
    deviceKeyStore: new DeviceKeyStore({ dir: h.dir, platform: 'linux', acl: () => {} }),
  })
  const auto = controller.autoUnlock()
  assert.equal(auto.unlocked, true)
  assert.equal(auto.recovered, true)
  assert.deepEqual(vault.list(), before)
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'device', protection })
})

test('startup heals a corrupt config from the vault document', (t) => {
  const h = harness(t)
  const before = seedPasswordVault(h)
  h.controller.setMode({ mode: 'device', password: MASTER })
  writeFileSync(h.configPath, '{not json')

  const vault = freshVault(h.dir)
  const controller = new LockModeController({
    vault,
    deviceKeyStore: new DeviceKeyStore({ dir: h.dir, platform: 'linux', acl: () => {} }),
  })
  const auto = controller.autoUnlock()
  assert.equal(auto.unlocked, true)
  assert.equal(auto.recovered, true)
  assert.deepEqual(vault.list(), before)
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'device', protection: 'keyfile' })
})

test('startup repairs a pending switch that never reached the vault', (t) => {
  const h = harness(t)
  h.vault.init(MASTER)
  writeLockConfig(h.dir, { lockMode: 'device', protection: 'keyfile', pending: true })

  const vault = freshVault(h.dir)
  const controller = new LockModeController({
    vault,
    deviceKeyStore: new DeviceKeyStore({ dir: h.dir, platform: 'linux', acl: () => {} }),
  })
  const auto = controller.autoUnlock()
  assert.equal(auto.attempted, false)
  assert.equal(auto.unlocked, false)
  assert.equal(auto.lockMode, 'password')
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'password' })
})

test('startup heals a device vault whose config is missing', (t) => {
  const h = harness(t)
  const before = seedPasswordVault(h)
  h.controller.setMode({ mode: 'device', password: MASTER })
  rmSync(h.configPath)

  const vault = freshVault(h.dir)
  const controller = new LockModeController({
    vault,
    deviceKeyStore: new DeviceKeyStore({ dir: h.dir, platform: 'linux', acl: () => {} }),
  })
  const auto = controller.autoUnlock()
  assert.equal(auto.unlocked, true)
  assert.equal(auto.recovered, true)
  assert.deepEqual(vault.list(), before)
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'device', protection: 'keyfile' })
})

test('switching back to password mode re-encrypts and deletes the device key', (t) => {
  const h = harness(t)
  const before = seedPasswordVault(h)
  h.controller.setMode({ mode: 'device', password: MASTER })
  assert.equal(h.deviceKeyStore.protection(), 'keyfile')

  const config = h.controller.setMode({ mode: 'password', password: NEW_PASSWORD })
  assert.equal(config.lockMode, 'password')
  assert.equal(config.protection, null)
  assert.equal(config.autoUnlock, false)
  assert.equal(readLockConfig(h.dir).lockMode, 'password')
  assert.equal(h.deviceKeyStore.protection(), null)
  assert.equal(existsSync(path.join(h.dir, DEVICE_KEY_FILE)), false)
  assert.equal(existsSync(`${h.vaultPath}.bak`), false)
  assert.deepEqual(h.vault.list(), before)

  const reopened = freshVault(h.dir)
  reopened.unlock(NEW_PASSWORD)
  assert.deepEqual(reopened.list(), before)
  assert.throws(() => freshVault(h.dir).unlock(MASTER), (error) => error.code === 'WRONG_PASSWORD')
  // Old device key can no longer open it either.
  assert.throws(() => freshVault(h.dir).unlock(h.deviceKeyStore.secret() ?? 'gone'), (error) => error.code === 'WRONG_PASSWORD' || error.code === 'EMPTY_PASSWORD')
})

test('leaving device mode needs a strong new password', (t) => {
  const h = harness(t)
  h.controller.setMode({ mode: 'device' })
  assert.throws(() => h.controller.setMode({ mode: 'password', password: 'short' }), (error) => error.code === 'WEAK_PASSWORD')
  assert.equal(readLockConfig(h.dir).lockMode, 'device')
  assert.equal(h.vault.status().unlocked, true)
})

test('device mode disables idle auto-lock', (t) => {
  const h = harness(t, { lockAfterMs: 1000 })
  h.vault.init(MASTER)
  h.controller.setMode({ mode: 'device', password: MASTER })
  h.advance(10 * 60 * 1000)
  assert.equal(h.vault.autoLock(), false)
  assert.equal(h.vault.status().unlocked, true)
  assert.equal(h.vault.status().lockAfterMinutes, 0)
})

test('a pre-device-mode vault file (no lockMode field) still opens as password mode', (t) => {
  const h = harness(t)
  const payload = {
    version: 1,
    entries: [{ id: 'cred_legacy', site: 'https://legacy.example', username: 'old', password: 'legacy-secret' }],
  }
  const { document } = createVaultDocument(MASTER, payload)
  delete document.lockMode
  writeJsonAtomicSync(h.vaultPath, document)

  const vault = freshVault(h.dir)
  vault.unlock(MASTER)
  assert.equal(vault.status().lockMode, 'password')
  assert.equal(vault.list()[0].site, 'https://legacy.example')
  assert.equal(vault.reveal('cred_legacy').entry.password, 'legacy-secret')
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'password' })
})

test('auto-unlock reports a diagnosis instead of throwing when the key is missing', (t) => {
  const h = harness(t)
  h.controller.setMode({ mode: 'device' })
  h.deviceKeyStore.remove()

  const vault = freshVault(h.dir)
  const store = new DeviceKeyStore({ dir: h.dir, platform: 'linux', acl: () => {} })
  const controller = new LockModeController({ vault, deviceKeyStore: store })
  const auto = controller.autoUnlock()
  assert.equal(auto.lockMode, 'device')
  assert.equal(auto.unlocked, false)
  assert.match(auto.error, /device key/i)
  assert.equal(vault.status().unlocked, false)
  assert.equal(controller.getConfig().protection, null)
  assert.equal(controller.getConfig().deviceKeyMissing, true)
})

test('leaving device mode reports a device key that could not be deleted', (t) => {
  const h = harness(t)
  h.controller.setMode({ mode: 'device' })
  const keyPath = path.join(h.dir, DEVICE_KEY_FILE)
  rmSync(keyPath, { force: true })
  mkdirSync(keyPath)
  const config = h.controller.setMode({ mode: 'password', password: NEW_PASSWORD })
  assert.equal(config.lockMode, 'password')
  assert.match(config.deviceKeyRemoveError, /device key/i)
  assert.equal(config.deviceKeyMissing, false)
})

test('setMode rejects unknown modes without touching the config', (t) => {
  const h = harness(t)
  assert.throws(() => h.controller.setMode({ mode: 'nope' }), (error) => error.code === 'INVALID_LOCK_MODE')
  assert.deepEqual(readLockConfig(h.dir), { lockMode: 'password' })
})

test('device config reports honest protection from the key store', (t) => {
  const h = harness(t)
  h.controller.setMode({ mode: 'device' })
  assert.equal(h.controller.getConfig().protection, 'keyfile')
  // Simulate a dpapi-protected key on this platform: status must follow the file.
  h.deviceKeyStore.remove()
  h.deviceKeyStore.dpapi = { protect: (key) => Buffer.concat([Buffer.from('dpapi:'), key]), unprotect: (blob) => blob.subarray(6) }
  h.deviceKeyStore.platform = 'win32'
  h.deviceKeyStore.create()
  assert.equal(h.deviceKeyStore.protection(), 'dpapi')
  assert.equal(h.controller.getConfig().protection, 'dpapi')
})
