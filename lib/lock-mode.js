// Lock-mode orchestration: config.json + device key + vault re-encryption.
//
// Three invariants matter here:
//   1. A mode switch is all-or-nothing. The re-encrypted vault is written first
//      (atomically, with a .bak of the previous file), then config.json. If the
//      config write fails, the vault is rolled back to its exact previous bytes
//      and the in-memory key/mode are restored, so a failed migration never
//      leaves credentials readable by neither the old password nor the new key.
//   2. Switching an existing password vault to device mode needs ONE unlock (the
//      caller may pass the master password in the same request). Switching back
//      needs a new master password, because the old one was never stored.
//   3. Reading is backward compatible: a vault.json without a lockMode field is
//      a password vault, and config.json missing means password mode.
import { existsSync, unlinkSync } from 'node:fs'
import path from 'node:path'
import { readLockConfig, writeLockConfig } from './config.js'
import { VAULT_DEFAULTS, VaultError } from './vault.js'

export const DEVICE_MODE_LOCK_AFTER_MINUTES = 0

function fail(code, message) {
  throw new VaultError(code, message)
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export class LockModeController {
  constructor(options = {}) {
    if (!options.vault) throw new Error('lock mode controller requires a vault instance')
    if (!options.deviceKeyStore) throw new Error('lock mode controller requires a device key store')
    this.vault = options.vault
    this.deviceKeyStore = options.deviceKeyStore
    // Injectable for tests (failure-path rollback), defaults to the real file.
    this.readConfig = typeof options.readConfig === 'function' ? options.readConfig : readLockConfig
    this.writeConfig = typeof options.writeConfig === 'function' ? options.writeConfig : writeLockConfig
  }

  /** Panel-facing configuration; contains no secret. */
  getConfig() {
    const stored = this.readConfig(this.vault.dir)
    const status = this.vault.status()
    const protection = stored.lockMode === 'device' ? this.deviceKeyStore.protection() || stored.protection || null : null
    return {
      ok: true,
      lockMode: stored.lockMode,
      protection,
      exists: status.exists,
      readable: status.readable,
      unlocked: status.unlocked,
      entryCount: status.entryCount,
      autoUnlock: stored.lockMode === 'device',
      // Device mode must not idle-lock, otherwise the whole point is lost.
      lockAfterMinutes: stored.lockMode === 'device' ? DEVICE_MODE_LOCK_AFTER_MINUTES : status.lockAfterMinutes,
      vaultPath: this.vault.vaultPath,
      configPath: path.join(this.vault.dir, 'config.json'),
    }
  }

  /**
   * Startup path: unlock silently when config says device mode.
   * Never throws; returns a diagnosis the Host can log once.
   */
  autoUnlock() {
    const stored = this.readConfig(this.vault.dir)
    if (stored.lockMode !== 'device') return { attempted: false, unlocked: false, lockMode: stored.lockMode }
    if (!existsSync(this.vault.vaultPath)) {
      return { attempted: true, unlocked: false, lockMode: 'device', reason: 'vault-missing' }
    }
    try {
      const key = this.deviceKeyStore.load()
      if (key === null) throw new VaultError('DEVICE_KEY_MISSING', 'device mode is configured but no device key exists')
      this.vault.unlock(key.toString('hex'))
      return { attempted: true, unlocked: true, lockMode: 'device', protection: this.deviceKeyStore.protection() }
    } catch (error) {
      return {
        attempted: true,
        unlocked: false,
        lockMode: 'device',
        protection: this.deviceKeyStore.protection(),
        error: String(error?.message ?? error),
      }
    }
  }

  /**
   * Switch modes. Request shape: `{ mode: 'device' | 'password', password? }`.
   * Always returns the new config; throws (with the vault untouched and the
   * previous mode intact) on any failure.
   */
  setMode(request) {
    const input = isPlainObject(request) ? request : {}
    const mode = String(input.mode ?? '')
    if (mode !== 'device' && mode !== 'password') fail('INVALID_LOCK_MODE', 'mode must be "device" or "password"')
    const password = typeof input.password === 'string' ? input.password : ''
    return mode === 'device' ? this._enableDevice(password) : this._disableDevice(password)
  }

  _enableDevice(password) {
    const vault = this.vault
    const exists = existsSync(vault.vaultPath)
    // Migrating a password vault requires one successful unlock first. The
    // panel collects the master password and sends it with this same call.
    if (exists && !vault.isUnlocked()) {
      if (password.length === 0) fail('VAULT_LOCKED', 'unlock the vault once (master password) before switching to device mode')
      vault.unlock(password)
    }

    let createdKey = false
    let key = this.deviceKeyStore.load()
    if (key === null) {
      key = this.deviceKeyStore.create().key
      createdKey = true
    }
    const secret = key.toString('hex')
    const protection = this.deviceKeyStore.protection()
    let switched = null
    let createdVault = false
    try {
      if (exists) {
        switched = vault.switchMasterKey(secret, 'device')
      } else {
        vault.init(secret, { lockMode: 'device' })
        createdVault = true
      }
      this.writeConfig(vault.dir, { lockMode: 'device', protection })
      if (switched) switched.finalize()
    } catch (error) {
      if (switched) switched.rollback()
      if (createdVault) {
        try {
          unlinkSync(vault.vaultPath)
        } catch {}
      }
      if (createdKey) this.deviceKeyStore.remove()
      throw error
    }
    vault.safeAudit({ action: 'lock-mode', reason: 'device', protection: protection ?? undefined })
    return this.getConfig()
  }

  _disableDevice(password) {
    const vault = this.vault
    if (!vault.isStrongEnough(password)) {
      fail('WEAK_PASSWORD', `a new master password of at least ${VAULT_DEFAULTS.minPasswordLength} characters is required to leave device mode`)
    }
    const exists = existsSync(vault.vaultPath)
    if (exists && !vault.isUnlocked()) {
      // No user prompt needed: in device mode the Host can unlock itself with
      // the device key it already has. Failure here means the key is gone, in
      // which case the vault genuinely cannot be re-encrypted.
      try {
        const key = this.deviceKeyStore.load()
        if (key === null) throw new VaultError('DEVICE_KEY_MISSING', 'no device key is available')
        vault.unlock(key.toString('hex'))
      } catch (error) {
        fail('VAULT_LOCKED', `cannot unlock the vault to leave device mode: ${error?.message ?? error}`)
      }
    }

    let switched = null
    try {
      if (exists) switched = vault.switchMasterKey(password, 'password')
      this.writeConfig(vault.dir, { lockMode: 'password' })
      if (switched) switched.finalize()
    } catch (error) {
      if (switched) switched.rollback()
      throw error
    }
    this.deviceKeyStore.remove()
    vault.safeAudit({ action: 'lock-mode', reason: 'password' })
    return this.getConfig()
  }
}
