// Lock-mode orchestration: config.json + device key + vault re-encryption.
//
// Three invariants matter here:
//   1. A mode switch is recoverable across the two-file write. Before the vault
//      is re-encrypted, config.json is written with `pending: true`. The vault
//      document is the source of truth on the next start: `autoUnlock()` reads
//      it whenever config is missing, corrupt, pending, or disagrees with it.
//      That heals a crash between the vault.json and config.json writes.
//   2. Switching an existing password vault to device mode needs ONE unlock (the
//      caller may pass the master password in the same request). Switching back
//      needs a new master password, because the old one was never stored.
//   3. Reading is backward compatible: a vault.json without a lockMode field is
//      a password vault, and a missing config.json is password mode unless the
//      vault document says device (startup crash recovery).
import { existsSync, unlinkSync } from 'node:fs'
import path from 'node:path'
import { LOCK_MODE_FILE, readLockConfig, writeLockConfig } from './config.js'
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
    const keyProtection = this.deviceKeyStore.protection()
    return {
      ok: true,
      lockMode: stored.lockMode,
      // Never repeat a stale config value when the key file is gone: the panel
      // must not claim a protection that cannot currently unlock the vault.
      protection: stored.lockMode === 'device' ? keyProtection : null,
      deviceKeyMissing: stored.lockMode === 'device' && keyProtection === null,
      pending: stored.pending === true,
      exists: status.exists,
      readable: status.readable,
      unlocked: status.unlocked,
      entryCount: status.entryCount,
      autoUnlock: stored.lockMode === 'device',
      // Device mode must not idle-lock, otherwise the whole point is lost.
      lockAfterMinutes: stored.lockMode === 'device' ? DEVICE_MODE_LOCK_AFTER_MINUTES : status.lockAfterMinutes,
      vaultPath: this.vault.vaultPath,
      configPath: path.join(this.vault.dir, LOCK_MODE_FILE),
    }
  }

  /**
   * Startup path: unlock silently when the vault document says device mode.
   * Never throws; returns a diagnosis the Host can log once.
   *
   * config.json is a hint, not the truth: after a crash it can be missing,
   * corrupt, still `pending`, or belong to the previous side of a switch. The
   * vault document is always checked so the Host can self-heal that state.
   */
  autoUnlock() {
    const stored = this.readConfig(this.vault.dir)
    const configPresent = existsSync(path.join(this.vault.dir, LOCK_MODE_FILE))
    if (!existsSync(this.vault.vaultPath)) {
      if (stored.lockMode === 'device') {
        return { attempted: true, unlocked: false, lockMode: 'device', reason: 'vault-missing' }
      }
      return { attempted: false, unlocked: false, lockMode: stored.lockMode }
    }

    let document
    try {
      document = this.vault.readDocument()
    } catch (error) {
      return {
        attempted: stored.lockMode === 'device',
        unlocked: false,
        lockMode: stored.lockMode,
        error: String(error?.message ?? error),
      }
    }

    const documentMode = document.lockMode === 'device' ? 'device' : 'password'
    const needsRepair =
      !configPresent ||
      stored.corrupt === true ||
      stored.pending === true ||
      stored.lockMode !== documentMode

    if (documentMode === 'password') {
      if (!needsRepair) return { attempted: false, unlocked: false, lockMode: 'password' }
      const configError = this._repairConfig({ lockMode: 'password' })
      return {
        attempted: false,
        unlocked: false,
        lockMode: 'password',
        recovered: configError === null,
        ...(configError === null ? {} : { configError }),
      }
    }

    try {
      const key = this.deviceKeyStore.load()
      if (key === null) throw new VaultError('DEVICE_KEY_MISSING', 'device mode is configured but no device key exists')
      this.vault.unlock(key.toString('hex'))
      const protection = this.deviceKeyStore.protection()
      let configError = null
      if (needsRepair) {
        configError = this._repairConfig({ lockMode: 'device', protection })
      }
      return {
        attempted: true,
        unlocked: true,
        lockMode: 'device',
        protection,
        recovered: needsRepair && configError === null,
        ...(configError === null ? {} : { configError }),
      }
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
   * Always returns the new config; throws (with the vault and config restored,
   * or at least recoverable via the pending marker) on any failure.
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

    const previousConfig = this.readConfig(vault.dir)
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
    let backup = { removed: false }
    try {
      // Pending marker first: a crash before or after the vault write is
      // distinguishable on the next start because the vault document wins.
      this.writeConfig(vault.dir, { lockMode: 'device', protection, pending: true })
      if (exists) {
        switched = vault.switchMasterKey(secret, 'device')
      } else {
        vault.init(secret, { lockMode: 'device' })
        createdVault = true
      }
      vault.assertEntriesReadable()
      this.writeConfig(vault.dir, { lockMode: 'device', protection })
      if (switched) {
        backup = vault.removeMigrationBackup()
        switched.finalize()
      }
    } catch (error) {
      if (switched) {
        try {
          switched.rollback()
        } catch {
          // The rollback itself failed; drop the in-memory key rather than
          // leaving a session that may no longer match the file on disk.
          vault.lock('rollback')
        }
      } else {
        // No previous session can be restored here (init failure or a failed
        // pending write): clear the in-memory key before removing any file.
        vault.lock('rollback')
      }
      if (createdVault) {
        try {
          unlinkSync(vault.vaultPath)
        } catch {}
      }
      if (createdKey) {
        const removal = this.deviceKeyStore.remove()
        if (!removal.ok && error && typeof error === 'object') {
          const warning = `also failed to delete the device key: ${removal.failed.map((item) => item.file).join(', ')}`
          error.deviceKeyRemoveError = warning
          try {
            error.message = `${error.message} (${warning})`
          } catch {}
        }
      }
      this._restoreConfig(previousConfig)
      throw error
    }
    vault.safeAudit({ action: 'lock-mode', reason: 'device', protection: protection ?? undefined })
    const result = this.getConfig()
    if (backup.error) result.backupRemoveError = backup.error
    return result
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

    const previousConfig = this.readConfig(vault.dir)
    let switched = null
    let backup = { removed: false }
    try {
      this.writeConfig(vault.dir, { lockMode: 'password', pending: true })
      if (exists) switched = vault.switchMasterKey(password, 'password')
      if (exists) vault.assertEntriesReadable()
      this.writeConfig(vault.dir, { lockMode: 'password' })
      if (switched) {
        backup = vault.removeMigrationBackup()
        switched.finalize()
      }
    } catch (error) {
      if (switched) {
        try {
          switched.rollback()
        } catch {
          vault.lock('rollback')
        }
      } else {
        vault.lock('rollback')
      }
      this._restoreConfig(previousConfig)
      throw error
    }

    // Deletion failures are surfaced to the caller; never silently leave a key
    // next to a password vault.
    const removal = this.deviceKeyStore.remove()
    const result = this.getConfig()
    if (backup.error) result.backupRemoveError = backup.error
    if (!removal.ok) {
      result.deviceKeyRemoveError = `failed to remove device key: ${removal.failed.map((item) => item.file).join(', ')}`
      vault.safeAudit({ action: 'lock-mode', reason: 'device-key-remove-failed' })
    } else {
      vault.safeAudit({ action: 'lock-mode', reason: 'password' })
    }
    return result
  }

  _repairConfig(config) {
    try {
      this.writeConfig(this.vault.dir, config)
      return null
    } catch (error) {
      return String(error?.message ?? error)
    }
  }

  _restoreConfig(previous) {
    if (!isPlainObject(previous)) return
    const config = previous.lockMode === 'device'
      ? { lockMode: 'device', ...(previous.protection ? { protection: previous.protection } : {}) }
      : { lockMode: 'password' }
    this._repairConfig(config)
  }
}
