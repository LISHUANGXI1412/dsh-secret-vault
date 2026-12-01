// Device key: the secret that lets the vault unlock itself at Host startup.
//
// The key is 32 random bytes, created once when the user enables device mode and
// never shown to anyone. Two ways to keep it, in order of preference:
//
//   dpapi   (Windows only, preferred) — encrypt with DPAPI under the current
//           Windows user via powershell.exe, then store the opaque blob. Only
//           that Windows account can unprotect it. Every PowerShell call MUST
//           load System.Security first: on Windows PowerShell 5.1 the
//           ProtectedData type is not available until `Add-Type -AssemblyName
//           System.Security` runs (verified on 5.1.26100; without it the call
//           fails with "Unable to find type").
//   keyfile (fallback, and every non-Windows platform) — a plaintext 32-byte
//           file with mode 0600 (POSIX) / a best-effort restrictive ACL
//           (Windows). Honest status reports `protection: "keyfile"`.
//
// This is deliberately weaker than a master password: it protects against
// accidental leaks (logs, backups, sending the folder to someone), not against
// someone who can act as the same OS user. The panel states that explicitly.
import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync } from 'node:fs'
import path from 'node:path'
import { writeFileAtomicSync } from './atomic.js'

export const DEVICE_KEY_BYTES = 32
export const DEVICE_KEY_FILE = 'device-key.bin'
export const DPAPI_KEY_FILE = 'device-key.dpapi.bin'

export class DeviceKeyError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'DeviceKeyError'
    this.code = code
  }
}

const DPAPI_PROTECT_SCRIPT = [
  "$ErrorActionPreference='Stop'",
  'Add-Type -AssemblyName System.Security',
  '$raw=[Console]::In.ReadToEnd()',
  '$bytes=[Convert]::FromBase64String($raw.Trim())',
  '$out=[System.Security.Cryptography.ProtectedData]::Protect($bytes,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
  '[Console]::Out.Write([Convert]::ToBase64String($out))',
].join(';')

const DPAPI_UNPROTECT_SCRIPT = [
  "$ErrorActionPreference='Stop'",
  'Add-Type -AssemblyName System.Security',
  '$raw=[Console]::In.ReadToEnd()',
  '$bytes=[Convert]::FromBase64String($raw.Trim())',
  '$out=[System.Security.Cryptography.ProtectedData]::Unprotect($bytes,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
  '[Console]::Out.Write([Convert]::ToBase64String($out))',
].join(';')

/**
 * DPAPI adapter. Both directions take/return Buffers and throw DeviceKeyError on
 * any failure; the caller falls back to a keyfile (create) or reports the vault
 * as unreadable (load) — it never silently pretends to have a key.
 */
export function createDpapiAdapter(options = {}) {
  const run = typeof options.execFileSyncImpl === 'function' ? options.execFileSyncImpl : execFileSync
  const powershell = options.powershellPath || 'powershell.exe'
  const timeout = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 20000

  function invoke(script, input, action) {
    let stdout
    try {
      stdout = run(powershell, ['-NoProfile', '-NonInteractive', '-Command', script], {
        input: Buffer.isBuffer(input) ? input.toString('base64') : String(input),
        encoding: 'utf8',
        timeout,
        windowsHide: true,
        maxBuffer: 4 * 1024 * 1024,
      })
    } catch (error) {
      const detail = String(error?.stderr || error?.message || error)
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 300)
      throw new DeviceKeyError('DPAPI_UNAVAILABLE', `DPAPI ${action} failed: ${detail || 'powershell unavailable'}`)
    }
    const text = String(stdout ?? '').trim()
    if (!text) throw new DeviceKeyError('DPAPI_UNAVAILABLE', `DPAPI ${action} returned no data`)
    const buffer = Buffer.from(text, 'base64')
    if (buffer.length === 0) throw new DeviceKeyError('DPAPI_UNAVAILABLE', `DPAPI ${action} returned an empty blob`)
    return buffer
  }

  return {
    protect(key) {
      return invoke(DPAPI_PROTECT_SCRIPT, key, 'protect')
    },
    unprotect(blob) {
      return invoke(DPAPI_UNPROTECT_SCRIPT, blob, 'unprotect')
    },
  }
}

/** Best-effort Windows ACL: remove inheritance and grant only the current user. */
export function restrictWindowsAcl(filePath, options = {}) {
  const run = typeof options.execFileSyncImpl === 'function' ? options.execFileSyncImpl : execFileSync
  const user = options.username || process.env.USERNAME
  if (!user) return false
  try {
    run('icacls', [filePath, '/inheritance:r', '/grant:r', `${user}:F`], {
      stdio: 'ignore',
      timeout: 10000,
      windowsHide: true,
    })
    return true
  } catch {
    // Best effort only: the file already has 0600 semantics on POSIX; on Windows
    // a missing icacls must not stop the vault from working.
    return false
  }
}

function validKey(buffer) {
  return Buffer.isBuffer(buffer) && buffer.length === DEVICE_KEY_BYTES
}

export class DeviceKeyStore {
  /**
   * @param options.dir - vault directory holding the key files.
   * @param options.platform - defaults to process.platform.
   * @param options.dpapi - adapter override; `null` disables DPAPI. Tests inject
   *   a fake here to exercise both the DPAPI and the fallback branch.
   * @param options.acl - ACL callback override (tests pass a no-op).
   */
  constructor(options = {}) {
    const dir = options.dir ? path.resolve(String(options.dir)) : ''
    if (!dir) throw new DeviceKeyError('INVALID_DIR', 'device key store requires a directory')
    this.dir = dir
    this.platform = String(options.platform ?? process.platform)
    this.keyPath = path.join(dir, DEVICE_KEY_FILE)
    this.dpapiPath = path.join(dir, DPAPI_KEY_FILE)
    this.dpapi = options.dpapi === undefined ? createDpapiAdapter(options) : options.dpapi
    this.acl = typeof options.acl === 'function' ? options.acl : (file) => restrictWindowsAcl(file, options)
    /** Why the last create() fell back from DPAPI to a keyfile (diagnostics only). */
    this.lastFallbackReason = null
  }

  exists() {
    return existsSync(this.dpapiPath) || existsSync(this.keyPath)
  }

  /** Honest protection of the stored key: dpapi, keyfile, or null if absent. */
  protection() {
    if (existsSync(this.dpapiPath)) return 'dpapi'
    if (existsSync(this.keyPath)) return 'keyfile'
    return null
  }

  /**
   * Create the device key. Tries DPAPI on Windows first; any failure is logged
   * into `lastFallbackReason` and the plaintext keyfile is used instead.
   * @returns {{ key: Buffer, protection: 'dpapi' | 'keyfile' }}
   */
  create() {
    const key = randomBytes(DEVICE_KEY_BYTES)
    mkdirSync(this.dir, { recursive: true, mode: 0o700 })
    this.lastFallbackReason = null

    if (this.platform === 'win32' && this.dpapi) {
      try {
        const protectedBlob = this.dpapi.protect(key)
        if (!Buffer.isBuffer(protectedBlob) || protectedBlob.length === 0) {
          throw new DeviceKeyError('DPAPI_BAD_BLOB', 'DPAPI returned an empty blob')
        }
        writeFileAtomicSync(this.dpapiPath, protectedBlob)
        // Never keep a plaintext copy next to a DPAPI-protected key. If it
        // cannot be removed, fail the DPAPI path instead of claiming `dpapi`
        // while a readable keyfile is still sitting beside it.
        try {
          unlinkSync(this.keyPath)
        } catch (error) {
          if (error?.code !== 'ENOENT') {
            throw new DeviceKeyError('DEVICE_KEY_CLEANUP_FAILED', `cannot remove the plaintext device key: ${error?.message ?? error}`)
          }
        }
        return { key, protection: 'dpapi' }
      } catch (error) {
        this.lastFallbackReason = String(error?.message ?? error)
        try {
          unlinkSync(this.dpapiPath)
        } catch (cleanupError) {
          if (cleanupError?.code !== 'ENOENT') {
            throw new DeviceKeyError('DEVICE_KEY_CLEANUP_FAILED', `cannot remove the DPAPI device key: ${cleanupError?.message ?? cleanupError}`)
          }
        }
      }
    }

    writeFileAtomicSync(this.keyPath, key)
    try {
      chmodSync(this.keyPath, 0o600)
    } catch {}
    if (this.platform === 'win32') {
      try {
        this.acl(this.keyPath)
      } catch {}
    }
    return { key, protection: 'keyfile' }
  }

  /**
   * Load and validate the device key.
   * @returns {Buffer | null} the 32-byte key, or null when no key file exists.
   * @throws {DeviceKeyError} when a key exists but cannot be decrypted/validated;
   *   silently returning null here would let startup degrade into a locked vault
   *   with no explanation.
   */
  load() {
    if (existsSync(this.dpapiPath)) {
      const blob = readFileSync(this.dpapiPath)
      let key
      try {
        key = Buffer.from(this.dpapi.unprotect(blob))
      } catch (error) {
        throw new DeviceKeyError('DEVICE_KEY_UNREADABLE', `cannot unprotect the DPAPI device key: ${error?.message ?? error}`)
      }
      if (!validKey(key)) throw new DeviceKeyError('DEVICE_KEY_UNREADABLE', 'the DPAPI device key has an unexpected size')
      return key
    }
    if (!existsSync(this.keyPath)) return null
    const key = readFileSync(this.keyPath)
    if (!validKey(key)) throw new DeviceKeyError('DEVICE_KEY_UNREADABLE', 'the device key file has an unexpected size')
    return key
  }

  /** Vault master secret for device mode: the raw key as lowercase hex. */
  secret() {
    const key = this.load()
    return key === null ? null : key.toString('hex')
  }

  /**
   * Remove both key files. Failures are reported, not swallowed: after leaving
   * device mode the key file must not silently survive next to the vault.
   * @returns {{ ok: boolean, removed: string[], failed: { file: string, error: string }[] }}
   */
  remove() {
    const removed = []
    const failed = []
    for (const file of [this.dpapiPath, this.keyPath]) {
      if (!existsSync(file)) continue
      try {
        unlinkSync(file)
        removed.push(path.basename(file))
      } catch (error) {
        failed.push({ file: path.basename(file), error: String(error?.message ?? error) })
      }
    }
    return { ok: failed.length === 0, removed, failed }
  }
}
