// The vault store: one encrypted JSON file on disk, a session key held only in
// this process, and the operations the panel and the agent tools share.
//
// Security rules enforced here (not in the UI, so tools cannot bypass them):
//   * until unlock() succeeds, every read and write throws VAULT_LOCKED;
//   * the plaintext payload and the derived key never leave memory;
//   * list() returns metadata only, never the password field;
//   * reveal() writes its audit line *before* returning plaintext and refuses
//     to return it if the audit cannot be written;
//   * exec() injects the credential into a child process environment, then
//     masks every known vault password in stdout/stderr and logs an audit line;
//   * lock() overwrites the key buffer with zeroes.
import { spawn } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, readFileSync, unlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import path from 'node:path'
import {
  VAULT_FILE_VERSION,
  VaultCryptoError,
  createVaultDocument,
  openVaultDocument,
  randomId,
  sealVaultDocument,
  validateVaultDocument,
} from './crypto.js'
import { writeJsonAtomicSync, writeFileAtomicSync } from './atomic.js'
import { commandSummary, createAuditEntry, redactText, serializeAuditEntry } from './redact.js'
import { entryFromFrontmatterText } from './frontmatter.js'

export class VaultError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'VaultError'
    this.code = code
  }
}

export const VAULT_DEFAULTS = Object.freeze({
  lockAfterMinutes: 15,
  execTimeoutMs: 120000,
  outputCapBytes: 64 * 1024,
  minPasswordLength: 8,
})

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/
// Overwriting these would let a credential change how the child resolves or
// loads code, or break the command outright. Refuse instead of surprising the
// caller.
const BLOCKED_ENV = new Set([
  'PATH',
  'PATHEXT',
  'COMSPEC',
  'SYSTEMROOT',
  'SYSTEMDRIVE',
  'WINDIR',
  'HOME',
  'USERPROFILE',
  'APPDATA',
  'LOCALAPPDATA',
  'TEMP',
  'TMP',
  'NODE_OPTIONS',
  'NODE_PATH',
  'NODE_EXTRA_CA_CERTS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'BASH_ENV',
  'ENV',
  'PYTHONPATH',
  'PYTHONSTARTUP',
  'PERL5OPT',
  'RUBYOPT',
  'GEM_HOME',
])

function fail(code, message) {
  throw new VaultError(code, message)
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function clampInteger(value, fallback, min, max) {
  const n = Number(value)
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, Math.round(n)))
}

export function normalizeEnvVar(value) {
  const name = String(value ?? '').trim()
  if (!ENV_NAME.test(name)) {
    fail('INVALID_ENV_VAR', 'envVar must match [A-Za-z_][A-Za-z0-9_]*')
  }
  if (BLOCKED_ENV.has(name.toUpperCase())) {
    fail('INVALID_ENV_VAR', `refusing to overwrite process-control variable ${name}`)
  }
  return name
}

export function defaultEnvVar(entry) {
  const basis = String(entry?.site || entry?.username || entry?.id || 'secret')
    .replace(/^[A-Za-z]+:\/\//, '')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase()
    .slice(0, 32)
  return `VAULT_${basis || 'SECRET'}`
}

function requiredText(value, field) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    fail('INVALID_ENTRY', `${field} is required`)
  }
  return value.trim()
}

function normalizeTags(value) {
  const source = Array.isArray(value) ? value : typeof value === 'string' ? value.split(',') : []
  const seen = new Set()
  const tags = []
  for (const raw of source) {
    const tag = String(raw ?? '').trim().toLowerCase()
    if (tag.length === 0 || seen.has(tag)) continue
    if (tag.length > 40) fail('INVALID_ENTRY', 'a tag must be at most 40 characters')
    seen.add(tag)
    tags.push(tag)
    if (tags.length >= 20) break
  }
  return tags
}

// Usage notes are deliberately non-secret documentation the user writes about a
// credential: what it is for, where it is used, how to use it and when to rotate
// it. They live in the encrypted payload and may be returned by list(). The one
// hard rule is that they must never carry the password; nothing in the vault
// ever copies a secret into them.
export const USAGE_FIELDS = Object.freeze(['what', 'where', 'how', 'rotate'])
const USAGE_MAX_LENGTH = 2000

/** The four usage fields, always present, empty string when unknown. */
export function usageOf(entry) {
  const source = isPlainObject(entry?.usage) ? entry.usage : {}
  const usage = {}
  for (const field of USAGE_FIELDS) {
    usage[field] = typeof source[field] === 'string' ? source[field] : ''
  }
  return usage
}

/** True when at least one usage field is filled in; the "缺说明" test. */
export function hasUsage(entry) {
  const usage = usageOf(entry)
  return USAGE_FIELDS.some((field) => usage[field].length > 0)
}

/**
 * Validate and trim a usage object. Returns null when nothing is filled in, so
 * an empty edit deletes the field instead of storing four empty strings.
 */
export function normalizeUsage(value) {
  if (value === null || value === undefined) return null
  if (!isPlainObject(value)) fail('INVALID_ENTRY', 'usage must be an object with what/where/how/rotate')
  const usage = {}
  for (const field of USAGE_FIELDS) {
    const raw = value[field]
    if (raw === undefined || raw === null) continue
    if (typeof raw !== 'string') fail('INVALID_ENTRY', `usage.${field} must be a string`)
    const text = raw.trim()
    if (text.length === 0) continue
    usage[field] = text.length > USAGE_MAX_LENGTH ? text.slice(0, USAGE_MAX_LENGTH) : text
  }
  return Object.keys(usage).length > 0 ? usage : null
}

function usageContainsPassword(usage, password) {
  if (!isPlainObject(usage) || typeof password !== 'string' || password.length === 0) return false
  for (const field of USAGE_FIELDS) {
    const text = usage[field]
    if (typeof text === 'string' && text.includes(password)) return true
  }
  return false
}

function meta(entry) {
  // Exactly the public metadata contract. Do not add notes or envVar here:
  // the agent-facing list must not grow into an information leak. `usage` is
  // allowed on purpose: it is user-written, non-secret documentation, and the
  // agent needs it to know how to use a credential.
  return {
    id: entry.id,
    site: entry.site,
    username: entry.username,
    tags: Array.isArray(entry.tags) ? [...entry.tags] : [],
    usage: usageOf(entry),
    updatedAt: entry.updatedAt,
  }
}

function assertEntryShape(entry) {
  return (
    isPlainObject(entry) &&
    typeof entry.id === 'string' &&
    entry.id.length > 0 &&
    typeof entry.site === 'string' &&
    typeof entry.username === 'string' &&
    typeof entry.password === 'string'
  )
}

/** Build the changed fields for a new or existing entry, validating each. */
function prepareFields(source, existing) {
  const input = isPlainObject(source) ? source : {}
  const has = (key) => Object.prototype.hasOwnProperty.call(input, key)
  const out = {}

  if (!existing || has('site')) out.site = requiredText(input.site, 'site')
  if (!existing || has('username')) out.username = requiredText(input.username, 'username')

  if (!existing || has('password')) {
    if (typeof input.password !== 'string') fail('INVALID_ENTRY', 'password must be a string')
    if (input.password.length === 0) {
      if (!existing) fail('INVALID_ENTRY', 'password is required')
      // An empty password on edit means "keep the current one"; the panel never
      // has to round-trip a plaintext secret through the browser.
    } else {
      out.password = input.password
    }
  }

  if (has('tags')) out.tags = normalizeTags(input.tags)
  if (has('envVar')) {
    const value = String(input.envVar ?? '').trim()
    out.envVar = value.length === 0 ? null : normalizeEnvVar(value)
  }
  if (has('notes')) {
    const value = String(input.notes ?? '').trim()
    out.notes = value.length === 0 ? null : value.slice(0, 4000)
  }
  if (has('usage')) out.usage = normalizeUsage(input.usage)

  return out
}

function runChild({ command, envVar, secret, timeoutMs, spawnImpl, outputCapBytes }) {
  return new Promise((resolve) => {
    let child
    try {
      child = spawnImpl(command, {
        shell: true,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        // The secret exists only in this child's environment. It is visible to
        // the child and to anything the child itself starts, which is the point.
        env: { ...process.env, [envVar]: secret },
      })
    } catch (error) {
      resolve({ exitCode: null, stdout: '', stderr: String(error?.message ?? error), timedOut: false, spawnError: true })
      return
    }

    let stdout = ''
    let stderr = ''
    let outBytes = 0
    let errBytes = 0
    let settled = false
    let timedOut = false
    let timer = null

    const finish = (exitCode, spawnError = false) => {
      if (settled) return
      settled = true
      if (timer) clearTimeout(timer)
      resolve({
        exitCode: Number.isInteger(exitCode) ? exitCode : null,
        stdout,
        stderr,
        timedOut,
        spawnError,
      })
    }

    const append = (chunk, target) => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8')
      if (target === 'out') {
        const room = outputCapBytes - outBytes
        if (room <= 0) return
        const part = buffer.length > room ? buffer.subarray(0, room) : buffer
        stdout += part.toString('utf8')
        outBytes += part.length
      } else {
        const room = outputCapBytes - errBytes
        if (room <= 0) return
        const part = buffer.length > room ? buffer.subarray(0, room) : buffer
        stderr += part.toString('utf8')
        errBytes += part.length
      }
    }

    child.stdout?.on('data', (chunk) => append(chunk, 'out'))
    child.stderr?.on('data', (chunk) => append(chunk, 'err'))
    child.on('error', (error) => {
      stderr += String(error?.message ?? error)
      finish(null, true)
    })
    child.on('close', (code) => finish(code))

    timer = setTimeout(() => {
      timedOut = true
      try {
        child.kill('SIGKILL')
      } catch {}
      // Some shells ignore SIGKILL while a grandchild owns the console; stop
      // waiting after a short grace period and report the timeout.
      const guard = setTimeout(() => finish(null), 2000)
      if (typeof guard.unref === 'function') guard.unref()
    }, timeoutMs)
    if (typeof timer.unref === 'function') timer.unref()
  })
}

export class SecretVault {
  constructor(options = {}) {
    const dir = options.dir ? path.resolve(String(options.dir)) : path.join(homedir(), '.dsh', 'secret-vault')
    this.dir = dir
    this.vaultPath = options.vaultPath ? path.resolve(String(options.vaultPath)) : path.join(dir, 'vault.json')
    this.auditPath = options.auditPath ? path.resolve(String(options.auditPath)) : path.join(dir, 'vault-audit.jsonl')
    this.now = typeof options.now === 'function' ? options.now : Date.now
    this.spawnImpl = typeof options.spawnImpl === 'function' ? options.spawnImpl : spawn

    const lockMinutes = options.lockAfterMinutes === undefined ? VAULT_DEFAULTS.lockAfterMinutes : Number(options.lockAfterMinutes)
    this.lockAfterMs =
      options.lockAfterMs !== undefined
        ? Math.max(0, Number(options.lockAfterMs) || 0)
        : Number.isFinite(lockMinutes)
          ? Math.max(0, Math.round(lockMinutes * 60000))
          : VAULT_DEFAULTS.lockAfterMinutes * 60000
    this.execTimeoutMs = clampInteger(options.execTimeoutMs, VAULT_DEFAULTS.execTimeoutMs, 1000, 600000)
    this.outputCapBytes = clampInteger(options.outputCapBytes, VAULT_DEFAULTS.outputCapBytes, 1024, 1024 * 1024)

    this.key = null
    this.payload = null
    this.document = null
    // Mode is a hint until the document is read; it never changes crypto by
    // itself. `device` additionally disables idle auto-lock (the Host is meant
    // to stay unlocked so agent tools keep working).
    this.lockMode = options.lockMode === 'device' ? 'device' : 'password'
    this.lastUsedAt = 0
    this.failedUnlocks = 0
  }

  nowIso() {
    return new Date(this.now()).toISOString()
  }

  isUnlocked() {
    return this.key !== null && this.payload !== null
  }

  status() {
    this.autoLock()
    const exists = existsSync(this.vaultPath)
    let version = null
    let readable = false
    let lockMode = this.lockMode
    if (exists) {
      try {
        const document = this.readDocument()
        version = document.version
        lockMode = document.lockMode === 'device' ? 'device' : 'password'
        readable = true
      } catch {
        readable = false
      }
    }
    const entries = this.isUnlocked() ? this.payload.entries : []
    const withUsage = entries.filter((entry) => hasUsage(entry)).length
    return {
      ok: true,
      exists,
      readable,
      version,
      lockMode,
      unlocked: this.isUnlocked(),
      entryCount: entries.length,
      usageCount: withUsage,
      missingUsageCount: entries.length - withUsage,
      lockAfterMinutes: lockMode === 'device' ? 0 : this.lockAfterMs > 0 ? Math.round(this.lockAfterMs / 60000) : 0,
      failedUnlocks: this.failedUnlocks,
      vaultPath: this.vaultPath,
      auditPath: this.auditPath,
    }
  }

  readDocument() {
    if (!existsSync(this.vaultPath)) fail('VAULT_NOT_FOUND', 'no vault has been created yet')
    let raw
    try {
      raw = readFileSync(this.vaultPath, 'utf8')
    } catch (error) {
      fail('VAULT_CORRUPT', `cannot read the vault file: ${error?.message ?? error}`)
    }
    let document
    try {
      document = JSON.parse(raw)
    } catch {
      fail('VAULT_CORRUPT', 'vault file is not valid JSON')
    }
    try {
      validateVaultDocument(document)
    } catch (error) {
      if (error instanceof VaultCryptoError) fail(error.code, error.message)
      throw error
    }
    return document
  }

  assertPassword(password) {
    if (typeof password !== 'string' || password.length === 0) {
      fail('EMPTY_PASSWORD', 'master password is required')
    }
    return password
  }

  isStrongEnough(password) {
    return typeof password === 'string' && password.length >= VAULT_DEFAULTS.minPasswordLength
  }

  init(password, options = {}) {
    if (existsSync(this.vaultPath)) fail('VAULT_EXISTS', 'a vault already exists in this directory')
    const lockMode = options.lockMode === 'device' ? 'device' : 'password'
    this.assertPassword(password)
    if (lockMode !== 'device' && !this.isStrongEnough(password)) {
      fail('WEAK_PASSWORD', `master password must be at least ${VAULT_DEFAULTS.minPasswordLength} characters`)
    }
    const payload = { version: VAULT_FILE_VERSION, entries: [] }
    const { document, key } = createVaultDocument(password, payload, { now: this.nowIso(), lockMode })
    writeJsonAtomicSync(this.vaultPath, document)
    this.key = key
    this.payload = payload
    this.document = document
    this.lockMode = lockMode
    this.lastUsedAt = this.now()
    this.failedUnlocks = 0
    this.safeAudit({ action: 'init', reason: lockMode })
    return this.status()
  }

  unlock(password) {
    if (this.isUnlocked()) return this.status()
    this.assertPassword(password)
    const document = this.readDocument()
    let opened
    try {
      opened = openVaultDocument(document, password)
    } catch (error) {
      if (error instanceof VaultCryptoError && error.code === 'WRONG_PASSWORD') {
        this.failedUnlocks += 1
        this.safeAudit({ action: 'unlock-failed', reason: 'wrong master password' })
        fail('WRONG_PASSWORD', 'wrong master password (or the vault file is damaged)')
      }
      if (error instanceof VaultCryptoError) fail(error.code, error.message)
      throw error
    }
    if (!isPlainObject(opened.payload) || !Array.isArray(opened.payload.entries)) {
      fail('VAULT_CORRUPT', 'decrypted payload is not a vault')
    }
    for (const entry of opened.payload.entries) {
      if (!assertEntryShape(entry)) fail('VAULT_CORRUPT', 'vault contains an invalid entry')
    }
    this.key = opened.key
    this.payload = opened.payload
    this.document = document
    this.lockMode = document.lockMode === 'device' ? 'device' : 'password'
    this.lastUsedAt = this.now()
    this.failedUnlocks = 0
    this.safeAudit({ action: 'unlock', reason: this.lockMode })
    return this.status()
  }

  lock(reason = 'manual') {
    const wasUnlocked = this.isUnlocked()
    if (this.key) {
      // Best-effort key hygiene: overwrite the bytes before dropping the reference.
      this.key.fill(0)
    }
    this.key = null
    this.payload = null
    this.document = null
    if (wasUnlocked) this.safeAudit({ action: 'lock', reason })
    return this.status()
  }

  /**
   * Re-encrypt the whole vault under a different master secret and mode.
   * Used to migrate password↔device. Requires an unlocked vault; writes a
   * `.bak` of the previous file, then the new file atomically.
   *
   * The returned handle is intentionally two-phase so the caller can roll back
   * when a *second* file (config.json) fails to write:
   *   - `rollback()` restores the exact previous bytes and in-memory key/mode;
   *   - `finalize()` zeroes the retained previous key after both writes succeed.
   * If neither is called, the new state is already live on disk.
   */
  switchMasterKey(secret, lockMode) {
    this.assertUnlocked()
    if (typeof secret !== 'string' || secret.length === 0) fail('INVALID_ENTRY', 'a master secret is required to switch modes')
    if (lockMode !== 'device' && lockMode !== 'password') fail('INVALID_LOCK_MODE', 'lockMode must be "device" or "password"')
    if (lockMode === 'password' && !this.isStrongEnough(secret)) {
      fail('WEAK_PASSWORD', `master password must be at least ${VAULT_DEFAULTS.minPasswordLength} characters`)
    }

    const previousRaw = readFileSync(this.vaultPath, 'utf8')
    const previousDocument = this.document
    const previousKey = Buffer.from(this.key)
    const previousMode = this.lockMode
    const { document, key } = createVaultDocument(secret, this.payload, { now: this.nowIso(), lockMode })

    writeFileAtomicSync(`${this.vaultPath}.bak`, previousRaw)
    writeJsonAtomicSync(this.vaultPath, document)
    this.key.fill(0)
    this.key = key
    this.document = document
    this.lockMode = lockMode

    let settled = false
    return {
      rollback: () => {
        if (settled) return
        settled = true
        writeFileAtomicSync(this.vaultPath, previousRaw)
        if (this.key) this.key.fill(0)
        this.key = previousKey
        this.document = previousDocument
        this.lockMode = previousMode
      },
      finalize: () => {
        if (settled) return
        settled = true
        previousKey.fill(0)
      },
    }
  }

  /**
   * Assert that the re-encrypted payload is readable before a caller deletes the
   * temporary `.bak`. This is deliberately a metadata-only check: it must not
   * reveal passwords or write audit records during a mode switch.
   */
  assertEntriesReadable() {
    this.assertUnlocked()
    for (const entry of this.payload.entries) {
      if (!assertEntryShape(entry)) fail('VAULT_CORRUPT', 'the switched vault contains an invalid entry')
    }
    return this.payload.entries.length
  }

  /**
   * Delete the temporary `vault.json.bak` after a verified mode switch. Failures
   * are returned to the caller so they can be surfaced instead of silently
   * leaving a copy encrypted with the previous key behind.
   */
  removeMigrationBackup() {
    const file = `${this.vaultPath}.bak`
    if (!existsSync(file)) return { removed: false }
    try {
      unlinkSync(file)
      return { removed: true }
    } catch (error) {
      return { removed: false, error: `cannot delete ${path.basename(file)}: ${error?.message ?? error}` }
    }
  }

  autoLock() {
    // Device mode is explicitly "unlocked by default": idle auto-lock would
    // silently put the vault back behind a prompt the Host cannot answer.
    if (this.lockMode === 'device') return false
    if (!this.isUnlocked() || this.lockAfterMs <= 0) return false
    if (this.now() - this.lastUsedAt < this.lockAfterMs) return false
    this.lock('auto')
    return true
  }

  assertUnlocked() {
    this.autoLock()
    if (!this.isUnlocked()) {
      fail('VAULT_LOCKED', 'the vault is locked; unlock it in the Secret vault panel first')
    }
    this.lastUsedAt = this.now()
  }

  secretList() {
    if (!this.isUnlocked()) return []
    return this.payload.entries.map((entry) => entry.password).filter((value) => typeof value === 'string' && value.length > 0)
  }

  getEntry(id) {
    const wanted = String(id ?? '')
    const entry = this.payload.entries.find((item) => item.id === wanted)
    if (!entry) fail('NOT_FOUND', `no credential with id ${wanted || '(empty)'}`)
    return entry
  }

  persist() {
    if (!this.isUnlocked() || !this.document) fail('VAULT_LOCKED', 'the vault is locked')
    const document = sealVaultDocument(this.key, this.document, this.payload, this.nowIso())
    writeJsonAtomicSync(this.vaultPath, document)
    this.document = document
  }

  list() {
    this.assertUnlocked()
    return this.payload.entries
      .map(meta)
      .sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)))
  }

  _save(source, action) {
    this.assertUnlocked()
    const input = isPlainObject(source) ? source : {}
    const existing = input.id ? this.getEntry(input.id) : null
    const fields = prepareFields(input, existing)
    const effectivePassword = Object.prototype.hasOwnProperty.call(fields, 'password') ? fields.password : existing?.password
    const usageToCheck = Object.prototype.hasOwnProperty.call(fields, 'usage')
      ? fields.usage
      : existing && Object.prototype.hasOwnProperty.call(fields, 'password')
        ? usageOf(existing)
        : null
    if (usageContainsPassword(usageToCheck, effectivePassword)) {
      fail('USAGE_CONTAINS_PASSWORD', 'usage notes must not contain the credential password')
    }
    const now = this.nowIso()

    let entry
    if (existing) {
      entry = { ...existing, ...fields, updatedAt: now }
      if (fields.envVar === null) delete entry.envVar
      if (fields.notes === null) delete entry.notes
      if (fields.usage === null) delete entry.usage
      if (!assertEntryShape(entry)) fail('INVALID_ENTRY', 'entry is invalid after update')
      this.payload = {
        ...this.payload,
        entries: this.payload.entries.map((item) => (item.id === entry.id ? entry : item)),
      }
    } else {
      entry = {
        id: randomId(),
        site: fields.site,
        username: fields.username,
        password: fields.password,
        tags: fields.tags ?? [],
        createdAt: now,
        updatedAt: now,
      }
      if (fields.envVar) entry.envVar = fields.envVar
      if (fields.notes) entry.notes = fields.notes
      if (fields.usage) entry.usage = fields.usage
      this.payload = { ...this.payload, entries: [...this.payload.entries, entry] }
    }

    this.persist()
    this.safeAudit({
      action,
      credentialId: entry.id,
      site: entry.site,
      username: entry.username,
    })
    return { ok: true, entry: meta(entry) }
  }

  save(source) {
    const updating = isPlainObject(source) && typeof source.id === 'string' && source.id.length > 0
    return this._save(source, updating ? 'update' : 'add')
  }

  update(source) {
    if (!isPlainObject(source) || !source.id) fail('INVALID_REQUEST', 'id is required to update an entry')
    return this._save(source, 'update')
  }

  remove(id) {
    this.assertUnlocked()
    const wanted = String(id ?? '')
    const existing = this.getEntry(wanted)
    this.payload = {
      ...this.payload,
      entries: this.payload.entries.filter((item) => item.id !== wanted),
    }
    this.persist()
    this.safeAudit({ action: 'remove', credentialId: existing.id, site: existing.site, username: existing.username })
    return { ok: true, removed: true, id: wanted }
  }

  reveal(id) {
    this.assertUnlocked()
    const entry = this.getEntry(id)
    let audit
    try {
      audit = this.appendAudit({
        action: 'reveal',
        credentialId: entry.id,
        site: entry.site,
        username: entry.username,
      })
    } catch (error) {
      // Fail closed: no plaintext without an audit line.
      fail('AUDIT_FAILED', `refusing to reveal without an audit record: ${error?.message ?? error}`)
    }
    return {
      ok: true,
      entry: {
        id: entry.id,
        site: entry.site,
        username: entry.username,
        password: entry.password,
        tags: Array.isArray(entry.tags) ? [...entry.tags] : [],
        envVar: entry.envVar ?? defaultEnvVar(entry),
        notes: entry.notes ?? '',
        usage: usageOf(entry),
        createdAt: entry.createdAt,
        updatedAt: entry.updatedAt,
      },
      auditWritten: true,
      auditAt: audit.at,
    }
  }

  importText(text) {
    const draft = entryFromFrontmatterText(text)
    return this._save(draft, 'import')
  }

  async exec(source) {
    const input = isPlainObject(source) ? source : {}
    const credentialId = String(input.id ?? input.credentialId ?? '')
    const command = typeof input.command === 'string' ? input.command : ''
    if (!credentialId) fail('INVALID_REQUEST', 'credential id is required')
    if (command.trim().length === 0) fail('INVALID_REQUEST', 'command is required')

    this.assertUnlocked()
    const entry = this.getEntry(credentialId)
    const envVar = normalizeEnvVar(input.envVar || entry.envVar || defaultEnvVar(entry))
    const timeoutMs = clampInteger(input.timeoutMs, this.execTimeoutMs, 1000, 600000)
    const secrets = this.secretList()
    const summary = commandSummary(redactText(command, secrets).text)
    const started = this.now()
    this.lastUsedAt = started

    const child = await runChild({
      command,
      envVar,
      secret: entry.password,
      timeoutMs,
      spawnImpl: this.spawnImpl,
      outputCapBytes: this.outputCapBytes,
    })

    const stdout = redactText(child.stdout, secrets)
    const stderr = redactText(child.stderr, secrets)
    const redacted = stdout.hits + stderr.hits
    const exitCode = Number.isInteger(child.exitCode) ? child.exitCode : null
    const ok = exitCode === 0 && !child.timedOut && !child.spawnError

    let auditWritten = false
    let auditAt = null
    let auditError = null
    try {
      const audit = this.appendAudit({
        action: 'exec',
        credentialId: entry.id,
        site: entry.site,
        username: entry.username,
        envVar,
        command: summary,
        exitCode,
        redacted,
        ok,
        reason: child.timedOut ? 'timed out' : child.spawnError ? 'spawn failed' : undefined,
      })
      auditWritten = true
      auditAt = audit.at
    } catch (error) {
      // The command already ran; report the result but tell the caller the
      // audit line is missing instead of pretending everything is fine.
      auditError = String(error?.message ?? error)
    }
    this.lastUsedAt = this.now()

    return {
      ok,
      exitCode,
      timedOut: Boolean(child.timedOut),
      stdout: stdout.text,
      stderr: stderr.text,
      redacted,
      envVar,
      durationMs: Math.max(0, this.now() - started),
      auditWritten,
      auditAt,
      auditError,
    }
  }

  appendAudit(fields) {
    const record = createAuditEntry({ at: this.nowIso(), ...fields }, this.secretList())
    mkdirSync(this.dir, { recursive: true, mode: 0o700 })
    appendFileSync(this.auditPath, serializeAuditEntry(record), { encoding: 'utf8', mode: 0o600 })
    return record
  }

  safeAudit(fields) {
    try {
      return this.appendAudit(fields)
    } catch {
      return null
    }
  }
}
