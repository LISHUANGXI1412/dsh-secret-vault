import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { SecretVault, defaultEnvVar, normalizeEnvVar } from '../lib/vault.js'

const MASTER = 'correct-horse-battery-staple'
const SECRET = 'S3cr3t-P@ssw0rd-9f3a'

function harness(t, options = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'dsh-secret-vault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let now = Date.parse('2026-01-01T00:00:00.000Z')
  const vault = new SecretVault({
    dir,
    now: () => now,
    lockAfterMs: 0,
    execTimeoutMs: 30000,
    ...options,
  })
  return {
    dir,
    vault,
    advance(ms) {
      now += ms
      return now
    },
    now() {
      return now
    },
    auditLines() {
      const file = path.join(dir, 'vault-audit.jsonl')
      if (!existsSync(file)) return []
      return readFileSync(file, 'utf8')
        .split('\n')
        .filter(Boolean)
        .map((line) => JSON.parse(line))
    },
  }
}

function seed(t, options = {}) {
  const h = harness(t, options)
  h.vault.init(MASTER)
  const saved = h.vault.save({
    site: 'https://api.example.com',
    username: 'alice',
    password: SECRET,
    envVar: 'EXAMPLE_TOKEN',
    tags: ['work', 'api'],
  })
  return { ...h, id: saved.entry.id }
}

test('every read and write is refused while locked', async (t) => {
  const h = harness(t)
  const refused = (error) => error.code === 'VAULT_LOCKED'
  assert.throws(() => h.vault.list(), refused)
  assert.throws(() => h.vault.save({ site: 'x', username: 'y', password: 'z' }), refused)
  assert.throws(() => h.vault.reveal('cred_x'), refused)
  assert.throws(() => h.vault.remove('cred_x'), refused)
  assert.throws(() => h.vault.importText('---\nsite: x\nusername: y\npassword: z\n---'), refused)
  await assert.rejects(h.vault.exec({ id: 'cred_x', command: 'echo hi' }), refused)
  assert.equal(h.vault.status().unlocked, false)
  assert.equal(h.vault.status().exists, false)
})

test('init creates an encrypted file, not a plaintext one', async (t) => {
  const h = harness(t)
  const status = h.vault.init(MASTER)
  assert.equal(status.exists, true)
  assert.equal(status.unlocked, true)
  assert.equal(status.entryCount, 0)
  assert.equal(status.version, 1)

  const raw = readFileSync(path.join(h.dir, 'vault.json'), 'utf8')
  assert.ok(!raw.includes(MASTER))
  const document = JSON.parse(raw)
  assert.equal(document.version, 1)
  assert.equal(document.kdf.algo, 'scrypt')
  assert.ok(Buffer.from(document.kdf.salt, 'base64').length >= 16)
  assert.equal(document.cipher.algo, 'aes-256-gcm')
})

test('init rejects weak passwords and a second vault in the same directory', (t) => {
  const h = harness(t)
  assert.throws(() => h.vault.init('short'), (error) => error.code === 'WEAK_PASSWORD')
  h.vault.init(MASTER)
  assert.throws(() => h.vault.init(MASTER), (error) => error.code === 'VAULT_EXISTS')
})

test('list returns metadata only 鈥?never the password or notes', (t) => {
  const h = seed(t)
  const [entry] = h.vault.list()
  assert.deepEqual(Object.keys(entry).sort(), ['id', 'site', 'tags', 'updatedAt', 'usage', 'username'])
  assert.equal(entry.id, h.id)
  assert.equal(entry.site, 'https://api.example.com')
  assert.deepEqual(entry.tags, ['work', 'api'])
  assert.deepEqual(entry.usage, { what: '', where: '', how: '', rotate: '' })
  assert.ok(!JSON.stringify(entry).includes(SECRET))
})

test('the secret is encrypted at rest', (t) => {
  const h = seed(t)
  const raw = readFileSync(path.join(h.dir, 'vault.json'), 'utf8')
  assert.ok(!raw.includes(SECRET))
  assert.ok(!raw.includes('api.example.com'))
  const audit = readFileSync(path.join(h.dir, 'vault-audit.jsonl'), 'utf8')
  assert.ok(!audit.includes(SECRET))
})

test('lock zeroes the session key; unlock with the right password restores it', (t) => {
  const h = seed(t)
  assert.equal(h.vault.status().unlocked, true)
  h.vault.lock()
  assert.equal(h.vault.status().unlocked, false)
  assert.throws(() => h.vault.list(), (error) => error.code === 'VAULT_LOCKED')

  const status = h.vault.unlock(MASTER)
  assert.equal(status.unlocked, true)
  assert.equal(status.entryCount, 1)
  assert.equal(status.failedUnlocks, 0)
})

test('a wrong password does not unlock and is counted', (t) => {
  const h = seed(t)
  h.vault.lock()
  assert.throws(() => h.vault.unlock('not-the-password'), (error) => error.code === 'WRONG_PASSWORD')
  assert.equal(h.vault.status().unlocked, false)
  assert.equal(h.vault.status().failedUnlocks, 1)
  h.vault.unlock(MASTER)
  assert.equal(h.vault.status().failedUnlocks, 0)
  assert.ok(
    h.auditLines().some((line) => line.action === 'unlock-failed'),
    'a failed unlock is audited',
  )
})

test('update keeps the password when it is omitted, changes it when provided', (t) => {
  const h = seed(t)
  h.vault.save({ id: h.id, username: 'alice2', tags: ['updated'] })
  assert.equal(h.vault.reveal(h.id).entry.password, SECRET)
  assert.equal(h.vault.list()[0].username, 'alice2')
  assert.deepEqual(h.vault.list()[0].tags, ['updated'])

  h.vault.save({ id: h.id, password: 'new-secret-value' })
  assert.equal(h.vault.reveal(h.id).entry.password, 'new-secret-value')
})

test('remove deletes the entry and audits it', (t) => {
  const h = seed(t)
  assert.deepEqual(h.vault.remove(h.id), { ok: true, removed: true, id: h.id })
  assert.deepEqual(h.vault.list(), [])
  assert.throws(() => h.vault.reveal(h.id), (error) => error.code === 'NOT_FOUND')
  assert.ok(h.auditLines().some((line) => line.action === 'remove' && line.credentialId === h.id))
})

test('reveal returns plaintext and writes a reveal audit record', (t) => {
  const h = seed(t)
  const before = h.auditLines().length
  const revealed = h.vault.reveal(h.id)
  assert.equal(revealed.entry.password, SECRET)
  assert.equal(revealed.entry.envVar, 'EXAMPLE_TOKEN')
  assert.equal(revealed.auditWritten, true)

  const lines = h.auditLines()
  assert.equal(lines.length, before + 1)
  const last = lines[lines.length - 1]
  assert.equal(last.action, 'reveal')
  assert.equal(last.credentialId, h.id)
  assert.equal(last.site, 'https://api.example.com')
  assert.equal(last.username, 'alice')
  assert.ok(!JSON.stringify(last).includes(SECRET))
})

test('exec injects the credential into the child environment and masks it in output', async (t) => {
  const h = seed(t)
  const command = 'node -e "console.log(String(process.env.EXAMPLE_TOKEN)); console.error(String(process.env.EXAMPLE_TOKEN))"'
  const result = await h.vault.exec({ id: h.id, command })
  assert.equal(result.ok, true)
  assert.equal(result.exitCode, 0)
  assert.equal(result.envVar, 'EXAMPLE_TOKEN')
  assert.ok(result.stdout.includes('***'))
  assert.ok(result.stderr.includes('***'))
  assert.ok(!result.stdout.includes(SECRET))
  assert.ok(!result.stderr.includes(SECRET))
  assert.ok(result.redacted >= 2)

  const last = h.auditLines().at(-1)
  assert.equal(last.action, 'exec')
  assert.equal(last.credentialId, h.id)
  assert.equal(last.exitCode, 0)
  assert.equal(last.ok, true)
  assert.ok(!JSON.stringify(h.auditLines()).includes(SECRET))
})

test('exec reports a non-zero exit code and audits it', async (t) => {
  const h = seed(t)
  const result = await h.vault.exec({ id: h.id, command: 'node -e "process.exit(3)"' })
  assert.equal(result.ok, false)
  assert.equal(result.exitCode, 3)
  const last = h.auditLines().at(-1)
  assert.equal(last.action, 'exec')
  assert.equal(last.exitCode, 3)
  assert.equal(last.ok, false)
})

test('exec refuses dangerous env var names and unknown credentials', async (t) => {
  const h = seed(t)
  await assert.rejects(h.vault.exec({ id: h.id, command: 'echo x', envVar: 'PATH' }), (error) => error.code === 'INVALID_ENV_VAR')
  await assert.rejects(h.vault.exec({ id: 'cred_missing', command: 'echo x' }), (error) => error.code === 'NOT_FOUND')
  await assert.rejects(h.vault.exec({ id: h.id, command: '   ' }), (error) => error.code === 'INVALID_REQUEST')
})

test('auto-lock closes an idle vault and records why', (t) => {
  const h = harness(t, { lockAfterMs: 1000 })
  h.vault.init(MASTER)
  h.advance(2000)
  assert.equal(h.vault.status().unlocked, false)
  assert.ok(h.auditLines().some((line) => line.action === 'lock' && line.reason === 'auto'))
})

test('frontmatter import validates before writing and imports when valid', (t) => {
  const h = seed(t)
  assert.throws(
    () => h.vault.importText('---\nsite: x\nusername: y\n---'),
    (error) => error.code === 'MISSING_FIELD',
  )
  assert.equal(h.vault.list().length, 1, 'a rejected import changes nothing')

  const imported = h.vault.importText(
    ['---', 'site: https://import.example', 'username: bob', 'password: imported-secret', 'tags: [import]', '---'].join('\n'),
  )
  assert.equal(imported.ok, true)
  assert.equal(h.vault.list().length, 2)
  assert.equal(h.vault.reveal(imported.entry.id).entry.password, 'imported-secret')
  assert.ok(h.auditLines().some((line) => line.action === 'import'))
})

test('usage notes may not carry the credential password', (t) => {
  const h = seed(t)
  assert.throws(
    () => h.vault.save({ site: 'https://leak.example', username: 'u', password: 'usage-leak-password', usage: { what: 'usage-leak-password' } }),
    (error) => error.code === 'USAGE_CONTAINS_PASSWORD',
  )
  assert.equal(h.vault.list().length, 1, 'a rejected save changes nothing')
  assert.throws(
    () => h.vault.save({ id: h.id, usage: { how: SECRET } }),
    (error) => error.code === 'USAGE_CONTAINS_PASSWORD',
  )
  assert.throws(
    () => h.vault.importText(
      ['---', 'site: https://import-leak.example', 'username: carol', 'password: import-leak-123', 'usage:', '  what: import-leak-123', '---'].join('\n'),
    ),
    (error) => error.code === 'USAGE_CONTAINS_PASSWORD',
  )
  assert.equal(h.vault.list().length, 1, 'a rejected import changes nothing')
})

test('env var helpers derive safe names', (t) => {
  assert.equal(defaultEnvVar({ site: 'https://api.example.com', id: 'cred_1' }), 'VAULT_API_EXAMPLE_COM')
  assert.equal(normalizeEnvVar('EXAMPLE_TOKEN'), 'EXAMPLE_TOKEN')
  assert.throws(() => normalizeEnvVar('1BAD'), (error) => error.code === 'INVALID_ENV_VAR')
  assert.throws(() => normalizeEnvVar('NODE_OPTIONS'), (error) => error.code === 'INVALID_ENV_VAR')
})
