import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { SecretVault, hasUsage, normalizeUsage, usageOf } from '../lib/vault.js'
import { writeJsonAtomicSync } from '../lib/atomic.js'
import { createVaultDocument } from '../lib/crypto.js'
import { buildTools } from '../lib/tools.js'
import { entryFromFrontmatterText } from '../lib/frontmatter.js'

const MASTER = 'correct-horse-battery-staple'
const SECRET = 'S3cr3t-P@ssw0rd-9f3a'

const USAGE = {
  what: 'API key for the billing assistant',
  where: 'https://api.example.com/v1, env EXAMPLE_TOKEN',
  how: 'vault_exec with $EXAMPLE_TOKEN, then curl -H "Authorization: Bearer $EXAMPLE_TOKEN"',
  rotate: 'every 90 days; last rotated 2026-11',
}

function harness(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'dsh-secret-vault-usage-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  let now = Date.parse('2026-01-01T00:00:00.000Z')
  const vault = new SecretVault({ dir, now: () => now, lockAfterMs: 0 })
  return {
    dir,
    vault,
    advance(ms) {
      now += ms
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

function seed(t, usage) {
  const h = harness(t)
  h.vault.init(MASTER)
  const saved = h.vault.save({
    site: 'https://api.example.com',
    username: 'alice',
    password: SECRET,
    envVar: 'EXAMPLE_TOKEN',
    tags: ['work'],
    ...(usage ? { usage } : {}),
  })
  return { ...h, id: saved.entry.id, saved }
}

test('usage notes round-trip through save, list and reveal', (t) => {
  const h = seed(t, USAGE)
  assert.deepEqual(h.saved.entry.usage, USAGE)

  const [listed] = h.vault.list()
  assert.deepEqual(listed.usage, USAGE)
  assert.equal(hasUsage(listed), true)

  const revealed = h.vault.reveal(h.id)
  assert.deepEqual(revealed.entry.usage, USAGE)
  assert.equal(revealed.entry.password, SECRET)
})

test('usage can be updated alone and cleared, without touching the password', (t) => {
  const h = seed(t, USAGE)
  h.vault.save({ id: h.id, usage: { rotate: 'every 30 days' } })
  assert.deepEqual(h.vault.list()[0].usage, {
    what: '',
    where: '',
    how: '',
    rotate: 'every 30 days',
  })
  assert.equal(h.vault.reveal(h.id).entry.password, SECRET)

  h.vault.save({ id: h.id, usage: { what: '', where: '', how: '', rotate: '' } })
  assert.deepEqual(h.vault.list()[0].usage, { what: '', where: '', how: '', rotate: '' })
  assert.equal(h.vault.reveal(h.id).entry.password, SECRET)
})

test('status counts entries that are missing usage notes', (t) => {
  const h = seed(t, USAGE)
  h.vault.save({ site: 'https://other.example', username: 'bob', password: 'another-secret-value' })
  h.vault.save({ site: 'https://third.example', username: 'carol', password: 'third-secret-value' })
  const status = h.vault.status()
  assert.equal(status.entryCount, 3)
  assert.equal(status.usageCount, 1)
  assert.equal(status.missingUsageCount, 2)

  h.vault.save({
    id: h.vault.list().find((entry) => entry.site === 'https://other.example').id,
    usage: { what: 'another key' },
  })
  assert.equal(h.vault.status().usageCount, 2)
  assert.equal(h.vault.status().missingUsageCount, 1)
})

test('a legacy vault whose entries have no usage field still loads', (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'dsh-secret-vault-legacy-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  // Simulates a vault written before the usage field existed: entries are valid
  // but carry no usage property at all.
  const legacyEntry = {
    id: 'cred_legacy00000000',
    site: 'https://legacy.example',
    username: 'legacy-user',
    password: 'legacy-secret-value',
    tags: ['old'],
    createdAt: '2025-01-01T00:00:00.000Z',
    updatedAt: '2025-01-01T00:00:00.000Z',
  }
  const { document } = createVaultDocument(MASTER, { version: 1, entries: [legacyEntry] })
  writeJsonAtomicSync(path.join(dir, 'vault.json'), document)

  const vault = new SecretVault({ dir, lockAfterMs: 0 })
  const status = vault.unlock(MASTER)
  assert.equal(status.unlocked, true)
  assert.equal(status.entryCount, 1)
  assert.equal(status.missingUsageCount, 1)

  const [entry] = vault.list()
  assert.equal(entry.site, 'https://legacy.example')
  assert.deepEqual(entry.usage, { what: '', where: '', how: '', rotate: '' })
  assert.equal(vault.reveal(entry.id).entry.password, 'legacy-secret-value')

  // Adding usage to an old entry works in place.
  vault.save({ id: entry.id, usage: { what: 'legacy key' } })
  assert.equal(vault.list()[0].usage.what, 'legacy key')
})

test('list and status never expose the password, with or without usage', async (t) => {
  const h = seed(t, USAGE)
  const listPayload = JSON.stringify(h.vault.list())
  assert.ok(!listPayload.includes(SECRET))
  assert.ok(!listPayload.includes('password'))
  assert.ok(!JSON.stringify(h.vault.status()).includes(SECRET))

  const tools = buildTools(h.vault)
  const listTool = tools.find((tool) => tool.name === 'vault_list')
  const statusTool = tools.find((tool) => tool.name === 'vault_status')
  const listOutput = await listTool.execute({})
  const statusOutput = await statusTool.execute({})
  assert.ok(!listOutput.includes(SECRET))
  assert.ok(!statusOutput.includes(SECRET))
  const parsed = JSON.parse(listOutput)
  assert.deepEqual(parsed.entries[0].usage, USAGE)
  assert.equal(JSON.parse(statusOutput).missingUsageCount, 0)
})

test('usage validation rejects non-objects and bounds the text', (t) => {
  assert.throws(() => normalizeUsage('not-an-object'), (error) => error.code === 'INVALID_ENTRY')
  assert.throws(() => normalizeUsage({ what: 42 }), (error) => error.code === 'INVALID_ENTRY')
  assert.equal(normalizeUsage({}), null)
  assert.equal(normalizeUsage({ what: '   ' }), null)
  const long = normalizeUsage({ what: 'x'.repeat(5000) })
  assert.equal(long.what.length, 2000)

  const h = seed(t)
  assert.throws(
    () => h.vault.save({ id: h.id, usage: { what: 42 } }),
    (error) => error.code === 'INVALID_ENTRY',
  )
  assert.deepEqual(usageOf({}), { what: '', where: '', how: '', rotate: '' })
  assert.equal(hasUsage({}), false)
})

test('frontmatter import parses an indented usage block', (t) => {
  const text = [
    '---',
    'site: https://api.example.com',
    'username: alice',
    'password: hunter2',
    'tags: [work]',
    'usage:',
    '  what: billing assistant key',
    '  where: https://api.example.com/v1',
    '  how: vault_exec with $API_TOKEN',
    '  rotate: every 90 days',
    '---',
  ].join('\n')

  const draft = entryFromFrontmatterText(text)
  assert.deepEqual(draft.usage, {
    what: 'billing assistant key',
    where: 'https://api.example.com/v1',
    how: 'vault_exec with $API_TOKEN',
    rotate: 'every 90 days',
  })

  const h = seed(t)
  const imported = h.vault.importText(text)
  assert.equal(h.vault.list().length, 2)
  assert.deepEqual(h.vault.list().find((entry) => entry.id === imported.entry.id).usage, draft.usage)
  assert.equal(h.vault.reveal(imported.entry.id).entry.password, 'hunter2')
  assert.ok(!JSON.stringify(h.auditLines()).includes('hunter2'))

  // A partial usage block is fine; a bad nested key is rejected before writing.
  const partial = entryFromFrontmatterText('---\nsite: x\nusername: y\npassword: z\nusage:\n  what: only what\n---')
  assert.deepEqual(partial.usage, { what: 'only what' })
  assert.throws(
    () => entryFromFrontmatterText('---\nsite: x\nusername: y\npassword: z\nusage:\n  nope: x\n---'),
    (error) => error.code === 'INVALID_KEY',
  )
  assert.throws(
    () => entryFromFrontmatterText('---\nsite: x\nusername: y\npassword: z\nusage:\n  what: [a, b]\n---'),
    (error) => error.code === 'INVALID_FIELD',
  )
})
