import test from 'node:test'
import assert from 'node:assert/strict'
import {
  commandSummary,
  createAuditEntry,
  normalizeSecrets,
  redactText,
  serializeAuditEntry,
} from '../lib/redact.js'

test('every occurrence of every secret is masked', () => {
  const result = redactText('token=abc123 and again abc123, other=zzz', ['abc123', 'zzz'])
  assert.equal(result.text, 'token=*** and again ***, other=***')
  assert.equal(result.hits, 3)
})

test('longer secrets are masked before shorter ones that contain them', () => {
  const result = redactText('abcdef abc', ['abc', 'abcdef'])
  assert.equal(result.text, '*** ***')
  assert.equal(result.hits, 2)
})

test('empty secrets and empty text are harmless', () => {
  assert.deepEqual(redactText('', ['abc']), { text: '', hits: 0 })
  assert.deepEqual(redactText('abc', []), { text: 'abc', hits: 0 })
  assert.deepEqual(redactText(null, ['x']), { text: '', hits: 0 })
  assert.deepEqual(normalizeSecrets(['', null, 'b', 'a', 'b']), ['b', 'a'])
})

test('command summaries are one line and bounded', () => {
  assert.equal(commandSummary('  npm \n publish   --tag next '), 'npm publish --tag next')
  assert.equal(commandSummary(''), '(empty command)')
  const summary = commandSummary('x'.repeat(500), 20)
  assert.equal(summary.length, 20)
  assert.ok(summary.endsWith('…'))
})

test('audit entries keep only allowlisted fields and redact values', () => {
  const entry = createAuditEntry(
    {
      at: '2026-01-01T00:00:00.000Z',
      action: 'exec',
      credentialId: 'cred_1',
      site: 'https://example.com',
      username: 'alice',
      envVar: 'EXAMPLE_TOKEN',
      command: 'curl -H "token: hunter2-secret" https://example.com',
      exitCode: 0,
      redacted: 1,
      ok: true,
      password: 'hunter2-secret',
      notes: 'must not be persisted',
    },
    ['hunter2-secret'],
  )
  assert.deepEqual(entry, {
    at: '2026-01-01T00:00:00.000Z',
    action: 'exec',
    credentialId: 'cred_1',
    site: 'https://example.com',
    username: 'alice',
    envVar: 'EXAMPLE_TOKEN',
    command: 'curl -H "token: ***" https://example.com',
    exitCode: 0,
    redacted: 1,
    ok: true,
  })
  assert.ok(!JSON.stringify(entry).includes('hunter2-secret'))
})

test('audit lines are one JSON object per line', () => {
  const line = serializeAuditEntry(createAuditEntry({ at: '2026-01-01T00:00:00.000Z', action: 'lock' }))
  assert.ok(line.endsWith('\n'))
  assert.equal(line.trim().split('\n').length, 1)
  assert.deepEqual(JSON.parse(line), { at: '2026-01-01T00:00:00.000Z', action: 'lock' })
})
