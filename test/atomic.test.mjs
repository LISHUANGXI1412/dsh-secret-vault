import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { tempPathFor, writeFileAtomicSync, writeJsonAtomicSync } from '../lib/atomic.js'

function workdir(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'dsh-vault-atomic-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('atomic write creates the file and the parent directory', (t) => {
  const dir = workdir(t)
  const target = path.join(dir, 'nested', 'vault.json')
  writeFileAtomicSync(target, '{"version":1}\n')
  assert.equal(readFileSync(target, 'utf8'), '{"version":1}\n')
})

test('atomic write replaces an existing file in one visible step', (t) => {
  const dir = workdir(t)
  const target = path.join(dir, 'vault.json')
  writeFileAtomicSync(target, 'old')
  writeFileAtomicSync(target, 'new')
  assert.equal(readFileSync(target, 'utf8'), 'new')
  assert.deepEqual(readdirSync(dir), ['vault.json'])
})

test('a failing write leaves no temp file and no partial target', (t) => {
  const dir = workdir(t)
  const target = path.join(dir, 'vault.json')
  assert.throws(() => writeFileAtomicSync(target, { not: 'writable' }))
  assert.deepEqual(readdirSync(dir), [])
})

test('temp paths are hidden siblings, unique per call', (t) => {
  const dir = workdir(t)
  const target = path.join(dir, 'vault.json')
  const a = tempPathFor(target)
  const b = tempPathFor(target)
  assert.equal(path.dirname(a), dir)
  assert.match(path.basename(a), /^\.vault\.json\.\d+\.[0-9a-f]{12}\.tmp$/)
  assert.notEqual(a, b)
})

test('JSON writes are pretty-printed with a trailing newline', (t) => {
  const dir = workdir(t)
  const target = path.join(dir, 'vault.json')
  writeJsonAtomicSync(target, { version: 1, entries: [] })
  const text = readFileSync(target, 'utf8')
  assert.ok(text.endsWith('\n'))
  assert.deepEqual(JSON.parse(text), { version: 1, entries: [] })
})
