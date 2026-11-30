import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { REMOTE_WIRE, readWireArg, wireArgs, wireMethods } from '../lib/wire.js'
import { SecretVaultRemoteService } from '../lib/remote.mjs'

function parameterNames(fn) {
  // Mirrors the Gateway's SRC derivation: read the live method's parameter list
  // from Function#toString; each name becomes an `args` wire field.
  const source = Function.prototype.toString.call(fn)
  const open = source.indexOf('(')
  const close = source.indexOf(')', open + 1)
  assert.ok(open >= 0 && close > open, 'method must have a parenthesized parameter list')
  const body = source.slice(open + 1, close).trim()
  return body.length === 0 ? [] : body.split(',').map((part) => part.trim())
}

test('the wire contract covers every exported method exactly once', () => {
  assert.deepEqual(wireMethods().sort(), [
    'exec',
    'getConfig',
    'import',
    'init',
    'list',
    'lock',
    'remove',
    'reveal',
    'save',
    'setLockMode',
    'status',
    'unlock',
  ])
})

test('wireArgs builds the single-field args object the SRC descriptor expects', () => {
  assert.deepEqual(wireArgs('init', 'master-secret'), { password: 'master-secret' })
  assert.deepEqual(wireArgs('unlock', 'master-secret'), { password: 'master-secret' })
  assert.deepEqual(wireArgs('save', { site: 'x' }), { entry: { site: 'x' } })
  assert.deepEqual(wireArgs('remove', 'cred_1'), { id: 'cred_1' })
  assert.deepEqual(wireArgs('reveal', 'cred_1'), { id: 'cred_1' })
  assert.deepEqual(wireArgs('import', '---\nsite: x\n---'), { text: '---\nsite: x\n---' })
  assert.deepEqual(wireArgs('exec', { id: 'cred_1', command: 'echo hi' }), { request: { id: 'cred_1', command: 'echo hi' } })
  assert.deepEqual(wireArgs('setLockMode', { mode: 'device', password: 'pw' }), { request: { mode: 'device', password: 'pw' } })
  // No-argument methods always send an empty plain object, never undefined.
  for (const method of ['status', 'lock', 'list', 'getConfig']) assert.deepEqual(wireArgs(method, { ignored: true }), {})
  assert.throws(() => wireArgs('unknownMethod', 1), /unknown secretVault method/)
})

test('wireArgs/readWireArg round-trip every method', () => {
  for (const method of wireMethods()) {
    const field = REMOTE_WIRE[method]
    if (field === null) {
      assert.deepEqual(wireArgs(method, undefined), {})
      assert.equal(readWireArg(method, {}), undefined)
      continue
    }
    const value = field === 'entry' || field === 'request' ? { probe: true } : `value-of-${method}`
    const args = wireArgs(method, value)
    assert.deepEqual(Object.keys(args), [field])
    assert.deepEqual(readWireArg(method, args), value)
    // readWireArg is a pure read: it never invents a value for an empty payload.
    assert.equal(readWireArg(method, {}), undefined)
  }
})

test('host method parameter names are the wire fields (the SRC contract)', () => {
  // This is the regression that made the whole panel fail:
  // "args fields do not match the descriptor: unexpected \"password\"".
  for (const method of wireMethods()) {
    const fn = SecretVaultRemoteService.prototype[method]
    assert.equal(typeof fn, 'function', `remote method ${method} must exist`)
    const field = REMOTE_WIRE[method]
    const expected = field === null ? [] : [field]
    assert.deepEqual(parameterNames(fn), expected, `remote method ${method} must declare ${JSON.stringify(expected)}`)
    assert.ok(!parameterNames(fn).includes('input'), 'the old generic `input` parameter must not come back')
  }
})

test('the panel mirrors the same wire map as lib/wire.js', () => {
  const source = readFileSync(new URL('../client/panel.js', import.meta.url), 'utf8')
  const block = source.match(/const WIRE = \{([\s\S]*?)\n {6}\}/)
  assert.ok(block, 'panel makeApi must declare a WIRE map')
  const entries = {}
  for (const line of block[1].split('\n')) {
    const match = line.trim().match(/^([A-Za-z][A-Za-z0-9_]*):\s*(null|'([A-Za-z][A-Za-z0-9_]*)'),?$/)
    if (match) entries[match[1]] = match[3] ?? null
  }
  assert.deepEqual(entries, { ...REMOTE_WIRE })
})
