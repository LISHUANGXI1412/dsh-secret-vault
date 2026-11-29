import test from 'node:test'
import assert from 'node:assert/strict'
import {
  entryFromFrontmatter,
  entryFromFrontmatterText,
  parseFrontmatter,
} from '../lib/frontmatter.js'

test('parses quoted values, inline arrays and comments', () => {
  const text = [
    '---',
    '# a comment',
    'site: "https://api.example.com"',
    "username: 'alice'",
    'password: hunter2',
    'tags: [Work, api, work]',
    '---',
    'ignored body',
  ].join('\n')
  const record = parseFrontmatter(text)
  assert.equal(record.site, 'https://api.example.com')
  assert.equal(record.username, 'alice')
  assert.equal(record.password, 'hunter2')
  assert.deepEqual(record.tags, ['Work', 'api', 'work'])
})

test('accepts CRLF, a BOM and a leading blank line', () => {
  const text = '\uFEFF\r\n\r\n---\r\nsite: example.com\r\nusername: bob\r\npassword: p\r\n---\r\n'
  const entry = entryFromFrontmatterText(text)
  assert.equal(entry.site, 'example.com')
  assert.equal(entry.username, 'bob')
})

test('rejects missing delimiters and malformed lines', () => {
  assert.throws(() => parseFrontmatter('site: example.com\n---'), (error) => error.code === 'MISSING_OPEN')
  assert.throws(() => parseFrontmatter('---\nsite: x\n'), (error) => error.code === 'MISSING_CLOSE')
  assert.throws(() => parseFrontmatter('---\nnot-a-pair\n---'), (error) => error.code === 'INVALID_LINE')
})

test('rejects incomplete credentials instead of writing half an entry', () => {
  assert.throws(
    () => entryFromFrontmatter({ site: 'example.com', username: 'alice' }),
    (error) => error.code === 'MISSING_FIELD',
  )
  assert.throws(
    () => entryFromFrontmatter({ site: '', username: 'alice', password: 'x' }),
    (error) => error.code === 'MISSING_FIELD',
  )
})

test('validates envVar and normalizes tags', () => {
  const entry = entryFromFrontmatter({
    site: 'example.com',
    username: 'alice',
    password: 'x',
    envVar: 'EXAMPLE_API_KEY',
    tags: ['Work', 'work', ' api '],
    notes: 'rotates monthly',
  })
  assert.equal(entry.envVar, 'EXAMPLE_API_KEY')
  assert.deepEqual(entry.tags, ['work', 'api'])
  assert.equal(entry.notes, 'rotates monthly')

  assert.throws(
    () => entryFromFrontmatter({ site: 'x', username: 'y', password: 'z', envVar: 'NOT A VAR' }),
    (error) => error.code === 'INVALID_ENV_VAR',
  )
})
