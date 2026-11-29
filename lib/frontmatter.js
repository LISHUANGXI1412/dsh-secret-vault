// Frontmatter parsing/validation for credential import.
//
// The vault file itself has a versioned "frontmatter" (the version/KDF/cipher
// header validated in `crypto.js`). This module handles the *other* frontmatter:
// a small YAML-ish block a user can paste into the panel to create one entry:
//
//   ---
//   site: https://api.example.com
//   username: alice
//   password: hunter2
//   envVar: EXAMPLE_API_KEY
//   tags: [work, api]
//   notes: "created 2026-11"
//   ---
//
// Only the deliberately tiny subset is supported: `key: value`, quoted strings,
// inline `[a, b]` arrays and `#` comments. Anything else is rejected rather than
// guessed at, because a half-understood credential file is a silent data loss.

export class FrontmatterError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'FrontmatterError'
    this.code = code
  }
}

const REQUIRED = ['site', 'username', 'password']
const ENV_VAR = /^[A-Za-z_][A-Za-z0-9_]*$/

function fail(code, message) {
  throw new FrontmatterError(code, message)
}

function stripQuotes(value) {
  const text = value.trim()
  if ((text.startsWith('"') && text.endsWith('"') && text.length >= 2) || (text.startsWith("'") && text.endsWith("'") && text.length >= 2)) {
    return text.slice(1, -1)
  }
  return text
}

function parseValue(raw) {
  const text = raw.trim()
  if (text.startsWith('[') && text.endsWith(']')) {
    const inner = text.slice(1, -1).trim()
    if (inner.length === 0) return []
    return inner.split(',').map((part) => stripQuotes(part))
  }
  return stripQuotes(text)
}

/**
 * Parse one `--- ... ---` block. Throws FrontmatterError with a stable code.
 * Returns a plain object; repeated keys keep the last value.
 */
export function parseFrontmatter(text) {
  const source = String(text ?? '')
    .replace(/^\uFEFF/, '')
    .replace(/\r\n/g, '\n')
  const lines = source.split('\n')
  let start = -1
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].trim() === '---') {
      start = i
      break
    }
    if (lines[i].trim() !== '') fail('MISSING_OPEN', 'frontmatter must start with a --- line')
  }
  if (start === -1) fail('MISSING_OPEN', 'frontmatter must start with a --- line')

  let end = -1
  for (let i = start + 1; i < lines.length; i += 1) {
    if (lines[i].trim() === '---') {
      end = i
      break
    }
  }
  if (end === -1) fail('MISSING_CLOSE', 'frontmatter is missing its closing --- line')

  const record = {}
  for (let i = start + 1; i < end; i += 1) {
    const line = lines[i].trim()
    if (line === '' || line.startsWith('#')) continue
    const colon = line.indexOf(':')
    if (colon <= 0) fail('INVALID_LINE', `line ${i + 1} is not key: value`)
    const key = line.slice(0, colon).trim()
    if (!/^[A-Za-z][A-Za-z0-9_-]*$/.test(key)) fail('INVALID_KEY', `invalid key: ${key}`)
    record[key] = parseValue(line.slice(colon + 1))
  }
  return record
}

function asString(record, key) {
  const value = record[key]
  if (Array.isArray(value)) fail('INVALID_FIELD', `${key} must be a string`)
  const text = String(value ?? '').trim()
  if (text.length === 0) fail('MISSING_FIELD', `${key} is required`)
  return text
}

function asTags(value) {
  const source = Array.isArray(value) ? value : typeof value === 'string' ? value.split(',') : []
  const seen = new Set()
  const tags = []
  for (const raw of source) {
    const tag = String(raw ?? '').trim().toLowerCase()
    if (tag.length === 0 || seen.has(tag)) continue
    seen.add(tag)
    tags.push(tag)
  }
  return tags
}

/** Validate a parsed frontmatter object into a vault entry draft. */
export function entryFromFrontmatter(record) {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) {
    fail('INVALID_RECORD', 'frontmatter must be an object')
  }
  for (const key of REQUIRED) {
    if (!(key in record)) fail('MISSING_FIELD', `${key} is required`)
  }
  const entry = {
    site: asString(record, 'site'),
    username: asString(record, 'username'),
    password: asString(record, 'password'),
    tags: asTags(record.tags),
  }
  if (record.envVar !== undefined && record.envVar !== '') {
    const envVar = String(record.envVar).trim()
    if (!ENV_VAR.test(envVar)) fail('INVALID_ENV_VAR', 'envVar must look like API_TOKEN')
    entry.envVar = envVar
  }
  if (record.notes !== undefined && record.notes !== '') entry.notes = String(record.notes)
  return entry
}

/** Parse + validate in one step. */
export function entryFromFrontmatterText(text) {
  return entryFromFrontmatter(parseFrontmatter(text))
}
