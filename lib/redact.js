// Redaction and audit formatting. Pure functions only: no filesystem, no clock
// reads unless the caller passes one.
//
// The rule this module enforces: a secret value must never appear in anything
// the model or the audit log receives. Redaction is substring based because a
// command can print a secret anywhere (stdout, stderr, a URL, an error message);
// there is no reliable structure to parse.

const MASK = '***'
const DEFAULT_COMMAND_LIMIT = 160
const MAX_AUDIT_STRING = 200

/** De-duplicate and sort longest-first so a short secret cannot split a long one. */
export function normalizeSecrets(secrets) {
  const source = Array.isArray(secrets) ? secrets : [secrets]
  const seen = new Set()
  const out = []
  for (const raw of source) {
    if (typeof raw !== 'string' || raw.length === 0) continue
    if (seen.has(raw)) continue
    seen.add(raw)
    out.push(raw)
  }
  // Longest first: masking `abc123` before `abc` avoids leaving `***123`.
  return out.sort((a, b) => b.length - a.length)
}

/**
 * Replace every occurrence of every secret with `***`.
 * Returns the masked text and how many replacements were made. The matched
 * secret values themselves are never returned.
 */
export function redactText(text, secrets) {
  const input = text === null || text === undefined ? '' : String(text)
  const list = normalizeSecrets(secrets)
  if (list.length === 0 || input.length === 0) return { text: input, hits: 0 }

  let output = input
  let hits = 0
  for (const secret of list) {
    if (secret.length === 0) continue
    const parts = output.split(secret)
    if (parts.length > 1) {
      hits += parts.length - 1
      output = parts.join(MASK)
    }
  }
  return { text: output, hits }
}

/** One-line, bounded command summary for the audit log and the panel. */
export function commandSummary(command, limit = DEFAULT_COMMAND_LIMIT) {
  const text = String(command ?? '').replace(/\s+/g, ' ').trim()
  if (text.length === 0) return '(empty command)'
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text
}

function bounded(value) {
  const text = String(value)
  return text.length > MAX_AUDIT_STRING ? `${text.slice(0, MAX_AUDIT_STRING - 1)}…` : text
}

/**
 * Build one audit record with an explicit field allowlist. Unknown fields are
 * dropped, so a caller cannot accidentally persist a password by passing an
 * extra property.
 */
export function createAuditEntry(input = {}, secrets = []) {
  const source = input && typeof input === 'object' ? input : {}
  const at = typeof source.at === 'string' && source.at ? source.at : new Date().toISOString()
  const entry = {
    at,
    action: bounded(source.action ?? 'unknown'),
  }

  if (source.credentialId) entry.credentialId = bounded(source.credentialId)
  if (source.site) entry.site = bounded(redactText(source.site, secrets).text)
  if (source.username) entry.username = bounded(redactText(source.username, secrets).text)
  if (source.envVar) entry.envVar = bounded(source.envVar)
  if (typeof source.command === 'string') {
    entry.command = bounded(redactText(commandSummary(source.command), secrets).text)
  }
  if (source.exitCode === null || Number.isInteger(source.exitCode)) entry.exitCode = source.exitCode
  if (Number.isInteger(source.redacted) && source.redacted >= 0) entry.redacted = source.redacted
  if (typeof source.ok === 'boolean') entry.ok = source.ok
  if (source.reason) entry.reason = bounded(redactText(source.reason, secrets).text)

  return entry
}

/** One JSON object per line: append-only and easy to `tail -f`. */
export function serializeAuditEntry(entry) {
  return `${JSON.stringify(entry)}\n`
}
