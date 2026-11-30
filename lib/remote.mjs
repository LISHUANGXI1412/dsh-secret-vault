// Host side: the thin Cordis/Typert shell around SecretVault.
//
// Client call shape (same as every DSH view):
//   ctx.connection.rpc.call('/api', 'secretVault/list', { args: {} })
//
// IMPORTANT — argument wire names are not free-form here.
// This package is plain JavaScript and ships no Typert compiler artifact, so
// the Gateway cannot resolve a generated ("strict") descriptor for these
// endpoints. It therefore falls back to the supported *SRC* path
// (dsh-api-gateway `resolveSrcDescriptor`): the parameter list is read from
// `Function.prototype.toString` of the live method, and each JS parameter name
// becomes the wire field name carried in `args`. `assertExactArguments` then
// rejects any field the SRC descriptor does not list as `unexpected` (and a
// position array is rejected outright because `args` must be a plain object).
//
// Consequence: every exported method must name its parameter exactly like the
// wire field the client sends — `init(password)`, `save(entry)`, `remove(id)`,
// `import(text)`, `setLockMode(request)`. Renaming a parameter here silently
// breaks the panel with "args fields do not match the descriptor: unexpected
// ...", and the parameter list must stay unique identifiers (no destructuring,
// defaults or rest) or the Gateway refuses the signature. Keep each method at
// one argument and let the small `*Of` helpers accept the bare value or a
// wrapper object.
import { Remote, TypertRemoteService } from '@deepseek-ai/dsh-typert-protocol'

/**
 * `Remote(name)` is normally applied by TypeScript decoration; plain JavaScript
 * has no decorators, so it is applied by hand to a prototype instance.
 */
export function markRemoteMethod(serviceClass, method, exportName = method) {
  const instance = Object.create(serviceClass.prototype)
  const decorate = Remote(exportName)
  decorate(undefined, {
    kind: 'method',
    name: method,
    static: false,
    private: false,
    addInitializer(fn) {
      fn.call(instance)
    },
  })
}

// The helpers below accept both the bare wire value and an object wrapper: the
// Gateway passes the decoded field value straight through, but a direct
// in-process caller (or an older client) may pass { password } / { args: … }.
function passwordOf(input) {
  if (typeof input === 'string') return input
  if (input && typeof input === 'object') {
    if (typeof input.password === 'string') return input.password
    if (input.args && typeof input.args.password === 'string') return input.args.password
  }
  return ''
}

function idOf(input) {
  if (typeof input === 'string') return input
  if (input && typeof input === 'object') {
    return String(input.id ?? input.credentialId ?? input.args?.id ?? '')
  }
  return ''
}

function entryOf(input) {
  if (!input || typeof input !== 'object') return {}
  if (input.entry && typeof input.entry === 'object') return input.entry
  if (input.args && typeof input.args === 'object' && !input.id && !input.site) return input.args
  return input
}

function requestOf(input) {
  if (!input || typeof input !== 'object') return {}
  if (input.request && typeof input.request === 'object') return input.request
  if (input.args && typeof input.args === 'object' && !input.command) return input.args
  return input
}

function textOf(input) {
  if (typeof input === 'string') return input
  if (input && typeof input === 'object') {
    return String(input.text ?? input.content ?? input.args?.text ?? '')
  }
  return ''
}

export class SecretVaultRemoteService extends TypertRemoteService {
  static inject = []

  constructor(ctx, config = {}) {
    super(ctx, 'secretVault')
    if (!config.vault) throw new Error('secret vault remote service requires a vault instance')
    this.vault = config.vault
    this.lockMode = config.lockMode ?? null
  }

  status() {
    return this.vault.status()
  }

  getConfig() {
    if (!this.lockMode) throw new Error('the lock-mode controller is unavailable in this Host composition')
    return this.lockMode.getConfig()
  }

  // The parameter names below are the wire contract. See the module comment.
  init(password) {
    return this.vault.init(passwordOf(password))
  }

  unlock(password) {
    return this.vault.unlock(passwordOf(password))
  }

  lock() {
    return this.vault.lock('manual')
  }

  list() {
    return { ok: true, entries: this.vault.list() }
  }

  save(entry) {
    return this.vault.save(entryOf(entry))
  }

  remove(id) {
    return this.vault.remove(idOf(id))
  }

  reveal(id) {
    return this.vault.reveal(idOf(id))
  }

  async exec(request) {
    return this.vault.exec(requestOf(request))
  }

  import(text) {
    const value = textOf(text)
    if (value.trim().length === 0) throw new Error('text is required')
    return this.vault.importText(value)
  }

  setLockMode(request) {
    if (!this.lockMode) throw new Error('the lock-mode controller is unavailable in this Host composition')
    return this.lockMode.setMode(requestOf(request))
  }
}

for (const method of ['status', 'getConfig', 'init', 'unlock', 'lock', 'list', 'save', 'remove', 'reveal', 'exec', 'import', 'setLockMode']) {
  markRemoteMethod(SecretVaultRemoteService, method)
}
