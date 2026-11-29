// Host side: the thin Cordis/Typert shell around SecretVault.
//
// Client call shape (same as every DSH view):
//   ctx.connection.rpc.call('/api', 'secretVault/list', { args: {} })
//
// Methods that need an argument accept both the bare value and the object
// wrapper, because without generated Typert metadata the gateway's
// single-parameter binding is not guaranteed to unwrap `{ password }`, `{ id }`
// or `{ args }` shapes consistently.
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
  }

  status() {
    return this.vault.status()
  }

  init(input) {
    return this.vault.init(passwordOf(input))
  }

  unlock(input) {
    return this.vault.unlock(passwordOf(input))
  }

  lock() {
    return this.vault.lock('manual')
  }

  list() {
    return { ok: true, entries: this.vault.list() }
  }

  save(input) {
    return this.vault.save(entryOf(input))
  }

  remove(input) {
    return this.vault.remove(idOf(input))
  }

  reveal(input) {
    return this.vault.reveal(idOf(input))
  }

  async exec(input) {
    return this.vault.exec(requestOf(input))
  }

  import(input) {
    const text = textOf(input)
    if (text.trim().length === 0) throw new Error('text is required')
    return this.vault.importText(text)
  }
}

for (const method of ['status', 'init', 'unlock', 'lock', 'list', 'save', 'remove', 'reveal', 'exec', 'import']) {
  markRemoteMethod(SecretVaultRemoteService, method)
}
