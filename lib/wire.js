// The Remote wire contract shared by client/panel.js and lib/remote.mjs.
//
// Why this file exists
// --------------------
// This plugin ships plain JavaScript with no Typert compiler artifact, so the
// Harness Gateway cannot resolve a generated ("strict") descriptor for
// `secretVault/*`. It falls back to the supported SRC (source) path in
// `dsh-api-gateway`: `resolveSrcDescriptor` reads the live method's parameter
// list from `Function.prototype.toString` and turns each parameter name into a
// wire field inside `args`. `assertExactArguments` then rejects any field the
// SRC descriptor does not list as `unexpected`.
//
// Therefore the wire field for a one-argument method is exactly its parameter
// name: `init(password)` accepts `{ password }`, `save(entry)` accepts
// `{ entry }`, and so on. A position array (`{ args: [payload] }`) is not an
// alternative: the RPC payload and the final `args` both must be plain objects,
// and an array fails with "args must be a plain object".
//
// `REMOTE_WIRE` is the single source of truth for those names. The host method
// parameter names and the panel's `makeApi` mapping are tested against it, so a
// rename cannot silently break the panel with
// "args fields do not match the descriptor: unexpected ..." again.

/** Wire field per method; `null` means the method takes no argument. */
export const REMOTE_WIRE = Object.freeze({
  status: null,
  getConfig: null,
  init: 'password',
  unlock: 'password',
  lock: null,
  list: null,
  save: 'entry',
  remove: 'id',
  reveal: 'id',
  exec: 'request',
  import: 'text',
  setLockMode: 'request',
})

function fieldOf(method) {
  const name = String(method ?? '')
  if (!Object.prototype.hasOwnProperty.call(REMOTE_WIRE, name)) {
    throw new Error(`unknown secretVault method ${JSON.stringify(name)}`)
  }
  return REMOTE_WIRE[name]
}

/**
 * Build the `args` object for one RPC call (client side).
 * @param method - `secretVault` method name.
 * @param value - the single parameter value, or undefined for no-arg methods.
 * @returns the exact plain object the Gateway's SRC descriptor expects.
 */
export function wireArgs(method, value) {
  const field = fieldOf(method)
  if (field === null || value === undefined) return {}
  return { [field]: value }
}

/**
 * Read the single parameter back out of an `args` object (host side / tests).
 * @param method - `secretVault` method name.
 * @param args - decoded arguments object.
 * @returns the parameter value, or undefined when absent.
 */
export function readWireArg(method, args) {
  const field = fieldOf(method)
  if (field === null || args === null || typeof args !== 'object') return undefined
  return args[field]
}

/** Every method name the client may call. */
export function wireMethods() {
  return Object.keys(REMOTE_WIRE)
}
