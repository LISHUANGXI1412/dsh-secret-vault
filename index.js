// dsh-secret-vault — encrypted local credentials for DeepSeek Harness.
//
// The panel is mounted by package.json `dsh.client`. This Host half owns:
//   * one SecretVault instance (the only place a derived key exists);
//   * the vault_* agent tools (metadata-only listing, secret-injecting exec);
//   * the `secretVault` RPC namespace used by the panel.
//
// Registration is lazy and failure is contained: a profile where the typert
// protocol cannot be resolved still loads the plugin and its tools, it just has
// no panel backend.
//
// `lib/remote.mjs` imports `@deepseek-ai/dsh-typert-protocol`, which must be
// installed next to this package (the Host resolves it from the package real
// path, not from the profile). `npm install --no-save` inside the package
// directory is enough for a local checkout.
import path from 'node:path'
import { SecretVault } from './lib/vault.js'
import { buildTools } from './lib/tools.js'
import { DeviceKeyStore } from './lib/device-key.js'
import { LockModeController } from './lib/lock-mode.js'

export const name = 'dsh-secret-vault'
// Declaring the dependency is what makes `ctx.tools` exist when apply() runs.
// Without it the lookup happens before the tools service is resolved and every
// vault_* tool is silently dropped (observed in the field).
export const inject = ['tools']

function normalizeConfig(config = {}) {
  const source = config && typeof config === 'object' ? config : {}
  const storeDir = typeof source.storeDir === 'string' && source.storeDir.trim() ? path.resolve(source.storeDir.trim()) : undefined
  return {
    dir: storeDir,
    lockAfterMinutes: source.lockAfterMinutes,
    execTimeoutMs: source.execTimeoutMs,
  }
}

export function apply(ctx, config = {}) {
  const vault = new SecretVault(normalizeConfig(config))
  const deviceKeyStore = new DeviceKeyStore({ dir: vault.dir })
  const lockMode = new LockModeController({ vault, deviceKeyStore })

  // Device mode means "unlocked by default": unlock before the tools are
  // registered so the very first vault_* call sees an open vault. A failure is
  // logged once and contained — the panel can still unlock with a password or
  // diagnose the mode in its own UI.
  const auto = lockMode.autoUnlock()
  if (auto.lockMode === 'device' && !auto.unlocked) {
    console.error('[dsh-secret-vault] device auto-unlock failed:', auto.error || auto.reason)
  }

  // `inject: ['tools']` above guarantees the registry is resolved before apply().
  const tools = ctx.tools
  if (tools && typeof tools.register === 'function') {
    for (const tool of buildTools(vault)) tools.register(tool)
  } else {
    console.error('[dsh-secret-vault] the tools service is unavailable; vault_* tools are disabled')
  }

  // A single unref'd timer enforces idle auto-lock. In device mode
  // vault.autoLock() returns immediately, so the timer is harmless there and
  // keeps working if the user switches back to password mode at runtime.
  if (typeof ctx.effect === 'function') {
    ctx.effect(() => {
      const timer = setInterval(() => vault.autoLock(), 30000)
      if (typeof timer.unref === 'function') timer.unref()
      return () => clearInterval(timer)
    })
  }

  if (typeof ctx.plugin !== 'function') {
    console.error('[dsh-secret-vault] ctx.plugin is unavailable; the panel backend is disabled')
    return
  }

  import('./lib/remote.mjs')
    .then(async (module) => {
      // Await the fiber so a construction/init failure is reported here instead
      // of becoming an unobserved failed child plugin.
      await ctx.plugin(module.SecretVaultRemoteService, { vault, lockMode })
    })
    .catch((error) => {
      console.error('[dsh-secret-vault] remote service failed to register:', error)
    })
}
