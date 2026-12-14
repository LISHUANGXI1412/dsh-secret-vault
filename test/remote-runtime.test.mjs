/**
 * DSH 0.3.0-rc.1（cordis 4.2.0）兼容性回归。
 *
 * 旧依赖 dsh-typert-protocol 0.2.1-rc.2 的 bindTypertRemote 访问 `ctx.root`，
 * 新版 cordis 移除了该属性并抛 `cannot get property "root" without inject`，
 * 导致 SecretVaultRemoteService 构造失败、面板 RPC 后端静默失效。
 * 这里用安装后的真实 cordis 4.2.0 起 Context，断言服务能注册、绑定 12 个方法。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { Context } from '@deepseek-ai/cordis'
import { remoteMethods } from '@deepseek-ai/dsh-typert-protocol'
import { SecretVaultRemoteService } from '../lib/remote.mjs'

const EXPECTED_METHODS = [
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
]

test('运行期依赖：typert-protocol 0.3 + cordis 4.2', () => {
  const read = (pkg) => JSON.parse(readFileSync(new URL(`../node_modules/${pkg}/package.json`, import.meta.url), 'utf8')).version
  assert.equal(read('@deepseek-ai/dsh-typert-protocol'), '0.3.0-rc.1')
  assert.match(read('@deepseek-ai/cordis'), /^4\.2\./)
})

test('SecretVaultRemoteService 在 cordis 4.2.0 上注册成功并绑定 secretVault', async () => {
  const ctx = new Context()
  const vault = {
    status: () => ({ exists: false, unlocked: false }),
    list: () => [],
  }
  const lockMode = { getConfig: () => ({ mode: 'password' }) }
  await ctx.plugin(SecretVaultRemoteService, { vault, lockMode })

  const service = ctx.get('secretVault')
  assert.ok(service, 'ctx.get("secretVault") 必须拿到已注册的服务')
  assert.equal(service.typertRemote.namespace, 'secretVault')
  assert.deepEqual(service.status(), { exists: false, unlocked: false })
  assert.deepEqual(
    remoteMethods(service).map((marker) => marker.exportName ?? marker.method).sort(),
    EXPECTED_METHODS,
  )
})
