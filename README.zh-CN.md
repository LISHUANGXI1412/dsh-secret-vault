# dsh-secret-vault

给 [DeepSeek Harness](https://github.com/deepseek-ai) 用的本地加密凭据库：Web UI 里有 **保险库** 标签页，Agent 工具可以「使用」密码而不把它打印出来。

常见的 API Key 工作流，最后往往变成：Key 被粘进 shell 命令、被误 echo 出来、或者永久留在会话记录里。这个插件把两件事分开：

- **使用**凭据 —— `vault_exec` 把密码注入子进程环境变量，返回输出时把库里所有已知密码替换成 `***`。
- **查看**凭据 —— `vault_reveal` 返回明文，并且每次都会写一条审计。

Agent 两件事都做不了「解锁」：插件不提供解锁工具。只有人能在面板里用主密码解锁。

## 安装

```
dsh plugin add dsh-secret-vault
```

首次安装后需要重启一次 DSH。面板（客户端半边）刷新页面即可重载，但背后的 RPC 服务和工具（宿主半边）只在进程启动时注册。

从本地目录安装时注意：宿主按包的真实路径解析 `@deepseek-ai/dsh-typert-protocol`，所以先在包目录里装一次依赖，再作为 bundle 安装。

```bash
cd dsh-secret-vault
npm install --no-save
```

## 面板

打开会话，在 *Chat / Trace / Stats* 旁边选择 **保险库**。

1. **创建库**：主密码至少 8 个字符。没有找回机制——密码不保存在任何地方。
2. **解锁**：重启后或空闲自动锁定后需要重新解锁。
3. **新增 / 编辑 / 删除**：字段为站点、用户名、密码、可选的环境变量名（供 `vault_exec` 使用）、标签、非机密备注，以及四段**使用说明**（见下）。每条凭据都能就地展开查看使用说明并直接编辑；没填说明的条目会带醒目的警示标记。
4. **查看**：明文显示 15 秒后自动隐藏。按钮上标注「已审计」，因为确实会写审计。
5. **导入** 一个 frontmatter 块，可以带嵌套的 `usage:` 块：

   ```
   ---
   site: https://api.example.com
   username: alice
   password: ...
   envVar: EXAMPLE_API_KEY
   tags: [work, api]
   usage:
     what: 计费助手用的 API key
     where: https://api.example.com/v1，环境变量 EXAMPLE_API_KEY
     how: 用 vault_exec 引 $EXAMPLE_API_KEY
     rotate: 每 90 天轮换一次
   ---
   ```

## 使用说明（usage）

凭据只有在你还记得它是干什么用的时候才有价值。因此每条凭据都带一个可选的 `usage` 对象，含四段自由文本：

| 字段 | 回答的问题 |
|---|---|
| `what` | 这串密钥是干什么的？ |
| `where` | 用在哪个服务 / 接口 / 主机 / 环境变量？ |
| `how` | 怎么用？一条命令、一次 `vault_exec` 调用、或 curl 示例。 |
| `rotate` | 什么时候该轮换 / 何时到期？ |

使用说明是**非机密元数据**：明文存放在加密载荷里，并会由 `vault_list` 返回——正因为如此，Agent 才能挑对凭据。任何字段都不要写密码；插件本身也不会把密码复制进 usage。

四段全部可选，任意一段填了就算「有使用说明」。旧版本写下的条目没有 `usage` 字段，读出来就是四个空字符串——不需要迁移，也不会报错。`vault_status` 会报告 `usageCount` 和 `missingUsageCount`（缺说明的条目数），面板顶部也会显示还有多少条缺说明。

## Agent 工具

| 工具 | 返回 | 说明 |
|---|---|---|
| `vault_status` | 是否存在 / 是否解锁 / 条目数 / 使用说明统计 / 自动锁定 | 永远不含密码 |
| `vault_list` | `id`、`site`、`username`、`tags`、`usage`、`updatedAt` | 只给元数据；不含密码、备注原文 |
| `vault_exec` | 退出码、脱敏后的 stdout/stderr | 密码注入环境变量，写审计 |
| `vault_reveal` | 完整条目（含明文） | 写审计；仅在用户明确要求看密码时使用 |
| `vault_save` | 保存后的元数据 | 新增或更新；更新时密码留空表示保持原值；支持 `usage` |
| `vault_remove` | `{ removed: true }` | 写审计 |
| `vault_import` | 导入后的元数据 | 一个校验通过的 frontmatter 块，可带 `usage:` 块 |

典型调用：

```json
{
  "id": "cred_ab12cd34ef56ab78",
  "command": "curl -sS -H \"Authorization: Bearer $EXAMPLE_API_KEY\" https://api.example.com/v1/me"
}
```

命令里只出现 `$EXAMPLE_API_KEY`，真实值不会出现在工具调用中。

## 存储与加密

默认目录：`~/.dsh/secret-vault/`

- `vault.json` —— 加密后的库文件
- `vault-audit.jsonl` —— 只追加的审计日志

`vault.json` 是带版本号的 JSON：

```json
{
  "version": 1,
  "kdf":    { "algo": "scrypt", "N": 16384, "r": 8, "p": 1, "keyLength": 32, "salt": "…" },
  "cipher": { "algo": "aes-256-gcm", "iv": "…", "tag": "…", "ciphertext": "…" },
  "createdAt": "…", "updatedAt": "…"
}
```

- **密钥派生**：scrypt，每个库独立的 16 字节随机 salt。`N`、`r`、`p` 记录在文件里并在加载时校验；`N` 小于 16384 会被拒绝，而不是被信任。
- **加密**：AES-256-GCM；每次保存都换新的 12 字节 IV，16 字节认证标签。文件头版本被作为 AAD 绑定，改头重放无法通过认证。
- **原子写入**：先写同目录临时文件、fsync，再 rename 覆盖 `vault.json`。崩溃只会留下「完整的旧文件」或「完整的新文件」。
- **密钥不落盘**：派生密钥只存在于宿主进程内存，锁定时用 0 覆盖。主密码从不写入磁盘。
- **锁定即拒绝**：所有读写先检查会话状态。默认空闲 15 分钟自动锁定。

密码错误、密文损坏、标签被改，三者报同一个错误——GCM 无法区分，插件也不假装能区分。

## 审计日志

每行一个 JSON 对象：

```json
{"at":"2026-01-01T00:00:00.000Z","action":"exec","credentialId":"cred_…","site":"https://api.example.com","username":"alice","envVar":"EXAMPLE_API_KEY","command":"curl …","exitCode":0,"redacted":2,"ok":true}
{"at":"2026-01-01T00:00:05.000Z","action":"reveal","credentialId":"cred_…","site":"https://api.example.com","username":"alice"}
```

`reveal` 是「失败关闭」：审计写不进去就不返回明文。`exec` 如果命令已经跑完但审计追加失败，会返回 `auditError`，而不是假装一切正常。

## 保护范围

能防：`vault.json` 被单独偷走、凭据被误提交进仓库、密码长期留在会话记录里、随手翻看保险库目录。

不能防：

- 通过 `vault_exec` 运行的恶意或被攻陷的命令——它拿到密码后可以做任何事；
- 解锁期间以同一用户身份运行的其他进程（读不了明文，但理论上能读进程内存）；
- 解锁期间对 DSH 宿主做堆转储或挂调试器；
- 本地攻击者篡改 `vault-audit.jsonl`（只追加是约定，不是密码学链）；
- 忘记主密码——没有找回路径。

脱敏是对 stdout/stderr 做「库中所有密码的子串替换」。它能兜住误 echo 和日志泄漏，但无法识别命令故意对密码做了编码或变换。

## 配置

bundle patch 的 `secret-vault` 行支持：

| 字段 | 默认 | 范围 | 含义 |
|---|---|---|---|
| `lockAfterMinutes` | `15` | 0–1440 | 空闲多少分钟自动锁定；`0` 关闭 |
| `execTimeoutMs` | `120000` | 1000–600000 | 单次 `vault_exec` 硬超时 |
| `storeDir` | `~/.dsh/secret-vault` | 路径 | 覆盖库目录 |

```yaml
- insert:
    - id: secret-vault
      name: dsh-secret-vault
      config:
        lockAfterMinutes: 30
        execTimeoutMs: 60000
```

## 开发

```bash
npm install --no-save
npm test          # node --test：加解密、原子写、脱敏、审计、frontmatter、使用说明、库生命周期
npm pack --dry-run
```

纯逻辑模块（`lib/crypto.js`、`lib/atomic.js`、`lib/redact.js`、`lib/frontmatter.js`、`lib/vault.js`、`lib/wire.js`）除 Node 内置模块外没有运行时依赖。面板和 Typert RPC 层不在单元测试覆盖范围内，需要在运行中的 DSH 里验证。

**Remote 调用契约**：本包是纯 JavaScript、没有 Typert 编译产物，所以网关走受支持的 SRC（源码）回退——它把方法**形参名当作 `args` 的 wire 字段名**。`lib/wire.js` 记录这份映射，`test/wire.test.mjs` 校验宿主方法签名与面板映射是否一致，面板所有调用都由这一处生成。只改 `lib/remote.mjs` 的形参名而不同步 `lib/wire.js`，会让面板重新出现 `args fields do not match the descriptor: unexpected …`。

## License

MIT © 2026 LISHUANGXI1412
