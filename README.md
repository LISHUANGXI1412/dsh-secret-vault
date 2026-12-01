# dsh-secret-vault

Encrypted, local-only credential storage for [DeepSeek Harness](https://github.com/deepseek-ai), with a **Vault** tab in the Web UI and agent tools that can *use* a secret without printing it.

Most "API key" workflows end with the key pasted into a shell command, echoed by mistake, or sitting in a conversation transcript forever. This plugin separates the two operations:

- **Use** a credential — `vault_exec` injects it into a child process environment and returns output with every known password masked as `***`.
- **See** a credential — `vault_reveal` returns plaintext, and writes an audit line every time.

The agent can unlock neither: there is no unlock tool. Only the human can unlock the vault in the panel with the master password.

## Install

```
dsh plugin add dsh-secret-vault
```

Restart DSH once after the first install. The panel (client half) reloads with a page refresh, but the RPC service and tools behind it (host half) are registered on process start.

Installing from a local checkout: the Host resolves `@deepseek-ai/dsh-typert-protocol` from the package's real path, so run an install inside the package directory once before adding it as a bundle.

```bash
cd dsh-secret-vault
npm install --no-save
```

## The panel

Open a conversation and select **Vault** next to *Chat / Trace / Stats*.

1. **Create a vault** with a master password of at least 8 characters. There is no recovery: the password is not stored anywhere.
2. **Unlock** after a restart or after idle auto-lock — unless **device key mode** is on, in which case the Host unlocks itself and this step is skipped. The same **Lock mode** card switches between password and device mode (with a confirmation that states the risk).
3. **Add / edit / delete** credentials. Fields: site, username, password, optional environment-variable name (used by `vault_exec`), tags, a non-secret note, and the four **usage notes** (see below). Each row can be expanded in place to read its usage notes and edit them; rows without any usage notes carry a warning badge.
4. **Reveal** shows the plaintext for 15 seconds, then hides it again. The button is labelled as audited because it is.
5. **Import** accepts one frontmatter block, optionally with a nested `usage:` block:

   ```
   ---
   site: https://api.example.com
   username: alice
   password: ...
   envVar: EXAMPLE_API_KEY
   tags: [work, api]
   usage:
     what: billing assistant API key
     where: https://api.example.com/v1, env EXAMPLE_API_KEY
     how: vault_exec with $EXAMPLE_API_KEY
     rotate: every 90 days
   ---
   ```

## Usage notes

A credential is only useful if you still remember what it is for. Every entry therefore has an optional `usage` object with four free-text fields:

| Field | Answers |
|---|---|
| `what` | What is this secret for? |
| `where` | Which service, endpoint, host or environment variable uses it? |
| `how` | How do I use it? A command, a `vault_exec` call, a curl example. |
| `rotate` | When should it be rotated or does it expire? |

Usage notes are **non-secret metadata**: they are stored inside the encrypted payload but are returned by `vault_list`, because that is what lets an agent pick the right credential. Never put the password in a usage field; nothing in the plugin copies a secret into them. `vault_save` and `vault_import` reject a field that contains the same entry's password with `USAGE_CONTAINS_PASSWORD`.

All four fields are optional and any single filled field counts as "has usage notes". Entries written by older versions simply have no `usage` field and read back as four empty strings — no migration is needed. `vault_status` reports `usageCount` and `missingUsageCount`, and the panel shows how many entries still need notes.

## Lock modes (no-password device mode)

By default the vault uses **password mode**: it locks on restart and after 15 idle minutes, and the panel must unlock it before agent tools can use a credential.

**Device key mode** removes that prompt: the Host unlocks the vault automatically when DSH starts and idle auto-lock is disabled, so `vault_*` tools work immediately. The vault is still encrypted — device mode only changes where the master secret comes from:

- On first enable a random 32-byte device key is created in the vault directory.
- Windows: the key is protected with **DPAPI** under the current Windows user (`powershell.exe` + `System.Security`). `status`/`getConfig` report `protection: "dpapi"`.
- Non-Windows, or if DPAPI fails: a plaintext `device-key.bin` with mode `0600` on POSIX and a best-effort restrictive ACL on Windows (Windows mode bits are not `0600`). Reported honestly as `protection: "keyfile"`.
- The mode is stored in `config.json` next to `vault.json` as `{"lockMode":"device","protection":"dpapi"}`. For a legacy or password vault, a missing `config.json` means password mode, so existing setups are unchanged. For a device-mode vault it is treated as a crash artifact and repaired from the vault document at startup. The vault document also records `lockMode`; documents written before device mode simply lack the field and are read as password vaults. During a switch `config.json` may carry `"pending":true`; startup reconciles it against the vault document.

Switching from a password vault to device mode requires one successful unlock (the panel asks for the master password) and then re-encrypts the vault with the device key. Switching back asks for a new master password, re-encrypts, and deletes the device key. Every re-encryption writes a temporary `vault.json.bak` of the previous file; after the new vault is verified readable and `config.json` is written, the `.bak` is deleted. Detected `config.json` write failures roll the vault back byte for byte and keep the old password working. A process crash between the two files is healed on the next start: the vault document wins over a missing, corrupt, or `pending` config. Power-loss durability still depends on the filesystem (the atomic helper does not fsync the parent directory).

> **Security note:** device mode protects against accidental leaks (logs, backups, copying the folder to another machine). It does **not** protect against someone who can use your Windows account — they can decrypt the vault too. The panel's device-mode confirmation says this before every switch to device mode.

## Agent tools

| Tool | Returns | Notes |
|---|---|---|
| `vault_status` | exists / unlocked / entry count / usage counts / auto-lock | never a secret |
| `vault_list` | `id`, `site`, `username`, `tags`, `usage`, `updatedAt` | metadata only; no password, no free-form notes |
| `vault_exec` | exit code, redacted stdout/stderr | secret injected as an env var, audited |
| `vault_reveal` | full entry including plaintext | audited; use only when the user asks to see it |
| `vault_save` | saved metadata | create or update; empty password on update keeps the old one; accepts `usage` |
| `vault_remove` | `{ removed: true }` | audited |
| `vault_import` | imported metadata | one validated frontmatter block, optional `usage:` block |

Typical call:

```json
{
  "id": "cred_ab12cd34ef56ab78",
  "command": "curl -sS -H \"Authorization: Bearer $EXAMPLE_API_KEY\" https://api.example.com/v1/me"
}
```

The command references `$EXAMPLE_API_KEY`; the actual value never appears in the tool call.

## Storage and cryptography

Default directory: `~/.dsh/secret-vault/`

- `vault.json` — the encrypted vault
- `vault.json.bak` — temporary previous vault file during a lock-mode switch; deleted after a verified switch
- `vault-audit.jsonl` — append-only audit log
- `config.json` — lock mode (`password` / `device`); normally absent means password mode, but startup reconciles a missing file against a device-mode vault
- `device-key.bin` / `device-key.dpapi.bin` — device key material, only in device mode

`vault.json` is versioned JSON:

```json
{
  "version": 1,
  "kdf":    { "algo": "scrypt", "N": 16384, "r": 8, "p": 1, "keyLength": 32, "salt": "…" },
  "cipher": { "algo": "aes-256-gcm", "iv": "…", "tag": "…", "ciphertext": "…" },
  "createdAt": "…", "updatedAt": "…", "lockMode": "password"
}
```

- **Key derivation**: scrypt with a per-vault random 16-byte salt. `N`, `r`, `p` are stored in the file and validated on load; `N` below 16384 is rejected rather than trusted.
- **Encryption**: AES-256-GCM with a fresh 12-byte IV on every save and a 16-byte authentication tag. The header version is bound as AAD, so a payload cannot be replayed under a rewritten header.
- **Atomic writes**: a sibling temp file is written, fsynced, then renamed over `vault.json`. A process crash leaves either the old complete file or the new complete file; power-loss durability also requires the parent directory to be fsynced, which this helper does not do.
- **No key persistence**: the derived key lives in the Host process memory and is overwritten with zeroes on lock. The master password is never written to disk.
- **Locked means locked**: every read and write checks the session first. An idle vault auto-locks after 15 minutes by default.

Wrong password, corrupted ciphertext and a tampered tag all produce the same error — GCM cannot distinguish them, and the plugin does not pretend to.

## Audit log

One JSON object per line:

```json
{"at":"2026-01-01T00:00:00.000Z","action":"exec","credentialId":"cred_…","site":"https://api.example.com","username":"alice","envVar":"EXAMPLE_API_KEY","command":"curl …","exitCode":0,"redacted":2,"ok":true}
{"at":"2026-01-01T00:00:05.000Z","action":"reveal","credentialId":"cred_…","site":"https://api.example.com","username":"alice"}
```

`reveal` is fail-closed: if its audit line cannot be written, the plaintext is not returned. `exec` reports `auditError` if it already ran but the audit append failed, instead of hiding the problem.

## What this does and does not protect

It protects against: a stolen `vault.json`, a plaintext credential accidentally committed to a repository, a password lingering in a conversation transcript, and casual inspection of the vault directory.

It does **not** protect against:

- a compromised or malicious command run through `vault_exec` — that process receives the secret and can do anything with it;
- other processes running as the same user while the vault is unlocked (they can read the file, but not decrypt it without the password; they can read process memory in principle);
- a JavaScript heap dump or debugger attached to the DSH Host while unlocked;
- a local attacker editing `vault-audit.jsonl` (it is append-only by convention, not cryptographically chained);
- forgetting the master password — there is no recovery path.

Redaction is substring-based across stdout and stderr, for every password in the vault. It catches accidental echoes and log leaks; it cannot know that a command deliberately encoded or transformed a secret.

## Config

The bundle patch row `secret-vault` accepts:

| Field | Default | Range | Meaning |
|---|---|---|---|
| `lockAfterMinutes` | `15` | 0–1440 | idle minutes before auto-lock; `0` disables |
| `execTimeoutMs` | `120000` | 1000–600000 | hard timeout for one `vault_exec` |
| `storeDir` | `~/.dsh/secret-vault` | path | vault directory override |

```yaml
- insert:
    - id: secret-vault
      name: dsh-secret-vault
      config:
        lockAfterMinutes: 30
        execTimeoutMs: 60000
```

## Development

```bash
npm install --no-save
npm test          # node --test: crypto, atomic writes, redaction, audit, frontmatter, usage notes, vault lifecycle
npm pack --dry-run
```

The pure modules (`lib/crypto.js`, `lib/atomic.js`, `lib/redact.js`, `lib/frontmatter.js`, `lib/vault.js`, `lib/wire.js`, `lib/config.js`, `lib/device-key.js`, `lib/lock-mode.js`) have no runtime dependencies outside Node built-ins. The panel and the Typert RPC layer are not exercised by the unit tests; they need a running DSH process to verify.

**Remote wire contract:** this package is plain JavaScript with no Typert compiler artifact, so the Gateway resolves these endpoints through its supported SRC fallback, which uses each method's **parameter name as the `args` wire field**. `lib/wire.js` records that mapping, `test/wire.test.mjs` checks the host method signatures and the panel's map against it, and the panel builds every call from that one map. Renaming a parameter in `lib/remote.mjs` without updating `lib/wire.js` breaks the panel with `args fields do not match the descriptor: unexpected …`.

## License

MIT © 2026 LISHUANGXI1412
