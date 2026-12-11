// Agent-facing tools. They are deliberately thin wrappers around SecretVault so
// the panel and the model share one implementation and one set of refusals.
//
// Security posture:
//   * there is no unlock tool: only the human can unlock in the panel, so a
//     master password never has to appear in a conversation;
//   * every tool except status/list/reveal returns an explicit refusal while the
//     vault is locked;
//   * list returns metadata only;
//   * reveal returns plaintext and is audited (the description says so);
//   * exec injects the secret into the child environment and masks it in output.
function textOutput() {
  return {
    schema: { type: 'string' },
    render: (_args, value) => [{ type: 'text', text: String(value) }],
  }
}

function json(value) {
  return JSON.stringify(value, null, 2)
}

const LOCK_HINT =
  'The vault is locked. Ask the user to unlock it in the Secret vault panel; this tool cannot unlock it ' +
  'because it has no access to the master password.'

export function buildTools(vault) {
  return [
    {
      name: 'vault_status',
      description: 'Vault: exists, locked, entry/usage counts, auto-lock. No secrets.',
      parameters: { type: 'object', properties: {} },
      output: textOutput(),
      timeoutMs: 10000,
      isConcurrencySafe: () => true,
      execute: async () => json(vault.status()),
    },
    {
      name: 'vault_list',
      description: 'Metadata (id/site/user); no passwords; use vault_exec',
      parameters: { type: 'object', properties: {} },
      output: textOutput(),
      timeoutMs: 10000,
      isConcurrencySafe: () => true,
      execute: async () => json({ ok: true, entries: vault.list() }),
    },
    {
      name: 'vault_reveal',
      description: 'Plaintext; audited. Prefer vault_exec; only on request.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Credential id' },
        },
        required: ['id'],
      },
      output: textOutput(),
      timeoutMs: 10000,
      isConcurrencySafe: () => false,
      execute: async (args) => {
        const id = String(args?.id ?? args?.credentialId ?? '')
        if (!id) throw new Error('id is required')
        try {
          return json(vault.reveal(id))
        } catch (error) {
          if (error?.code === 'VAULT_LOCKED') throw new Error(`${error.message}. ${LOCK_HINT}`)
          throw error
        }
      },
    },
    {
      name: 'vault_exec',
      description:
        'Run command with one credential in an env var; output *** and audited. ' +
        'Child can leak; use $ENV_VAR, never echo/pass.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Credential id' },
          command: { type: 'string', description: 'Shell command.' },
          envVar: {
            type: 'string',
            description: 'Env var; default entry/VAULT_<SITE>.',
          },
          timeoutMs: { type: 'number', description: '1000-600000 ms.' },
        },
        required: ['id', 'command'],
      },
      output: textOutput(),
      timeoutMs: 610000,
      isConcurrencySafe: () => false,
      execute: async (args) => {
        try {
          const result = await vault.exec(args ?? {})
          return json(result)
        } catch (error) {
          if (error?.code === 'VAULT_LOCKED') throw new Error(`${error.message}. ${LOCK_HINT}`)
          throw error
        }
      },
    },
    {
      name: 'vault_save',
      description: 'Create/update; empty password keeps it. Encrypted at rest.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Existing id.' },
          site: { type: 'string', description: 'Host.' },
          username: { type: 'string', description: 'User.' },
          password: { type: 'string', description: 'Secret; blank keeps.' },
          envVar: { type: 'string', description: 'Default env.' },
          tags: { type: 'array', items: { type: 'string' }, description: 'Optional.' },
          notes: { type: 'string', description: 'Optional.' },
          usage: {
            type: 'object',
            description: 'No password; {} clears.',
            properties: {
              what: { type: 'string', description: 'Use.' },
              where: { type: 'string', description: 'Where.' },
              how: { type: 'string', description: 'How.' },
              rotate: { type: 'string', description: 'Rotation.' },
            },
          },
        },
      },
      output: textOutput(),
      timeoutMs: 15000,
      isConcurrencySafe: () => false,
      execute: async (args) => {
        try {
          return json(vault.save(args ?? {}))
        } catch (error) {
          if (error?.code === 'VAULT_LOCKED') throw new Error(`${error.message}. ${LOCK_HINT}`)
          throw error
        }
      },
    },
    {
      name: 'vault_remove',
      description: 'Delete by id; irreversible, audited.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Credential id' },
        },
        required: ['id'],
      },
      output: textOutput(),
      timeoutMs: 10000,
      isConcurrencySafe: () => false,
      execute: async (args) => {
        const id = String(args?.id ?? args?.credentialId ?? '')
        if (!id) throw new Error('id is required')
        try {
          return json(vault.remove(id))
        } catch (error) {
          if (error?.code === 'VAULT_LOCKED') throw new Error(`${error.message}. ${LOCK_HINT}`)
          throw error
        }
      },
    },
    {
      name: 'vault_import',
      description:
        'Import one frontmatter block (site/username/password). Validated; no partial write.',
      parameters: {
        type: 'object',
        properties: {
          text: { type: 'string', description: 'Frontmatter.' },
        },
        required: ['text'],
      },
      output: textOutput(),
      timeoutMs: 15000,
      isConcurrencySafe: () => false,
      execute: async (args) => {
        const text = String(args?.text ?? '')
        if (text.trim().length === 0) throw new Error('text is required')
        try {
          return json(vault.importText(text))
        } catch (error) {
          if (error?.code === 'VAULT_LOCKED') throw new Error(`${error.message}. ${LOCK_HINT}`)
          throw error
        }
      },
    },
  ]
}
