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
      description:
        'Report whether the encrypted credential vault exists and is unlocked, how many entries it holds, ' +
        'how many entries are still missing usage notes, and when it will auto-lock. Never returns a secret.',
      parameters: { type: 'object', properties: {} },
      output: textOutput(),
      timeoutMs: 10000,
      isConcurrencySafe: () => true,
      execute: async () => json(vault.status()),
    },
    {
      name: 'vault_list',
      description:
        'List credentials stored in the encrypted vault as metadata only: id, site, username, tags, ' +
        'non-secret usage notes (what/where/how/rotate) and updatedAt. It never returns passwords. ' +
        'Read the usage notes to find out what a credential is for and how to use it. Use vault_exec to ' +
        'actually use a credential; use vault_reveal only when the user explicitly asks to see the plaintext.',
      parameters: { type: 'object', properties: {} },
      output: textOutput(),
      timeoutMs: 10000,
      isConcurrencySafe: () => true,
      execute: async () => json({ ok: true, entries: vault.list() }),
    },
    {
      name: 'vault_reveal',
      description:
        'Return one credential including its plaintext password. Every call is written to the append-only ' +
        'audit log (vault-audit.jsonl). Prefer vault_exec: it lets a command use the secret without the ' +
        'secret entering the conversation. Only call this when the user explicitly asks to see a password.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Credential id from vault_list, for example cred_ab12cd34ef56ab78.' },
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
        'Run a shell command with one vault credential injected as an environment variable. This is the ' +
        'preferred way to use a secret: the password is never placed on the command line, and every ' +
        'occurrence of any vault password in stdout/stderr is replaced with *** before returning. ' +
        'The command itself is trusted to use the secret; it can still print, store or transmit it ' +
        'deliberately. An audit line (time, credential id, command summary, exit code) is appended to ' +
        'vault-audit.jsonl. Use $ENV_VAR inside the command; do not echo the variable and do not pass ' +
        'the secret as an argument.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Credential id from vault_list.' },
          command: { type: 'string', description: 'Shell command to run. Reference the secret only through the injected environment variable.' },
          envVar: {
            type: 'string',
            description: 'Environment variable name to inject into. Optional; defaults to the entry environment variable or VAULT_<SITE>.',
          },
          timeoutMs: { type: 'number', description: 'Hard timeout in milliseconds (1000-600000). Defaults to the plugin config.' },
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
      description:
        'Create or update one credential in the encrypted vault. Update an existing entry by passing its ' +
        'id; an empty password on update keeps the current password. Use this only for a credential the ' +
        'user explicitly provided. The secret is encrypted before it is written and is never returned.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Existing credential id to update; omit to create a new one.' },
          site: { type: 'string', description: 'Service or host, for example https://api.openai.com.' },
          username: { type: 'string', description: 'Login name.' },
          password: { type: 'string', description: 'The secret. Required when creating; empty keeps the existing value on update.' },
          envVar: { type: 'string', description: 'Default environment variable name for vault_exec, for example OPENAI_API_KEY.' },
          tags: { type: 'array', items: { type: 'string' }, description: 'Optional lowercase tags.' },
          notes: { type: 'string', description: 'Optional non-secret note.' },
          usage: {
            type: 'object',
            description:
              'Non-secret usage notes for this credential. Never put the password here. Pass an empty object to clear them.',
            properties: {
              what: { type: 'string', description: 'What this secret is for, in one sentence.' },
              where: { type: 'string', description: 'Which service, endpoint, host or environment variable uses it.' },
              how: { type: 'string', description: 'How to use it: command example or the vault_exec invocation.' },
              rotate: { type: 'string', description: 'Rotation or expiry hint: how often to rotate, when it expires.' },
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
      description: 'Delete one credential from the encrypted vault by id. This cannot be undone and is audited.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'Credential id from vault_list.' },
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
        'Import one credential from a frontmatter block: ---, site: ..., username: ..., password: ..., ' +
        'optional envVar/tags/notes, then ---. Usage notes can be supplied as an indented usage: block ' +
        'with what/where/how/rotate lines. Useful when the user pastes a credential file. The imported ' +
        'record is validated before anything is written; invalid blocks are rejected without partial writes.',
      parameters: {
        type: 'object',
        properties: {
          text: { type: 'string', description: 'The frontmatter block, starting with --- on its own line.' },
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
