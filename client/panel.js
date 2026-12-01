// dsh-secret-vault — Web client half.
// Lives in the conversation View tab row, next to "Chat / Trace / Stats".
// Data: secretVault/status, /unlock, /init, /lock, /list, /save, /remove,
// /reveal, /import. The Host half is the only place the key or payload exists;
// this file only ever holds a password string for as long as one RPC call takes,
// and a revealed plaintext for a bounded number of seconds.
window.__ModuleLoader__.load({
  id: 'dsh-secret-vault',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    const REVEAL_MS = 15000

    const EN = {
      label: 'Vault',
      title: 'Secret vault',
      subtitle: 'Encrypted local credentials. The list is metadata only; a command can use a secret without it ever being printed, and revealing one is always audited.',
      loading: 'Loading…',
      lockedTitle: 'Unlock the vault',
      lockedHint: 'The master password derives the key in memory only. It is never written to disk and is cleared when you lock.',
      lockedDeviceHint: 'Device key mode is on, so there is no master password to type. Restart DSH (it unlocks automatically at startup) or use "Switch back to password mode" above to recover.',
      masterPassword: 'Master password',
      unlock: 'Unlock',
      unlockBusy: 'Unlocking…',
      createTitle: 'Create a vault',
      createHint: 'A new vault encrypts with AES-256-GCM and a scrypt key derived from this password. There is no recovery if you forget it.',
      password: 'Password',
      confirmPassword: 'Confirm password',
      create: 'Create vault',
      createBusy: 'Creating…',
      weakPassword: 'Use at least 8 characters.',
      mismatch: 'The two passwords do not match.',
      unlocked: 'Unlocked',
      lock: 'Lock',
      refresh: 'Refresh',
      entries: 'entries',
      locked: 'Locked',
      addTitle: 'Add a credential',
      editTitle: 'Edit credential',
      site: 'Site / service',
      sitePlaceholder: 'https://api.example.com',
      username: 'Username',
      passwordKeep: 'New password (leave blank to keep the current one)',
      envVar: 'Environment variable',
      envVarHint: 'Used by vault_exec. Optional; defaults to VAULT_<SITE>.',
      tags: 'Tags',
      tagsHint: 'Comma separated, optional.',
      notes: 'Notes (not secret)',
      usageTitle: 'Usage notes',
      usageHint: 'Non-secret documentation: what this credential is for, where and how it is used, and when to rotate it. Never put the password here.',
      usageWhat: 'What it is for',
      usageWhatPlaceholder: 'e.g. OpenAI API key for the billing assistant',
      usageWhere: 'Where it is used',
      usageWherePlaceholder: 'e.g. https://api.openai.com/v1, env OPENAI_API_KEY',
      usageHow: 'How to use it',
      usageHowPlaceholder: 'e.g. vault_exec with $OPENAI_API_KEY, or a curl example',
      usageRotate: 'Rotation / expiry',
      usageRotatePlaceholder: 'e.g. rotate every 90 days; expires 2027-01-01',
      usageMissing: 'No usage notes',
      usageMissingTip: 'Add usage notes so future you knows what this secret is for and how to use it.',
      usageToggle: 'Usage',
      usageEmpty: 'Not filled in',
      usageNone: 'No usage notes yet. Add them so this credential is self-explanatory.',
      usageEdit: 'Edit usage',
      usageAdd: 'Add usage notes',
      usageSave: 'Save usage',
      usageSaving: 'Saving…',
      usageSaved: 'Usage notes saved.',
      usageMissingCount: 'missing usage notes',
      modeTitle: 'Lock mode',
      modePassword: 'Password mode',
      modeDevice: 'Device key mode',
      modeCurrent: 'Current',
      modePasswordHint: 'The vault locks on restart and after idle. Unlock it here so agent tools can use credentials.',
      modeDeviceHint: 'Unlocks automatically when DSH starts and never idle-locks, so agent tools work without a prompt. The device key stays on this machine.',
      modeRisk: 'Device mode only protects against accidental leaks (logs, backups, copying the folder elsewhere). It does NOT stop anyone who can use your Windows account — they can decrypt the vault too.',
      protectionDpapi: 'DPAPI · current Windows user',
      protectionKeyfile: 'keyfile · 0600 on POSIX / best-effort ACL on Windows',
      protectionUnknown: 'unknown',
      enableDevice: 'Enable device key mode (no password)',
      disableDevice: 'Switch back to password mode',
      modeUnlockFirst: 'Unlock the vault once with your master password to convert it. Credentials stay as they are; only the encryption key changes.',
      modeNewPasswordHint: 'Choose a new master password for password mode. The device key will be deleted.',
      modeConfirmDevice: 'Enable device key mode? The vault will be re-encrypted with a key bound to this machine. Device mode only protects against accidental leaks; it does NOT stop anyone who can use your Windows account — they can decrypt the vault too. Only do this on a computer you trust.',
      modeConfirmPassword: 'Switch back to password mode? The device key will be deleted and the vault re-encrypted under the new master password.',
      modeApply: 'Confirm',
      modeSwitchBusy: 'Applying…',
      modeApplied: 'Lock mode updated.',
      modeFailed: 'Lock mode was not changed.',
      save: 'Save',
      saving: 'Saving…',
      cancel: 'Cancel',
      importTitle: 'Import frontmatter',
      importHint: 'Paste one --- block with site, username and password, plus an optional indented usage: block (what/where/how/rotate). It is validated before anything is written.',
      importPlaceholder: '---\nsite: https://api.example.com\nusername: alice\npassword: …\ntags: [work]\nusage:\n  what: billing assistant API key\n  where: https://api.example.com/v1\n  how: vault_exec with $API_TOKEN\n  rotate: every 90 days\n---',
      import: 'Import',
      importing: 'Importing…',
      reveal: 'Reveal',
      revealBusy: 'Revealing…',
      hide: 'Hide',
      edit: 'Edit',
      delete: 'Delete',
      deleteConfirm: 'Delete this credential? This cannot be undone.',
      colSite: 'Site',
      colUsername: 'Username',
      colTags: 'Tags',
      colUpdated: 'Updated',
      colActions: '',
      empty: 'No credentials yet.',
      emptyHint: 'Add one above, or import a frontmatter block. The plaintext password is encrypted before it touches disk.',
      revealNotice: 'Plaintext shown and a reveal record was written to vault-audit.jsonl.',
      revealAudit: 'revealed · audited',
      hideIn: 'hides in',
      auditNote: 'Every reveal and every vault_exec is appended to vault-audit.jsonl. Listing never decrypts a password.',
      cryptoNote: 'AES-256-GCM · scrypt KDF · atomic writes',
      hostPending: 'The Host half is not loaded yet. Restart DSH once after installing this plugin; this page already has the panel, but the RPC service behind it is not registered.',
      error: 'Error',
      storePath: 'Vault file',
      autoLock: 'Auto-lock',
      autoLockNever: 'disabled',
      autoLockMinutes: 'min idle',
      unsupported: 'This vault file has an unsupported version or is damaged.',
      seconds: 's',
    }

    const ZH = {
      label: '保险库',
      title: '凭据保险库',
      subtitle: '本地加密凭据。列表只给元数据；命令可以直接使用密码而不把它打印出来，任何明文查看都会写审计。',
      loading: '加载中…',
      lockedTitle: '解锁保险库',
      lockedHint: '主密码只在内存中派生密钥，不写入磁盘；锁定后会清零。',
      lockedDeviceHint: '设备密钥模式已开启，没有可输入的主密码。重启 DSH（启动时会自动解锁），或用上方“改回密码模式”恢复。',
      masterPassword: '主密码',
      unlock: '解锁',
      unlockBusy: '解锁中…',
      createTitle: '创建保险库',
      createHint: '新库使用 AES-256-GCM，密钥由该密码经 scrypt 派生。忘记主密码将无法恢复。',
      password: '密码',
      confirmPassword: '确认密码',
      create: '创建保险库',
      createBusy: '创建中…',
      weakPassword: '至少 8 个字符。',
      mismatch: '两次输入的密码不一致。',
      unlocked: '已解锁',
      lock: '锁定',
      refresh: '刷新',
      entries: '条',
      locked: '已锁定',
      addTitle: '新增凭据',
      editTitle: '编辑凭据',
      site: '站点 / 服务',
      sitePlaceholder: 'https://api.example.com',
      username: '用户名',
      passwordKeep: '新密码（留空表示保持原值）',
      envVar: '环境变量名',
      envVarHint: 'vault_exec 使用；省略时默认 VAULT_<SITE>。',
      tags: '标签',
      tagsHint: '逗号分隔，可省略。',
      notes: '备注（非机密）',
      usageTitle: '使用说明',
      usageHint: '非机密说明：这条凭据是干什么的、用在哪、怎么用、什么时候该换。不要把密码写在这里。',
      usageWhat: '干什么用',
      usageWhatPlaceholder: '例如：计费助手用的 OpenAI API key',
      usageWhere: '用在哪',
      usageWherePlaceholder: '例如：https://api.openai.com/v1，环境变量 OPENAI_API_KEY',
      usageHow: '怎么用',
      usageHowPlaceholder: '例如：用 vault_exec 引 $OPENAI_API_KEY，或写一条 curl 示例',
      usageRotate: '轮换 / 有效期',
      usageRotatePlaceholder: '例如：每 90 天轮换一次；2027-01-01 到期',
      usageMissing: '未填写使用说明',
      usageMissingTip: '补上使用说明，以后才知道这串密钥是干什么的、怎么用。',
      usageToggle: '使用说明',
      usageEmpty: '未填写',
      usageNone: '还没有使用说明。补上它，这条凭据才看得懂。',
      usageEdit: '编辑使用说明',
      usageAdd: '填写使用说明',
      usageSave: '保存使用说明',
      usageSaving: '保存中…',
      usageSaved: '使用说明已保存。',
      usageMissingCount: '条缺使用说明',
      modeTitle: '锁定模式',
      modePassword: '密码模式',
      modeDevice: '设备密钥模式',
      modeCurrent: '当前',
      modePasswordHint: '重启或空闲后会锁定，需要在这里解锁，Agent 工具才能使用凭据。',
      modeDeviceHint: 'DSH 启动即自动解锁，且不会空闲锁定，Agent 工具无需提示就能使用。设备密钥只保存在这台机器上。',
      modeRisk: '设备模式只防误泄露（日志、备份、把目录发给别人）。它防不住能用你 Windows 账号的人——对方同样能解密这个库。',
      protectionDpapi: 'DPAPI · 当前 Windows 用户',
      protectionKeyfile: 'keyfile · POSIX 0600 / Windows ACL 尽力而为',
      protectionUnknown: '未知',
      enableDevice: '启用设备密钥模式（无需密码）',
      disableDevice: '改回密码模式',
      modeUnlockFirst: '先用主密码解锁一次即可转换。凭据内容不变，只是换加密密钥。',
      modeNewPasswordHint: '为密码模式设置新的主密码。设备密钥会被删除。',
      modeConfirmDevice: '启用设备密钥模式？库会用与这台机器绑定的密钥重新加密。设备模式只防误泄露，防不住能用你 Windows 账号的人——对方同样能解密这个库。只在这台你信任的电脑上这样做。',
      modeConfirmPassword: '改回密码模式？设备密钥会被删除，库会用新的主密码重新加密。',
      modeApply: '确认',
      modeSwitchBusy: '切换中…',
      modeApplied: '锁定模式已更新。',
      modeFailed: '锁定模式未改变。',
      save: '保存',
      saving: '保存中…',
      cancel: '取消',
      importTitle: '导入 frontmatter',
      importHint: '粘贴一个 --- 块，包含 site、username、password，可选再用缩进的 usage: 块写 what/where/how/rotate。写入前会先校验。',
      importPlaceholder: '---\nsite: https://api.example.com\nusername: alice\npassword: …\ntags: [work]\nusage:\n  what: 计费助手用的 API key\n  where: https://api.example.com/v1\n  how: 用 vault_exec 引 $API_TOKEN\n  rotate: 每 90 天轮换\n---',
      import: '导入',
      importing: '导入中…',
      reveal: '查看',
      revealBusy: '读取中…',
      hide: '隐藏',
      edit: '编辑',
      delete: '删除',
      deleteConfirm: '删除这条凭据？此操作不可撤销。',
      colSite: '站点',
      colUsername: '用户名',
      colTags: '标签',
      colUpdated: '更新于',
      colActions: '',
      empty: '还没有凭据。',
      emptyHint: '在上方新增，或导入一个 frontmatter 块。明文密码在落盘前就会被加密。',
      revealNotice: '已显示明文，并向 vault-audit.jsonl 写入一条查看审计。',
      revealAudit: '已显示 · 已审计',
      hideIn: '将在',
      auditNote: '每次查看明文和每次 vault_exec 都会追加到 vault-audit.jsonl。列表操作从不解密密码。',
      cryptoNote: 'AES-256-GCM · scrypt 派生 · 原子写入',
      hostPending: '宿主侧尚未加载。安装本插件后需要重启一次 DSH：这个页面已经有面板了，但它背后的 RPC 服务还没注册。',
      error: '出错',
      storePath: '库文件',
      autoLock: '自动锁定',
      autoLockNever: '已禁用',
      autoLockMinutes: '分钟无操作',
      unsupported: '这个库文件的版本不受支持或已损坏。',
      seconds: '秒',
    }

    const CSS = [
      '.sv_view { display: flex; flex-direction: column; gap: 14px; padding: 18px 22px 44px; max-width: 1040px; box-sizing: border-box; color: inherit; }',
      '.sv_head h2 { margin: 0 0 4px; font-size: 16px; font-weight: 600; }',
      '.sv_head p { margin: 0; opacity: .72; font-size: 12px; line-height: 1.55; max-width: 760px; }',
      '.sv_card { border: 1px solid rgba(127,127,127,.28); border-radius: 10px; padding: 14px 16px; background: rgba(127,127,127,.05); display: flex; flex-direction: column; gap: 10px; }',
      '.sv_card h3 { margin: 0; font-size: 13.5px; font-weight: 600; }',
      '.sv_card p { margin: 0; font-size: 12px; opacity: .7; line-height: 1.5; }',
      '.sv_bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }',
      '.sv_btn { font: inherit; font-size: 12px; padding: 4px 11px; border-radius: 6px; border: 1px solid rgba(127,127,127,.35); background: transparent; color: inherit; cursor: pointer; }',
      '.sv_btn:hover { background: rgba(127,127,127,.14); }',
      '.sv_btn:disabled { opacity: .45; cursor: default; }',
      '.sv_btn.primary { border-color: rgba(56,189,248,.55); color: #38bdf8; }',
      '.sv_btn.danger { border-color: rgba(239,68,68,.5); color: #ef4444; }',
      '.sv_btn.small { padding: 2px 8px; font-size: 11.5px; }',
      '.sv_meta { font-size: 11.5px; opacity: .6; }',
      '.sv_badge { display: inline-block; font-size: 10.5px; padding: 1px 7px; border-radius: 999px; border: 1px solid rgba(127,127,127,.35); opacity: .8; margin-right: 4px; }',
      '.sv_badge.ok { border-color: rgba(34,197,94,.55); color: #22c55e; opacity: 1; }',
      '.sv_badge.warn { border-color: rgba(249,115,22,.6); color: #f97316; opacity: 1; }',
      '.sv_form { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px 14px; align-items: end; }',
      '.sv_field { display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; }',
      '.sv_field.wide { grid-column: 1 / -1; }',
      '.sv_label { opacity: .65; }',
      '.sv_input, .sv_area { font: inherit; font-size: 12.5px; padding: 6px 8px; border-radius: 6px; border: 1px solid rgba(127,127,127,.35); background: rgba(127,127,127,.05); color: inherit; box-sizing: border-box; width: 100%; }',
      '.sv_input:focus, .sv_area:focus { outline: 1px solid rgba(56,189,248,.55); border-color: rgba(56,189,248,.55); }',
      '.sv_area { min-height: 58px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11.5px; }',
      '.sv_hint { font-size: 11px; opacity: .5; }',
      '.sv_actions { display: flex; gap: 8px; align-items: center; }',
      '.sv_table { width: 100%; border-collapse: collapse; font-size: 12.5px; }',
      '.sv_table th { text-align: left; font-weight: 600; opacity: .6; padding: 6px 8px; border-bottom: 1px solid rgba(127,127,127,.25); white-space: nowrap; }',
      '.sv_table td { padding: 8px; border-bottom: 1px solid rgba(127,127,127,.13); vertical-align: top; }',
      '.sv_row:hover td { background: rgba(127,127,127,.07); }',
      '.sv_site { font-weight: 500; word-break: break-all; }',
      '.sv_id { font-size: 10.5px; opacity: .45; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; margin-top: 2px; }',
      '.sv_secret { margin-top: 5px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }',
      '.sv_secret code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; background: rgba(249,115,22,.12); color: #f97316; padding: 2px 6px; border-radius: 5px; word-break: break-all; }',
      '.sv_count { font-size: 10.5px; opacity: .65; }',
      '.sv_empty { padding: 20px 4px; font-size: 13px; opacity: .75; }',
      '.sv_empty small { display: block; margin-top: 6px; opacity: .8; }',
      '.sv_err { padding: 10px 12px; border-radius: 8px; background: rgba(239,68,68,.12); color: #ef4444; font-size: 12.5px; white-space: pre-wrap; }',
      '.sv_notice { padding: 8px 12px; border-radius: 8px; background: rgba(34,197,94,.10); color: #22c55e; font-size: 12px; }',
      '.sv_note { font-size: 11.5px; opacity: .55; line-height: 1.55; }',
      '.sv_lockicon { width: 8px; height: 8px; border-radius: 50%; background: #22c55e; display: inline-block; }',
      '.sv_lockicon.off { background: #94a3b8; }',
      '.sv_row_expand td { background: rgba(127,127,127,.06); padding: 10px 10px 14px; }',
      '.sv_usage { display: grid; grid-template-columns: 108px 1fr; gap: 7px 14px; font-size: 12px; margin: 0 0 10px; }',
      '.sv_usage dt { opacity: .55; margin: 0; }',
      '.sv_usage dd { margin: 0; white-space: pre-wrap; word-break: break-word; }',
      '.sv_usage_empty { opacity: .5; font-style: italic; }',
      '.sv_usage_note { font-size: 11.5px; opacity: .6; margin: 0 0 10px; line-height: 1.55; }',
      '.sv_toggle { background: transparent; border: none; color: inherit; cursor: pointer; opacity: .6; padding: 0; font: inherit; font-size: 11.5px; }',
      '.sv_toggle:hover { opacity: 1; }',
      '.sv_mode_risk { font-size: 11.5px; line-height: 1.55; color: #f97316; }',
    ].join('\n')

    function makeT(ctx) {
      return function t(key, fallback) {
        let id = 'en'
        try {
          // LocaleSnapshot has `active` (not `id`); the old `.id` read was always
          // undefined, which pinned every panel to English.
          const snap = typeof ctx.locale.getLocale === 'function' ? ctx.locale.getLocale() : ctx.locale.getSnapshot()
          id = String((snap && (snap.active || snap.id || snap.locale)) || id)
        } catch {}
        const dict = String(id).toLowerCase().startsWith('zh') ? ZH : EN
        return dict[key] || fallback || key
      }
    }

    function makeApi(ctx) {
      // Wire field per method. The Host methods are plain JS with no Typert
      // compiler metadata, so the Gateway's SRC fallback uses each method's
      // parameter name as the `args` field. Keep this map identical to
      // lib/wire.js (tested there); building args in one place means every
      // method below sends the right shape, and no method can drift alone.
      const WIRE = {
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
      }

      function call(method, value) {
        const field = WIRE[method]
        const args = field && value !== undefined ? { [field]: value } : {}
        return ctx.connection.rpc.call('/api', 'secretVault/' + method, { args: args }).then(
          function (response) {
            if (response && response.ok) return response.value
            const message = response && response.error ? response.error.message : 'secret vault remote call failed'
            const error = new Error(message)
            error.code = response && response.error ? response.error.code : 'REMOTE_FAILED'
            throw error
          },
          function (failure) {
            const text = String((failure && failure.message) || failure || '')
            if (/404/.test(text)) {
              const error = new Error(text)
              error.code = 'HOST_NOT_LOADED'
              throw error
            }
            throw failure
          },
        )
      }
      return {
        status: function () {
          return call('status')
        },
        getConfig: function () {
          return call('getConfig')
        },
        setLockMode: function (request) {
          return call('setLockMode', request)
        },
        init: function (password) {
          return call('init', password)
        },
        unlock: function (password) {
          return call('unlock', password)
        },
        lock: function () {
          return call('lock')
        },
        list: function () {
          return call('list')
        },
        save: function (entry) {
          return call('save', entry)
        },
        remove: function (id) {
          return call('remove', id)
        },
        reveal: function (id) {
          return call('reveal', id)
        },
        import: function (text) {
          return call('import', text)
        },
      }
    }

    function formatTime(value) {
      if (!value) return '—'
      const date = new Date(value)
      if (Number.isNaN(date.getTime())) return String(value)
      return date.toLocaleString()
    }

    const USAGE_FIELDS = ['what', 'where', 'how', 'rotate']

    function emptyUsage() {
      return { what: '', where: '', how: '', rotate: '' }
    }

    function normalizeUsageDraft(usage) {
      const source = usage && typeof usage === 'object' ? usage : {}
      const draft = {}
      for (const field of USAGE_FIELDS) {
        draft[field] = typeof source[field] === 'string' ? source[field] : ''
      }
      return draft
    }

    function usageFilled(usage) {
      return USAGE_FIELDS.some(function (field) {
        return Boolean(usage && typeof usage[field] === 'string' && usage[field].trim().length > 0)
      })
    }

    function usagePayload(draft) {
      const usage = {}
      for (const field of USAGE_FIELDS) {
        const value = draft && typeof draft[field] === 'string' ? draft[field].trim() : ''
        if (value.length > 0) usage[field] = value
      }
      return usage
    }

    function emptyForm() {
      return { id: '', site: '', username: '', password: '', envVar: '', tags: '', notes: '', usage: emptyUsage() }
    }

    function normalizeError(failure) {
      if (!failure) return { code: 'UNKNOWN', message: 'unknown error' }
      return {
        code: failure.code || 'ERROR',
        message: String((failure && failure.message) || failure),
      }
    }

    function inputField(label, value, onChange, options) {
      const opts = options || {}
      return h(
        'label',
        { className: 'sv_field' + (opts.wide ? ' wide' : '') },
        h('span', { className: 'sv_label' }, label),
        h('input', {
          className: 'sv_input',
          type: opts.type || 'text',
          value: value,
          placeholder: opts.placeholder || '',
          autoComplete: 'off',
          spellCheck: false,
          onChange: function (event) {
            onChange(event.target.value)
          },
        }),
        opts.hint ? h('span', { className: 'sv_hint' }, opts.hint) : null,
      )
    }

    function usageArea(label, value, onChange, placeholder) {
      return h(
        'label',
        { className: 'sv_field wide' },
        h('span', { className: 'sv_label' }, label),
        h('textarea', {
          className: 'sv_area',
          value: value,
          placeholder: placeholder || '',
          onChange: function (event) {
            onChange(event.target.value)
          },
        }),
      )
    }

    function Panel(props) {
      const api = props.api
      const t = props.t
      const [status, setStatus] = React.useState(null)
      const [entries, setEntries] = React.useState([])
      const [error, setError] = React.useState(null)
      const [notice, setNotice] = React.useState(null)
      const [busy, setBusy] = React.useState(null)
      const [master, setMaster] = React.useState('')
      const [setup, setSetup] = React.useState({ password: '', confirm: '' })
      const [form, setForm] = React.useState(emptyForm)
      const [revealed, setRevealed] = React.useState(null)
      const [nowTick, setNowTick] = React.useState(Date.now())
      const [importOpen, setImportOpen] = React.useState(false)
      const [importText, setImportText] = React.useState('')
      // Inline usage editor: one expanded row at a time, with its own draft.
      const [expandedId, setExpandedId] = React.useState(null)
      const [usageDraft, setUsageDraft] = React.useState(null)
      // Lock-mode configuration (`device` = no password, auto-unlock).
      const [config, setConfig] = React.useState(null)
      const [modeForm, setModeForm] = React.useState(null)

      const unlocked = Boolean(status && status.unlocked)
      const deviceMode = Boolean(
        (config && config.lockMode === 'device') || (status && status.lockMode === 'device'),
      )

      const attempt = React.useCallback(
        function (label, operation) {
          setBusy(label)
          setError(null)
          setNotice(null)
          return Promise.resolve()
            .then(operation)
            .then(
              function (value) {
                setBusy(null)
                return value
              },
              function (failure) {
                setError(normalizeError(failure))
                setBusy(null)
                return null
              },
            )
        },
        [],
      )

      const loadEntries = React.useCallback(
        function () {
          return api.list().then(
            function (value) {
              setEntries((value && value.entries) || [])
            },
            function (failure) {
              setError(normalizeError(failure))
            },
          )
        },
        [api],
      )

      const refreshStatus = React.useCallback(
        function () {
          return api.status().then(
            function (value) {
              setStatus(value)
              if (!value.unlocked) {
                setEntries([])
                setRevealed(null)
              }
            },
            function (failure) {
              setError(normalizeError(failure))
            },
          )
        },
        [api],
      )

      const loadConfig = React.useCallback(
        function () {
          return api.getConfig().then(
            function (value) {
              setConfig(value)
            },
            function () {
              // An older Host half without getConfig simply has no mode UI.
              setConfig(null)
            },
          )
        },
        [api],
      )

      React.useEffect(
        function () {
          loadConfig()
        },
        [loadConfig],
      )

      React.useEffect(
        function () {
          refreshStatus()
        },
        [refreshStatus],
      )

      React.useEffect(
        function () {
          if (!unlocked) {
            setEntries([])
            setRevealed(null)
            return
          }
          loadEntries()
          const timer = setInterval(function () {
            api.status().then(
              function (value) {
                setStatus(value)
                if (!value.unlocked) {
                  setEntries([])
                  setRevealed(null)
                }
              },
              function () {},
            )
          }, 20000)
          return function () {
            clearInterval(timer)
          }
        },
        [unlocked, loadEntries, api],
      )

      React.useEffect(
        function () {
          if (!revealed) return undefined
          const timer = setInterval(function () {
            setNowTick(Date.now())
          }, 500)
          return function () {
            clearInterval(timer)
          }
        },
        [revealed],
      )

      React.useEffect(
        function () {
          if (revealed && nowTick >= revealed.expiresAt) setRevealed(null)
        },
        [nowTick, revealed],
      )

      const unlock = function () {
        if (busy || master.length === 0) return
        attempt('unlock', function () {
          return api.unlock(master)
        }).then(function (value) {
          if (!value) return
          setMaster('')
          setStatus(value)
          loadEntries()
          loadConfig()
        })
      }

      const create = function () {
        if (busy) return
        if (setup.password.length < 8) {
          setError({ code: 'WEAK_PASSWORD', message: t('weakPassword') })
          return
        }
        if (setup.password !== setup.confirm) {
          setError({ code: 'MISMATCH', message: t('mismatch') })
          return
        }
        attempt('create', function () {
          return api.init(setup.password)
        }).then(function (value) {
          if (!value) return
          setSetup({ password: '', confirm: '' })
          setStatus(value)
          loadEntries()
          loadConfig()
        })
      }

      const lock = function () {
        if (busy) return
        if (deviceMode) return
        attempt('lock', function () {
          return api.lock()
        }).then(function (value) {
          if (!value) return
          setStatus(value)
          setEntries([])
          setRevealed(null)
          setForm(emptyForm())
          setNotice(null)
          loadConfig()
        })
      }

      const save = function () {
        if (busy) return
        if (!form.site.trim() || !form.username.trim()) {
          setError({ code: 'INVALID_ENTRY', message: t('site') + ' / ' + t('username') })
          return
        }
        if (!form.id && form.password.length === 0) {
          setError({ code: 'INVALID_ENTRY', message: t('password') })
          return
        }
        const entry = {
          site: form.site,
          username: form.username,
          tags: form.tags,
          // Always sent (possibly an empty object) so clearing every usage field
          // in the editor really deletes them instead of leaving stale text.
          usage: usagePayload(form.usage),
        }
        if (form.id) entry.id = form.id
        if (form.password) entry.password = form.password
        // Omitted when blank so an edit keeps the stored envVar/notes instead of
        // silently deleting them; an empty envVar at creation means "derive one".
        if (form.envVar.trim()) entry.envVar = form.envVar
        if (form.notes.trim()) entry.notes = form.notes
        attempt('save', function () {
          return api.save(entry)
        }).then(function (value) {
          if (!value) return
          setForm(emptyForm())
          setNotice(t('save') + ' ✓')
          loadEntries()
        })
      }

      const edit = function (entry) {
        setForm({
          id: entry.id,
          site: entry.site,
          username: entry.username,
          password: '',
          envVar: '',
          tags: (entry.tags || []).join(', '),
          notes: '',
          usage: normalizeUsageDraft(entry.usage),
        })
        setExpandedId(null)
        setUsageDraft(null)
        setRevealed(null)
        setError(null)
        setNotice(null)
      }

      const toggleUsage = function (entry) {
        if (busy) return
        if (expandedId === entry.id) {
          setExpandedId(null)
          setUsageDraft(null)
          return
        }
        setExpandedId(entry.id)
        setUsageDraft(null)
      }

      const beginUsageEdit = function (entry) {
        setExpandedId(entry.id)
        setUsageDraft(normalizeUsageDraft(entry.usage))
      }

      const saveUsage = function (entry) {
        if (busy || !usageDraft) return
        const payload = usagePayload(usageDraft)
        attempt('usage:' + entry.id, function () {
          return api.save({ id: entry.id, usage: payload })
        }).then(function (value) {
          if (!value) return
          setExpandedId(null)
          setUsageDraft(null)
          setNotice(t('usageSaved'))
          loadEntries()
        })
      }

      const openModeForm = function (mode) {
        const needsUnlock = mode === 'device' && Boolean(config && config.exists && !config.unlocked)
        setModeForm({ mode: mode, password: '', confirm: '', needsUnlock: needsUnlock })
        setError(null)
        setNotice(null)
      }

      const cancelMode = function () {
        setModeForm(null)
      }

      const applyMode = function () {
        if (!modeForm || busy) return
        const mode = modeForm.mode
        if (mode === 'password') {
          if (modeForm.password.length < 8) {
            setError({ code: 'WEAK_PASSWORD', message: t('weakPassword') })
            return
          }
          if (modeForm.password !== modeForm.confirm) {
            setError({ code: 'MISMATCH', message: t('mismatch') })
            return
          }
        }
        if (mode === 'device' && modeForm.needsUnlock && modeForm.password.length === 0) {
          setError({ code: 'VAULT_LOCKED', message: t('modeUnlockFirst') })
          return
        }
        // Second confirmation: mode changes re-encrypt the whole vault.
        if (!window.confirm(mode === 'device' ? t('modeConfirmDevice') : t('modeConfirmPassword'))) return
        const request = { mode: mode }
        if (modeForm.password) request.password = modeForm.password
        attempt('setLockMode', function () {
          return api.setLockMode(request)
        }).then(function (value) {
          if (!value) return
          setModeForm(null)
          setConfig(value)
          setNotice(value.deviceKeyRemoveError || value.backupRemoveError || t('modeApplied'))
          refreshStatus()
          loadEntries()
        })
      }

      const remove = function (entry) {
        if (busy) return
        if (!window.confirm(t('deleteConfirm'))) return
        attempt('remove', function () {
          return api.remove(entry.id)
        }).then(function (value) {
          if (!value) return
          if (revealed && revealed.id === entry.id) setRevealed(null)
          if (form.id === entry.id) setForm(emptyForm())
          setNotice(t('delete') + ' ✓')
          loadEntries()
        })
      }

      const reveal = function (entry) {
        if (busy) return
        if (revealed && revealed.id === entry.id) {
          setRevealed(null)
          return
        }
        attempt('reveal:' + entry.id, function () {
          return api.reveal(entry.id)
        }).then(function (value) {
          if (!value || !value.entry) return
          setRevealed({
            id: entry.id,
            password: value.entry.password,
            envVar: value.entry.envVar,
            expiresAt: Date.now() + REVEAL_MS,
          })
          setNowTick(Date.now())
          setNotice(t('revealNotice'))
        })
      }

      const runImport = function () {
        if (busy) return
        if (importText.trim().length === 0) return
        attempt('import', function () {
          return api.import(importText)
        }).then(function (value) {
          if (!value) return
          setImportText('')
          setImportOpen(false)
          setNotice(t('import') + ' ✓')
          loadEntries()
        })
      }

      const renderModePanel = function () {
        if (!config) return null
        const device = config.lockMode === 'device'
        const protection =
          config.protection === 'dpapi' ? t('protectionDpapi') : config.protection === 'keyfile' ? t('protectionKeyfile') : t('protectionUnknown')
        const editing = modeForm !== null
        return h(
          'div',
          { className: 'sv_card' },
          h(
            'div',
            { className: 'sv_bar' },
            h('h3', null, t('modeTitle')),
            h('span', { className: 'sv_badge' + (device ? ' warn' : '') }, device ? t('modeDevice') : t('modePassword')),
            device ? h('span', { className: 'sv_badge' }, t('modeCurrent') + ': ' + protection) : null,
          ),
          h('p', null, device ? t('modeDeviceHint') : t('modePasswordHint')),
          device ? h('p', { className: 'sv_mode_risk' }, t('modeRisk')) : null,
          editing
            ? h(
                React.Fragment,
                null,
                modeForm.needsUnlock
                  ? h('p', { className: 'sv_hint' }, t('modeUnlockFirst'))
                  : modeForm.mode === 'password'
                    ? h('p', { className: 'sv_hint' }, t('modeNewPasswordHint'))
                    : null,
                modeForm.needsUnlock
                  ? inputField(t('masterPassword'), modeForm.password, function (value) {
                      setModeForm({ ...modeForm, password: value })
                    }, { type: 'password' })
                  : modeForm.mode === 'password'
                    ? h(
                        'div',
                        { className: 'sv_form' },
                        inputField(t('password'), modeForm.password, function (value) {
                          setModeForm({ ...modeForm, password: value })
                        }, { type: 'password' }),
                        inputField(t('confirmPassword'), modeForm.confirm, function (value) {
                          setModeForm({ ...modeForm, confirm: value })
                        }, { type: 'password' }),
                      )
                    : null,
                h(
                  'div',
                  { className: 'sv_bar' },
                  h(
                    'button',
                    { className: 'sv_btn primary small', type: 'button', disabled: busy !== null, onClick: applyMode },
                    busy === 'setLockMode' ? t('modeSwitchBusy') : t('modeApply'),
                  ),
                  h('button', { className: 'sv_btn small', type: 'button', onClick: cancelMode }, t('cancel')),
                ),
              )
            : h(
                'div',
                { className: 'sv_bar' },
                h(
                  'button',
                  { className: 'sv_btn small', type: 'button', disabled: busy !== null, onClick: function () { openModeForm(device ? 'password' : 'device') } },
                  device ? t('disableDevice') : t('enableDevice'),
                ),
              ),
        )
      }

      const renderHeader = function () {
        return h(
          'div',
          { className: 'sv_head' },
          h('h2', null, t('title')),
          h('p', null, t('subtitle')),
        )
      }

      const renderError = function () {
        if (!error) return null
        const text = error.code === 'HOST_NOT_LOADED' ? t('hostPending') : t('error') + ': ' + error.message
        return h('div', { className: 'sv_err' }, text)
      }

      const renderLocked = function () {
        return h(
          React.Fragment,
          null,
          renderModePanel(),
          h(
            'div',
            { className: 'sv_card' },
            h('h3', null, t('lockedTitle')),
            h('p', null, deviceMode ? t('lockedDeviceHint') : t('lockedHint')),
            deviceMode
              ? null
              : h(
                  'div',
                  { className: 'sv_bar' },
                  h('input', {
                    className: 'sv_input',
                    style: { maxWidth: '320px' },
                    type: 'password',
                    value: master,
                    placeholder: t('masterPassword'),
                    autoComplete: 'off',
                    onChange: function (event) {
                      setMaster(event.target.value)
                    },
                    onKeyDown: function (event) {
                      if (event.key === 'Enter') unlock()
                    },
                  }),
                  h(
                    'button',
                    { className: 'sv_btn primary', type: 'button', disabled: busy !== null || master.length === 0, onClick: unlock },
                    busy === 'unlock' ? t('unlockBusy') : t('unlock'),
                  ),
                ),
            h('span', { className: 'sv_meta' }, t('storePath') + ': ' + (status.vaultPath || '—')),
          ),
        )
      }

      const renderSetup = function () {
        return h(
          React.Fragment,
          null,
          h(
            'div',
            { className: 'sv_card' },
            h('h3', null, t('createTitle')),
            h('p', null, t('createHint')),
            h(
              'div',
              { className: 'sv_form' },
              inputField(t('password'), setup.password, function (value) {
                setSetup({ password: value, confirm: setup.confirm })
              }, { type: 'password' }),
              inputField(t('confirmPassword'), setup.confirm, function (value) {
                setSetup({ password: setup.password, confirm: value })
              }, { type: 'password' }),
            ),
            h(
              'div',
              { className: 'sv_bar' },
              h(
                'button',
                { className: 'sv_btn primary', type: 'button', disabled: busy !== null, onClick: create },
                busy === 'create' ? t('createBusy') : t('create'),
              ),
              h('span', { className: 'sv_hint' }, t('cryptoNote')),
            ),
          ),
          renderModePanel(),
        )
      }

      const renderRevealCell = function (entry) {
        if (!revealed || revealed.id !== entry.id) return null
        const seconds = Math.max(0, Math.ceil((revealed.expiresAt - nowTick) / 1000))
        return h(
          'div',
          { className: 'sv_secret' },
          h('code', null, revealed.password),
          h('span', { className: 'sv_badge warn' }, t('revealAudit')),
          h('span', { className: 'sv_count' }, t('hideIn') + ' ' + seconds + t('seconds')),
          h(
            'button',
            { className: 'sv_btn small', type: 'button', onClick: function () { setRevealed(null) } },
            t('hide'),
          ),
        )
      }

      const renderUsagePanel = function (entry) {
        const editing = expandedId === entry.id && usageDraft !== null
        const filled = usageFilled(entry.usage)
        const current = normalizeUsageDraft(entry.usage)
        const pairs = [
          ['what', t('usageWhat')],
          ['where', t('usageWhere')],
          ['how', t('usageHow')],
          ['rotate', t('usageRotate')],
        ]
        return h(
          'tr',
          { className: 'sv_row_expand' },
          h(
            'td',
            { colSpan: 5 },
            !filled && !editing
              ? h(
                  React.Fragment,
                  null,
                  h('p', { className: 'sv_usage_note' }, t('usageNone')),
                  h('p', { className: 'sv_usage_note' }, t('usageMissingTip')),
                )
              : null,
            editing
              ? h(
                  'div',
                  { className: 'sv_field' },
                  h('span', { className: 'sv_hint' }, t('usageHint')),
                  usageArea(t('usageWhat'), usageDraft.what, function (value) {
                    setUsageDraft({ ...usageDraft, what: value })
                  }, t('usageWhatPlaceholder')),
                  usageArea(t('usageWhere'), usageDraft.where, function (value) {
                    setUsageDraft({ ...usageDraft, where: value })
                  }, t('usageWherePlaceholder')),
                  usageArea(t('usageHow'), usageDraft.how, function (value) {
                    setUsageDraft({ ...usageDraft, how: value })
                  }, t('usageHowPlaceholder')),
                  usageArea(t('usageRotate'), usageDraft.rotate, function (value) {
                    setUsageDraft({ ...usageDraft, rotate: value })
                  }, t('usageRotatePlaceholder')),
                  h(
                    'div',
                    { className: 'sv_bar' },
                    h(
                      'button',
                      { className: 'sv_btn primary small', type: 'button', disabled: busy !== null, onClick: function () { saveUsage(entry) } },
                      busy === 'usage:' + entry.id ? t('usageSaving') : t('usageSave'),
                    ),
                    h(
                      'button',
                      { className: 'sv_btn small', type: 'button', onClick: function () { setUsageDraft(null) } },
                      t('cancel'),
                    ),
                  ),
                )
              : h(
                  React.Fragment,
                  null,
                  h(
                    'dl',
                    { className: 'sv_usage' },
                    pairs.map(function (pair) {
                      const value = current[pair[0]]
                      return h(
                        React.Fragment,
                        { key: pair[0] },
                        h('dt', null, pair[1]),
                        h('dd', { className: value ? '' : 'sv_usage_empty' }, value || t('usageEmpty')),
                      )
                    }),
                  ),
                  h(
                    'div',
                    { className: 'sv_bar' },
                    h(
                      'button',
                      { className: 'sv_btn small', type: 'button', disabled: busy !== null, onClick: function () { beginUsageEdit(entry) } },
                      filled ? t('usageEdit') : t('usageAdd'),
                    ),
                  ),
                ),
          ),
        )
      }

      const renderRows = function () {
        if (entries.length === 0) {
          return h('div', { className: 'sv_empty' }, t('empty'), h('small', null, t('emptyHint')))
        }
        return h(
          'table',
          { className: 'sv_table' },
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              h('th', null, t('colSite')),
              h('th', null, t('colUsername')),
              h('th', null, t('colTags')),
              h('th', null, t('colUpdated')),
              h('th', null, t('colActions')),
            ),
          ),
          h(
            'tbody',
            null,
            entries.map(function (entry) {
              const revealing = busy === 'reveal:' + entry.id
              return h(
                React.Fragment,
                { key: entry.id },
                h(
                  'tr',
                  { className: 'sv_row' },
                  h(
                    'td',
                    null,
                    h('div', { className: 'sv_site' }, entry.site),
                    h('div', { className: 'sv_id' }, entry.id),
                    h(
                      'div',
                      { className: 'sv_bar' },
                      !usageFilled(entry.usage) ? h('span', { className: 'sv_badge warn' }, t('usageMissing')) : null,
                      h(
                        'button',
                        { className: 'sv_toggle', type: 'button', onClick: function () { toggleUsage(entry) } },
                        (expandedId === entry.id ? '▾ ' : '▸ ') + t('usageToggle'),
                      ),
                    ),
                  ),
                  h(
                    'td',
                    null,
                    h('span', null, entry.username),
                    renderRevealCell(entry),
                  ),
                  h(
                    'td',
                    null,
                    (entry.tags || []).length > 0
                      ? entry.tags.map(function (tag) {
                          return h('span', { key: tag, className: 'sv_badge' }, tag)
                        })
                      : h('span', { className: 'sv_meta' }, '—'),
                  ),
                  h('td', null, h('span', { className: 'sv_meta' }, formatTime(entry.updatedAt))),
                  h(
                    'td',
                    null,
                    h(
                      'div',
                      { className: 'sv_actions' },
                      h(
                        'button',
                        { className: 'sv_btn small', type: 'button', disabled: busy !== null, onClick: function () { reveal(entry) } },
                        revealing ? t('revealBusy') : revealed && revealed.id === entry.id ? t('hide') : t('reveal'),
                      ),
                      h(
                        'button',
                        { className: 'sv_btn small', type: 'button', disabled: busy !== null, onClick: function () { edit(entry) } },
                        t('edit'),
                      ),
                      h(
                        'button',
                        { className: 'sv_btn small danger', type: 'button', disabled: busy !== null, onClick: function () { remove(entry) } },
                        t('delete'),
                      ),
                    ),
                  ),
                ),
                expandedId === entry.id ? renderUsagePanel(entry) : null,
              )
            }),
          ),
        )
      }

      const renderUnlocked = function () {
        const autoLock = status.lockAfterMinutes > 0 ? status.lockAfterMinutes + ' ' + t('autoLockMinutes') : t('autoLockNever')
        const missingUsage = entries.filter(function (entry) {
          return !usageFilled(entry.usage)
        }).length
        return h(
          React.Fragment,
          null,
          h(
            'div',
            { className: 'sv_bar' },
            h('span', { className: 'sv_badge ok' }, h('span', { className: 'sv_lockicon' }), ' ', t('unlocked')),
            h('span', { className: 'sv_meta' }, entries.length + ' ' + t('entries')),
            missingUsage > 0 ? h('span', { className: 'sv_badge warn' }, missingUsage + ' ' + t('usageMissingCount')) : null,
            h('span', { className: 'sv_meta' }, t('autoLock') + ': ' + autoLock),
            h(
              'button',
              { className: 'sv_btn', type: 'button', disabled: busy !== null, onClick: function () { loadEntries() } },
              t('refresh'),
            ),
            deviceMode
              ? null
              : h(
                  'button',
                  { className: 'sv_btn', type: 'button', disabled: busy !== null, onClick: lock },
                  busy === 'lock' ? t('lock') + '…' : t('lock'),
                ),
          ),
          renderModePanel(),
          h(
            'div',
            { className: 'sv_card' },
            h('h3', null, form.id ? t('editTitle') : t('addTitle')),
            h(
              'div',
              { className: 'sv_form' },
              inputField(t('site'), form.site, function (value) {
                setForm({ ...form, site: value })
              }, { placeholder: t('sitePlaceholder') }),
              inputField(t('username'), form.username, function (value) {
                setForm({ ...form, username: value })
              }),
              inputField(t('envVar'), form.envVar, function (value) {
                setForm({ ...form, envVar: value })
              }, { hint: t('envVarHint') }),
              inputField(t('tags'), form.tags, function (value) {
                setForm({ ...form, tags: value })
              }, { hint: t('tagsHint') }),
              inputField(form.id ? t('passwordKeep') : t('password'), form.password, function (value) {
                setForm({ ...form, password: value })
              }, { type: 'password', wide: true }),
              h(
                'label',
                { className: 'sv_field wide' },
                h('span', { className: 'sv_label' }, t('notes')),
                h('textarea', {
                  className: 'sv_area',
                  value: form.notes,
                  onChange: function (event) {
                    setForm({ ...form, notes: event.target.value })
                  },
                }),
              ),
              h(
                'div',
                { className: 'sv_field wide' },
                h('span', { className: 'sv_label' }, t('usageTitle')),
                h('span', { className: 'sv_hint' }, t('usageHint')),
              ),
              usageArea(t('usageWhat'), form.usage.what, function (value) {
                setForm({ ...form, usage: { ...form.usage, what: value } })
              }, t('usageWhatPlaceholder')),
              usageArea(t('usageWhere'), form.usage.where, function (value) {
                setForm({ ...form, usage: { ...form.usage, where: value } })
              }, t('usageWherePlaceholder')),
              usageArea(t('usageHow'), form.usage.how, function (value) {
                setForm({ ...form, usage: { ...form.usage, how: value } })
              }, t('usageHowPlaceholder')),
              usageArea(t('usageRotate'), form.usage.rotate, function (value) {
                setForm({ ...form, usage: { ...form.usage, rotate: value } })
              }, t('usageRotatePlaceholder')),
            ),
            h(
              'div',
              { className: 'sv_bar' },
              h(
                'button',
                { className: 'sv_btn primary', type: 'button', disabled: busy !== null, onClick: save },
                busy === 'save' ? t('saving') : t('save'),
              ),
              form.id
                ? h(
                    'button',
                    { className: 'sv_btn', type: 'button', disabled: busy !== null, onClick: function () { setForm(emptyForm()) } },
                    t('cancel'),
                  )
                : null,
            ),
          ),
          renderRows(),
          h(
            'div',
            { className: 'sv_card' },
            h(
              'div',
              { className: 'sv_bar' },
              h('h3', null, t('importTitle')),
              h(
                'button',
                { className: 'sv_btn small', type: 'button', onClick: function () { setImportOpen(!importOpen) } },
                importOpen ? t('cancel') : t('import'),
              ),
            ),
            importOpen
              ? h(
                  React.Fragment,
                  null,
                  h('p', null, t('importHint')),
                  h('textarea', {
                    className: 'sv_area',
                    value: importText,
                    placeholder: t('importPlaceholder'),
                    onChange: function (event) {
                      setImportText(event.target.value)
                    },
                  }),
                  h(
                    'div',
                    { className: 'sv_bar' },
                    h(
                      'button',
                      { className: 'sv_btn primary', type: 'button', disabled: busy !== null || importText.trim().length === 0, onClick: runImport },
                      busy === 'import' ? t('importing') : t('import'),
                    ),
                  ),
                )
              : null,
          ),
          h('p', { className: 'sv_note' }, t('auditNote')),
          h('p', { className: 'sv_note' }, t('storePath') + ': ' + (status.vaultPath || '—')),
        )
      }

      return h(
        'div',
        { className: 'sv_view' },
        renderHeader(),
        notice ? h('div', { className: 'sv_notice' }, notice) : null,
        renderError(),
        status === null
          ? error
            ? null
            : h('div', { className: 'sv_meta' }, t('loading'))
          : status.exists === false
            ? renderSetup()
            : status.unlocked
              ? renderUnlocked()
              : renderLocked(),
        h('p', { className: 'sv_note' }, t('cryptoNote')),
      )
    }

    return {
      inject: ['slots', 'connection', 'locale'],
      apply(ctx) {
        const style = document.createElement('style')
        style.dataset.plugin = 'dsh-secret-vault'
        style.textContent = CSS
        document.head.appendChild(style)
        ctx.effect(function () {
          return function () {
            style.remove()
          }
        })

        const t = makeT(ctx)
        const api = makeApi(ctx)

        ctx.slots.inject('conversation.view', function () {
          return ctx.slots.register(
            {
              name: 'conversation.view',
              id: 'secret-vault',
              order: 70,
              label: function () {
                return t('label', 'Vault')
              },
              inject: function () {
                return { api: api, t: t }
              },
            },
            Panel,
          )
        })
      },
    }
  },
})
