import { randomUUID } from 'node:crypto'
import { createInterface } from 'node:readline'

import { generatePassphrase, generatePassword, DEFAULT_PASSPHRASE_OPTIONS, DEFAULT_PASSWORD_OPTIONS } from '@/lib/security/generator'
import { encryptItem } from '@/lib/vault/item-format'
import { CipherType, type DecryptedCipher } from '@/types/vault'

import { appendAudit, openAgent, type AuditEntry } from './agents'
import { authed, reportActivity } from './api'
import { HourTrust, shown, systemApprover, type Approver } from './approve'
import { fieldValue, findItem, parseRef, RefError } from './refs'
import { runWithSecrets } from './run'
import type { AgentProfile } from './store'
import { loadScopedItems } from './vault'

/**
 * `lisavault mcp` — a Model Context Protocol server on stdin/stdout for ONE agent grant.
 *
 * What an agent can do, and what it never gets:
 *   - search_items      names, types and which fields exist. Never a value.
 *   - run_with_secrets  run a program with lv:// references in its environment. The program
 *                       gets the values; the agent gets its output with them concealed.
 *   - get_totp          a current one-time code (expires in seconds).
 *   - generate_password a NEW password (it was never in the vault).
 *   - create_item       only if the grant allows writing; can generate the password so the
 *                       agent never sees it.
 *   - reveal_secret     only if the grant allows it, and asked every single time.
 * Only items inside the grant's folder exist for it. Every request that uses a secret asks the
 * person first (unless the grant was made with --approval none), is written to the local
 * hash-chained log, and is reported to the account's security log as metadata.
 *
 * The grant is re-read on every call, so `lisavault agent remove` takes effect immediately.
 * Nothing but protocol messages is ever written to stdout.
 */

declare const __LV_VERSION__: string
export const SERVER_VERSION = __LV_VERSION__
const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05']

/** Only names tools this agent actually has: an agent told about a tool it lacks wastes a turn looking for it. */
export const instructionsFor = (allowWrite: boolean): string => `LisaVault keeps the user's secrets. You can USE secrets without seeing them.
- Find items with search_items (you get names and field names, never values).
- To run something that needs a secret, call run_with_secrets with environment variables set to references like lv://<item name or id>/password. The program receives the real value; output you get back shows <concealed by LisaVault> where a secret appeared.
- Never ask the user to paste a password, key or token into the chat. ${allowWrite
    ? 'Store new ones with create_item (generate the password there so it never appears in the conversation).'
    : 'This agent cannot save new items; ask the user to add them in LisaVault.'}
- The user approves each request on their screen. If a request is denied, do not retry it in a loop; ask the user.`

type Json = Record<string, unknown>

interface Tool { name: string; description: string; inputSchema: Json }

const REF_FIELDS_HELP = 'Fields: username, password, totp, notes, url, card-number, card-code, card-expiry, cardholder, field:<custom field name>.'

export function toolsFor(profile: AgentProfile): Tool[] {
  const tools: Tool[] = [
    {
      name: 'search_items',
      description: `List the items this agent may use, with the fields each one has. Never returns a value. ${REF_FIELDS_HELP}`,
      inputSchema: { type: 'object', properties: { query: { type: 'string', description: 'Part of a name or website (optional).' } } },
    },
    {
      name: 'run_with_secrets',
      description: 'Run a program with secrets in its environment. Set each variable to a reference such as lv://Production DB/password. '
        + 'The user approves on their screen. Returns the exit code and the output, with any secret replaced by <concealed by LisaVault>.',
      inputSchema: {
        type: 'object',
        required: ['command', 'env'],
        properties: {
          command: { type: 'array', items: { type: 'string' }, minItems: 1, description: 'Program and arguments, e.g. ["npm", "run", "migrate"]. No shell unless you call one.' },
          env: { type: 'object', additionalProperties: { type: 'string' }, description: 'Variable name → lv:// reference (plain values are passed as they are).' },
          cwd: { type: 'string', description: 'Working directory (default: where the MCP server was started).' },
          timeout_seconds: { type: 'integer', minimum: 1, maximum: 600, description: 'Default 120.' },
        },
      },
    },
    {
      name: 'get_totp',
      description: 'The current one-time code for an item that has an authenticator key. The user approves on their screen.',
      inputSchema: { type: 'object', required: ['item'], properties: { item: { type: 'string', description: 'Item name or id.' } } },
    },
    {
      name: 'generate_password',
      description: profile.allowWrite
        ? 'Make a new random password or passphrase. To store a new secret without it appearing in the conversation, use create_item with generate_password instead.'
        : 'Make a new random password or passphrase. It is shown to you, so it is in the conversation.',
      inputSchema: {
        type: 'object',
        properties: {
          length: { type: 'integer', minimum: 12, maximum: 128, description: 'Default 24.' },
          symbols: { type: 'boolean', description: 'Default true.' },
          passphrase: { type: 'boolean', description: 'Words instead of characters.' },
        },
      },
    },
  ]
  if (profile.allowWrite) {
    tools.push({
      name: 'create_item',
      description: 'Save a new login in the agent\'s folder. Set generate_password to true to have LisaVault make the password: it is stored and never shown to you; use it later through run_with_secrets. The user approves on their screen.',
      inputSchema: {
        type: 'object',
        required: ['name'],
        properties: {
          name: { type: 'string', maxLength: 200 },
          username: { type: 'string', maxLength: 500 },
          password: { type: 'string', maxLength: 2000, description: 'Leave out and set generate_password instead where you can.' },
          generate_password: { type: 'boolean' },
          url: { type: 'string', maxLength: 2000 },
          notes: { type: 'string', maxLength: 10000 },
        },
      },
    })
  }
  if (profile.allowReveal) {
    tools.push({
      name: 'reveal_secret',
      description: 'Show one secret value in the conversation. Prefer run_with_secrets. The user approves every reveal separately.',
      inputSchema: {
        type: 'object', required: ['item', 'field'],
        properties: { item: { type: 'string' }, field: { type: 'string', description: REF_FIELDS_HELP } },
      },
    })
  }
  return tools
}

// ── helpers ──────────────────────────────────────────────────────────────────

class ToolError extends Error {}

const usable = (items: DecryptedCipher[]) => items.filter((i) => !i.decryptError)

function fieldsOf(item: DecryptedCipher): string[] {
  const d = item.data
  const out: string[] = []
  if (d.login?.username) out.push('username')
  if (d.login?.password) out.push('password')
  if (d.login?.totp) out.push('totp')
  if (d.login?.uris?.length) out.push('url')
  if (d.card?.number) out.push('card-number')
  if (d.card?.code) out.push('card-code')
  if (d.card?.expMonth || d.card?.expYear) out.push('card-expiry')
  if (d.card?.cardholderName) out.push('cardholder')
  if (d.notes) out.push('notes')
  for (const f of d.fields ?? []) if (f.name) out.push(`field:${f.name}`)
  return out
}

const siteOf = (item: DecryptedCipher) => {
  const uri = item.data.login?.uris?.find((u) => /^https?:\/\//i.test(u.uri))?.uri
  try { return uri ? new URL(uri).host : '' } catch { return '' }
}

const typeName = (t: number) => ({ 1: 'login', 2: 'note', 3: 'card', 4: 'identity' } as Record<number, string>)[t] ?? 'item'

function findInScope(items: DecryptedCipher[], query: string): DecryptedCipher {
  try {
    return findItem(usable(items), query)
  } catch (error) {
    // Same answer for "no such item" and "an item outside this agent's folder".
    throw new ToolError(error instanceof RefError ? `${error.message} (only items in this agent's folder can be used)` : (error as Error).message)
  }
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,99}$/

// ── the server ───────────────────────────────────────────────────────────────

export interface McpOptions {
  agentKey: string | undefined
  input: NodeJS.ReadableStream
  output: NodeJS.WritableStream
  approver?: Approver
  now?: () => number
  /** Report to the account's security log (off in unit tests). */
  report?: boolean
  cwd?: string
}

export function startMcp(options: McpOptions): Promise<void> {
  const approver = options.approver ?? systemApprover
  const now = options.now ?? Date.now
  const trust = new HourTrust(now)
  const report = options.report ?? true
  const send = (message: Json) => options.output.write(`${JSON.stringify(message)}\n`)

  const grant = () => openAgent(options.agentKey, now())

  /** Ask (or not), log locally, report to the server. Throws ToolError when denied. */
  async function approve(profile: AgentProfile, tool: string, action: string, details: string[], items: string[], trustKey: unknown, extra: Partial<AuditEntry> = {}): Promise<AuditEntry['decision']> {
    const entry = (decision: AuditEntry['decision'], note?: string): AuditEntry =>
      ({ at: new Date(now()).toISOString(), agent: profile.name, tool, items, decision, ...extra, ...(note ? { note } : {}) })
    let decision: AuditEntry['decision']
    let note: string | undefined
    if (profile.approval === 'none') decision = 'allowed (no approval set)'
    else if (trustKey !== null && trust.has(trustKey)) decision = 'allowed (trusted for 1 hour)'
    else {
      const answer = await approver({ agent: profile.name, action, details, allowHour: trustKey !== null })
      note = answer.note
      if (answer.decision === 'deny') decision = 'denied'
      else {
        if (answer.decision === 'hour' && trustKey !== null) trust.add(trustKey)
        decision = 'allowed'
      }
    }
    appendAudit(entry(decision, note))
    if (decision === 'denied') {
      if (report) void reportActivity('agent_request_denied', { agent: profile.name, tool: auditTool(tool), count: items.length || undefined })
      throw new ToolError(note ?? 'The user denied this request. Do not retry it; ask the user what they would like instead.')
    }
    return decision
  }

  const used = (profile: AgentProfile, tool: string, count: number) => {
    if (report) void reportActivity('agent_secret_used', { agent: profile.name, tool: auditTool(tool), count: count || undefined })
  }

  async function call(name: string, args: Json): Promise<string> {
    const { profile, key } = await grant()
    const visible = toolsFor(profile).some((t) => t.name === name)
    if (!visible) throw new ToolError(`Unknown tool: ${name}`)

    switch (name) {
      case 'search_items': {
        const q = typeof args.query === 'string' ? args.query.toLowerCase() : ''
        const rows = usable(await loadScopedItems(profile, key))
          .filter((i) => !q || i.data.name.toLowerCase().includes(q) || siteOf(i).includes(q))
          .sort((a, b) => a.data.name.localeCompare(b.data.name))
          .map((i) => ({ id: i.id, name: i.data.name, type: typeName(i.type), site: siteOf(i) || undefined, fields: fieldsOf(i) }))
        return rows.length
          ? JSON.stringify({ folder: profile.scope.label, items: rows, reference: 'lv://<name or id>/<field>' }, null, 2)
          : `No items${q ? ` matching "${q}"` : ''} in the folder "${profile.scope.label}". The user can add items to that folder in LisaVault.`
      }

      case 'run_with_secrets': {
        const command = Array.isArray(args.command) ? args.command.map(String) : []
        if (command.length === 0 || !command[0]) throw new ToolError('command must be a non-empty array, e.g. ["npm", "run", "migrate"].')
        const env = (args.env && typeof args.env === 'object' ? args.env : {}) as Record<string, unknown>
        const timeout = Math.min(600, Math.max(1, Number(args.timeout_seconds) || 120))
        const cwd = typeof args.cwd === 'string' && args.cwd ? args.cwd : options.cwd

        const items = await loadScopedItems(profile, key)
        const resolved: Record<string, string> = {}
        const secrets: string[] = []
        const lines: string[] = []
        const names: string[] = []
        for (const [variable, rawValue] of Object.entries(env)) {
          if (!ENV_NAME.test(variable) || variable.startsWith('LISAVAULT_')) throw new ToolError(`Not an allowed variable name: ${variable}`)
          const value = String(rawValue)
          if (!value.startsWith('lv://')) { resolved[variable] = value; continue }
          let ref
          try { ref = parseRef(value) } catch (error) { throw new ToolError((error as Error).message) }
          const item = findInScope(items, ref.item)
          try { resolved[variable] = await fieldValue(item, ref.field, now()) } catch (error) { throw new ToolError((error as Error).message) }
          secrets.push(resolved[variable])
          lines.push(`${shown(variable, 60)} ← ${shown(item.data.name, 80)} · ${shown(ref.field, 60)}`)
          names.push(item.data.name)
        }
        const commandLine = command.map((a) => (/^[\w./:=@%+-]+$/.test(a) ? a : JSON.stringify(a))).join(' ')
        const details = [
          ...lines,
          '',
          `Command: ${shown(commandLine, 600)}`,
          `In: ${shown(cwd ?? process.cwd(), 200)}`,
        ]
        const action = secrets.length ? `Run a program with ${secrets.length} secret${secrets.length === 1 ? '' : 's'}` : 'Run a program (no secrets)'
        await approve(profile, 'run_with_secrets', action, details, names,
          ['run', profile.id, Object.entries(env).sort(), command, cwd ?? null], { command })
        const result = await runWithSecrets(command, resolved, { output: 'capture', mask: true, secrets, cwd, timeoutMs: timeout * 1000 })
        used(profile, 'run_with_secrets', secrets.length)
        return [
          `exit code: ${result.code}${result.timedOut ? ` (stopped after ${timeout} s)` : ''}`,
          result.truncated ? '(output was long; only the end is shown)' : '',
          '--- stdout ---', result.stdout.trimEnd(),
          '--- stderr ---', result.stderr.trimEnd(),
        ].filter((line, i) => line !== '' || i > 1).join('\n')
      }

      case 'get_totp': {
        const item = findInScope(await loadScopedItems(profile, key), String(args.item ?? ''))
        if (!item.data.login?.totp) throw new ToolError(`"${item.data.name}" has no authenticator key.`)
        await approve(profile, 'get_totp', 'Get a one-time code', [`Item: ${shown(item.data.name, 80)}`], [item.data.name], ['totp', profile.id, item.id])
        const code = await fieldValue(item, 'totp', now())
        used(profile, 'get_totp', 1)
        return code
      }

      case 'generate_password': {
        if (args.passphrase === true) return generatePassphrase(DEFAULT_PASSPHRASE_OPTIONS)
        const length = Math.min(128, Math.max(12, Number(args.length) || 24))
        return generatePassword({ ...DEFAULT_PASSWORD_OPTIONS, length, symbols: args.symbols !== false })
      }

      case 'create_item': {
        const name = String(args.name ?? '').trim().slice(0, 200)
        if (!name) throw new ToolError('name is required.')
        const generate = args.generate_password === true
        if (generate && typeof args.password === 'string' && args.password) throw new ToolError('Give a password or set generate_password, not both.')
        const password = generate ? generatePassword({ ...DEFAULT_PASSWORD_OPTIONS, length: 24 }) : String(args.password ?? '')
        const username = String(args.username ?? '').slice(0, 500)
        const url = String(args.url ?? '').slice(0, 2000)
        await approve(profile, 'create_item', 'Save a new item', [
          `Name: ${shown(name, 80)}`,
          username ? `Username: ${shown(username, 80)}` : '',
          url ? `Website: ${shown(url, 120)}` : '',
          `Password: ${generate ? 'made by LisaVault (not shown to the agent)' : password ? 'given by the agent' : 'none'}`,
          `Folder: ${shown(profile.scope.label, 80)}`,
        ].filter(Boolean), [name], null)
        const collectionId = profile.scope.kind === 'collection' ? profile.scope.id : null
        const data = {
          name, notes: String(args.notes ?? '').slice(0, 10000), fields: [],
          login: { username, password, totp: '', uris: url ? [{ uri: url }] : [] },
        }
        const encrypted = await encryptItem(data, key, { type: CipherType.Login, collectionId, previous: null })
        const { cipher } = await authed<{ cipher: { id: string } }>('vault/ciphers', {
          body: {
            type: CipherType.Login, data: encrypted, collectionId,
            folderId: profile.scope.kind === 'folder' ? profile.scope.id : null, clientRef: randomUUID(),
          },
        }).catch((error: Error) => { throw new ToolError(`Could not save: ${error.message}`) })
        used(profile, 'create_item', 1)
        return JSON.stringify({ saved: true, id: cipher.id, name, reference: `lv://${cipher.id}/password`, password: generate ? 'stored, not shown' : undefined })
      }

      case 'reveal_secret': {
        const item = findInScope(await loadScopedItems(profile, key), String(args.item ?? ''))
        const field = String(args.field ?? 'password')
        let value: string
        try { value = await fieldValue(item, field, now()) } catch (error) { throw new ToolError((error as Error).message) }
        await approve(profile, 'reveal_secret', 'SHOW a secret in the conversation',
          [`Item: ${shown(item.data.name, 80)}`, `Field: ${shown(field, 60)}`, '', 'The value will be sent to the AI service.'], [item.data.name], null)
        used(profile, 'reveal_secret', 1)
        return value
      }

      default:
        throw new ToolError(`Unknown tool: ${name}`)
    }
  }

  async function handle(message: Json): Promise<void> {
    const id = message.id as string | number | undefined
    const method = String(message.method ?? '')
    const params = (message.params ?? {}) as Json
    const reply = (result: Json) => { if (id !== undefined) send({ jsonrpc: '2.0', id, result }) }
    const fail = (code: number, text: string) => { if (id !== undefined) send({ jsonrpc: '2.0', id, error: { code, message: text } }) }

    switch (method) {
      case 'initialize': {
        const asked = String(params.protocolVersion ?? '')
        const allowWrite = await grant().then(({ profile }) => profile.allowWrite === true, () => false)
        reply({
          protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'lisavault', version: SERVER_VERSION },
          instructions: instructionsFor(allowWrite),
        })
        return
      }
      case 'ping': reply({}); return
      case 'tools/list': {
        try {
          const { profile } = await grant()
          reply({ tools: toolsFor(profile) })
        } catch (error) {
          fail(-32000, (error as Error).message)
        }
        return
      }
      case 'tools/call': {
        try {
          const text = await call(String(params.name ?? ''), (params.arguments ?? {}) as Json)
          reply({ content: [{ type: 'text', text }] })
        } catch (error) {
          reply({ content: [{ type: 'text', text: (error as Error).message }], isError: true })
        }
        return
      }
      default:
        if (method.startsWith('notifications/')) return
        fail(-32601, `Method not found: ${method}`)
    }
  }

  return new Promise((resolve) => {
    const lines = createInterface({ input: options.input, crlfDelay: Infinity })
    let queue = Promise.resolve()
    lines.on('line', (line) => {
      if (!line.trim()) return
      let message: Json
      try { message = JSON.parse(line) } catch { send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); return }
      // One request at a time: approvals are one dialog at a time anyway.
      queue = queue.then(() => handle(message)).catch((error) => { process.stderr.write(`lisavault mcp: ${(error as Error).message}\n`) })
    })
    lines.on('close', () => { void queue.then(() => resolve()) })
  })
}

/** The fixed words the server accepts for its log. */
function auditTool(tool: string): string {
  return ({ run_with_secrets: 'run', get_totp: 'totp', reveal_secret: 'reveal', create_item: 'create' } as Record<string, string>)[tool] ?? 'get'
}
