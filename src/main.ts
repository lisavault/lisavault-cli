import { readFileSync, realpathSync, writeFileSync } from 'node:fs'

import { computeAuthHash, importAesKey, wipe, type KdfParams } from '@/lib/crypto'
import { accountKdf } from '@/lib/crypto/kdf'
import { assertKdfConsistent } from '@/lib/crypto/kdf-pin'
import { CIPHER_TYPE_LABELS, type DecryptedCipher } from '@/types/vault'

import { AGENT_KEY_PREFIX, DEFAULT_AGENT_DAYS, MAX_AGENT_DAYS, cleanAgentName, createAgent, readAudit, removeAgent } from './agents'
import { apiBase, publicPost, reportActivity, ApiError, SIGNED_OUT } from './api'
import { unwrapKeyBytesWith } from '@/lib/crypto/rsa-wrap'
import { startMcp } from './mcp'
import { fillTemplate, parseEnvFile, templateRefs } from './envfile'
import { isInteractive, promptHidden, promptLine, readStdin } from './prompt'
import { fieldValue, findItem, resolveRef, RefError } from './refs'
import { runWithSecrets } from './run'
import {
  DEFAULT_IDLE_MINUTES, LOCKED, lockSession, rawVaultKeyFromPassword, sealSession, vaultKeyFromSession,
} from './session'
import { readAccount, readAgents, removeAll, writeAccount, type Account } from './store'
import { grantableFolders, loadVault, myKeys } from './vault'

/** From package.json, put in by the build (scripts/build.mjs `define`), so there is one version number. */
declare const __LV_VERSION__: string
const VERSION = __LV_VERSION__

const HELP = `LisaVault on the command line — give programs your secrets without showing them.

Sign in and unlock (the session key lives only in this shell):
  eval "$(lisavault login --email you@example.com)"
  eval "$(lisavault unlock)"        unlock again after a lock or in a new shell
  lisavault lock                    lock now (every shell)
  lisavault logout                  sign out of this computer
  lisavault status

Use secrets (references look like lv://<item name or id>/<field>):
  lisavault run --env-file .env -- npm start
        .env lines like  DATABASE_URL=lv://Production DB/password
        values reach the program only; its output shows <concealed by LisaVault>
  lisavault inject -i config.tpl -o config.yml     fills {{ lv://… }} (file mode 600)
  lisavault get "GitHub" [--field username]       prints one value
  lisavault totp "GitHub"                         prints the current code
  lisavault list [--search text] [--json]         names only, never values

AI agents (MCP) — an agent gets ONE folder, asks you before each use, never sees values:
  lisavault agent add "Claude Code" --folder "AI agents"   prints the setup for the agent
        [--days 30] [--allow-write] [--allow-reveal] [--approval ask|none]
  lisavault agent list | agent remove <name> | agent log
  lisavault mcp                                    the MCP server (started by the agent)

Fields: username password totp notes url card-number card-code card-expiry cardholder field:<name>

Options: --password-stdin (read the master password from stdin), --idle <minutes>,
         --server <url> (login only), --code <2fa code> (login only), --no-masking (run only)
Environment: LISAVAULT_SESSION, LISAVAULT_AGENT_KEY (mcp), LISAVAULT_CONFIG_DIR, LISAVAULT_API_BASE`

// ── arguments ────────────────────────────────────────────────────────────────

interface Args { positional: string[]; flags: Map<string, string | true>; rest: string[] }

const VALUE_FLAGS = new Set(['email', 'server', 'code', 'idle', 'field', 'search', 'env-file', 'i', 'o', 'input', 'output', 'folder', 'days', 'approval', 'limit'])

export function parseArgs(argv: string[]): Args {
  const positional: string[] = []
  const flags = new Map<string, string | true>()
  let rest: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--') { rest = argv.slice(i + 1); break }
    const m = /^--?([a-z][a-z-]*)(?:=(.*))?$/.exec(arg)
    if (!m) { positional.push(arg); continue }
    const [, name, inline] = m
    if (inline !== undefined) flags.set(name, inline)
    else if (VALUE_FLAGS.has(name)) {
      const next = argv[++i]
      if (next === undefined) throw new Error(`--${name} needs a value.`)
      flags.set(name, next)
    } else flags.set(name, true)
  }
  return { positional, flags, rest }
}

const str = (args: Args, ...names: string[]) => {
  for (const n of names) { const v = args.flags.get(n); if (typeof v === 'string') return v }
  return undefined
}

// ── keys ─────────────────────────────────────────────────────────────────────

const requireAccount = (): Account => {
  const account = readAccount()
  if (!account) throw new Error(SIGNED_OUT)
  return account
}

async function masterPassword(args: Args): Promise<string> {
  if (args.flags.has('password-stdin')) return readStdin()
  return promptHidden('Master password: ')
}

/**
 * The vault key for this command: from the shell's session, else (at a terminal) by asking
 * once for the master password — used for this command only, nothing kept.
 */
async function vaultKey(account: Account, args: Args): Promise<CryptoKey> {
  const fromSession = await vaultKeyFromSession()
  if (fromSession) return fromSession
  if (!args.flags.has('password-stdin') && !isInteractive()) throw new Error(LOCKED)
  const raw = await rawVaultKeyFromPassword(account, await masterPassword(args))
  try { return await importAesKey(raw) } finally { wipe(raw) }
}

const idleMinutes = (args: Args): number => {
  const value = str(args, 'idle')
  if (value === undefined) return DEFAULT_IDLE_MINUTES
  const n = Number(value)
  if (!Number.isInteger(n) || n < 1 || n > 24 * 60) throw new Error('--idle must be a whole number of minutes, 1 to 1440.')
  return n
}

/** The one line a shell evaluates. Everything else goes to stderr so `eval "$(…)"` stays clean. */
const exportLine = (sessionKey: string) => `export LISAVAULT_SESSION='${sessionKey}'\n`

async function items(args: Args): Promise<DecryptedCipher[]> {
  const account = requireAccount()
  return loadVault(account, await vaultKey(account, args))
}

// ── commands ─────────────────────────────────────────────────────────────────

async function login(args: Args) {
  const email = (str(args, 'email') ?? await promptLine('Email: ')).trim().toLowerCase()
  if (!email.includes('@')) throw new Error('Give the email address of your LisaVault account (--email).')
  const base = apiBase({ apiBase: str(args, 'server') ?? '' } as Account)
  const password = await masterPassword(args)

  const { kdf } = await publicPost<{ kdf: KdfParams }>(base, 'auth/prelogin', { email })
  process.stderr.write('Deriving your key…\n')
  const authHash = await computeAuthHash(email, password, accountKdf(kdf))

  type Session = { accessToken: string; refreshToken: string; profile: { email: string; kdf: KdfParams }; keys: { protectedSymmetricKey: string; protectedPrivateKey: string | null; protectedPqPrivateKey?: string | null } }
  let totpCode = str(args, 'code')
  let response = await publicPost<Session | { twoFactorRequired: true }>(base, 'auth/login', { email, authHash, totpCode })
  if ('twoFactorRequired' in response) {
    totpCode = await promptLine('Two-step code: ')
    response = await publicPost<Session | { twoFactorRequired: true }>(base, 'auth/login', { email, authHash, totpCode })
    if ('twoFactorRequired' in response) throw new Error('That two-step code was not accepted.')
  }
  assertKdfConsistent(kdf, response.profile.kdf)

  const account: Account = {
    email: response.profile.email,
    apiBase: base,
    accessToken: response.accessToken,
    refreshToken: response.refreshToken,
    kdf: response.profile.kdf,
    protectedSymmetricKey: response.keys.protectedSymmetricKey,
    protectedPrivateKey: response.keys.protectedPrivateKey,
    protectedPqPrivateKey: response.keys.protectedPqPrivateKey ?? null,
  }
  const raw = await rawVaultKeyFromPassword(account, password)
  try {
    writeAccount(account)
    process.stdout.write(exportLine(await sealSession(account, raw, idleMinutes(args))))
  } finally {
    wipe(raw)
  }
  process.stderr.write(`Signed in as ${account.email}. Vault unlocked in this shell (locks after ${idleMinutes(args)} min idle).\n`)
  if (process.stdout.isTTY) process.stderr.write('Tip: run it as  eval "$(lisavault login …)"  so the shell keeps the session.\n')
}

async function unlock(args: Args) {
  const account = requireAccount()
  const raw = await rawVaultKeyFromPassword(account, await masterPassword(args))
  try {
    process.stdout.write(exportLine(await sealSession(account, raw, idleMinutes(args))))
  } finally {
    wipe(raw)
  }
  process.stderr.write(`Unlocked (locks after ${idleMinutes(args)} min idle).\n`)
  if (process.stdout.isTTY) process.stderr.write('Tip: run it as  eval "$(lisavault unlock)"  so the shell keeps the session.\n')
}

async function status() {
  const account = readAccount()
  if (!account) { process.stdout.write('Signed out.\n'); return }
  const open = await vaultKeyFromSession()
  process.stdout.write(`Signed in as ${account.email} (${new URL(account.apiBase).host}). Vault ${open ? 'unlocked in this shell' : 'locked'}.\n`)
}

const hostOf = (item: DecryptedCipher) => {
  const uri = item.data.login?.uris?.find((u) => /^https?:\/\//i.test(u.uri))?.uri
  try { return uri ? new URL(uri).host : '' } catch { return '' }
}

async function list(args: Args) {
  const search = str(args, 'search')?.toLowerCase()
  const rows = (await items(args))
    .filter((i) => !i.deletedAt && !i.decryptError)
    .filter((i) => !search || i.data.name.toLowerCase().includes(search) || hostOf(i).includes(search))
    .sort((a, b) => a.data.name.localeCompare(b.data.name))
    .map((i) => ({ id: i.id, name: i.data.name, type: CIPHER_TYPE_LABELS[i.type] ?? String(i.type), site: hostOf(i), shared: Boolean(i.collectionId) }))
  if (args.flags.has('json')) { process.stdout.write(`${JSON.stringify(rows, null, 2)}\n`); return }
  if (rows.length === 0) { process.stderr.write('No items.\n'); return }
  for (const r of rows) process.stdout.write(`${r.id}  ${r.type.padEnd(8)}  ${r.name}${r.site ? `  (${r.site})` : ''}${r.shared ? '  [shared]' : ''}\n`)
}

async function get(args: Args, field?: string) {
  const query = args.positional[1]
  if (!query) throw new Error('Which item? e.g. lisavault get "GitHub" --field username')
  const wanted = field ?? str(args, 'field') ?? 'password'
  const value = await fieldValue(findItem(await items(args), query), wanted)
  process.stdout.write(args.flags.has('n') ? value : `${value}\n`)
  await reportActivity('cli_secret_read', { tool: wanted === 'totp' ? 'totp' : 'get', count: 1 })
}

/** Env for `run`: lines of --env-file, plus any variable already set to an lv:// reference. */
async function run(args: Args) {
  if (args.rest.length === 0) throw new Error('Give the program after --, e.g. lisavault run --env-file .env -- npm start')
  const wanted: Record<string, string> = {}
  const file = str(args, 'env-file')
  if (file) Object.assign(wanted, parseEnvFile(readFileSync(file, 'utf8')))
  for (const [k, v] of Object.entries(process.env)) if (v?.startsWith('lv://') && !(k in wanted)) wanted[k] = v

  const env: Record<string, string> = {}
  const refs = Object.entries(wanted).filter(([, v]) => v.startsWith('lv://'))
  if (refs.length) {
    const vault = await items(args)
    for (const [k, v] of refs) env[k] = await resolveRef(vault, v)
  }
  for (const [k, v] of Object.entries(wanted)) if (!v.startsWith('lv://')) env[k] = v
  const secrets = refs.map(([k]) => env[k])
  if (refs.length) await reportActivity('cli_secret_read', { tool: 'run', count: Math.min(refs.length, 100) })
  process.exitCode = (await runWithSecrets(args.rest, env, { mask: !args.flags.has('no-masking'), secrets })).code
}

async function inject(args: Args) {
  const input = str(args, 'i', 'input')
  const template = input ? readFileSync(input, 'utf8') : await readStdin()
  const refs = templateRefs(template)
  const values = new Map<string, string>()
  if (refs.length) {
    const vault = await items(args)
    for (const ref of refs) values.set(ref, await resolveRef(vault, ref))
  }
  const output = fillTemplate(template, values)
  if (refs.length) await reportActivity('cli_secret_read', { tool: 'inject', count: Math.min(refs.length, 100) })
  const out = str(args, 'o', 'output')
  if (out) {
    writeFileSync(out, output, { mode: 0o600 })
    process.stderr.write(`Wrote ${out} (readable by you only).\n`)
  } else process.stdout.write(output)
}

// ── agents ───────────────────────────────────────────────────────────────────

const dateText = (ms: number) => new Date(ms).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })

async function agentAdd(args: Args) {
  const name = cleanAgentName(args.positional[2] ?? '')
  const account = requireAccount()
  const folderQuery = str(args, 'folder')
  if (!folderQuery) throw new Error('Choose the folder this agent may use: --folder "AI agents". Create one in LisaVault first; put only what the agent needs in it.')
  const approval = str(args, 'approval') ?? 'ask'
  if (approval !== 'ask' && approval !== 'none') throw new Error('--approval must be "ask" or "none".')
  const days = Number(str(args, 'days') ?? DEFAULT_AGENT_DAYS)
  if (!Number.isInteger(days) || days < 1 || days > MAX_AGENT_DAYS) throw new Error(`--days must be 1 to ${MAX_AGENT_DAYS}.`)

  // Giving an agent access always takes the master password, even when unlocked.
  process.stderr.write(`Giving "${name}" access needs your master password.\n`)
  const rawVault = await rawVaultKeyFromPassword(account, await masterPassword(args))
  try {
    const vaultKey = await importAesKey(rawVault)
    const folders = await grantableFolders(account, vaultKey)
    const q = folderQuery.toLowerCase()
    const matches = folders.filter((f) => f.id === folderQuery || f.label.toLowerCase() === q)
    if (matches.length === 0) {
      throw new Error(`No folder called "${folderQuery}". Your folders: ${folders.map((f) => `"${f.label}"${f.kind === 'collection' ? ' (shared)' : ''}`).join(', ') || 'none yet'}.`)
    }
    if (matches.length > 1) throw new Error(`More than one folder is called "${folderQuery}". Use its id: ${matches.map((f) => f.id).join(', ')}`)
    const folder = matches[0]

    let raw = rawVault
    if (folder.kind === 'collection') {
      // Re-read: listing the folders may just have fetched this account's post-quantum key.
      const current = readAccount() ?? account
      if (!folder.encryptedKey) throw new Error('This shared folder cannot be opened on this account.')
      raw = await unwrapKeyBytesWith(folder.encryptedKey, myKeys(current), vaultKey, 'shared folder key', 'collection')
    }
    let made
    try {
      made = await createAgent({
        name, email: account.email, scope: { kind: folder.kind, id: folder.id, label: folder.label },
        days, allowReveal: args.flags.has('allow-reveal'), allowWrite: args.flags.has('allow-write'), approval,
      }, raw)
    } finally {
      if (raw !== rawVault) wipe(raw)
    }
    const { profile, agentKey } = made
    await reportActivity('agent_added', { agent: profile.name })

    const script = realpathSync(process.argv[1])
    const config = { mcpServers: { lisavault: { command: process.execPath, args: [script, 'mcp'], env: { LISAVAULT_AGENT_KEY: agentKey } } } }
    const can = ['find items and their field names', 'run programs with them', 'get one-time codes']
    if (profile.allowWrite) can.push('save new logins')
    if (profile.allowReveal) can.push('show a value in the conversation (asked every time)')
    const out = [
      `"${profile.name}" can use the items in ${folder.kind === 'collection' ? 'the shared folder' : 'the folder'} "${folder.label}" until ${dateText(profile.expiresAt)}.`,
      `It can ${can.join(', ')}.`,
      approval === 'ask' ? 'You approve each use in a window on this computer.' : '⚠️  --approval none: it will NOT ask you before using a secret.',
      folder.kind === 'folder'
        ? 'This personal folder is limited by LisaVault on this computer. For a limit set by encryption, use a shared folder.'
        : 'Only this shared folder’s key is given to the agent — it cannot decrypt anything else.',
      '',
      'Claude Code:',
      `  claude mcp add lisavault --env LISAVAULT_AGENT_KEY=${agentKey} -- ${JSON.stringify(process.execPath)} ${JSON.stringify(script)} mcp`,
      '',
      'Other MCP clients (Claude Desktop, Cursor, …) — add to their config:',
      JSON.stringify(config, null, 2),
      '',
      'The key is shown once. Remove access any time: lisavault agent remove ' + JSON.stringify(profile.name),
      '',
    ]
    process.stdout.write(out.join('\n'))
  } finally {
    wipe(rawVault)
  }
}

function agentList() {
  const agents = readAgents()
  if (agents.length === 0) { process.stdout.write('No agents. Add one: lisavault agent add "Claude Code" --folder "AI agents"\n'); return }
  for (const a of agents) {
    const flags = [a.allowWrite ? 'can save' : '', a.allowReveal ? 'can reveal' : '', a.approval === 'none' ? 'NO APPROVAL' : 'asks first'].filter(Boolean).join(', ')
    const expired = Date.now() > a.expiresAt ? ' (EXPIRED)' : ''
    process.stdout.write(`${a.name}  —  ${a.scope.kind === 'collection' ? 'shared folder' : 'folder'} "${a.scope.label}"  ·  ${flags}  ·  until ${dateText(a.expiresAt)}${expired}\n`)
  }
}

async function agentRemove(args: Args) {
  const target = args.positional[2]
  if (!target) throw new Error('Which agent? lisavault agent remove "Claude Code"')
  const removed = removeAgent(target)
  if (readAccount()) await reportActivity('agent_removed', { agent: removed.name })
  process.stderr.write(`"${removed.name}" can no longer use LisaVault. Its key no longer opens anything.\n`)
}

function agentLog(args: Args) {
  const { entries, brokenAt } = readAudit()
  const limit = Math.max(1, Number(str(args, 'limit')) || 50)
  for (const e of entries.slice(-limit)) {
    const items = e.items.length ? ` [${e.items.join(', ')}]` : ''
    const command = e.command ? `  $ ${e.command.join(' ')}` : ''
    process.stdout.write(`${e.at}  ${e.agent}  ${e.tool}${items}  → ${e.decision}${command}\n`)
  }
  if (entries.length === 0) process.stdout.write('Nothing yet.\n')
  if (brokenAt >= 0) {
    process.stderr.write(`⚠️  The log was changed after it was written (from entry ${brokenAt + 1}).\n`)
    process.exitCode = 2
  }
}

async function agent(args: Args) {
  switch (args.positional[1]) {
    case 'add': return agentAdd(args)
    case 'list': case 'ls': return agentList()
    case 'remove': case 'rm': return agentRemove(args)
    case 'log': return agentLog(args)
    default: throw new Error('Use: lisavault agent add | list | remove | log')
  }
}

async function mcp() {
  const agentKey = process.env.LISAVAULT_AGENT_KEY
  if (!agentKey?.startsWith(`${AGENT_KEY_PREFIX}.`)) {
    throw new Error('lisavault mcp is started by an AI agent with LISAVAULT_AGENT_KEY set. Make a key: lisavault agent add <name> --folder <folder>')
  }
  await startMcp({ agentKey, input: process.stdin, output: process.stdout, cwd: process.cwd() })
}

// ── entry ────────────────────────────────────────────────────────────────────

export async function main(argv: string[]): Promise<number> {
  const args = parseArgs(argv)
  const command = args.positional[0]
  switch (command) {
    case undefined: case 'help': case '--help':
      if (args.flags.has('version')) { process.stdout.write(`${VERSION}\n`); return 0 }
      process.stdout.write(`${HELP}\n`); return 0
    case 'version': process.stdout.write(`${VERSION}\n`); return 0
    case 'login': await login(args); return 0
    case 'logout': removeAll(); process.stderr.write('Signed out of this computer.\n'); return 0
    case 'unlock': await unlock(args); return 0
    case 'lock': lockSession(); process.stderr.write('Locked.\n'); return 0
    case 'status': await status(); return 0
    case 'list': case 'ls': await list(args); return 0
    case 'get': await get(args); return 0
    case 'totp': await get(args, 'totp'); return 0
    case 'run': await run(args); return Number(process.exitCode ?? 0)
    case 'inject': await inject(args); return 0
    case 'agent': await agent(args); return Number(process.exitCode ?? 0)
    case 'mcp': await mcp(); return 0
    default: throw new Error(`Unknown command "${command}". Run: lisavault help`)
  }
}

const isEntry = process.argv[1] && /lisavault(\.mjs)?$|main\.ts$/.test(process.argv[1])
if (isEntry) {
  const argv = process.argv.slice(2)
  if (argv.length === 1 && (argv[0] === '--help' || argv[0] === '-h')) argv[0] = 'help'
  if (argv.length === 1 && (argv[0] === '--version' || argv[0] === '-v')) argv[0] = 'version'
  main(argv).then(
    (code) => { process.exitCode = code },
    (error: unknown) => {
      const message = error instanceof ApiError || error instanceof RefError || error instanceof Error ? error.message : String(error)
      process.stderr.write(`lisavault: ${message}\n`)
      process.exitCode = 1
    },
  )
}
