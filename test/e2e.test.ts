/**
 * End to end: a REAL account (made with the web app's own crypto) on a THROWAWAY test server,
 * driven through the BUILT binary. Never point this at a server holding real accounts.
 * Skipped unless LV_CLI_E2E is set to the test server's API base and LV_CLI_E2E_CODE to the
 * sign-up code that test server accepts.
 */
import { spawn, spawnSync } from 'node:child_process'
import { PassThrough } from 'node:stream'
import { mkdtempSync, readFileSync, statSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { beforeAll, describe, expect, it } from 'vitest'

import { createAccountKeys, encryptJson, encryptText } from '@/lib/crypto'
import { accountKdf } from '@/lib/crypto/kdf'
import { createCollectionKey, wrapCollectionKeyFor } from '@/lib/vault/collections'
import { isPqWrap } from '@/lib/crypto'
import { wrapKeyTo } from '@/lib/crypto/rsa-wrap'

import type { Approver, Decision } from '../src/approve'
import { startMcp } from '../src/mcp'

const BASE = process.env.LV_CLI_E2E ?? ''
const EMAIL = 'cli@lisavault.test'
const CODE = process.env.LV_CLI_E2E_CODE ?? ''
const PASSWORD = 'correct horse battery staple 42'
const BIN = join(__dirname, '..', 'dist', 'lisavault.mjs')

const SECRETS = {
  github: 'gh-password-Zq81!xx',
  apiKey: 'sk_live_51HxQ_cli_e2e_token',
  db: 'postgres://app:db-secret-7731@db.internal:5432/app',
  deploy: 'deploy-db-pass-Q93kz!',
  pq: 'pq-folder-secret-Lm40x',
}

let account: Awaited<ReturnType<typeof createAccountKeys>>
let token = ''

if (BASE && !/^http:\/\/(localhost|127\.0\.0\.1):\d+\//.test(BASE)) throw new Error('LV_CLI_E2E must be a localhost server.')

async function call<T>(path: string, body?: unknown, token?: string): Promise<T> {
  const response = await fetch(new URL(path, BASE), {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await response.text()
  if (!response.ok) throw new Error(`${path} → ${response.status}: ${text.slice(0, 200)}`)
  return JSON.parse(text) as T
}

const configDir = mkdtempSync(join(tmpdir(), 'lv-cli-'))
let session = ''

function cli(args: string[], opts: { input?: string; session?: string | null; env?: Record<string, string> } = {}) {
  const env: Record<string, string | undefined> = {
    ...process.env, LISAVAULT_CONFIG_DIR: configDir, LISAVAULT_API_BASE: BASE, ...opts.env,
  }
  if (opts.session === null) delete env.LISAVAULT_SESSION
  else env.LISAVAULT_SESSION = opts.session ?? session
  const r = spawnSync(process.execPath, [BIN, ...args], { env, input: opts.input ?? '', encoding: 'utf8', timeout: 60_000 })
  return { code: r.status, out: r.stdout, err: r.stderr }
}

describe.skipIf(!BASE)('lisavault CLI against a throwaway server', () => {
  beforeAll(async () => {
    await call('auth/register/start', { email: EMAIL })
    const { registrationToken } = await call<{ registrationToken: string }>('auth/register/verify', { email: EMAIL, code: CODE })
      .catch((error: Error) => { throw new Error(`${error.message}\n→ The account from an earlier run still exists: drop the throwaway database and run again.`) })
    const keys = await createAccountKeys(EMAIL, PASSWORD, accountKdf())
    account = keys
    const s = await call<{ accessToken: string }>('auth/register/complete', {
      registrationToken, authHash: keys.authHash, kdf: keys.kdf,
      protectedSymmetricKey: keys.protectedSymmetricKey, protectedSymmetricKeyRecovery: keys.protectedSymmetricKeyRecovery,
      recoveryVerifier: keys.recoveryVerifier, publicKey: keys.publicKey, protectedPrivateKey: keys.protectedPrivateKey,
      pqPublicKey: keys.pqPublicKey, protectedPqPrivateKey: keys.protectedPqPrivateKey,
    })
    const t = s.accessToken
    token = t
    const item = (name: string, login: object, fields: object[] = []) => ({ name, notes: '', fields, login: { uris: [], ...login } })
    const save = async (type: number, data: object, key = keys.vaultKey, collectionId: string | null = null, folderId: string | null = null) =>
      call('vault/ciphers', { type, data: await encryptJson(data, key), collectionId, folderId }, t)

    await save(1, item('GitHub', {
      username: 'octo@example.com', password: SECRETS.github, totp: 'JBSWY3DPEHPK3PXP', uris: [{ uri: 'https://github.com' }],
    }, [{ name: 'api-key', value: SECRETS.apiKey, type: 'hidden' }]))
    await save(1, item('Twin', { username: 'a', password: 'twin-one-pw' }))
    await save(1, item('Twin', { username: 'b', password: 'twin-two-pw' }))

    // A shared folder: the item is under the FOLDER's key, which reaches the CLI wrapped to this account's RSA key.
    await call('family', {}, t)
    const folder = await createCollectionKey()
    const { collection } = await call<{ collection: { id: string } }>('collections', {
      name: await encryptText('Ops', folder.key), encryptedKey: await wrapCollectionKeyFor(folder.raw, keys.publicKey),
    }, t)
    await save(1, item('Shared DB', { username: 'app', password: SECRETS.db }), folder.key, collection.id)

    // A personal folder for AI agents, holding one item.
    const { folder: aiFolder } = await call<{ folder: { id: string } }>('vault/folders', { name: await encryptText('AI agents', keys.vaultKey) }, t)
    await save(1, item('Deploy DB', { username: 'deployer', password: SECRETS.deploy, totp: 'JBSWY3DPEHPK3PXP' }), keys.vaultKey, null, aiFolder.id)

    // A shared folder whose key is wrapped POST-QUANTUM (the switch is forced on here; it is off in the apps).
    const pqFolder = await createCollectionKey()
    const pqWrapped = await wrapKeyTo(pqFolder.raw, { publicKey: keys.publicKey, pqPublicKey: keys.pqPublicKey }, 'collection', { pq: true })
    if (!isPqWrap(pqWrapped)) throw new Error('expected a pq1 wrap')
    const { collection: pqCollection } = await call<{ collection: { id: string } }>('collections', {
      name: await encryptText('PQ Ops', pqFolder.key), encryptedKey: pqWrapped,
    }, t)
    await save(1, item('PQ DB', { username: 'pq', password: SECRETS.pq }), pqFolder.key, pqCollection.id)
  }, 60_000)

  it('signs in and prints only the session line on stdout', () => {
    const r = cli(['login', '--email', EMAIL, '--password-stdin'], { input: `${PASSWORD}\n`, session: null })
    expect(r.err).toContain('Signed in')
    expect(r.code).toBe(0)
    const m = /^export LISAVAULT_SESSION='([A-Za-z0-9_-]{43})'\n$/.exec(r.out)
    expect(m).not.toBeNull()
    session = m![1]
  })

  it('keeps files private and holds no password or vault key in the clear', () => {
    for (const name of ['account.json', 'unlocked.json']) {
      const file = join(configDir, name)
      expect(statSync(file).mode & 0o777).toBe(0o600)
      const text = readFileSync(file, 'utf8')
      expect(text).not.toContain(PASSWORD)
      expect(text).not.toContain(SECRETS.github)
      expect(text).not.toContain(session)
    }
    expect(statSync(configDir).mode & 0o777).toBe(0o700)
  })

  it('status: unlocked with the session, locked without it', () => {
    expect(cli(['status']).out).toContain('unlocked')
    expect(cli(['status'], { session: null }).out).toContain('locked')
  })

  it('list shows names, never values', () => {
    const r = cli(['list', '--json'])
    expect(r.code).toBe(0)
    const rows = JSON.parse(r.out) as Array<{ name: string; shared: boolean; site: string }>
    expect(rows.map((x) => x.name).sort()).toEqual(['Deploy DB', 'GitHub', 'PQ DB', 'Shared DB', 'Twin', 'Twin'])
    expect(rows.find((x) => x.name === 'Shared DB')?.shared).toBe(true)
    expect(rows.find((x) => x.name === 'GitHub')?.site).toBe('github.com')
    for (const value of Object.values(SECRETS)) expect(r.out).not.toContain(value)
  })

  it('get reads each field, including a shared-folder item', () => {
    expect(cli(['get', 'github']).out).toBe(`${SECRETS.github}\n`)
    expect(cli(['get', 'GitHub', '--field', 'username']).out).toBe('octo@example.com\n')
    expect(cli(['get', 'GitHub', '--field', 'field:api-key', '-n']).out).toBe(SECRETS.apiKey)
    expect(cli(['totp', 'GitHub']).out).toMatch(/^\d{6}\n$/)
    expect(cli(['get', 'Shared DB']).out).toBe(`${SECRETS.db}\n`)
  })

  it('refuses to guess between two items with the same name', () => {
    const r = cli(['get', 'Twin'])
    expect(r.code).toBe(1)
    expect(r.err).toMatch(/more than one|ids?/i)
    expect(r.out).toBe('')
  })

  it('run hands secrets to the program and masks them in its output, keeping its exit code', () => {
    const envFile = join(configDir, 'app.env')
    writeFileSync(envFile, 'DB_URL=lv://Shared DB/password\nAPI_KEY="lv://GitHub/field:api-key"\nPLAIN=hello\n')
    const script = 'console.log(process.env.DB_URL); console.error("key=" + process.env.API_KEY);'
      + 'console.log("plain=" + process.env.PLAIN, "len=" + process.env.API_KEY.length, "s=" + (process.env.LISAVAULT_SESSION ?? "none")); process.exit(7)'
    const r = cli(['run', '--env-file', envFile, '--', process.execPath, '-e', script])
    expect(r.code).toBe(7)
    expect(r.out).toContain('<concealed by LisaVault>')
    expect(r.err).toContain('key=<concealed by LisaVault>')
    expect(r.out).toContain('plain=hello')
    expect(r.out).toContain(`len=${SECRETS.apiKey.length}`)
    expect(r.out).toContain('s=none') // the session key is not passed on
    for (const value of Object.values(SECRETS)) expect(r.out + r.err).not.toContain(value)

    const raw = cli(['run', '--no-masking', '--env-file', envFile, '--', process.execPath, '-e', 'console.log(process.env.DB_URL)'])
    expect(raw.out).toBe(`${SECRETS.db}\n`)
  })

  it('run also resolves variables already set to a reference', () => {
    const r = cli(['run', '--no-masking', '--', process.execPath, '-e', 'console.log(process.env.GH)'], { env: { GH: 'lv://GitHub/username' } })
    expect(r.out).toBe('octo@example.com\n')
  })

  it('inject fills a template into a file only this user can read', () => {
    const tpl = join(configDir, 'c.tpl')
    const out = join(configDir, 'c.yml')
    writeFileSync(tpl, 'db: {{ lv://Shared DB/password }}\nuser: {{lv://GitHub/username}}\n')
    expect(cli(['inject', '-i', tpl, '-o', out]).code).toBe(0)
    expect(readFileSync(out, 'utf8')).toBe(`db: ${SECRETS.db}\nuser: octo@example.com\n`)
    expect(statSync(out).mode & 0o777).toBe(0o600)
  })

  it('a missing reference fails the whole command and prints no partial output', () => {
    const tpl = join(configDir, 'bad.tpl')
    writeFileSync(tpl, 'a: {{ lv://GitHub/password }}\nb: {{ lv://Nope/password }}\n')
    const r = cli(['inject', '-i', tpl])
    expect(r.code).toBe(1)
    expect(r.out).toBe('')
  })

  it('a wrong or missing session key is simply "locked" (no terminal to ask on)', () => {
    const wrong = cli(['get', 'GitHub'], { session: 'A'.repeat(43) })
    expect(wrong.code).toBe(1)
    expect(wrong.err).toContain('locked')
    expect(cli(['get', 'GitHub'], { session: null }).err).toContain('locked')
  })

  it('--password-stdin opens the vault for one command without a session', () => {
    expect(cli(['get', 'GitHub', '--password-stdin'], { session: null, input: PASSWORD }).out).toBe(`${SECRETS.github}\n`)
    expect(cli(['get', 'GitHub', '--password-stdin'], { session: null, input: 'wrong' }).err).toContain('not correct')
  })

  it('refreshes an expired access token and carries on', () => {
    const file = join(configDir, 'account.json')
    const before = JSON.parse(readFileSync(file, 'utf8'))
    writeFileSync(file, JSON.stringify({ ...before, accessToken: null }), { mode: 0o600 })
    expect(cli(['get', 'GitHub', '--field', 'username']).out).toBe('octo@example.com\n')
    const after = JSON.parse(readFileSync(file, 'utf8'))
    expect(after.accessToken).toBeTruthy()
    expect(after.refreshToken).not.toBe(before.refreshToken) // rotated
  })

  it('locks after the idle limit', () => {
    const file = join(configDir, 'unlocked.json')
    const state = JSON.parse(readFileSync(file, 'utf8'))
    writeFileSync(file, JSON.stringify({ ...state, lastUsedAt: Date.now() - 31 * 60_000 }), { mode: 0o600 })
    expect(cli(['get', 'GitHub']).err).toContain('locked')
    expect(existsSync(file)).toBe(false)
  })



  // ── post-quantum wrapping ─────────────────────────────────────────────────

  it('opens a shared folder whose key was wrapped post-quantum', () => {
    expect(cli(['get', 'PQ DB', '--password-stdin'], { input: PASSWORD, session: null }).out).toBe(`${SECRETS.pq}\n`)
  })

  it('an account file saved before the post-quantum key existed catches up by itself', () => {
    const file = join(configDir, 'account.json')
    const saved = JSON.parse(readFileSync(file, 'utf8'))
    expect(saved.protectedPqPrivateKey).toBeTruthy()
    const { protectedPqPrivateKey: _, ...older } = saved
    writeFileSync(file, JSON.stringify(older), { mode: 0o600 })
    expect(cli(['get', 'PQ DB', '--password-stdin'], { input: PASSWORD, session: null }).out).toBe(`${SECRETS.pq}\n`)
    expect(JSON.parse(readFileSync(file, 'utf8')).protectedPqPrivateKey).toBe(saved.protectedPqPrivateKey)
  })

  it('the server keeps the post-quantum key set once and behind the master password', async () => {
    const put = async (body: object) => {
      const r = await fetch(new URL('account/keys/pq', BASE), {
        method: 'PUT', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify(body),
      })
      return r.status
    }
    const same = { pqPublicKey: account.pqPublicKey, protectedPqPrivateKey: account.protectedPqPrivateKey }
    expect(await put({ authHash: 'A'.repeat(44), ...same })).toBe(401) // wrong master password
    expect(await put({ authHash: account.authHash, ...same })).toBe(200) // the same key again is fine
    const other = await createAccountKeys('other@example.com', 'x'.repeat(12), accountKdf())
    expect(await put({ authHash: account.authHash, pqPublicKey: other.pqPublicKey, protectedPqPrivateKey: other.protectedPqPrivateKey })).toBe(409)
    expect(await put({ authHash: account.authHash, pqPublicKey: 'short', protectedPqPrivateKey: same.protectedPqPrivateKey })).toBe(400)
  }, 60_000)

  it('the server refuses a wrapped key of the wrong shape', async () => {
    await expect(call('collections', { name: 'v1.AAAA.AAAA', encryptedKey: 'pq1.AAAA.AAAA.AAAA' }, token)).rejects.toThrow('400')
  })

  // ── AI agents (MCP) ───────────────────────────────────────────────────────

  let agentKey = ''
  const addAgent = (name: string, folder: string, extra: string[] = []) => {
    const r = cli(['agent', 'add', name, '--folder', folder, '--password-stdin', ...extra], { input: PASSWORD })
    expect(r.err + r.out).not.toContain('lisavault:')
    expect(r.code).toBe(0)
    return /LISAVAULT_AGENT_KEY=(lva1\.[0-9a-f]{12}\.[A-Za-z0-9_-]{43})/.exec(r.out)![1]
  }

  /** An MCP client over any pair of streams. */
  function client(write: (line: string) => void, onData: (cb: (chunk: string) => void) => void) {
    const pending = new Map<number, (m: Record<string, unknown>) => void>()
    let buffer = ''
    let raw = ''
    onData((chunk) => {
      raw += chunk
      buffer += chunk
      let i
      while ((i = buffer.indexOf('\n')) >= 0) {
        const message = JSON.parse(buffer.slice(0, i))
        buffer = buffer.slice(i + 1)
        pending.get(message.id)?.(message)
      }
    })
    let id = 0
    const request = (method: string, params: object = {}) => new Promise<Record<string, any>>((resolve) => {
      const n = ++id
      pending.set(n, resolve)
      write(`${JSON.stringify({ jsonrpc: '2.0', id: n, method, params })}\n`)
    })
    const tool = async (name: string, args: object = {}) => {
      const m = await request('tools/call', { name, arguments: args })
      return { text: m.result.content[0].text as string, isError: Boolean(m.result.isError) }
    }
    return { request, tool, raw: () => raw }
  }

  it('agent add refuses a folder that does not exist and needs the master password', () => {
    const r = cli(['agent', 'add', 'Bot', '--folder', 'Nope', '--password-stdin'], { input: PASSWORD })
    expect(r.code).toBe(1)
    expect(r.err).toContain('"AI agents"')
    const wrong = cli(['agent', 'add', 'Bot', '--folder', 'AI agents', '--password-stdin'], { input: 'wrong' })
    expect(wrong.err).toContain('not correct')
  })

  it('the real binary speaks MCP on stdout and nothing else', async () => {
    agentKey = addAgent('Claude Code', 'AI agents', ['--approval', 'none', '--allow-write'])
    expect(statSync(join(configDir, 'agents.json')).mode & 0o777).toBe(0o600)
    expect(readFileSync(join(configDir, 'agents.json'), 'utf8')).not.toContain(agentKey.split('.')[2])

    const child = spawn(process.execPath, [BIN, 'mcp'], {
      env: { ...process.env, LISAVAULT_CONFIG_DIR: configDir, LISAVAULT_API_BASE: BASE, LISAVAULT_AGENT_KEY: agentKey, LISAVAULT_SESSION: '' },
      cwd: configDir,
    })
    const c = client((l) => child.stdin.write(l), (cb) => child.stdout.on('data', (d) => cb(String(d))))
    const init = await c.request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } })
    expect(init.result.serverInfo.name).toBe('lisavault')
    expect(init.result.protocolVersion).toBe('2025-06-18')
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')

    const tools = (await c.request('tools/list')).result.tools.map((t: { name: string }) => t.name)
    expect(tools).toEqual(['search_items', 'run_with_secrets', 'get_totp', 'generate_password', 'create_item'])

    // Only the agent's folder exists for it — and no values.
    const search = await c.tool('search_items')
    const listed = JSON.parse(search.text)
    expect(listed.items.map((i: { name: string }) => i.name)).toEqual(['Deploy DB'])
    expect(listed.items[0].fields).toEqual(['username', 'password', 'totp'])

    // Used, not seen.
    const run = await c.tool('run_with_secrets', {
      command: [process.execPath, '-e', 'console.log("db=" + process.env.DB + " len=" + process.env.DB.length + " s=" + (process.env.LISAVAULT_AGENT_KEY ?? "none"))'],
      env: { DB: 'lv://Deploy DB/password' },
    })
    expect(run.isError).toBe(false)
    expect(run.text).toContain('exit code: 0')
    expect(run.text).toContain('db=<concealed by LisaVault>')
    expect(run.text).toContain(`len=${SECRETS.deploy.length}`)
    expect(run.text).toContain('s=none')

    // Outside the folder: the same answer as "does not exist".
    const outside = await c.tool('run_with_secrets', { command: ['true'], env: { X: 'lv://GitHub/password' } })
    expect(outside.isError).toBe(true)
    expect(outside.text).toContain("only items in this agent's folder")

    expect((await c.tool('get_totp', { item: 'Deploy DB' })).text).toMatch(/^\d{6}$/)
    expect((await c.tool('reveal_secret', { item: 'Deploy DB', field: 'password' })).isError).toBe(true)
    expect((await c.tool('generate_password', { length: 30 })).text).toHaveLength(30)

    // Saved with a password the agent never sees.
    const created = JSON.parse((await c.tool('create_item', { name: 'Stripe test key', username: 'ops', generate_password: true })).text)
    expect(created.saved).toBe(true)
    expect(created.reference).toBe(`lv://${created.id}/password`)
    const stored = cli(['get', created.id, '--password-stdin'], { input: PASSWORD, session: null }).out.trim()
    expect(stored).toHaveLength(24)
    expect(c.raw()).not.toContain(stored)
    expect(JSON.parse((await c.tool('search_items')).text).items.map((i: { name: string }) => i.name)).toEqual(['Deploy DB', 'Stripe test key'])

    // Nothing the agent was given contains a vault value.
    for (const value of Object.values(SECRETS)) expect(c.raw()).not.toContain(value)

    // Removing the agent works at once, mid-session.
    cli(['agent', 'remove', 'Claude Code'])
    const after = await c.tool('search_items')
    expect(after.isError).toBe(true)
    expect(after.text).toContain('removed')
    child.stdin.end()
    await new Promise((resolve) => child.on('close', resolve))
  }, 60_000)

  it('a shared-folder agent sees only that folder', async () => {
    const key = addAgent('Ops bot', 'Ops', ['--approval', 'none'])
    const input = new PassThrough()
    const output = new PassThrough()
    process.env.LISAVAULT_CONFIG_DIR = configDir
    process.env.LISAVAULT_API_BASE = BASE
    const done = startMcp({ agentKey: key, input, output, report: false })
    const c = client((l) => input.write(l), (cb) => output.on('data', (d) => cb(String(d))))
    expect(JSON.parse((await c.tool('search_items')).text).items.map((i: { name: string }) => i.name)).toEqual(['Shared DB'])
    expect((await c.tool('run_with_secrets', { command: ['true'], env: { X: 'lv://Deploy DB/password' } })).isError).toBe(true)
    input.end()
    await done
    cli(['agent', 'remove', 'Ops bot'])
  }, 60_000)

  it('asks before each use: deny, allow once, allow for an hour, and reveal every time', async () => {
    const key = addAgent('Asker', 'AI agents', ['--allow-reveal'])
    const answers: Decision[] = []
    const asked: string[] = []
    const approver: Approver = async (r) => { asked.push(`${r.action} | ${r.details.join(' / ')} | hour=${r.allowHour}`); return { decision: answers.shift() ?? 'deny' } }
    const input = new PassThrough()
    const output = new PassThrough()
    const done = startMcp({ agentKey: key, input, output, approver, report: true, cwd: configDir })
    const c = client((l) => input.write(l), (cb) => output.on('data', (d) => cb(String(d))))
    const runDb = (cmd: string[]) => c.tool('run_with_secrets', { command: cmd, env: { DB: 'lv://Deploy DB/password' } })

    answers.push('deny')
    const denied = await runDb(['true'])
    expect(denied.isError).toBe(true)
    expect(denied.text).toContain('denied')
    expect(asked[0]).toContain('DB ← Deploy DB · password')
    expect(asked[0]).toContain('Command: true')

    answers.push('once')
    expect((await runDb(['true'])).isError).toBe(false)
    answers.push('deny')
    expect((await runDb(['true'])).isError).toBe(true) // "once" means once

    answers.push('hour')
    expect((await runDb(['true'])).isError).toBe(false)
    const before = asked.length
    expect((await runDb(['true'])).isError).toBe(false) // trusted: not asked
    expect(asked.length).toBe(before)
    answers.push('deny')
    expect((await runDb(['echo', 'other'])).isError).toBe(true) // a different command asks again
    expect(asked.length).toBe(before + 1)

    // Reveal is never trusted for an hour.
    answers.push('once')
    expect((await c.tool('reveal_secret', { item: 'Deploy DB', field: 'password' })).text).toBe(SECRETS.deploy)
    expect(asked[asked.length - 1]).toContain('hour=false')
    answers.push('deny')
    expect((await c.tool('reveal_secret', { item: 'Deploy DB', field: 'password' })).isError).toBe(true)

    input.end()
    await done

    // The local log has every request, chained; the server has metadata only.
    const log = cli(['agent', 'log'])
    expect(log.code).toBe(0)
    expect(log.out).toMatch(/Asker {2}run_with_secrets \[Deploy DB\] {2}→ denied/)
    expect(log.out).toContain('allowed (trusted for 1 hour)')
    await new Promise((resolve) => setTimeout(resolve, 500))
    const account = JSON.parse(readFileSync(join(configDir, 'account.json'), 'utf8'))
    const { events } = await call<{ events: Array<{ event: string; meta: Record<string, unknown> | null }> }>('account/audit-log?limit=100', undefined, account.accessToken)
    const kinds = events.map((e) => e.event)
    expect(kinds).toContain('agent_added')
    expect(kinds).toContain('agent_removed')
    expect(kinds).toContain('agent_secret_used')
    expect(kinds).toContain('agent_request_denied')
    expect(kinds).toContain('cli_secret_read')
    const text = JSON.stringify(events)
    expect(text).not.toContain('Deploy DB')
    for (const value of Object.values(SECRETS)) expect(text).not.toContain(value)
    expect(events.find((e) => e.event === 'agent_secret_used')?.meta?.agent).toBe('Asker')
    cli(['agent', 'remove', 'Asker'])
  }, 60_000)

  it('the server refuses events a client may not write', async () => {
    const account = JSON.parse(readFileSync(join(configDir, 'account.json'), 'utf8'))
    await expect(call('account/activity', { event: 'password_changed' }, account.accessToken)).rejects.toThrow('400')
  })

  it('an expired or tampered agent key opens nothing', async () => {
    const key = addAgent('Short', 'AI agents', ['--days', '1', '--approval', 'none'])
    const tampered = `${key.slice(0, -2)}${key.endsWith('A') ? 'BB' : 'AA'}`
    const input = new PassThrough()
    const output = new PassThrough()
    const done = startMcp({ agentKey: tampered, input, output, report: false })
    const c = client((l) => input.write(l), (cb) => output.on('data', (d) => cb(String(d))))
    expect((await c.tool('search_items')).text).toContain('does not match')
    input.end()
    await done

    const later = new PassThrough()
    const out2 = new PassThrough()
    const done2 = startMcp({ agentKey: key, input: later, output: out2, report: false, now: () => Date.now() + 2 * 86_400_000 })
    const c2 = client((l) => later.write(l), (cb) => out2.on('data', (d) => cb(String(d))))
    expect((await c2.tool('search_items')).text).toContain('expired')
    later.end()
    await done2
    expect(cli(['agent', 'list']).out).toContain('Short')
    cli(['agent', 'remove', 'Short'])
    expect(cli(['agent', 'list']).out).toContain('No agents')
  }, 60_000)

  it('unlock, lock, logout', () => {
    const u = cli(['unlock', '--password-stdin', '--idle', '5'], { input: PASSWORD, session: null })
    session = /'([^']+)'/.exec(u.out)![1]
    expect(cli(['get', 'GitHub', '--field', 'username']).code).toBe(0)
    cli(['lock'])
    expect(cli(['get', 'GitHub']).err).toContain('locked')
    cli(['logout'])
    expect(cli(['status']).out).toBe('Signed out.\n')
    expect(existsSync(join(configDir, 'account.json'))).toBe(false)
  })
})
