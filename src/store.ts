import { chmodSync, existsSync, mkdirSync, openSync, closeSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

import type { EncString, KdfParams } from '@/lib/crypto'

/**
 * Files the CLI keeps, all in one folder readable by this user only (0700 / 0600):
 *
 *   account.json   who is signed in, the session tokens, and the account's WRAPPED keys
 *                  (useless without the master password — same as what the server holds)
 *   unlocked.json  the vault key sealed under a random session key that lives ONLY in the
 *                  LISAVAULT_SESSION environment variable. Either half alone opens nothing.
 *
 * Folder: $LISAVAULT_CONFIG_DIR, else ~/.config/lisavault.
 */
export const configDir = (): string => process.env.LISAVAULT_CONFIG_DIR || join(homedir(), '.config', 'lisavault')

export interface Account {
  email: string
  apiBase: string
  accessToken: string | null
  refreshToken: string
  kdf: KdfParams
  protectedSymmetricKey: EncString
  protectedPrivateKey: EncString | null
  /** Post-quantum (X-Wing) private key, encrypted under the vault key. Absent on older files. */
  protectedPqPrivateKey?: EncString | null
}

export interface Unlocked {
  v: 1
  email: string
  /** The raw vault key, AES-GCM-sealed under the session key. */
  sealedKey: EncString
  /** Locks after this long without use (sliding). */
  idleMinutes: number
  lastUsedAt: number
}

const ensureDir = () => {
  const dir = configDir()
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 })
  chmodSync(dir, 0o700)
  return dir
}

const path = (name: string) => join(configDir(), name)

function readJson<T>(name: string): T | null {
  const file = path(name)
  if (!existsSync(file)) return null
  // Refuse a file anyone else can read: it may hold tokens.
  const mode = statSync(file).mode & 0o077
  if (mode !== 0) throw new Error(`${file} is readable by other users. Fix with: chmod 600 "${file}"`)
  return JSON.parse(readFileSync(file, 'utf8')) as T
}

function writeJson(name: string, value: unknown): void {
  ensureDir()
  const file = path(name)
  const tmp = `${file}.${process.pid}.tmp`
  // Written to a temp file with 0600 from the start, then renamed — never world-readable.
  writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 })
  renameSync(tmp, file)
}

export const readAccount = () => readJson<Account>('account.json')
export const writeAccount = (account: Account) => writeJson('account.json', account)
export const readUnlocked = () => readJson<Unlocked>('unlocked.json')
export const writeUnlocked = (state: Unlocked) => writeJson('unlocked.json', state)
export const removeUnlocked = () => rmSync(path('unlocked.json'), { force: true })
export const readAgents = () => readJson<AgentProfile[]>('agents.json') ?? []
export const writeAgents = (agents: AgentProfile[]) => writeJson('agents.json', agents)
export const configPath = (name: string) => path(name)

/**
 * One AI agent's access, made by `lisavault agent add`. The key that opens `sealedKey` is NOT
 * here — it was printed once and lives in the agent's MCP configuration. Deleting the profile
 * makes that key useless.
 */
export interface AgentProfile {
  id: string
  name: string
  email: string
  /** A personal folder (opened with the vault key, limited in code) or a shared folder
   *  (only that folder's key is sealed here — nothing else can be decrypted with it). */
  scope: { kind: 'folder' | 'collection'; id: string; label: string }
  sealedKey: EncString
  createdAt: number
  expiresAt: number
  allowReveal: boolean
  allowWrite: boolean
  approval: 'ask' | 'none'
}

export const removeAll = () => {
  removeUnlocked()
  rmSync(path('agents.json'), { force: true })
  rmSync(path('account.json'), { force: true })
}

/**
 * A cross-process lock (two `lisavault` commands at once must not both rotate the same
 * refresh token — the loser would be signed out). Exclusive-create of a lock file, retried;
 * a lock older than 30 s is taken to be stale (a crashed process).
 */
export async function withLock<T>(name: string, work: () => Promise<T>): Promise<T> {
  ensureDir()
  const file = path(`${name}.lock`)
  const started = Date.now()
  for (;;) {
    try {
      closeSync(openSync(file, 'wx', 0o600))
      break
    } catch {
      try {
        if (Date.now() - statSync(file).mtimeMs > 30_000) rmSync(file, { force: true })
      } catch { /* vanished meanwhile */ }
      if (Date.now() - started > 20_000) throw new Error('Another lisavault command is busy. Try again.')
      await new Promise((resolve) => setTimeout(resolve, 50))
    }
  }
  try {
    return await work()
  } finally {
    rmSync(file, { force: true })
  }
}
