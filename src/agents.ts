import { createHash, randomBytes as nodeRandomBytes } from 'node:crypto'
import { appendFileSync, existsSync, readFileSync, statSync } from 'node:fs'

import { base64ToBytes, bytesToBase64, decryptBytes, encryptBytes, importAesKey, randomBytes, wipe } from '@/lib/crypto'

import { configPath, readAccount, readAgents, writeAgents, type AgentProfile } from './store'

/**
 * AI agents. Each one is a GRANT the person makes on this computer:
 *
 *   lisavault agent add "Claude Code" --folder "AI agents"
 *
 * The grant holds a key SEALED under a fresh random agent key, which is printed once for the
 * agent's MCP configuration (`LISAVAULT_AGENT_KEY`). Two halves again: the profile file alone
 * opens nothing, and the agent key alone opens nothing; `agent remove` deletes the profile.
 *
 * What is sealed depends on the folder:
 *   shared folder   → only THAT folder's key. The agent cannot decrypt anything else even if
 *                     this code were bypassed.
 *   personal folder → the vault key (personal folders have no key of their own), and the
 *                     limit to that folder is enforced by this code.
 * Neither stops a program already running as you from reading your files — that is the limit
 * of any local tool, and the README says so.
 */

export const AGENT_KEY_PREFIX = 'lva1'
export const DEFAULT_AGENT_DAYS = 30
export const MAX_AGENT_DAYS = 365

const b64url = (bytes: Uint8Array) => bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const fromB64url = (text: string) => base64ToBytes(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4))

export function cleanAgentName(raw: string): string {
  const name = String(raw ?? '').replace(/[\u0000-\u001f\u007f-\u009f<>"]/g, '').trim()
  if (!name) throw new Error('Give the agent a name, e.g. lisavault agent add "Claude Code" --folder "AI agents"')
  if (name.length > 40) throw new Error('Agent names are at most 40 characters.')
  return name
}

/** Make a grant. `rawKey` is the key to seal (vault key or shared-folder key); the caller wipes it. */
export async function createAgent(input: Omit<AgentProfile, 'id' | 'sealedKey' | 'createdAt' | 'expiresAt'> & { days: number }, rawKey: Uint8Array): Promise<{ profile: AgentProfile; agentKey: string }> {
  const agents = readAgents()
  if (agents.some((a) => a.name.toLowerCase() === input.name.toLowerCase())) {
    throw new Error(`There is already an agent called "${input.name}". Remove it first: lisavault agent remove "${input.name}"`)
  }
  const id = nodeRandomBytes(6).toString('hex')
  const keyBytes = randomBytes(32)
  try {
    const sealedKey = await encryptBytes(rawKey, await importAesKey(keyBytes))
    const now = Date.now()
    const { days, ...rest } = input
    const profile: AgentProfile = { ...rest, id, sealedKey, createdAt: now, expiresAt: now + days * 86_400_000 }
    writeAgents([...agents, profile])
    return { profile, agentKey: `${AGENT_KEY_PREFIX}.${id}.${b64url(keyBytes)}` }
  } finally {
    wipe(keyBytes)
  }
}

export function findAgent(nameOrId: string): AgentProfile | undefined {
  const q = nameOrId.toLowerCase()
  return readAgents().find((a) => a.id === q || a.name.toLowerCase() === q)
}

export function removeAgent(nameOrId: string): AgentProfile {
  const agent = findAgent(nameOrId)
  if (!agent) throw new Error(`No agent called "${nameOrId}". See: lisavault agent list`)
  writeAgents(readAgents().filter((a) => a.id !== agent.id))
  return agent
}

/**
 * Open the grant named by an agent key. Refuses an unknown, removed, expired or
 * other-account grant with one message each, and never says more than that.
 */
export async function openAgent(agentKey: string | undefined, now = Date.now()): Promise<{ profile: AgentProfile; key: CryptoKey }> {
  const parts = String(agentKey ?? '').trim().split('.')
  if (parts.length !== 3 || parts[0] !== AGENT_KEY_PREFIX) {
    throw new Error('LISAVAULT_AGENT_KEY is missing or not an agent key. Make one with: lisavault agent add <name> --folder <folder>')
  }
  const profile = readAgents().find((a) => a.id === parts[1])
  if (!profile) throw new Error('This agent key was removed or belongs to another computer. Make a new one with: lisavault agent add')
  const account = readAccount()
  if (!account || account.email !== profile.email) throw new Error('The account this agent was made for is not signed in here. Run: lisavault login')
  if (now > profile.expiresAt) throw new Error(`Access for "${profile.name}" expired. Make a new key with: lisavault agent add`)
  let raw: Uint8Array | null = null
  try {
    raw = await decryptBytes(profile.sealedKey, await importAesKey(fromB64url(parts[2])))
    return { profile, key: await importAesKey(raw) }
  } catch {
    throw new Error('This agent key does not match its grant. Make a new one with: lisavault agent add')
  } finally {
    if (raw) wipe(raw)
  }
}

// ── the local audit trail ────────────────────────────────────────────────────

/**
 * Every agent request, approved or not, on this computer: `agent-audit.jsonl` (0600).
 * Hash-chained — each line carries the hash of the one before — so a line removed or edited
 * afterwards shows up in `lisavault agent log`. Holds item names and commands, which is why
 * it stays on this computer; the server is told only the tool and a count.
 */
export interface AuditEntry {
  at: string
  agent: string
  tool: string
  items: string[]
  command?: string[]
  decision: 'allowed' | 'allowed (trusted for 1 hour)' | 'allowed (no approval set)' | 'denied' | 'failed'
  note?: string
}

const AUDIT_FILE = 'agent-audit.jsonl'
const GENESIS = '0'.repeat(64)
const hashOf = (prev: string, entry: AuditEntry) => createHash('sha256').update(prev).update(JSON.stringify(entry)).digest('hex')

function readLines(): Array<AuditEntry & { prev: string; hash: string }> {
  const file = configPath(AUDIT_FILE)
  if (!existsSync(file)) return []
  if (statSync(file).mode & 0o077) throw new Error(`${file} is readable by other users. Fix with: chmod 600 "${file}"`)
  return readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l))
}

export function appendAudit(entry: AuditEntry): void {
  const lines = readLines()
  const prev = lines.length ? lines[lines.length - 1].hash : GENESIS
  const line = { ...entry, prev, hash: hashOf(prev, entry) }
  appendFileSync(configPath(AUDIT_FILE), `${JSON.stringify(line)}\n`, { mode: 0o600 })
}

/** The entries, and whether the chain is intact (index of the first broken line, or -1). */
export function readAudit(): { entries: AuditEntry[]; brokenAt: number } {
  const lines = readLines()
  let prev = GENESIS
  let brokenAt = -1
  const entries = lines.map((line, i) => {
    const { prev: p, hash, ...entry } = line
    if (brokenAt < 0 && (p !== prev || hash !== hashOf(p, entry))) brokenAt = i
    prev = hash
    return entry
  })
  return { entries, brokenAt }
}
