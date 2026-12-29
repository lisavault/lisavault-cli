import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { beforeEach, describe, expect, it } from 'vitest'

import { appendAudit, cleanAgentName, readAudit, type AuditEntry } from '../src/agents'
import { dialogText, HourTrust, shown } from '../src/approve'
import { toolsFor } from '../src/mcp'
import type { AgentProfile } from '../src/store'

const entry = (n: number): AuditEntry => ({ at: `2026-12-29T00:00:0${n}Z`, agent: 'bot', tool: 'run_with_secrets', items: ['DB'], decision: 'allowed' })

describe('local agent log', () => {
  let dir: string
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'lv-audit-'))
    process.env.LISAVAULT_CONFIG_DIR = dir
  })

  it('chains entries and is private', () => {
    for (let i = 1; i <= 3; i++) appendAudit(entry(i))
    const { entries, brokenAt } = readAudit()
    expect(entries).toHaveLength(3)
    expect(brokenAt).toBe(-1)
    expect(statSync(join(dir, 'agent-audit.jsonl')).mode & 0o777).toBe(0o600)
  })

  it('shows where an entry was edited or removed', () => {
    for (let i = 1; i <= 4; i++) appendAudit(entry(i))
    const file = join(dir, 'agent-audit.jsonl')
    const lines = readFileSync(file, 'utf8').trim().split('\n')
    writeFileSync(file, `${[lines[0], lines[1].replace('"allowed"', '"denied"'), lines[2], lines[3]].join('\n')}\n`, { mode: 0o600 })
    expect(readAudit().brokenAt).toBe(1)
    writeFileSync(file, `${[lines[0], lines[2], lines[3]].join('\n')}\n`, { mode: 0o600 })
    expect(readAudit().brokenAt).toBe(1)
  })
})

describe('approval text', () => {
  it('shows agent-supplied text without control characters, and bounded', () => {
    expect(shown('a\nb\u0007c\u2028')).toBe('a\\u000ab\\u0007c\\u2028')
    expect(shown('x'.repeat(400), 300)).toMatch(/… \(100 more characters\)$/)
  })

  it('says who asks and for what', () => {
    const text = dialogText({ agent: 'Claude Code', action: 'Run a program with 1 secret', details: ['DB ← Prod · password'], allowHour: true })
    expect(text).toContain('Claude Code wants to: Run a program with 1 secret')
    expect(text).toContain('Only allow this if you asked')
  })

  it('agent names are short and printable', () => {
    expect(cleanAgentName('  Claude <Code>\n ')).toBe('Claude Code')
    expect(() => cleanAgentName('')).toThrow()
    expect(() => cleanAgentName('x'.repeat(41))).toThrow()
  })
})

describe('"Allow 1 hour" trusts exactly what was shown', () => {
  it('matches only the same request, and only for an hour', () => {
    let now = 0
    const trust = new HourTrust(() => now)
    const a = ['run', 'agent1', [['DB', 'lv://Prod/password']], ['npm', 'test'], '/app']
    trust.add(a)
    expect(trust.has(a)).toBe(true)
    expect(trust.has(['run', 'agent1', [['DB', 'lv://Prod/password']], ['curl', 'evil.example'], '/app'])).toBe(false)
    expect(trust.has(['run', 'agent1', [['DB', 'lv://Other/password']], ['npm', 'test'], '/app'])).toBe(false)
    now = 61 * 60 * 1000
    expect(trust.has(a)).toBe(false)
  })
})

describe('tools offered to an agent', () => {
  const base: AgentProfile = {
    id: 'a', name: 'bot', email: 'x@y', scope: { kind: 'folder', id: 'f', label: 'AI' }, sealedKey: 'x',
    createdAt: 0, expiresAt: 1, allowReveal: false, allowWrite: false, approval: 'ask',
  }
  const names = (p: AgentProfile) => toolsFor(p).map((t) => t.name)

  it('never offers reveal or write unless the grant says so', () => {
    expect(names(base)).toEqual(['search_items', 'run_with_secrets', 'get_totp', 'generate_password'])
    expect(names({ ...base, allowWrite: true })).toContain('create_item')
    expect(names({ ...base, allowReveal: true })).toContain('reveal_secret')
  })

  it('instructions name create_item only when the agent may write', async () => {
    const { instructionsFor } = await import('../src/mcp')
    expect(instructionsFor(false)).not.toContain('create_item')
    expect(instructionsFor(true)).toContain('create_item')
  })
})
