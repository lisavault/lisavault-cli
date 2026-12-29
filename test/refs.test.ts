import { describe, expect, it } from 'vitest'

import { fieldValue, findItem, parseRef, RefError, resolveRef } from '../src/refs'
import { fillTemplate, parseEnvFile, templateRefs } from '../src/envfile'

const item = (id: string, name: string, extra: Record<string, unknown> = {}) => ({
  id, type: 1, folderId: null, collectionId: null, favorite: false, deletedAt: null, createdAt: '', revisionDate: '',
  data: { name, notes: 'some notes', fields: [{ name: 'API key', value: 'key-123456', type: 0 }],
    login: { username: 'deploy', password: 'pw-prod-999', uris: [{ uri: 'https://db.example.com' }], totp: 'JBSWY3DPEHPK3PXP' }, ...extra },
}) as never

describe('lv:// references', () => {
  it('parse: the field is the LAST segment, so names may contain "/"', () => {
    expect(parseRef('lv://Prod/DB/password')).toMatchObject({ item: 'Prod/DB', field: 'password' })
    expect(parseRef('lv://Stripe/field:secret key')).toMatchObject({ item: 'Stripe', field: 'field:secret key' })
  })

  it.each(['lv://onlyitem', 'lv://Item/', 'lv://Item/colour', 'https://x/y'])('refuses %s', (raw) => {
    expect(() => parseRef(raw)).toThrow(RefError)
  })

  it('finds by id, then by exact name (case-insensitive); trash is never used', () => {
    const items = [item('a1', 'Prod DB'), item('b2', 'Staging DB'), { ...(item('c3', 'Old') as object), deletedAt: '2026-01-01' } as never]
    expect(findItem(items, 'b2').id).toBe('b2')
    expect(findItem(items, 'prod db').id).toBe('a1')
    expect(() => findItem(items, 'Old')).toThrow(/No item called/)
  })

  it('🔴 an ambiguous name is an error listing the ids — never a guess', () => {
    const items = [item('a1', 'DB'), item('b2', 'db')]
    expect(() => findItem(items, 'DB')).toThrow(/matches 2 items[\s\S]*a1[\s\S]*b2/)
  })

  it('reads each field, and a missing one is an error (never an empty string)', async () => {
    const it1 = item('a1', 'Prod DB')
    expect(await fieldValue(it1, 'password')).toBe('pw-prod-999')
    expect(await fieldValue(it1, 'username')).toBe('deploy')
    expect(await fieldValue(it1, 'url')).toBe('https://db.example.com')
    expect(await fieldValue(it1, 'field:api key')).toBe('key-123456')
    expect(await fieldValue(it1, 'totp')).toMatch(/^\d{6}$/)
    await expect(fieldValue(it1, 'card-number')).rejects.toThrow(/has no card-number/)
  })

  it('resolves a whole reference', async () => {
    expect(await resolveRef([item('a1', 'Prod DB')], 'lv://Prod DB/password')).toBe('pw-prod-999')
  })
})

describe('.env files and templates', () => {
  it('parses references, quotes, export and comments', () => {
    expect(parseEnvFile('# c\nexport A=lv://X/password\nB="lv://Y/field:a b"\nC=plain\n\n')).toEqual({
      A: 'lv://X/password', B: 'lv://Y/field:a b', C: 'plain',
    })
  })

  it('refuses a line that is not KEY=VALUE, naming the line', () => {
    expect(() => parseEnvFile('A=1\nnonsense')).toThrow(/Line 2/)
  })

  it('fills {{ lv://… }} placeholders', () => {
    const t = 'host=db\npass={{ lv://Prod DB/password }}\nagain={{lv://Prod DB/password}}'
    expect(templateRefs(t)).toEqual(['lv://Prod DB/password'])
    expect(fillTemplate(t, new Map([['lv://Prod DB/password', 'PW']]))).toBe('host=db\npass=PW\nagain=PW')
  })
})
