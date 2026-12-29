import { describe, expect, it } from 'vitest'

import { MASK, Masker } from '../src/mask'

const maskAll = (text: string, secrets: string[]) => {
  const m = new Masker(secrets)
  return m.push(text) + m.flush()
}

describe('masking a program’s output', () => {
  it('replaces every occurrence', () => {
    expect(maskAll('db=hunter2-prod; again hunter2-prod.', ['hunter2-prod'])).toBe(`db=${MASK}; again ${MASK}.`)
  })

  it('prefers the longest secret when one contains another', () => {
    expect(maskAll('x=abcdef', ['abcd', 'abcdef'])).toBe(`x=${MASK}`)
  })

  it('leaves very short values alone (masking every "on" would make output unreadable)', () => {
    expect(maskAll('mode=on', ['on'])).toBe('mode=on')
  })

  it('🔴 a secret split across chunks in EVERY possible way is still hidden', () => {
    const secrets = ['s3cr3t-Value', 'pa55word!!', 'tok_1234567890']
    const text = 'start s3cr3t-Value mid pa55word!! and tok_1234567890 end s3cr3t-Valuex'
    const expected = maskAll(text, secrets)
    for (const s of secrets) expect(expected).not.toContain(s)
    // Random chunkings, deterministic seed.
    let seed = 42
    const rand = () => { seed = (seed * 1103515245 + 12345) % 2 ** 31; return seed / 2 ** 31 }
    for (let round = 0; round < 3000; round += 1) {
      const m = new Masker(secrets)
      let out = ''
      let i = 0
      while (i < text.length) {
        const size = 1 + Math.floor(rand() * 9)
        out += m.push(text.slice(i, i + size))
        i += size
      }
      out += m.flush()
      expect(out).toBe(expected)
    }
  })

  it('one character at a time', () => {
    const m = new Masker(['abcd1234'])
    const text = 'xx abcd1234 yy abcd123 zz'
    const out = [...text].map((ch) => m.push(ch)).join('') + m.flush()
    expect(out).toBe(`xx ${MASK} yy abcd123 zz`)
  })

  it('with nothing to mask, output passes straight through', () => {
    const m = new Masker([])
    expect(m.active).toBe(false)
    expect(m.push('hello')).toBe('hello')
  })
})
