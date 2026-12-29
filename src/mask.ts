/**
 * Hides secrets in a program's output: every occurrence of a value that `lisavault run`
 * injected is replaced with `<concealed by LisaVault>` before it reaches the terminal — so an
 * AI agent driving the terminal never reads the secret, even if the program prints it.
 *
 * Output arrives in chunks, and a secret can be split across two of them. Rule: of the text
 * seen so far, the last (longest secret − 1) characters are held back — no secret that starts
 * earlier than that can still be incomplete — and the release point is pushed forward past
 * any match that starts before it, so a match is never cut in two. `flush()` releases the
 * rest when the program ends.
 *
 * Values shorter than MIN_LENGTH are not masked — hiding every "1" or "on" in the output
 * would make it unreadable while protecting nothing worth protecting.
 */
export const MASK = '<concealed by LisaVault>'
export const MIN_LENGTH = 4

export class Masker {
  private readonly secrets: string[]
  private readonly hold: number
  private tail = ''

  constructor(values: string[]) {
    this.secrets = [...new Set(values.filter((v) => v.length >= MIN_LENGTH))].sort((a, b) => b.length - a.length)
    this.hold = this.secrets.length ? this.secrets[0].length - 1 : 0
  }

  get active(): boolean {
    return this.secrets.length > 0
  }

  /** Leftmost, longest, non-overlapping matches as [start, end) pairs. */
  private matches(text: string): Array<[number, number]> {
    const found: Array<[number, number]> = []
    let i = 0
    while (i < text.length) {
      const secret = this.secrets.find((s) => text.startsWith(s, i))
      if (secret) {
        found.push([i, i + secret.length])
        i += secret.length
      } else {
        i += 1
      }
    }
    return found
  }

  private render(text: string, found: Array<[number, number]>, end: number): string {
    let out = ''
    let at = 0
    for (const [start, stop] of found) {
      if (stop > end) break
      out += text.slice(at, start) + MASK
      at = stop
    }
    return out + text.slice(at, end)
  }

  /** Text that is safe to print now. */
  push(chunk: string): string {
    if (!this.active) return chunk
    const text = this.tail + chunk
    const found = this.matches(text)
    let release = Math.max(0, text.length - this.hold)
    for (const [start, stop] of found) {
      if (start < release && stop > release) release = stop
    }
    this.tail = text.slice(release)
    return this.render(text, found, release)
  }

  flush(): string {
    const text = this.tail
    this.tail = ''
    return this.render(text, this.matches(text), text.length)
  }
}
