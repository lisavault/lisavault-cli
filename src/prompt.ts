/**
 * Reading a secret from the person at the terminal without echoing it, or from stdin for
 * scripts (`--password-stdin`). A master password is never taken as a command-line argument:
 * arguments are visible to every user on the machine (`ps`) and land in shell history.
 */
export const isInteractive = (): boolean => Boolean(process.stdin.isTTY && process.stderr.isTTY)

export function promptHidden(question: string): Promise<string> {
  if (!isInteractive()) {
    return Promise.reject(new Error('No terminal to ask on. Pass the master password with --password-stdin.'))
  }
  return new Promise((resolve, reject) => {
    const stdin = process.stdin
    process.stderr.write(question)
    let value = ''
    stdin.setRawMode(true)
    stdin.resume()
    stdin.setEncoding('utf8')
    const done = (error?: Error) => {
      stdin.setRawMode(false)
      stdin.pause()
      stdin.off('data', onData)
      process.stderr.write('\n')
      if (error) reject(error)
      else resolve(value)
    }
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') return done()
        if (ch === '\u0003') return done(new Error('Cancelled.'))
        if (ch === '\u007f' || ch === '\b') value = value.slice(0, -1)
        else if (ch >= ' ') value += ch
      }
    }
    stdin.on('data', onData)
  })
}

export function promptLine(question: string): Promise<string> {
  if (!isInteractive()) return Promise.reject(new Error(`No terminal to ask: ${question.trim()}`))
  return new Promise((resolve) => {
    process.stderr.write(question)
    process.stdin.resume()
    process.stdin.setEncoding('utf8')
    process.stdin.once('data', (data) => {
      process.stdin.pause()
      resolve(String(data).trim())
    })
  })
}

/** All of stdin, minus ONE trailing newline (so `echo pw | lisavault unlock --password-stdin` works). */
export async function readStdin(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '')
}
