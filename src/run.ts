import { spawn } from 'node:child_process'

import { Masker } from './mask'

/**
 * Run a program with secrets in its environment, and keep them out of what it prints.
 *
 * The secrets go to the child only (never to this process's own environment, never to argv,
 * which every user on the machine can read with `ps`), and `LISAVAULT_SESSION` /
 * `LISAVAULT_AGENT_KEY` are removed from what the child inherits. Its stdout/stderr pass
 * through a Masker, so a program that echoes its config (or an AI agent reading the output)
 * sees `<concealed by LisaVault>` instead of the value. Only `secrets` (values that came from
 * the vault) are masked; plain settings pass through unchanged.
 *
 *   output 'inherit'  (the CLI)  — the child's output goes to this terminal, masked
 *   output 'capture'  (MCP)      — collected and returned; stdin closed, because this
 *                                  process's stdin is the agent's protocol channel
 */
export interface RunOptions {
  mask?: boolean
  secrets?: string[]
  output?: 'inherit' | 'capture'
  cwd?: string
  timeoutMs?: number
  /** Capture mode: keep at most this many characters per stream (the END is kept). */
  maxOutput?: number
}

export interface RunResult {
  code: number
  stdout: string
  stderr: string
  timedOut: boolean
  truncated: boolean
}

const SIGNAL_CODES: Record<string, number> = { SIGHUP: 1, SIGINT: 2, SIGKILL: 9, SIGTERM: 15 }

export function runWithSecrets(command: string[], extraEnv: Record<string, string>, options: RunOptions = {}): Promise<RunResult> {
  const { mask = true, secrets = [], output = 'inherit', cwd, timeoutMs, maxOutput = 64 * 1024 } = options
  const capture = output === 'capture'
  const piped = mask || capture
  const env: NodeJS.ProcessEnv = { ...process.env, ...extraEnv }
  delete env.LISAVAULT_SESSION
  delete env.LISAVAULT_AGENT_KEY

  return new Promise((resolve, reject) => {
    const child = spawn(command[0], command.slice(1), {
      env,
      cwd,
      stdio: [capture ? 'ignore' : 'inherit', piped ? 'pipe' : 'inherit', piped ? 'pipe' : 'inherit'],
    })
    const collected = { stdout: '', stderr: '' }
    let truncated = false
    const pipes: Promise<void>[] = []

    const pipe = (from: NodeJS.ReadableStream | null, name: 'stdout' | 'stderr') => {
      if (!from) return
      const masker = mask ? new Masker(secrets) : null
      const emit = (text: string) => {
        if (!text) return
        if (!capture) { (name === 'stdout' ? process.stdout : process.stderr).write(text); return }
        collected[name] += text
        if (collected[name].length > maxOutput * 2) {
          collected[name] = collected[name].slice(-maxOutput)
          truncated = true
        }
      }
      pipes.push(new Promise((done) => {
        from.on('data', (chunk: Buffer) => emit(masker ? masker.push(chunk.toString('utf8')) : chunk.toString('utf8')))
        from.on('end', () => { if (masker) emit(masker.flush()); done() })
      }))
    }
    if (piped) {
      pipe(child.stdout, 'stdout')
      pipe(child.stderr, 'stderr')
    }

    let timedOut = false
    const timer = timeoutMs ? setTimeout(() => { timedOut = true; child.kill('SIGTERM'); setTimeout(() => child.kill('SIGKILL'), 3000).unref() }, timeoutMs) : null

    const forward = (signal: NodeJS.Signals) => () => child.kill(signal)
    const handlers = capture ? [] : (['SIGINT', 'SIGTERM', 'SIGHUP'] as const).map((s) => [s, forward(s)] as const)
    for (const [s, h] of handlers) process.on(s, h)
    const cleanup = () => {
      if (timer) clearTimeout(timer)
      for (const [s, h] of handlers) process.off(s, h)
    }

    child.on('error', (error) => {
      cleanup()
      reject(new Error(`Could not start ${command[0]}: ${error.message}`))
    })
    child.on('close', async (code, signal) => {
      await Promise.all(pipes)
      cleanup()
      for (const name of ['stdout', 'stderr'] as const) {
        if (collected[name].length > maxOutput) { collected[name] = collected[name].slice(-maxOutput); truncated = true }
      }
      resolve({
        code: code ?? (signal ? 128 + (SIGNAL_CODES[signal] ?? 1) : 1),
        stdout: collected.stdout,
        stderr: collected.stderr,
        timedOut,
        truncated,
      })
    })
  })
}
