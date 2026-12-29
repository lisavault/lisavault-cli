import { execFile, spawnSync } from 'node:child_process'

/**
 * Asking the person before an agent uses a secret.
 *
 * A native dialog on this computer: macOS (`osascript`) or Linux (`zenity`). The text is
 * passed as an ARGUMENT, never spliced into a script, so nothing an agent puts in a command
 * can change the dialog's code; zenity gets `--no-markup` for the same reason. Pressing Enter
 * or waiting 2 minutes DENIES. No dialog available → denied, with a message saying why.
 */
export type Decision = 'once' | 'hour' | 'deny'

export interface ApprovalRequest {
  agent: string
  /** e.g. "Run a program with 2 secrets" */
  action: string
  /** e.g. ["DB_URL ← Production DB · password", "Command: npm run migrate"] */
  details: string[]
  /** false for reveal: each one is asked separately. */
  allowHour: boolean
}

export type Approver = (request: ApprovalRequest) => Promise<{ decision: Decision; note?: string }>

const TIMEOUT_SECONDS = 120

/** One line of agent-supplied text, made safe to show: no control characters, bounded length. */
export const shown = (text: string, max = 300): string => {
  const clean = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
  return clean.length > max ? `${clean.slice(0, max)}… (${clean.length - max} more characters)` : clean
}

export const dialogText = (r: ApprovalRequest): string =>
  [`${r.agent} wants to: ${r.action}`, '', ...r.details, '', 'Only allow this if you asked the agent to do it.'].join('\n')

function run(file: string, args: string[]): Promise<{ code: number; stdout: string }> {
  return new Promise((resolve) => {
    execFile(file, args, { timeout: (TIMEOUT_SECONDS + 10) * 1000 }, (error, stdout) => {
      const code = error ? (typeof (error as { code?: unknown }).code === 'number' ? (error as { code: number }).code : 1) : 0
      resolve({ code, stdout: String(stdout) })
    })
  })
}

const has = (command: string) => spawnSync('sh', ['-c', `command -v ${command}`], { stdio: 'ignore' }).status === 0

export const systemApprover: Approver = async (request) => {
  const text = dialogText(request)
  if (process.platform === 'darwin') {
    const buttons = request.allowHour ? '{"Deny", "Allow 1 hour", "Allow once"}' : '{"Deny", "Allow once"}'
    const script = [
      'on run argv',
      `display dialog (item 1 of argv) with title "LisaVault" buttons ${buttons} default button "Deny" cancel button "Deny" giving up after ${TIMEOUT_SECONDS} with icon caution`,
      'return button returned of result',
      'end run',
    ]
    const r = await run('osascript', [...script.flatMap((line) => ['-e', line]), text])
    const answer = r.stdout.trim()
    if (r.code === 0 && answer === 'Allow once') return { decision: 'once' }
    if (r.code === 0 && answer === 'Allow 1 hour' && request.allowHour) return { decision: 'hour' }
    return { decision: 'deny' }
  }
  if (process.platform === 'linux' && process.env.DISPLAY !== undefined && has('zenity')) {
    const args = ['--question', '--title=LisaVault', '--no-markup', `--timeout=${TIMEOUT_SECONDS}`, '--ok-label=Allow once', '--cancel-label=Deny', '--default-cancel', `--text=${text}`]
    if (request.allowHour) args.push('--extra-button=Allow 1 hour')
    const r = await run('zenity', args)
    if (r.code === 0) return { decision: 'once' }
    if (r.stdout.trim() === 'Allow 1 hour' && request.allowHour) return { decision: 'hour' }
    return { decision: 'deny' }
  }
  return {
    decision: 'deny',
    note: 'No approval window is available on this computer (macOS, or Linux with zenity, is needed). '
      + 'The request was denied. To let this agent work without asking, re-create it with --approval none.',
  }
}

/**
 * "Allow 1 hour" trusts exactly what was shown — the same tool, the same items and fields, the
 * same command and folder — never "anything for an hour". A changed command asks again.
 */
export class HourTrust {
  private granted = new Map<string, number>()

  constructor(private readonly now: () => number = Date.now) {}

  private static key(parts: unknown): string { return JSON.stringify(parts) }

  has(parts: unknown): boolean {
    const until = this.granted.get(HourTrust.key(parts))
    return until !== undefined && until > this.now()
  }

  add(parts: unknown): void { this.granted.set(HourTrust.key(parts), this.now() + 60 * 60 * 1000) }
}
