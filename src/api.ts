import { hostname } from 'node:os'

import { readAccount, withLock, writeAccount, type Account } from './store'

/**
 * Talking to the LisaVault server. The same rules the web app learned the hard way:
 *   - only a REFUSED refresh ends the session; a network error or 5xx keeps it;
 *   - the refresh token rotates on every use, so refreshes are serialised across processes
 *     (store.withLock) and the token is re-read inside the lock;
 *   - the server only ever sees ciphertext and the login hash.
 */
export const DEFAULT_API = 'https://trakkzy.com/api/v1/bitsaver/'

export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message) }
}

export const SIGNED_OUT = 'Not signed in. Run: lisavault login'

const deviceName = () => `LisaVault CLI (${hostname().slice(0, 40)})`

export function apiBase(account?: Account | null): string {
  const base = process.env.LISAVAULT_API_BASE || account?.apiBase || DEFAULT_API
  const url = new URL(base.endsWith('/') ? base : `${base}/`)
  // Plain HTTP only to this machine (a local test server). Everything else must be HTTPS.
  if (url.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname)) {
    throw new Error(`Refusing a non-HTTPS server: ${url.origin}`)
  }
  return url.toString()
}

async function raw<T>(base: string, path: string, init: { method?: string; body?: unknown; token?: string | null } = {}): Promise<T> {
  let response: Response
  try {
    response = await fetch(new URL(path, base), {
      method: init.method ?? (init.body === undefined ? 'GET' : 'POST'),
      headers: {
        'Content-Type': 'application/json',
        'X-Device-Name': deviceName(),
        ...(init.token ? { Authorization: `Bearer ${init.token}` } : {}),
      },
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    })
  } catch {
    throw new ApiError('Could not reach LisaVault. Check your connection.', 0)
  }
  const text = await response.text()
  const json = text ? (() => { try { return JSON.parse(text) } catch { return null } })() : null
  if (!response.ok) throw new ApiError(json?.message ?? `Request failed (${response.status})`, response.status)
  return json as T
}

export const publicPost = <T>(base: string, path: string, body: unknown) => raw<T>(base, path, { body })

/** Seconds left on a JWT, from its own `exp` (no clock guessing). */
const secondsLeft = (token: string | null): number => {
  if (!token) return 0
  try {
    const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
    return typeof payload.exp === 'number' ? payload.exp - Date.now() / 1000 : 0
  } catch {
    return 0
  }
}

async function refresh(): Promise<Account> {
  return withLock('refresh', async () => {
    // Re-read inside the lock: another command may have just refreshed.
    const account = readAccount()
    if (!account) throw new Error(SIGNED_OUT)
    if (secondsLeft(account.accessToken) > 60) return account
    try {
      const next = await raw<{ accessToken: string; refreshToken: string }>(
        apiBase(account), 'auth/refresh', { body: { refreshToken: account.refreshToken } },
      )
      const updated = { ...account, accessToken: next.accessToken, refreshToken: next.refreshToken }
      writeAccount(updated)
      return updated
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        throw new Error('Your LisaVault session has ended. Run: lisavault login')
      }
      throw err // unreachable / 5xx: keep the session, report the error
    }
  })
}

/** An authenticated request; refreshes once if the access token was refused. */
export async function authed<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  let account = readAccount()
  if (!account) throw new Error(SIGNED_OUT)
  if (secondsLeft(account.accessToken) <= 60) account = await refresh()
  try {
    return await raw<T>(apiBase(account), path, { ...init, token: account.accessToken })
  } catch (err) {
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      writeAccount({ ...account, accessToken: null })
      account = await refresh()
      return raw<T>(apiBase(account), path, { ...init, token: account.accessToken })
    }
    throw err
  }
}

/**
 * Tell the server a secret was used here, for the account's security activity log.
 * Metadata only (event, tool word, count, agent label). Never fails the command: a log that
 * cannot be written must not stop work, and a slow server must not hold it up for long.
 */
export async function reportActivity(event: string, meta: { agent?: string; tool?: string; count?: number } = {}): Promise<void> {
  try {
    await Promise.race([
      authed('account/activity', { body: { event, meta } }),
      new Promise((resolve) => setTimeout(resolve, 3000).unref()),
    ])
  } catch { /* the local log still has it */ }
}
