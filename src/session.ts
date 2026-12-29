import {
  base64ToBytes,
  bytesToBase64,
  decryptBytes,
  deriveRawVaultKey,
  encryptBytes,
  importAesKey,
  randomBytes,
  wipe,
} from '@/lib/crypto'
import { accountKdf } from '@/lib/crypto/kdf'

import { readAccount, readUnlocked, removeUnlocked, writeUnlocked, type Account } from './store'

/**
 * Keeping the vault open between commands — WITHOUT the vault key on disk in usable form.
 *
 *   unlock:  master password → raw vault key → sealed (AES-GCM) under a fresh random 256-bit
 *            SESSION KEY → sealed copy written to unlocked.json (0600); the session key is
 *            printed once, for `export LISAVAULT_SESSION=…`, and never stored.
 *   use:     LISAVAULT_SESSION + unlocked.json → vault key (non-extractable CryptoKey);
 *            either alone opens nothing.
 *   lock:    unlocked.json is deleted; every session key handed out is now useless.
 *
 * Idle limit: the sealed copy records when it was last used; past `idleMinutes` it is
 * deleted on sight (default 30 — the web app's default lock time).
 */
export const DEFAULT_IDLE_MINUTES = 30
export const LOCKED = 'Vault is locked. Run: eval "$(lisavault unlock)"   (or pass the master password when asked)'

const toB64Url = (bytes: Uint8Array) => bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const fromB64Url = (text: string) => base64ToBytes(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4))

/** Re-derive the raw vault key from the master password (caller wipes it). */
export async function rawVaultKeyFromPassword(account: Account, masterPassword: string): Promise<Uint8Array> {
  try {
    return await deriveRawVaultKey(account.email, masterPassword, account.protectedSymmetricKey, accountKdf(account.kdf))
  } catch {
    throw new Error('That master password is not correct.')
  }
}

/** Seal the vault key for later commands; returns the session key to export. */
export async function sealSession(account: Account, rawKey: Uint8Array, idleMinutes: number): Promise<string> {
  const sessionKeyBytes = randomBytes(32)
  try {
    const sealedKey = await encryptBytes(rawKey, await importAesKey(sessionKeyBytes))
    writeUnlocked({ v: 1, email: account.email, sealedKey, idleMinutes, lastUsedAt: Date.now() })
    return toB64Url(sessionKeyBytes)
  } finally {
    wipe(sessionKeyBytes)
  }
}

/** The vault key from LISAVAULT_SESSION + unlocked.json, or null when locked. */
export async function vaultKeyFromSession(): Promise<CryptoKey | null> {
  const sessionKey = process.env.LISAVAULT_SESSION
  const state = readUnlocked()
  const account = readAccount()
  if (!sessionKey || !state || !account || state.email !== account.email) return null
  if (Date.now() - state.lastUsedAt > state.idleMinutes * 60_000) {
    removeUnlocked()
    return null
  }
  let raw: Uint8Array | null = null
  try {
    raw = await decryptBytes(state.sealedKey, await importAesKey(fromB64Url(sessionKey)))
    const key = await importAesKey(raw) // non-extractable
    writeUnlocked({ ...state, lastUsedAt: Date.now() })
    return key
  } catch {
    return null // a session key from an older unlock: treated as locked
  } finally {
    if (raw) wipe(raw)
  }
}

export const lockSession = () => removeUnlocked()
