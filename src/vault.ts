import { decryptText, isPqWrap, type EncString } from '@/lib/crypto'
import type { MyPrivateKeys } from '@/lib/crypto/rsa-wrap'
import { decryptItem } from '@/lib/vault/item-format'
import { unwrapCollectionKey } from '@/lib/vault/collections'
import type { DecryptedCipher, EncryptedCipher, EncryptedFolder } from '@/types/vault'

import { authed } from './api'
import { readAccount, writeAccount, type Account, type AgentProfile } from './store'

/**
 * Pull the vault and decrypt it IN THIS PROCESS. Same rules as every other client: an item's
 * `collectionId` decides which key opens it (personal → vault key, shared folder → that
 * folder's key, unwrapped with this account's private key); v1 and v2 items both open; one
 * unreadable item is reported on the item, never fatal.
 */
interface SharedFolder { id: string; name: EncString; encryptedKey: string | null }

const sync = () => authed<{ ciphers: EncryptedCipher[]; folders: EncryptedFolder[] }>('vault/sync')
const sharedFolders = () => authed<{ collections: SharedFolder[] }>('collections').catch(() => ({ collections: [] as SharedFolder[] }))

/** This account's private keys (RSA, and post-quantum when it has one) for opening shared-folder keys. */
export const myKeys = (account: Account): MyPrivateKeys =>
  ({ protectedPrivateKey: account.protectedPrivateKey, protectedPqPrivateKey: account.protectedPqPrivateKey ?? null })

/**
 * A shared folder wrapped post-quantum, and an account file saved before this account had its
 * post-quantum key (it gets one at a website sign-in): fetch the key bundle once and keep it.
 */
async function withPqKey(account: Account, folders: SharedFolder[]): Promise<Account> {
  if (account.protectedPqPrivateKey || !folders.some((f) => isPqWrap(f.encryptedKey))) return account
  try {
    const { keys } = await authed<{ keys: { protectedPqPrivateKey?: string | null } }>('account/profile')
    if (!keys.protectedPqPrivateKey) return account
    const latest = readAccount() ?? account
    const updated = { ...latest, protectedPqPrivateKey: keys.protectedPqPrivateKey }
    writeAccount(updated)
    return updated
  } catch {
    return account
  }
}

async function open(c: EncryptedCipher, key: CryptoKey | undefined): Promise<DecryptedCipher> {
  try {
    if (!key) throw new Error('No key for this shared folder (it may have been re-keyed).')
    const { data, seal } = await decryptItem(c.data, key, { type: c.type, collectionId: c.collectionId })
    return { ...c, data, seal } as DecryptedCipher
  } catch (error) {
    return { ...c, data: { name: '(could not decrypt)', notes: '', fields: [] }, decryptError: (error as Error).message } as DecryptedCipher
  }
}

export async function loadVault(account: Account, vaultKey: CryptoKey): Promise<DecryptedCipher[]> {
  const [vault, shared] = await Promise.all([sync(), sharedFolders()])
  const folderKeys = new Map<string, CryptoKey>()
  const me = await withPqKey(account, shared.collections)
  if (me.protectedPrivateKey || me.protectedPqPrivateKey) {
    for (const c of shared.collections) {
      if (!c.encryptedKey) continue
      try {
        // eslint-disable-next-line no-await-in-loop
        folderKeys.set(c.id, await unwrapCollectionKey(c.encryptedKey, myKeys(me), vaultKey))
      } catch { /* re-keyed elsewhere: its items report as unreadable */ }
    }
  }
  return Promise.all(vault.ciphers.map((c) => open(c, c.collectionId ? folderKeys.get(c.collectionId) : vaultKey)))
}

/**
 * An agent's items: ONLY those inside its grant, and only those are decrypted. Trash is never
 * in scope.
 */
export async function loadScopedItems(profile: AgentProfile, key: CryptoKey): Promise<DecryptedCipher[]> {
  const { ciphers } = await sync()
  const inScope = ciphers.filter((c) => !c.deletedAt && (profile.scope.kind === 'collection'
    ? c.collectionId === profile.scope.id
    : !c.collectionId && c.folderId === profile.scope.id))
  return Promise.all(inScope.map((c) => open(c, key)))
}

/** Folders a grant can point at: personal folders, and shared folders this account holds a key for. */
export interface GrantableFolder { kind: 'folder' | 'collection'; id: string; label: string; encryptedKey?: string }

export async function grantableFolders(account: Account, vaultKey: CryptoKey): Promise<GrantableFolder[]> {
  const [vault, shared] = await Promise.all([sync(), sharedFolders()])
  const out: GrantableFolder[] = []
  for (const f of vault.folders ?? []) {
    try { out.push({ kind: 'folder', id: f.id, label: await decryptText(f.name, vaultKey) }) } catch { /* unreadable name */ }
  }
  const me = await withPqKey(account, shared.collections)
  if (me.protectedPrivateKey || me.protectedPqPrivateKey) {
    for (const c of shared.collections) {
      if (!c.encryptedKey) continue
      try {
        const key = await unwrapCollectionKey(c.encryptedKey, myKeys(me), vaultKey)
        out.push({ kind: 'collection', id: c.id, label: await decryptText(c.name, key), encryptedKey: c.encryptedKey })
      } catch { /* re-keyed elsewhere */ }
    }
  }
  return out
}
