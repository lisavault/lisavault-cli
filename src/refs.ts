import { generateTotp, parseTotpInput } from '@/lib/crypto/totp'
import type { DecryptedCipher } from '@/types/vault'

/**
 * Secret references: `lv://<item>/<field>`.
 *
 *   <item>   the item's id, or its exact name (case-insensitive). A name that matches more
 *            than one item is an error that lists the ids — never a guess.
 *   <field>  username · password · totp (the CURRENT code) · notes · url ·
 *            card-number · card-code · card-expiry · cardholder · field:<custom field name>
 *
 * The item part may itself contain "/" — the field is always the LAST segment.
 */

export const FIELDS = [
  'username', 'password', 'totp', 'notes', 'url',
  'card-number', 'card-code', 'card-expiry', 'cardholder',
] as const

export interface SecretRef {
  raw: string
  item: string
  field: string
}

export class RefError extends Error {}

export function parseRef(raw: string): SecretRef {
  if (!raw.startsWith('lv://')) throw new RefError(`Not a LisaVault reference: ${raw}`)
  const body = raw.slice('lv://'.length)
  const slash = body.lastIndexOf('/')
  if (slash <= 0 || slash === body.length - 1) {
    throw new RefError(`A reference needs an item and a field, like lv://GitHub/password — got ${raw}`)
  }
  const item = decodeURIComponent(body.slice(0, slash)).trim()
  const field = decodeURIComponent(body.slice(slash + 1)).trim()
  if (!FIELDS.includes(field as (typeof FIELDS)[number]) && !field.startsWith('field:')) {
    throw new RefError(`Unknown field "${field}" in ${raw}. Use one of: ${FIELDS.join(', ')}, or field:<name>.`)
  }
  return { raw, item, field }
}

/** Find the one live item a reference points at. Trashed items are never used. */
export function findItem(items: DecryptedCipher[], query: string): DecryptedCipher {
  const live = items.filter((c) => !c.deletedAt && !c.decryptError)
  const byId = live.find((c) => c.id === query)
  if (byId) return byId
  const wanted = query.toLowerCase()
  const byName = live.filter((c) => (c.data.name || '').toLowerCase() === wanted)
  if (byName.length === 1) return byName[0]
  if (byName.length > 1) {
    throw new RefError(
      `"${query}" matches ${byName.length} items — use the id instead:\n`
      + byName.map((c) => `  ${c.id}  ${c.data.name}`).join('\n'),
    )
  }
  throw new RefError(`No item called "${query}" in your vault.`)
}

/** The value of one field. Missing or empty is an error, never an empty string. */
export async function fieldValue(item: DecryptedCipher, field: string, now = Date.now()): Promise<string> {
  const d = item.data
  let value: string | undefined
  switch (field) {
    case 'username': value = d.login?.username; break
    case 'password': value = d.login?.password; break
    case 'notes': value = d.notes; break
    case 'url': value = d.login?.uris?.find((u) => u.uri)?.uri; break
    case 'card-number': value = d.card?.number; break
    case 'card-code': value = d.card?.code; break
    case 'cardholder': value = d.card?.cardholderName; break
    case 'card-expiry':
      value = d.card?.expMonth && d.card?.expYear ? `${String(d.card.expMonth).padStart(2, '0')}/${d.card.expYear}` : undefined
      break
    case 'totp': {
      const config = d.login?.totp ? parseTotpInput(d.login.totp) : null
      if (!config) throw new RefError(`"${d.name}" has no authenticator key.`)
      value = (await generateTotp(config, now)).code
      break
    }
    default: {
      const name = field.slice('field:'.length)
      value = d.fields?.find((f) => f.name.toLowerCase() === name.toLowerCase())?.value
    }
  }
  if (!value) throw new RefError(`"${d.name}" has no ${field}.`)
  return value
}

export async function resolveRef(items: DecryptedCipher[], raw: string): Promise<string> {
  const ref = parseRef(raw)
  return fieldValue(findItem(items, ref.item), ref.field)
}
