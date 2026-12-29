/**
 * The small `.env` format `lisavault run --env-file` reads:
 *
 *   # comment
 *   DATABASE_URL=lv://Prod database/password
 *   API_KEY="lv://Stripe/field:secret key"
 *   PLAIN=not-a-secret
 *
 * KEY=VALUE per line, optional surrounding single or double quotes, `export ` prefix allowed.
 * No interpolation, no multi-line values — this file holds REFERENCES, not secrets.
 */
export function parseEnvFile(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  text.split(/\r?\n/).forEach((line, index) => {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) return
    const body = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed
    const eq = body.indexOf('=')
    if (eq <= 0) throw new Error(`Line ${index + 1}: expected KEY=VALUE`)
    const key = body.slice(0, eq).trim()
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) throw new Error(`Line ${index + 1}: "${key}" is not a valid variable name`)
    let value = body.slice(eq + 1).trim()
    if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) {
      value = value.slice(1, -1)
    }
    out[key] = value
  })
  return out
}

/** `{{ lv://Item/field }}` placeholders in a template, for `lisavault inject`. */
export const TEMPLATE_RE = /\{\{\s*(lv:\/\/[^}]+?)\s*\}\}/g

export function templateRefs(template: string): string[] {
  return [...new Set([...template.matchAll(TEMPLATE_RE)].map((m) => m[1]))]
}

export function fillTemplate(template: string, values: Map<string, string>): string {
  return template.replace(TEMPLATE_RE, (_all, ref: string) => {
    const value = values.get(ref)
    if (value === undefined) throw new Error(`No value for ${ref}`)
    return value
  })
}
