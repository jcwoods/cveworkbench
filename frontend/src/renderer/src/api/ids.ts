export const CVE_RE = /^CVE-\d{4}-\d{4,}$/i
export const GHSA_RE = /^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$/i

export function isValidId(id: string): boolean {
  return CVE_RE.test(id) || GHSA_RE.test(id)
}

/** CVE ids normalize to uppercase; GHSA ids normalize to lowercase. */
export function normalizeId(id: string): string {
  if (/^cve-/i.test(id)) return id.toUpperCase()
  if (/^ghsa-/i.test(id)) return id.toLowerCase()
  return id
}

export function parseIdList(text: string): { valid: string[]; invalid: string[] } {
  const seen = new Set<string>()
  const valid: string[] = []
  const invalid: string[] = []
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const id = normalizeId(line)
    if (seen.has(id)) continue
    seen.add(id)
    if (isValidId(line)) valid.push(id)
    else invalid.push(line)
  }
  return { valid, invalid }
}
