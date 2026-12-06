/**
 * Convert an AdGuard Home blocklist name into a clean, lowercase kebab-case
 * Xray geosite tag (matching [a-z0-9-]+).
 */
export function toGeositeTag(name) {
  return name
    .replace(/₀/g, '')               // uBlock₀ -> uBlock (must run before NFKD)
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '') // strip combining diacritics
    .replace(/['’]/g, '')            // Steven Black's -> Steven Blacks
    .replace(/\+\+/g, '-plus-plus')  // Pro++ -> Pro-plus-plus
    .replace(/\+/g, '-plus')
    .replace(/&/g, '-and-')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}
