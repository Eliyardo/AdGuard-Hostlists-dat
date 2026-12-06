const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV4_CIDR_RE = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/;
const IPV6_RE = /^[0-9a-fA-F:]+:[0-9a-fA-F:]*$/;
const IPV6_CIDR_RE = /^[0-9a-fA-F:]+:[0-9a-fA-F:]*(?:\/\d{1,3})?$/;
const HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const UNSUPPORTED_RE2_RE = /\(\?[=!<]|\\[1-9]/;

function normalizeIpCidr(raw) {
  if (!raw) return null;
  if (IPV4_CIDR_RE.test(raw)) {
    const [ip, prefixStr] = raw.split('/');
    const octets = ip.split('.').map(Number);
    if (octets.some((o) => o < 0 || o > 255)) return null;
    const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
    if (prefix < 0 || prefix > 32) return null;
    return `${ip}/${prefix}`;
  }
  if (IPV6_CIDR_RE.test(raw)) {
    const [ip, prefixStr] = raw.split('/');
    const prefix = prefixStr !== undefined ? Number(prefixStr) : 128;
    if (prefix < 0 || prefix > 128) return null;
    // Validate IPv6 syntax via URL parser
    try {
      new URL(`http://[${ip}]/`);
    } catch {
      return null;
    }
    return `${ip.toLowerCase()}/${prefix}`;
  }
  return null;
}

function isValidDomain(host, allowSingleLabel = false) {
  if (!host || host.length > 253) return false;
  if (IPV4_RE.test(host) || IPV6_RE.test(host)) return false;
  if (HOSTNAME_RE.test(host)) return true;
  return allowSingleLabel && TLD_RE.test(host);
}

function isRe2Safe(pattern) {
  if (!pattern || UNSUPPORTED_RE2_RE.test(pattern)) return false;
  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

function parseModifiers(rawModifiers) {
  if (!rawModifiers) return { supported: true };
  const parts = rawModifiers.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  for (const mod of parts) {
    // Only `important` is safely convertible (strip it and keep the domain).
    // Rules with badfilter, dnsrewrite, dnstype, client, ctag, denyallow, etc.
    // cannot be represented in Xray geosite.dat and must be excluded.
    if (mod !== 'important') {
      return { supported: false };
    }
  }
  return { supported: true };
}

/**
 * Parse an AdGuard HostlistsRegistry filter text into Xray-compatible domain sets.
 *
 * Returns:
 *   rootDomains: Set<string>  (Domain.Type.RootDomain = 2, matches domain + subdomains)
 *   fullDomains: Set<string>  (Domain.Type.Full = 3, exact match)
 *   regexes:     Set<string>  (Domain.Type.Regex = 1)
 *   stats:       { totalLines, kept, skippedUnsupported, skippedAllowlist, allowlistSubtracted }
 */
export function parseAdguardFilter(text) {
  const rootDomains = new Set();
  const fullDomains = new Set();
  const regexes = new Set();
  const ips = new Set();
  const allowRootDomains = new Set();
  const allowIps = new Set();

  let totalLines = 0;
  let skippedUnsupported = 0;
  let skippedAllowlist = 0;

  const lines = text.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('!') || line.startsWith('#')) {
      continue;
    }
    totalLines++;

    // Handle exception / allowlist rules: @@||example.com^ or @@||example.com^$important
    if (line.startsWith('@@')) {
      skippedAllowlist++;
      const rest = line.slice(2);
      const dollarIdx = rest.indexOf('$');
      const ruleBody = dollarIdx >= 0 ? rest.slice(0, dollarIdx) : rest;
      const modStr = dollarIdx >= 0 ? rest.slice(dollarIdx + 1) : '';
      if (!parseModifiers(modStr).supported) continue;

      if (ruleBody.startsWith('||') && ruleBody.endsWith('^')) {
        const inner = ruleBody.slice(2, -1).toLowerCase();
        const cidr = normalizeIpCidr(inner);
        if (cidr) {
          allowIps.add(cidr);
        } else if (isValidDomain(inner)) {
          allowRootDomains.add(inner);
        }
      }
      continue;
    }

    // Handle regex rules: /pattern/ or /pattern/$important
    if (line.startsWith('/')) {
      const lastSlash = line.lastIndexOf('/');
      if (lastSlash > 0) {
        const pattern = line.slice(1, lastSlash);
        const tail = line.slice(lastSlash + 1);
        let modStr = '';
        if (tail.startsWith('$')) {
          modStr = tail.slice(1);
        } else if (tail.length > 0) {
          skippedUnsupported++;
          continue;
        }
        if (parseModifiers(modStr).supported && isRe2Safe(pattern)) {
          regexes.add(pattern);
        } else {
          skippedUnsupported++;
        }
        continue;
      }
    }

    // Split modifiers if present
    const dollarIdx = line.indexOf('$');
    const ruleBody = dollarIdx >= 0 ? line.slice(0, dollarIdx).trim() : line;
    const modStr = dollarIdx >= 0 ? line.slice(dollarIdx + 1) : '';

    if (!parseModifiers(modStr).supported) {
      skippedUnsupported++;
      continue;
    }

    // Adblock-style domain or IP rule: ||example.com^, ||*.tld^, or ||1.2.3.4^
    if (ruleBody.startsWith('||') && ruleBody.endsWith('^')) {
      let inner = ruleBody.slice(2, -1).toLowerCase();
      const cidr = normalizeIpCidr(inner);
      if (cidr) {
        ips.add(cidr);
        continue;
      }
      const isWildcardSubdomain = inner.startsWith('*.');
      if (isWildcardSubdomain) {
        inner = inner.slice(2);
      }
      if (isValidDomain(inner, isWildcardSubdomain)) {
        rootDomains.add(inner);
      } else {
        skippedUnsupported++;
      }
      continue;
    }

    // /etc/hosts style: 0.0.0.0 example.com or 127.0.0.1 example.com
    const hostsMatch = ruleBody.match(/^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+([^\s#]+)/);
    if (hostsMatch) {
      const domain = hostsMatch[1].toLowerCase();
      if (isValidDomain(domain) && domain !== 'localhost') {
        fullDomains.add(domain);
      } else {
        skippedUnsupported++;
      }
      continue;
    }

    // Plain IP/CIDR or domain-only line
    const plain = ruleBody.toLowerCase();
    const plainCidr = normalizeIpCidr(plain);
    if (plainCidr) {
      ips.add(plainCidr);
      continue;
    }
    if (isValidDomain(plain)) {
      rootDomains.add(plain);
      continue;
    }

    skippedUnsupported++;
  }

  // Subtract exact allowlisted domains & IPs from blocked sets in the same list
  let allowlistSubtracted = 0;
  for (const allowed of allowRootDomains) {
    if (rootDomains.delete(allowed)) allowlistSubtracted++;
    if (fullDomains.delete(allowed)) allowlistSubtracted++;
  }
  for (const allowedIp of allowIps) {
    if (ips.delete(allowedIp)) allowlistSubtracted++;
  }

  const kept = rootDomains.size + fullDomains.size + regexes.size;
  return {
    rootDomains,
    fullDomains,
    regexes,
    ips,
    stats: {
      totalLines,
      kept,
      keptIps: ips.size,
      skippedUnsupported,
      skippedAllowlist,
      allowlistSubtracted,
    },
  };
}
