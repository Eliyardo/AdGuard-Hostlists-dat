/**
 * Minimal zero-dependency Protobuf wire encoder/decoder for Xray/V2Ray GeoSiteList.
 *
 * Schema (v2ray.core.app.router.routercommon):
 *   message Domain {
 *     enum Type { Plain = 0; Regex = 1; RootDomain = 2; Full = 3; }
 *     Type type = 1;
 *     string value = 2;
 *   }
 *   message GeoSite {
 *     string country_code = 1;
 *     repeated Domain domain = 2;
 *   }
 *   message GeoSiteList {
 *     repeated GeoSite entry = 1;
 *   }
 */

export const DomainType = {
  Plain: 0,
  Regex: 1,
  RootDomain: 2,
  Full: 3,
};

function encodeVarint(value) {
  const bytes = [];
  let v = value >>> 0;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
  return Buffer.from(bytes);
}

function encodeLengthDelimited(fieldNumber, payload) {
  const tag = encodeVarint((fieldNumber << 3) | 2);
  const len = encodeVarint(payload.length);
  return Buffer.concat([tag, len, payload]);
}

function encodeString(fieldNumber, str) {
  return encodeLengthDelimited(fieldNumber, Buffer.from(str, 'utf8'));
}

function encodeDomain(type, value) {
  const parts = [];
  if (type !== 0) {
    parts.push(encodeVarint((1 << 3) | 0), encodeVarint(type));
  }
  if (value.length > 0) {
    parts.push(encodeString(2, value));
  }
  return Buffer.concat(parts);
}

function encodeGeoSite(countryCode, domains) {
  const parts = [encodeString(1, countryCode)];
  for (const { type, value } of domains) {
    parts.push(encodeLengthDelimited(2, encodeDomain(type, value)));
  }
  return Buffer.concat(parts);
}

/**
 * Encode an array of { code: string, domains: Array<{ type: number, value: string }> }
 * into a binary geosite.dat Buffer.
 */
export function encodeGeoSiteList(entries) {
  const parts = [];
  for (const entry of entries) {
    parts.push(encodeLengthDelimited(1, encodeGeoSite(entry.code, entry.domains)));
  }
  return Buffer.concat(parts);
}

// --- Decoder (used by unit tests to verify round-trip binary validity) ---

function readVarint(buf, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const b = buf[pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return [result >>> 0, pos];
    shift += 7;
  }
  throw new Error('Truncated varint');
}

function decodeDomain(buf) {
  let pos = 0;
  let type = 0;
  let value = '';
  while (pos < buf.length) {
    const [tag, next] = readVarint(buf, pos);
    pos = next;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 0) {
      [type, pos] = readVarint(buf, pos);
    } else if (field === 2 && wire === 2) {
      const [len, start] = readVarint(buf, pos);
      value = buf.subarray(start, start + len).toString('utf8');
      pos = start + len;
    } else {
      throw new Error(`Unexpected Domain field=${field} wire=${wire}`);
    }
  }
  return { type, value };
}

function decodeGeoSite(buf) {
  let pos = 0;
  let code = '';
  const domains = [];
  while (pos < buf.length) {
    const [tag, next] = readVarint(buf, pos);
    pos = next;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) {
      const [len, start] = readVarint(buf, pos);
      code = buf.subarray(start, start + len).toString('utf8');
      pos = start + len;
    } else if (field === 2 && wire === 2) {
      const [len, start] = readVarint(buf, pos);
      domains.push(decodeDomain(buf.subarray(start, start + len)));
      pos = start + len;
    } else {
      throw new Error(`Unexpected GeoSite field=${field} wire=${wire}`);
    }
  }
  return { code, domains };
}

export function decodeGeoSiteList(buf) {
  let pos = 0;
  const entries = [];
  while (pos < buf.length) {
    const [tag, next] = readVarint(buf, pos);
    pos = next;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) {
      const [len, start] = readVarint(buf, pos);
      entries.push(decodeGeoSite(buf.subarray(start, start + len)));
      pos = start + len;
    } else {
      throw new Error(`Unexpected GeoSiteList field=${field} wire=${wire}`);
    }
  }
  return entries;
}

// --- GeoIPList (CIDR / GeoIP / GeoIPList) ---

function ipv4ToBytes(ip) {
  return Buffer.from(ip.split('.').map(Number));
}

function ipv6ToBytes(ip) {
  const [head, tail] = ip.split('::');
  const headParts = head ? head.split(':').filter(Boolean) : [];
  const tailParts = tail ? tail.split(':').filter(Boolean) : [];
  const missing = 8 - (headParts.length + tailParts.length);
  const full = [...headParts, ...Array(Math.max(0, missing)).fill('0'), ...tailParts];
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    const val = parseInt(full[i] || '0', 16);
    buf.writeUInt16BE(val, i * 2);
  }
  return buf;
}

export function parseCidr(cidrStr) {
  const [ip, prefixStr] = cidrStr.split('/');
  if (ip.includes(':')) {
    return { ip: ipv6ToBytes(ip), prefix: prefixStr !== undefined ? Number(prefixStr) : 128 };
  }
  return { ip: ipv4ToBytes(ip), prefix: prefixStr !== undefined ? Number(prefixStr) : 32 };
}

function encodeCidr(ipBytes, prefix) {
  const parts = [encodeLengthDelimited(1, ipBytes)];
  if (prefix !== 0) {
    parts.push(encodeVarint((2 << 3) | 0), encodeVarint(prefix));
  }
  return Buffer.concat(parts);
}

function encodeGeoIP(countryCode, cidrs) {
  const parts = [encodeString(1, countryCode)];
  for (const { ip, prefix } of cidrs) {
    parts.push(encodeLengthDelimited(2, encodeCidr(ip, prefix)));
  }
  return Buffer.concat(parts);
}

/**
 * Encode an array of { code: string, cidrs: Array<{ ip: Buffer, prefix: number }> }
 * into a binary geoip.dat Buffer.
 */
export function encodeGeoIPList(entries) {
  const parts = [];
  for (const entry of entries) {
    parts.push(encodeLengthDelimited(1, encodeGeoIP(entry.code, entry.cidrs)));
  }
  return Buffer.concat(parts);
}

function decodeCidr(buf) {
  let pos = 0;
  let ip = Buffer.alloc(0);
  let prefix = 0;
  while (pos < buf.length) {
    const [tag, next] = readVarint(buf, pos);
    pos = next;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) {
      const [len, start] = readVarint(buf, pos);
      ip = Buffer.from(buf.subarray(start, start + len));
      pos = start + len;
    } else if (field === 2 && wire === 0) {
      [prefix, pos] = readVarint(buf, pos);
    } else {
      throw new Error(`Unexpected CIDR field=${field} wire=${wire}`);
    }
  }
  return { ip, prefix };
}

function decodeGeoIP(buf) {
  let pos = 0;
  let code = '';
  const cidrs = [];
  while (pos < buf.length) {
    const [tag, next] = readVarint(buf, pos);
    pos = next;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) {
      const [len, start] = readVarint(buf, pos);
      code = buf.subarray(start, start + len).toString('utf8');
      pos = start + len;
    } else if (field === 2 && wire === 2) {
      const [len, start] = readVarint(buf, pos);
      cidrs.push(decodeCidr(buf.subarray(start, start + len)));
      pos = start + len;
    } else {
      throw new Error(`Unexpected GeoIP field=${field} wire=${wire}`);
    }
  }
  return { code, cidrs };
}

export function decodeGeoIPList(buf) {
  let pos = 0;
  const entries = [];
  while (pos < buf.length) {
    const [tag, next] = readVarint(buf, pos);
    pos = next;
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) {
      const [len, start] = readVarint(buf, pos);
      entries.push(decodeGeoIP(buf.subarray(start, start + len)));
      pos = start + len;
    } else {
      throw new Error(`Unexpected GeoIPList field=${field} wire=${wire}`);
    }
  }
  return entries;
}
