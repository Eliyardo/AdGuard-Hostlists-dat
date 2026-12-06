import assert from 'node:assert/strict';
import test from 'node:test';
import { parseAdguardFilter } from '../src/parser.mjs';
import { DomainType, decodeGeoIPList, decodeGeoSiteList, encodeGeoIPList, encodeGeoSiteList, parseCidr } from '../src/protobuf.mjs';
import { toGeositeTag } from '../src/slug.mjs';

test('toGeositeTag normalizes AdGuard names to lowercase kebab-case', () => {
  assert.equal(toGeositeTag('AdGuard DNS filter'), 'adguard-dns-filter');
  assert.equal(toGeositeTag('OISD Blocklist Big'), 'oisd-blocklist-big');
  assert.equal(toGeositeTag("HaGeZi's Pro++ Blocklist"), 'hagezis-pro-plus-plus-blocklist');
  assert.equal(toGeositeTag("HaGeZi's OPPO & Realme Tracker Blocklist"), 'hagezis-oppo-and-realme-tracker-blocklist');
  assert.equal(toGeositeTag('uBlock₀ filters – Badware risks'), 'ublock-filters-badware-risks');
  assert.equal(toGeositeTag("Steven Black's List"), 'steven-blacks-list');
});

test('parseAdguardFilter keeps Xray-compatible rules and excludes unsupported ones', () => {
  const sample = [
    '! Comment line',
    '# Another comment',
    '||ads.example.com^',
    '||*.actor^',
    '||*.africa^$denyallow=nation.africa',
    '||important.example.com^$important',
    '||allowed.example.com^',
    '@@||allowed.example.com^',
    '||rewritten.example.com^$dnsrewrite=1.2.3.4',
    '||typed.example.com^$dnstype=AAAA',
    '||negated.example.com^$badfilter',
    '0.0.0.0 exact.host.example',
    '127.0.0.1 localhost',
    'plain.example.org',
    '||1.2.3.4^',
    '10.0.0.0/8',
    '||2001:db8::1^',
    '||9.9.9.9^',
    '@@||9.9.9.9^',
    '/^ad[0-9]+\\.example\\.net$/',
    '/(?=lookahead)bad\\.com/',
  ].join('\n');

  const parsed = parseAdguardFilter(sample);

  assert.deepEqual(
    Array.from(parsed.rootDomains).sort(),
    ['actor', 'ads.example.com', 'important.example.com', 'plain.example.org']
  );
  assert.deepEqual(Array.from(parsed.fullDomains), ['exact.host.example']);
  assert.deepEqual(Array.from(parsed.regexes), ['^ad[0-9]+\\.example\\.net$']);
  assert.deepEqual(
    Array.from(parsed.ips).sort(),
    ['1.2.3.4/32', '10.0.0.0/8', '2001:db8::1/128']
  );
  assert.equal(parsed.stats.allowlistSubtracted, 2);
  assert.equal(parsed.stats.skippedAllowlist, 2);
  assert.equal(parsed.stats.skippedUnsupported, 6); // denyallow, dnsrewrite, dnstype, badfilter, localhost, lookahead
});

test('encodeGeoSiteList / decodeGeoSiteList round-trips cleanly', () => {
  const input = [
    {
      code: 'OISD-BLOCKLIST-BIG',
      domains: [
        { type: DomainType.RootDomain, value: 'ads.example.com' },
        { type: DomainType.Full, value: 'exact.example.com' },
        { type: DomainType.Regex, value: '^ad\\d+\\.example\\.com$' },
      ],
    },
  ];

  const buf = encodeGeoSiteList(input);
  const decoded = decodeGeoSiteList(buf);
  assert.deepEqual(decoded, input);
});

test('encodeGeoIPList / decodeGeoIPList round-trips IPv4 and IPv6 CIDRs cleanly', () => {
  const input = [
    {
      code: 'DANDELION-SPROUTS-ANTI-MALWARE-LIST',
      cidrs: [
        parseCidr('1.2.3.4/32'),
        parseCidr('10.0.0.0/8'),
        parseCidr('2001:db8::1/128'),
      ],
    },
  ];

  const buf = encodeGeoIPList(input);
  const decoded = decodeGeoIPList(buf);
  assert.deepEqual(decoded, input);
});
