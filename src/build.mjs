import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { parseAdguardFilter } from './parser.mjs';
import { DomainType, encodeGeoIPList, encodeGeoSiteList, parseCidr } from './protobuf.mjs';
import { toGeositeTag } from './slug.mjs';

const REGISTRY_URL = 'https://adguardteam.github.io/HostlistsRegistry/assets/filters.json';
const DIST_DIR = join(process.cwd(), 'dist');
const CONCURRENCY = 8;

async function fetchText(url, retries = 3) {
  let lastErr;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { 'User-Agent': 'adguard-geosite-builder/1.0' },
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} ${res.statusText} for ${url}`);
      }
      return await res.text();
    } catch (err) {
      lastErr = err;
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 1000 * attempt));
      }
    }
  }
  throw lastErr;
}

async function mapWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let nextIdx = 0;

  async function worker() {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await fn(items[idx], idx);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => worker());
  await Promise.all(workers);
  return results;
}

function buildDomainList(parsed) {
  const domains = [];
  for (const value of Array.from(parsed.rootDomains).sort()) {
    domains.push({ type: DomainType.RootDomain, value });
  }
  for (const value of Array.from(parsed.fullDomains).sort()) {
    domains.push({ type: DomainType.Full, value });
  }
  for (const value of Array.from(parsed.regexes).sort()) {
    domains.push({ type: DomainType.Regex, value });
  }
  return domains;
}

function renderCategoriesMarkdown(manifest) {
  const lines = [
    '# Supported `geosite` & `geoip` Categories',
    '',
    `Generated from [AdGuard HostlistsRegistry](${REGISTRY_URL}).`,
    '',
    `Geosite categories: **${manifest.totalCategories}** (**${manifest.totalRules.toLocaleString('en-US')}** domain rules) | GeoIP categories: **${manifest.totalGeoipCategories}** (**${manifest.totalIpRules.toLocaleString('en-US')}** IP/CIDR rules)`,
    '',
  ];

  const groups = ['General', 'Other', 'Regional', 'Security'];
  for (const groupName of groups) {
    const items = manifest.categories.filter((c) => c.group === groupName);
    if (items.length === 0) continue;

    lines.push(`## ${groupName} (${items.length})`, '');
    lines.push('| Xray Tag | AdGuard Home Name | Domain Rules | IP Rules | Skipped |');
    lines.push('| :--- | :--- | ---: | ---: | ---: |');
    for (const item of items) {
      lines.push(
        `| \`${item.tag}\` | [${item.name}](${item.downloadUrl}) | ${item.rules.toLocaleString('en-US')} | ${item.ipRules.toLocaleString('en-US')} | ${item.skippedUnsupported.toLocaleString('en-US')} |`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

async function main() {
  console.log(`Fetching registry index: ${REGISTRY_URL}`);
  const registry = JSON.parse(await fetchText(REGISTRY_URL));

  const groupMap = new Map(registry.groups.map((g) => [g.groupId, g.groupName]));
  const seenTags = new Set();

  const filters = registry.filters.map((f) => {
    const tag = toGeositeTag(f.name);
    if (!tag) {
      throw new Error(`Empty tag generated for filter ${f.filterId} (${f.name})`);
    }
    if (seenTags.has(tag)) {
      throw new Error(`Duplicate tag "${tag}" for filter ${f.filterId} (${f.name})`);
    }
    seenTags.add(tag);

    return {
      filterId: f.filterId,
      name: f.name,
      tag,
      group: groupMap.get(f.groupId) ?? `Group ${f.groupId}`,
      downloadUrl: f.downloadUrl,
    };
  });

  console.log(`Downloading and parsing ${filters.length} blocklists (concurrency=${CONCURRENCY})...`);

  const processed = await mapWithConcurrency(filters, CONCURRENCY, async (filter) => {
    const text = await fetchText(filter.downloadUrl);
    const parsed = parseAdguardFilter(text);
    const domains = buildDomainList(parsed);
    const cidrs = Array.from(parsed.ips).sort().map(parseCidr);
    console.log(
      `  [${filter.group}] ${filter.tag} -> ${domains.length} domains, ${cidrs.length} IPs (skipped=${parsed.stats.skippedUnsupported}, allow=${parsed.stats.skippedAllowlist})`
    );
    return { filter, parsed, domains, cidrs };
  });

  // Sort entries deterministically by tag so binary output is reproducible
  processed.sort((a, b) => a.filter.tag.localeCompare(b.filter.tag));

  const geoSiteEntries = processed
    .filter((item) => item.domains.length > 0)
    .map((item) => ({
      code: item.filter.tag.toUpperCase(),
      domains: item.domains,
    }));

  const geoIpEntries = processed
    .filter((item) => item.cidrs.length > 0)
    .map((item) => ({
      code: item.filter.tag.toUpperCase(),
      cidrs: item.cidrs,
    }));

  const datBuffer = encodeGeoSiteList(geoSiteEntries);
  const sha256 = createHash('sha256').update(datBuffer).digest('hex');

  const geoipBuffer = encodeGeoIPList(geoIpEntries);
  const geoipSha256 = createHash('sha256').update(geoipBuffer).digest('hex');

  const categories = processed.map(({ filter, parsed, domains, cidrs }) => ({
    tag: filter.tag,
    code: filter.tag.toUpperCase(),
    filterId: filter.filterId,
    name: filter.name,
    group: filter.group,
    downloadUrl: filter.downloadUrl,
    rules: domains.length,
    ipRules: cidrs.length,
    rootDomains: parsed.rootDomains.size,
    fullDomains: parsed.fullDomains.size,
    regexes: parsed.regexes.size,
    skippedUnsupported: parsed.stats.skippedUnsupported,
    skippedAllowlist: parsed.stats.skippedAllowlist,
    allowlistSubtracted: parsed.stats.allowlistSubtracted,
  }));

  const totalRules = categories.reduce((sum, c) => sum + c.rules, 0);
  const totalIpRules = categories.reduce((sum, c) => sum + c.ipRules, 0);
  const manifest = {
    source: REGISTRY_URL,
    sha256,
    geoipSha256,
    totalCategories: geoSiteEntries.length,
    totalRules,
    totalGeoipCategories: geoIpEntries.length,
    totalIpRules,
    categories,
  };

  await mkdir(DIST_DIR, { recursive: true });
  await writeFile(join(DIST_DIR, 'geosite_ADG.dat'), datBuffer);
  await writeFile(join(DIST_DIR, 'geosite_ADG.dat.sha256sum'), `${sha256}  geosite_ADG.dat\n`, 'utf8');
  await writeFile(join(DIST_DIR, 'geoip_ADG.dat'), geoipBuffer);
  await writeFile(join(DIST_DIR, 'geoip_ADG.dat.sha256sum'), `${geoipSha256}  geoip_ADG.dat\n`, 'utf8');
  await writeFile(join(DIST_DIR, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  await writeFile(join(DIST_DIR, 'CATEGORIES.md'), renderCategoriesMarkdown(manifest), 'utf8');

  console.log(`\nBuilt dist/geosite_ADG.dat (${(datBuffer.length / 1024 / 1024).toFixed(2)} MB, SHA-256: ${sha256})`);
  console.log(`Built dist/geoip_ADG.dat (${(geoipBuffer.length / 1024).toFixed(2)} KB, SHA-256: ${geoipSha256})`);
  console.log(`Geosite categories: ${manifest.totalCategories} (${totalRules} rules) | GeoIP categories: ${manifest.totalGeoipCategories} (${totalIpRules} IPs)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
