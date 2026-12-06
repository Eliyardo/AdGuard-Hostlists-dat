# AdGuard Hostlists for Xray

An automated weekly builder that converts all [AdGuard HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry) blocklists into Xray-compatible `geosite_ADG.dat` and `geoip_ADG.dat` files.

> [!IMPORTANT]
> **Not a standalone routing ruleset.**
> These files contain **only** AdGuard Hostlists (ads, trackers, malware, phishing, and regional ad filters). They do **not** include general country, GeoIP, or bypass rulesets (such as `private`, `cn`, `ru`, `ir`, or `geolocation-!cn`) provided by full routing packs like **Loyalsoldier/v2ray-rules-dat**, **runetfreedom/russia-v2ray-rules-dat**, **Chocolate4U/Iran-v2ray-rules**, or **FDeghy/Iran-v2ray-rules**.
>
> Do **not** use these files as a standalone replacement; they are designed to be used alongside your primary ruleset.

---

## Download

Direct links to the latest weekly release:

* **`geosite_ADG.dat`**
  * [https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest/download/geosite_ADG.dat](https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest/download/geosite_ADG.dat)
  * SHA-256: [https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest/download/geosite_ADG.dat.sha256sum](https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest/download/geosite_ADG.dat.sha256sum)
* **`geoip_ADG.dat`**
  * [https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest/download/geoip_ADG.dat](https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest/download/geoip_ADG.dat)
  * SHA-256: [https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest/download/geoip_ADG.dat.sha256sum](https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest/download/geoip_ADG.dat.sha256sum)

---

## Usage in Xray

1. Download `geosite_ADG.dat` and `geoip_ADG.dat` using the links above (or from the [**Releases**](https://github.com/Eliyardo/AdGuard-Hostlists-dat/releases/latest) page).
2. Place them in Xray's asset directory alongside your existing `geosite.dat` and `geoip.dat`.
3. Reference any AdGuard blocklist using its lowercase tag in `routing.rules`:

```json
{
  "routing": {
    "rules": [
      {
        "type": "field",
        "outboundTag": "block",
        "domain": [
          "ext:geosite_ADG.dat:adguard-dns-filter",
          "ext:geosite_ADG.dat:oisd-blocklist-big",
          "ext:geosite_ADG.dat:hagezis-threat-intelligence-feeds"
        ]
      },
      {
        "type": "field",
        "outboundTag": "block",
        "ip": [
          "ext:geoip_ADG.dat:adguard-dns-filter",
          "ext:geoip_ADG.dat:dandelion-sprouts-anti-malware-list"
        ]
      }
    ]
  }
}
```

See `CATEGORIES.md` attached to each release for the full list of available tags, upstream sources, and rule counts.

---

## Rule Conversion & Compatibility

Xray's `.dat` format supports domain matching (`domain`, `full`, `keyword`, `regexp`) and IP/CIDR matching (`geoip`). During each build:

* **Included in `geosite_ADG.dat`:**
  * `||example.com^` and `||example.com^$important` → `domain:example.com`
  * `||*.tld^` → `domain:tld`
  * `0.0.0.0 example.com` / `127.0.0.1 example.com` → `full:example.com`
  * Plain domain lines (`example.com`) → `domain:example.com`
  * RE2-compatible `/regex/` patterns → `regexp:...`
* **Included in `geoip_ADG.dat`:**
  * IPv4/IPv6 addresses and CIDRs (`||1.2.3.4^`, `10.0.0.0/8`, `||2001:db8::1^`) under the corresponding list's tag.
* **Excluded / Handled at Build Time:**
  * `@@||...^` allowlist rules are subtracted from the same list's blocked entries.
  * Rules using unsupported AdGuard modifiers (`$dnsrewrite`, `$dnstype`, `$badfilter`, `$denyallow`, etc.), wildcard hostnames, and PCRE-only regexes (lookarounds/backreferences) are excluded.

---

## Automated Weekly Updates

The GitHub Actions workflow runs every **Monday at 03:00 UTC**:

1. Runs unit tests (`npm test`).
2. Fetches the live `assets/filters.json` index and all blocklists from `AdguardTeam/HostlistsRegistry` (automatically picking up any newly added or removed lists).
3. Builds deterministic `geosite_ADG.dat` and `geoip_ADG.dat` binaries with SHA-256 checksums.
4. Compares checksums against the latest GitHub Release and publishes a new release only when changes are detected.

---

## Local Development

Requires **Node.js 20+** (zero external npm dependencies):

```bash
npm test
npm run build
```

Generated artifacts are written to `dist/`.

---

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE), matching upstream [AdGuard HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry). Individual blocklists remain subject to their respective upstream authors' licenses and attributions listed in `CATEGORIES.md`.
