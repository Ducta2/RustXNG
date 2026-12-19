# CTI collection (`/cti/extract`)

RustXNG can act as a threat-intelligence collector for a SOC: it reads a
tracker or advisory page, extracts CVEs, indicators of compromise (IOCs) and
incident records, tells **new** items from those already reported, and hands
them to OpenCTI (STIX 2.1), Wazuh or another SIEM (NDJSON), or a webhook
(n8n, Shuffle, Mattermost).

The feature is opt-in at build time and at run time:

```bash
cargo build --release --locked --features cti
```

```toml
[cti]
enabled = true
```

A default build carries no CTI code. Its settings still accept the `[cti]`
section. If `cti.enabled` is set in a binary built without the feature, the
server logs a warning.

## What is extracted

| Kind | How it is found | Fields |
|------|-----------------|--------|
| CVE | `CVE-YYYY-NNNN…` anywhere in the text, tables or embedded JSON | `cve_id`, `vendor`, `product`, `cvss`, `severity`, `exploited`, `context` |
| IOC | SHA-256/SHA-1/MD5, global IPv4/IPv6, domains and URLs in visible text; hashes also in `href`, `title` and `data-*` attributes | `value`, `type`, `description`, `context` |
| Incident | Table rows (or JSON records in `<script type="application/json">`, `__NEXT_DATA__`, `__NUXT_DATA__`) whose headers name a victim plus at least one other field | `date`, `victim`, `country`, `sector`, `type`, `scale`, `severity`, `severity_source` |

Extraction rules:

- **Defanged input** such as `hxxps://evil[.]com` or `1[.]2[.]3[.]4` is
  refanged before scanning.
- **Indicators that are not reported:** private, reserved and documentation
  addresses; dotted numbers that are part of a version; file names (`*.exe`,
  `*.js`…); capitalised product names (`ASP.NET`); the page's own site;
  `cti.ignore_domains`.
- **Table context:** an indicator found in a table row is described by the
  row's other cells, for example `Family: Lumma | First seen: 2026-12-18`.
- **Vendor and product:** a `Vendor`/`Product` column wins. Otherwise the
  nearest well-known vendor name near the CVE is taken, with the capitalised
  words after it as the product. This is a heuristic.
- **Severity:**
  - CVE: from a CVSS score near the mention.
  - Incident: a `Severity` column is `reported`. Otherwise it is inferred
    (`heuristic`) from the scale and the attack type: ≥1M records is
    critical, ≥100k high, ≥10k medium; ransomware, wiper or supply-chain
    attacks are at least high.
- **Dates** are normalised to `YYYY-MM-DD` when readable and kept as written
  otherwise.

## Delta tracking

Every item has a fingerprint, for example `sha256("cve|CVE-2017-10271")`. For
an incident it is built from the victim, date and type. The SQLite store at
`cti.db_path` remembers fingerprints across all sources, so an IOC repeated
by a second feed is not new.

The `sources` table keeps each URL's last page fingerprint, which is a hash of
its item fingerprints. `changed` therefore ignores layout-only changes.

`deduplicate = false` reports every item as new and opens no database.

## HTTP API

`GET /cti/extract?url=…` or `POST /cti/extract` with a JSON body:

| Parameter | Default | Meaning |
|-----------|---------|---------|
| `url` | required | Absolute http(s) URL |
| `format` | `json` | `json`, `stix2` (adds `stix_bundle`) or `wazuh` (NDJSON, `application/x-ndjson`) |
| `render_js` | `false` | Run the configured JavaScript renderer for this page |
| `force_refresh` | `false` | Skip the report cache (`cti.cache_seconds`) |
| `only_new` | `false` | Keep only items never reported before |
| `record` | `true` | `false` is a dry run: items are compared, not stored |
| `bundle_only` | `false` | With `format=stix2`, answer the bare STIX bundle |

```bash
curl -s 'http://127.0.0.1:8888/cti/extract?url=https://0xblack.dev/argus/&only_new=1'
curl -s -X POST http://127.0.0.1:8888/cti/extract \
  -H 'content-type: application/json' -H "authorization: Bearer $CTI_TOKEN" \
  -d '{"url":"https://www.atlaspeakresearch.com/cyber/","render_js":true,"format":"stix2"}'
```

The answer (`format=json`):

```json
{
  "source_url": "https://www.atlaspeakresearch.com/cyber/",
  "final_url": "https://www.atlaspeakresearch.com/cyber/",
  "timestamp": "2026-12-19T10:00:00Z",
  "fingerprint": "…",
  "changed": true,
  "first_check": false,
  "rendered": true,
  "cached": false,
  "new_items_count": 5,
  "total_items_count": 20,
  "cves": [{"cve_id": "CVE-2017-10271", "vendor": "Oracle", "product": "WebLogic Server", "exploited": true, "context": "…", "fingerprint": "…", "is_new": true}],
  "iocs": [{"value": "000f85d1…", "type": "sha256", "description": "SHA-256 hash extracted from Argus (0xblack.dev)", "context": "Family: …", "fingerprint": "…", "is_new": true}],
  "incidents": [{"date": "2026-12-18", "victim": "Federal Public Service Finance", "country": "Belgium", "type": "data breach", "scale": "approx. 600,000 records", "severity": "high", "severity_source": "heuristic", "fingerprint": "…", "is_new": true}],
  "truncated": false,
  "warnings": []
}
```

Errors use the API's usual `{"error", "error_kind"}` shape:

| Status | When |
|--------|------|
| 400 / 422 | Bad parameters, or a POST body that is not the expected JSON |
| 401 | Missing or wrong token (when `cti.api_token` is set) |
| 404 | `cti.enabled = false` |
| 502 | The page could not be read: private destination, robots.txt refusal, timeout, … |
| 503 | Busy, or the store could not be opened |

### Safety

The page is read through the same checked reader as `/extract` and
`/scrape`:

- public destinations only, checked on every redirect hop;
- robots.txt honoured;
- the body cap applies;
- the limiter applies.

A check writes to the store, so set `cti.api_token` whenever the server is
reachable by more than the SOC tooling.

## JavaScript-heavy pages

`render_js=true`, or `render_js = true` on a target, runs the renderer
configured in `search.page_renderer_command`. Install it as described in
`tools/page-renderer/README.md` (Node.js and Firefox via Playwright).

- **Renderer missing or failing:** the static markup is used and a warning
  says why. The request does not fail.
- **No `render_js`:** the renderer is not started, even if it is configured.

Many JavaScript trackers embed their records as JSON in the page. Those
records are read without rendering.

## Scheduler and alerts

Every `[[cti.targets]]` entry is polled in the background while the server
runs:

- **Pacing:** targets start 30 seconds apart. `interval_minutes` must be at
  least 5.
- **Alerts:** new items are POSTed to `cti.webhook_url` with the body
  `{"text", "target", "report"}`. `text` is a readable summary that
  Mattermost and Slack incoming webhooks display as is. `report` holds only
  the new items, for n8n or Shuffle.
- **Webhook authentication:** set `cti.webhook_token` to send it as a bearer
  token.
- **Delivery:** items are recorded only after the alert has been delivered.
  If the webhook is down, the same items are alerted on the next check
  instead of being lost.
- **First check:** a target's first check records a baseline and sends no
  alert, unless `alert_on_first_run = true`.

For Telegram, route the webhook through n8n: the Telegram bot API needs a
`chat_id` and its own message format.

The settings:

```toml
[cti]
enabled = true
db_path = "/var/lib/rustxng/cti_state.db"
webhook_url = "http://n8n.soc.internal:5678/webhook/rustxng-cti"
deduplicate = true
default_stix_version = "2.1"

[[cti.targets]]
name = "Atlas Peak Cyber Incident Tracker"
url = "https://www.atlaspeakresearch.com/cyber/"
interval_minutes = 720
render_js = true

[[cti.targets]]
name = "0xblack Argus Feed"
url = "https://0xblack.dev/argus/"
interval_minutes = 360
render_js = false
```

A complete example is in `deploy/cti/settings.cti.toml`. Run it with
`rustxng -c deploy/cti/settings.cti.toml`.

## OpenCTI (STIX 2.1)

`format=stix2&bundle_only=1` returns a bundle that can be imported with
OpenCTI's file import or pushed with `pycti`'s `stix2.import_bundle`.

| Extracted item | STIX objects |
|----------------|--------------|
| IOC | `indicator` with a STIX pattern, `indicator_types: ["unknown"]` and `x_opencti_main_observable_type` |
| CVE | `vulnerability` with `external_references` source `cve`; with a vendor or product, also a `software` SCO and a `has` relationship |
| Incident | `incident` targeting an organization `identity`. A country with a known ISO 3166-1 code also gets a `location` that the incident targets |
| The page | One `report` wrapping all of the above |

All identifiers are UUIDv5, so re-importing the same page updates objects
instead of duplicating them. STIX 2.1 defines almost no incident properties.
Incidents therefore carry OpenCTI's `incident_type`, `severity` and
`first_seen` plus `x_rustxng_*` details, which OpenCTI may not display.

## Wazuh

`format=wazuh` returns one JSON event per item:

```json
{"timestamp":"…","integration":"rustxng-cti","rustxng_cti":{"kind":"cve","value":"CVE-2017-10271","is_new":true,"exploited":true,"source_url":"…"}}
```

A simple pipeline:

1. A cron job or n8n flow appends new items to a log file:

   ```bash
   curl -s "http://127.0.0.1:8888/cti/extract?url=$URL&format=wazuh&only_new=1&force_refresh=1" \
     >> /var/log/rustxng-cti.json
   ```

2. Configure the Wazuh agent to read that file:

   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/rustxng-cti.json</location>
   </localfile>
   ```

3. Add starting rules, for example in `local_rules.xml`. These are a template
   and have not been checked against a live Wazuh manager.

   ```xml
   <group name="rustxng_cti,">
     <rule id="100900" level="3">
       <decoded_as>json</decoded_as>
       <field name="integration">rustxng-cti</field>
       <description>RustXNG CTI: $(rustxng_cti.kind) $(rustxng_cti.value)</description>
     </rule>
     <rule id="100901" level="10">
       <if_sid>100900</if_sid>
       <field name="rustxng_cti.exploited">true</field>
       <description>RustXNG CTI: exploited vulnerability $(rustxng_cti.cve_id)</description>
     </rule>
     <rule id="100902" level="12">
       <if_sid>100900</if_sid>
       <field name="rustxng_cti.severity">critical</field>
       <description>RustXNG CTI: critical $(rustxng_cti.kind) $(rustxng_cti.value)</description>
     </rule>
   </group>
   ```

## Limits

- Per page: at most 5,000 IOCs, 1,000 CVEs and 2,000 incidents (`truncated`
  is set beyond that).
- At most two CTI requests run at once.
- At most 64 reports are cached.
- Incident extraction needs tabular or JSON data. Records shown only as free
  prose or cards are not turned into incidents. Their CVEs and IOCs are still
  found.
