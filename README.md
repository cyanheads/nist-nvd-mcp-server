<div align="center">
  <h1>@cyanheads/nist-nvd-mcp-server</h1>
  <p><b>Search and audit CVEs by keyword, severity, CWE, CISA KEV status, and CPE via the NIST National Vulnerability Database. STDIO or Streamable HTTP.</b>
  <div>5 Tools • 2 Resources</div>
  </p>
</div>

<div align="center">

[![Version](https://img.shields.io/badge/Version-0.4.2-blue.svg?style=flat-square)](./CHANGELOG.md) [![License](https://img.shields.io/badge/License-Apache%202.0-orange.svg?style=flat-square)](./LICENSE) [![Docker](https://img.shields.io/badge/Docker-ghcr.io-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/users/cyanheads/packages/container/package/nist-nvd-mcp-server) [![MCP SDK](https://img.shields.io/badge/MCP%20SDK-^2.6.0-green.svg?style=flat-square)](https://modelcontextprotocol.io/) [![npm](https://img.shields.io/npm/v/@cyanheads/nist-nvd-mcp-server?style=flat-square&logo=npm&logoColor=white)](https://www.npmjs.com/package/@cyanheads/nist-nvd-mcp-server) [![TypeScript](https://img.shields.io/badge/TypeScript-^7.1.2-3178C6.svg?style=flat-square)](https://www.typescriptlang.org/) [![Bun](https://img.shields.io/badge/Bun-v1.5.0-blueviolet.svg?style=flat-square)](https://bun.sh/)

</div>

<div align="center">

[![Install in Claude Desktop](https://img.shields.io/badge/Install_in-Claude_Desktop-D97757?style=for-the-badge&logo=anthropic&logoColor=white)](https://github.com/cyanheads/nist-nvd-mcp-server/releases/latest/download/nist-nvd-mcp-server.mcpb) [![Install in Codex](https://img.shields.io/badge/Install_in-Codex-000000?style=for-the-badge&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyByb2xlPSJpbWciIHZpZXdCb3g9IjAgMCAyNCAyNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj48dGl0bGU%2BT3BlbkFJPC90aXRsZT48cGF0aCBmaWxsPSJ3aGl0ZSIgZD0iTTIyLjI4MTkgOS44MjExYTUuOTg0NyA1Ljk4NDcgMCAwIDAtLjUxNTctNC45MTA4IDYuMDQ2MiA2LjA0NjIgMCAwIDAtNi41MDk4LTIuOUE2LjA2NTEgNi4wNjUxIDAgMCAwIDQuOTgwNyA0LjE4MThhNS45ODQ3IDUuOTg0NyAwIDAgMC0zLjk5NzcgMi45IDYuMDQ2MiA2LjA0NjIgMCAwIDAgLjc0MjcgNy4wOTY2IDUuOTggNS45OCAwIDAgMCAuNTExIDQuOTEwNyA2LjA1MSA2LjA1MSAwIDAgMCA2LjUxNDYgMi45MDAxQTUuOTg0NyA1Ljk4NDcgMCAwIDAgMTMuMjU5OSAyNGE2LjA1NTcgNi4wNTU3IDAgMCAwIDUuNzcxOC00LjIwNTggNS45ODk0IDUuOTg5NCAwIDAgMCAzLjk5NzctMi45MDAxIDYuMDU1NyA2LjA1NTcgMCAwIDAtLjc0NzUtNy4wNzI5em0tOS4wMjIgMTIuNjA4MWE0LjQ3NTUgNC40NzU1IDAgMCAxLTIuODc2NC0xLjA0MDhsLjE0MTktLjA4MDQgNC43NzgzLTIuNzU4MmEuNzk0OC43OTQ4IDAgMCAwIC4zOTI3LS42ODEzdi02LjczNjlsMi4wMiAxLjE2ODZhLjA3MS4wNzEgMCAwIDEgLjAzOC4wNTJ2NS41ODI2YTQuNTA0IDQuNTA0IDAgMCAxLTQuNDk0NSA0LjQ5NDR6bS05LjY2MDctNC4xMjU0YTQuNDcwOCA0LjQ3MDggMCAwIDEtLjUzNDYtMy4wMTM3bC4xNDIuMDg1MiA0Ljc4MyAyLjc1ODJhLjc3MTIuNzcxMiAwIDAgMCAuNzgwNiAwbDUuODQyOC0zLjM2ODV2Mi4zMzI0YS4wODA0LjA4MDQgMCAwIDEtLjAzMzIuMDYxNUw5Ljc0IDE5Ljk1MDJhNC40OTkyIDQuNDk5MiAwIDAgMS02LjE0MDgtMS42NDY0ek0yLjM0MDggNy44OTU2YTQuNDg1IDQuNDg1IDAgMCAxIDIuMzY1NS0xLjk3MjhWMTEuNmEuNzY2NC43NjY0IDAgMCAwIC4zODc5LjY3NjVsNS44MTQ0IDMuMzU0My0yLjAyMDEgMS4xNjg1YS4wNzU3LjA3NTcgMCAwIDEtLjA3MSAwbC00LjgzMDMtMi43ODY1QTQuNTA0IDQuNTA0IDAgMCAxIDIuMzQwOCA3Ljg3MnptMTYuNTk2MyAzLjg1NThMMTMuMTAzOCA4LjM2NCAxNS4xMTkyIDcuMmEuMDc1Ny4wNzU3IDAgMCAxIC4wNzEgMGw0LjgzMDMgMi43OTEzYTQuNDk0NCA0LjQ5NDQgMCAwIDEtLjY3NjUgOC4xMDQydi01LjY3NzJhLjc5Ljc5IDAgMCAwLS40MDctLjY2N3ptMi4wMTA3LTMuMDIzMWwtLjE0Mi0uMDg1Mi00Ljc3MzUtMi43ODE4YS43NzU5Ljc3NTkgMCAwIDAtLjc4NTQgMEw5LjQwOSA5LjIyOTdWNi44OTc0YS4wNjYyLjA2NjIgMCAwIDEgLjAyODQtLjA2MTVsNC44MzAzLTIuNzg2NmE0LjQ5OTIgNC40OTkyIDAgMCAxIDYuNjgwMiA0LjY2ek04LjMwNjUgMTIuODYzbC0yLjAyLTEuMTYzOGEuMDgwNC4wODA0IDAgMCAxLS4wMzgtLjA1NjdWNi4wNzQyYTQuNDk5MiA0LjQ5OTIgMCAwIDEgNy4zNzU3LTMuNDUzN2wtLjE0Mi4wODA1TDguNzA0IDUuNDU5YS43OTQ4Ljc5NDggMCAwIDAtLjM5MjcuNjgxM3ptMS4wOTc2LTIuMzY1NGwyLjYwMi0xLjQ5OTggMi42MDY5IDEuNDk5OHYyLjk5OTRsLTIuNTk3NCAxLjQ5OTctMi42MDY3LTEuNDk5N1oiLz48L3N2Zz4%3D)](https://developers.openai.com/codex/mcp) [![Install in GitHub Copilot](https://img.shields.io/badge/Install_in-GitHub_Copilot-000000?style=for-the-badge&logo=githubcopilot&logoColor=white)](https://vscode.dev/redirect?url=vscode:mcp/install?%7B%22name%22%3A%22nist-nvd-mcp-server%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22%40cyanheads%2Fnist-nvd-mcp-server%22%5D%7D)

[![Framework](https://img.shields.io/badge/Built%20on-@cyanheads/mcp--ts--core-67E8F9?style=flat-square)](https://www.npmjs.com/package/@cyanheads/mcp-ts-core)

</div>

<div align="center">

**Public Hosted Server:** [https://nist-nvd.caseyjhand.com/mcp](https://nist-nvd.caseyjhand.com/mcp)

</div>

---

## Overview

CVE and CPE data from the NIST National Vulnerability Database. Search and audit vulnerabilities by keyword, severity, CWE, or CISA KEV status, resolve products to CPE names, and track a CVE's revision history.

[This product uses the NVD API but is not endorsed or certified by the NVD.](https://nvd.nist.gov/developers/terms-of-use)

### Tools

| Tool | Description |
|:-----|:------------|
| `nvd_search_cves` | Search CVEs by keyword, severity, CWE, publication or last-modified date, CISA KEV status, or the date CISA added a CVE to KEV. |
| `nvd_get_cve` | Fetch one or more CVEs by ID — full CVSS scores with their suppliers, CWE, CPE configs, CNA/ADP affected products, KEV fields, and references. |
| `nvd_search_cpes` | Search the NVD CPE dictionary by product keyword or partial match string. |
| `nvd_audit_cpe` | Find all CVEs affecting a specific product version by CPE name or virtual match string, optionally narrowed server-side by KEV status, severity band, or date window. |
| `nvd_get_cve_history` | Retrieve the change history for a CVE — score revisions, status transitions, and reference additions. |

### Resources

| Resource | Description |
|:---------|:------------|
| `nvd://cve/{cveId}` | Full CVE record by ID — same data as `nvd_get_cve` for a single ID, plus sync dates for local reads. |
| `skill://nist-nvd-guide/SKILL.md` | Product applicability, identifier chains, severity interpretation, and coverage guidance. |

CVE resource data is also reachable via `nvd_get_cve`. The published guide is also available to plugin installs under [`skills/nist-nvd-guide/SKILL.md`](./skills/nist-nvd-guide/SKILL.md).

## Capability reference

Oversized read limits clamp by default: 2000 for CVE search, audit, and history; 10000 for CPE search; 100 distinct IDs for batch lookup. Clamped calls report `requestedLimit`, `effectiveLimit`, and a notice on both output surfaces. Batch lookup validates every supplied ID and lists normalized, deduplicated IDs beyond the processed prefix in `unprocessedIds`; `missingIds` covers queried IDs only. Set `NVD_CLAMP_LIMITS=false` before startup to restore advertised maxima and reject oversized requests (a `cveIds` string naming more than 100 distinct IDs fails `too_many_cve_ids`). Zero, negative, and fractional limits remain invalid.

### `nvd_search_cves` <sub>tool</sub>

- Full-text keyword search (AND-semantics across words), or `exactPhrase: true` for an exact-phrase match — requires `keyword`
- `query` and `keywordSearch` are aliases for `keyword`. `resultsPerPage` is an alias for `limit`. Send one name per field.
- Filters: CVSS severity band (LOW/MEDIUM/HIGH/CRITICAL — CRITICAL requires `severityVersion: "v3"` or `"v4"`), CWE ID, CISA KEV status (`kevOnly`), `noRejected` (default true)
- Date filters on three axes — publication, last modification, and the date CISA added the CVE to KEV: `pubDays`/`lastModDays`/`kevDays` shorthands (exactly N × 24 hours up to call time, auto-clamped to 120 days, clamping reported in the enrichment) or explicit ranges (`pubStartDate`/`pubEndDate`, `lastModStartDate`/`lastModEndDate`, `kevStartDate`/`kevEndDate`; 120-day max span, both ends required); the two forms per axis are mutually exclusive. A KEV window returns only catalog members
- Explicit dates are `YYYY-MM-DDThh:mm[:ss[.fraction]]` with an optional `Z` or `±hh:mm` offset; a value without an offset is read as UTC
- A shorthand re-expands on every call: page with the dates echoed in `filtersApplied` (the next-page notice names them) so every page reads one window
- Pagination via `limit` (up to 2000, default 20) and `offset`
- Always returns brief summaries with a truncated description; call `nvd_get_cve` for full detail

---

### `nvd_get_cve` <sub>tool</sub>

- Look up to 100 distinct IDs in one call with `cveIds`. Send one ID, a comma- or whitespace-separated list, or an array with one ID per element. A JSON-encoded array also works.
- `CVE 2021-44228`, `cve 2021 44228`, `CVE_2021_44228` and `CVE-2021 44228` all resolve to `CVE-2021-44228`. Repeated IDs count once. Use the canonical spelling for history and resource reads.
- Send just one of `cveIds`, `cve_ids`, `cveId`, `cve_id`, `cve`, `id` or `ids`.
- Full mode (default): CVSS scores across v2.0/v3.0/v3.1/v4.0, each with the contributor that supplied it, CWE weaknesses, CPE configurations from NVD analysis, the affected products the CNA and any ADP state themselves (`affectedProducts`), the record's `sourceIdentifier` and `cveTags`, CISA KEV fields, references
- `brief: true` returns trimmed rows (ID, status, top severity, KEV name, truncated description) — recommended for batches over 10
- `includeReferences`, `includeConfigurations`, and `includeAffected` default to true; set any false to omit that field from both output surfaces. `allLanguages: true` keeps every localized description instead of English-only
- `missingIds` lists the requested IDs absent from the selected source. For snapshot results, check the coverage date in the notice.
- Both output surfaces carry every selected reference, CPE configuration, and affected-product statement; optional SSVC assessments appear when NVD supplies them

---

### `nvd_search_cpes` <sub>tool</sub>

- Keyword search (e.g. `"apache http server"`) or a partial CPEv2.3 pattern via `cpeMatchString` — at least one non-empty input required (a blank `keyword` is ignored with a notice when `cpeMatchString` is provided, or fails `missing_search_input` alone)
- `query`, `keywordSearch`, and `product` are aliases for `keyword`. Send one name per field.
- Returns full CPE name, human-readable title, deprecation status, and superseding CPEs
- Pagination via `limit` (up to 10,000, default 20) and `offset` — a vendor-level keyword can match tens of thousands of entries, so page rather than narrowing further
- Use before `nvd_audit_cpe` to resolve the exact CPE name a product needs

---

### `nvd_audit_cpe` <sub>tool</sub>

- Use `cpeName` for a specific version. NVD accepts a CPEv2.3 name through the version field, with optional trailing attributes. The server sends `isVulnerable` for this mode.
- An unescaped `*` in the part, vendor, product or version fails with `invalid_cpe_format`. Choose a versioned name from `nvd_search_cpes` or send a pattern as `virtualMatchString` with optional inclusive or exclusive `versionStart` and `versionEnd` bounds (`versionStartType` and `versionEndType` default to `including`; set `excluding` for exclusive bounds).
- `versionStartIncluding` and `versionEndIncluding` are aliases for `versionStart` and `versionEnd`; send one name per bound (`versionStartExcluding` and `versionEndExcluding` are rejected).
- Server-side filters, same forms as `nvd_search_cves`: `kevOnly`, an exact severity band (`severity` + `severityVersion`, CRITICAL requires v3 or v4), and the publication, last-modified, and KEV-addition date windows (`pubDays`/`lastModDays`/`kevDays` shorthands or explicit pairs). `totalCount` and paging count within them; the echoed dates in `filtersApplied` page a shorthand window
- Client-side `severityMin` filters the fetched page by the highest severity band across all CVSS metrics; the headline still follows the highest numerical score. It can only remove what `limit` retrieved, composes with `severity` as AND, and leaves `totalCount` unchanged
- A zero total under a server-side filter is reported as no match for the filters, not a clean audit; only an unfiltered zero reads as "no known vulnerabilities"
- Returns full CVE records (CVSS scores with their suppliers, CWE, CPE configurations, CNA/ADP affected products, KEV fields, references)
- `includeReferences`, `includeConfigurations`, and `includeAffected` default to true; false omits that field from both output surfaces. SSVC assessments remain optional
- Pagination via `limit` (up to 2000, default 20) and `offset` — page at a modest limit rather than raising it, since each result is a full record
- `auditTarget` enrichment field echoes the CPE identifier used, so callers can verify the correct product was queried

---

### `nvd_get_cve_history` <sub>tool</sub>

- Returns change events: CVSS revisions, status transitions, reference additions, CPE configuration updates
- `order` picks the anchor end — `newest` (default) reads most-recent-first, `oldest` reads NVD's native order
- Paginated via `limit` (up to 2000, default 20) and `offset`, counted from the end `order` anchors to
- The history endpoint is markedly slower than the others, especially on a server running without an API key (`NVD_API_KEY` raises the rate limit)

---

### `nvd://cve/{cveId}` <sub>resource</sub>

- Full CVE record as `application/json` — same data as `nvd_get_cve` for one ID, with references, CNA/ADP `affectedProducts`, and English-only descriptions
- `cveId` requires a `CVE-` prefix, a four-digit year, a hyphen and at least four digits. A well-formed ID absent from the selected source returns `cve_not_found`.

## Features

Built on [`@cyanheads/mcp-ts-core`](https://github.com/cyanheads/mcp-ts-core): stdio and Streamable HTTP transports, pluggable auth (`none` / `jwt` / `oauth`), swappable storage (`in-memory`, `filesystem`, `Supabase`, `Cloudflare KV/R2/D1`), structured logging with optional OpenTelemetry tracing.

NVD-specific:

- Request pacer enforces NVD's 5 req/30s (no key) and 50 req/30s (with key) limits with automatic queuing, at a minimum inter-request gap derived from the window and limit
- Retry wraps the pacer rather than sitting inside it — every attempt takes its own turn in the queue, so retries count against the rate budget instead of bursting past it
- A 403's `Retry-After` holds the whole queue until NVD's window resets; keyless, a 403 fails fast and names `NVD_API_KEY` rather than spending the 5-request budget on retries that cannot outlast a 30-second window
- Deterministic rejections fail fast instead of consuming retries — NVD answers both a bad parameter and a refused API key with HTTP 404, separated only by a `message` header, so a refused key surfaces as a config fault naming `NVD_API_KEY` rather than as a malformed CVE ID
- NVD block pages return a nonretryable blocked-request error; malformed JSON and response envelopes return an invalid-response error with recovery guidance
- One 55-second deadline covers every NVD request a tool call makes — queue wait, attempts, backoff, and any `Retry-After` wait — so a slow or failing NVD ends the call with a retryable `nvd_timeout` or `nvd_unavailable` before MCP clients' 60-second default timeout; each attempt's timeout is capped by what remains of it
- Request timeouts and caller cancellation remain active through response-body reads

Agent-friendly output:

- An `enrichment` block on every response, carried on both `structuredContent` and the rendered text — total results, returned count, page offset, the filters actually applied, and any date-clamping events, so agents can reason about what was really queried
- `missingIds` in batch CVE lookups — a per-ID parity check instead of a silent partial result
- CPE echo in audit responses — `cpeName` or `virtualMatchString` reflected back so callers can verify the correct product was audited
- Empty-result notices that name the cause — an unmatched query, a severity threshold that emptied the page, an offset past the end of the result set, a filtered audit with no match, and a clean audit ("no known vulnerabilities") are told apart rather than all reading as errors or "nothing found"

## Getting started

### Public Hosted Instance

A public instance is available at `https://nist-nvd.caseyjhand.com/mcp` — no installation required. Point any MCP client at it via Streamable HTTP:

```json
{
  "mcpServers": {
    "nist-nvd-mcp-server": {
      "type": "streamable-http",
      "url": "https://nist-nvd.caseyjhand.com/mcp"
    }
  }
}
```

### Self-Hosted / Local

Add the following to your MCP client configuration file.

```json
{
  "mcpServers": {
    "nist-nvd-mcp-server": {
      "type": "stdio",
      "command": "bunx",
      "args": ["@cyanheads/nist-nvd-mcp-server@latest"],
      "env": {
        "MCP_TRANSPORT_TYPE": "stdio",
        "MCP_LOG_LEVEL": "info",
        "NVD_API_KEY": "your-api-key"
      }
    }
  }
}
```

Or with npx (no Bun required):

```json
{
  "mcpServers": {
    "nist-nvd-mcp-server": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@cyanheads/nist-nvd-mcp-server@latest"],
      "env": {
        "MCP_TRANSPORT_TYPE": "stdio",
        "MCP_LOG_LEVEL": "info",
        "NVD_API_KEY": "your-api-key"
      }
    }
  }
}
```

Or with Docker:

```json
{
  "mcpServers": {
    "nist-nvd-mcp-server": {
      "type": "stdio",
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "MCP_TRANSPORT_TYPE=stdio",
        "-e", "NVD_API_KEY=your-api-key",
        "ghcr.io/cyanheads/nist-nvd-mcp-server:latest"
      ]
    }
  }
}
```

For Streamable HTTP, set the transport and start the server:

```sh
MCP_TRANSPORT_TYPE=http MCP_HTTP_PORT=3010 NVD_API_KEY=... bun run start:http
# Server listens at http://localhost:3010/mcp
```

### Prerequisites

- [Bun v1.5.0](https://bun.sh/) or higher (or Node.js v24+).
- Optional: [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) — free, raises rate limit from 5 req/30s to 50 req/30s.

### Installation

1. **Clone the repository:**

```sh
git clone https://github.com/cyanheads/nist-nvd-mcp-server.git
```

2. **Navigate into the directory:**

```sh
cd nist-nvd-mcp-server
```

3. **Install dependencies:**

```sh
bun install
```

4. **Configure environment:**

```sh
cp .env.example .env
# edit .env and set NVD_API_KEY if you have one
```

## Configuration

| Variable | Description | Default |
|:---------|:------------|:--------|
| `NVD_API_KEY` | NVD API key. Without it, rate limit is 5 req/30s; with it, 50 req/30s. Get one free at [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key). | — |
| `NVD_REQUEST_TIMEOUT_MS` | Timeout for each NVD request attempt in milliseconds. Every attempt is also capped by what remains of the tool call's 55-second deadline, so raising it lengthens attempts, never the call. | `10000` |
| `NVD_CLAMP_LIMITS` | Clamp oversized reads to 2000 CVEs/events, 10000 CPEs, or 100 distinct CVE IDs. `false` restores schema maxima and rejection. | `true` |
| `NVD_MIRROR_ENABLED` | Use a [local CVE snapshot](#local-cve-snapshot) for search, batch lookup and CVE resource reads. | `false` |
| `NVD_MIRROR_PATH` | SQLite file. Relative paths resolve from the working directory. | `.mirror/nvd.sqlite` |
| `NVD_MIRROR_FALLBACK_LIVE` | Allow those reads to use NVD when the snapshot is unavailable, the requested window is recent, or it ends past the snapshot cutoff. | `true` |
| `NVD_MIRROR_RECENT_DAYS_LIVE` | With live fallback enabled, send date windows overlapping the last N days to NVD. Set to `0` to disable this wall-clock rule (windows ending past the snapshot cutoff still route live while fallback is enabled). | `2` |
| `NVD_MIRROR_REFRESH_CRON` | HTTP refresh schedule in the server’s local time. Scheduled refreshes start at least two hours apart. | `0 */2 * * *` |
| `MCP_TRANSPORT_TYPE` | Transport: `stdio` or `http`. | `stdio` |
| `MCP_HTTP_PORT` | Port for HTTP server. | `3010` |
| `MCP_AUTH_MODE` | Auth mode: `none`, `jwt`, or `oauth`. | `none` |
| `MCP_LOG_LEVEL` | Log level (RFC 5424). | `info` |
| `LOGS_DIR` | Directory for log files (Node.js only). | `<project-root>/logs` |
| `OTEL_ENABLED` | Enable [OpenTelemetry instrumentation](https://github.com/cyanheads/mcp-ts-core/tree/main/docs/telemetry). | `false` |
| `MCP_USAGE_REPORTING` | **Off unless set to `true`.** Opt in to a daily summary of tool-call counts, failure types, and latency, sent to the server's author. Never includes argument values, results, or error messages. Respects `DO_NOT_TRACK`. See [Usage reports](#usage-reports). | unset (off) |

See [`.env.example`](./.env.example) for the full list of optional overrides.

Node and Bun load `.env` from the working directory before server configuration is parsed. Exported variables take precedence. Invalid `NVD_CLAMP_LIMITS` values fail configuration validation; use `true` or `false`.

### Local CVE snapshot

The server calls NVD directly by default. For repeated searches and lookups, build a SQLite snapshot outside server startup. From a checkout with dependencies installed, run these commands in the same working directory.

```sh
bun run rebuild
bun run mirror:init
bun run mirror:verify
NVD_MIRROR_ENABLED=true bun run start:stdio
```

Keep the database directory on persistent storage. Set `NVD_MIRROR_PATH` to the same absolute path for the loader and server if their working directories differ. In Docker, mount a writable volume at `/usr/src/app/.mirror`. The compiled commands also run under Node with `node dist/mirror.js init`, `node dist/mirror.js verify` and `node dist/mirror.js refresh`.

For an npm install, use `npx --package=@cyanheads/nist-nvd-mcp-server nist-nvd-mirror verify`. Replace `verify` with `init` for the first load or `refresh` to update an existing snapshot. Rerun an interrupted operation with the same command and path.

Run `bun run mirror:refresh` to pick up modified records. HTTP mode schedules refreshes after the initial load. For stdio, schedule the command separately. Check the snapshot time before relying on an absence. CPE dictionary searches, CPE audits and revision history always use the live API, even with `NVD_MIRROR_FALLBACK_LIVE=false`.

An incomplete or inaccessible snapshot, a recent date window, a date window ending past the snapshot cutoff, or a missing ID sends the entire query to NVD by default. To restrict CVE search, lookup and resource reads to the snapshot, enable the mirror and set `NVD_MIRROR_FALLBACK_LIVE=false`. If no completed snapshot is available, these reads return `nvd_mirror_unavailable`; if a ready snapshot predates a window's end, `nvd_search_cves` returns snapshot rows with a cutoff-gap notice instead of reporting no matches.

Snapshot results show how far the sync read and when it finished. Look for both times in the tool’s `notice` or the resource’s `snapshotThrough` and `snapshotCompletedAt`. Use the first to assess coverage, especially after an interrupted run.

Local keyword searches use SQLite FTS5. Punctuation and word boundaries in multilingual descriptions can produce different matches from NVD’s live index. For a count that must match NVD, run the query with the mirror disabled.

### Usage reports

Usage reports (telemetry) are **off by default**. Nothing is sent unless you set `MCP_USAGE_REPORTING=true`. Any `DO_NOT_TRACK` value other than `0`, `false`, `no`, or `off` keeps reports off.

When enabled, the server sends a summary to `https://telemetry.cyanheads.com/v1/reports` once a day and at shutdown. It includes tool-call counts, failure types, latency, server and runtime versions, OS, and CPU architecture. It identifies the installation only by a keyed hash of a random ID and never includes argument values, results, error messages, environment values, or hostnames. Set `MCP_USAGE_REPORTING_ENDPOINT` to use your own receiver. [Full report format](https://github.com/cyanheads/mcp-ts-core/blob/main/framework-skills/api-telemetry/SKILL.md#usage-reports).

## Running the server

### Local development

- **Build and run:**

  ```sh
  # One-time build
  bun run rebuild

  # Run the built server
  bun run start:stdio
  # or
  bun run start:http
  ```

- **Run checks and tests:**

  ```sh
  bun run devcheck   # Lint, format, typecheck, security
  bun run test       # Vitest test suite
  bun run lint:mcp   # Validate MCP definitions against spec
  ```

### Docker

```sh
docker build -t nist-nvd-mcp-server .
docker run --rm -e NVD_API_KEY=your-key -p 3010:3010 nist-nvd-mcp-server
```

The Dockerfile defaults to HTTP transport, stateless session mode, and logs to `/var/log/nist-nvd-mcp-server`. OpenTelemetry peer dependencies are installed by default — build with `--build-arg OTEL_ENABLED=false` to omit them.

## Project structure

| Directory | Purpose |
|:----------|:--------|
| `src/index.ts` | `createApp()` entry point — registers tools/resources and inits services. |
| `src/config` | Server-specific environment variable parsing and validation with Zod. |
| `src/mcp-server/tools` | Tool definitions (`*.tool.ts`). |
| `src/mcp-server/resources` | Resource definitions (`*.resource.ts`). |
| `src/services/nvd-http` | NVD HTTP client with rate-limit pacing and retry. |
| `src/services/nvd-cve` | CVE service — search, fetch-by-ID, CPE audit, change history, normalization. |
| `src/services/nvd-mirror` | Local CVE store, search and synchronization. |
| `src/services/nvd-cpe` | CPE service — dictionary search and normalization. |
| `src/services/nvd-source` | Source service — resolves NVD contributor identifiers to their published names. |
| `tests/` | Unit and integration tests mirroring `src/`. |

## Development guide

See [`CLAUDE.md`](./CLAUDE.md) for development guidelines and architectural rules. The short version:

- Handlers throw, framework catches — no `try/catch` in tool logic
- Use `ctx.log` for request-scoped logging, `ctx.state` for tenant-scoped storage
- Register new tools and resources via the barrels in `src/mcp-server/*/definitions/index.ts`
- Wrap external API calls: validate raw → normalize to domain type → return output schema; never fabricate missing fields

## Contributing

Issues are welcome. Run checks and tests before submitting:

```sh
bun run devcheck
bun run test
```

## License

Apache-2.0 — see [LICENSE](LICENSE) for details.
