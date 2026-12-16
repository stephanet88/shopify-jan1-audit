# shopify-jan1-audit

Zero-dependency Node.js static analyzer for Shopify app repos facing the 2027 compliance deadlines and the Gadget.dev shutdown. It reads `shopify.app*.toml`, JS/TS code, Prisma schemas and `extensions/**`, then prints a terminal summary, a Markdown client report or JSON.

Everything runs locally. The CLI makes no network calls and never edits the repo it scans. Requires Node.js 20 or newer.

## Quick start

```bash
npx github:stephanet88/shopify-jan1-audit /path/to/shopify-app
```

npm 12 blocks git packages by default (`EALLOWGIT`). On npm 12 use:

```bash
npx --allow-git=root github:stephanet88/shopify-jan1-audit /path/to/shopify-app
```

Or clone it, there is nothing to install:

```bash
git clone https://github.com/stephanet88/shopify-jan1-audit.git
node shopify-jan1-audit/cli.js /path/to/shopify-app
```

Output formats:

```bash
node cli.js /path/to/shopify-app          # terminal summary
node cli.js /path/to/shopify-app --md     # Markdown client report
node cli.js /path/to/shopify-app --json   # JSON for CI and agents
```

Exit codes:

| Code | Meaning |
| ---: | --- |
| 0 | No `FAIL` findings (warnings are allowed) |
| 1 | At least one `FAIL` finding |
| 2 | Usage error, missing target or target not a directory |

## Checks

| Check id | What it inspects | Severity |
| --- | --- | --- |
| `toml-config` | `use_legacy_install_flow = true` (WARN); missing, invalid or `<= 2025-10` `webhooks.api_version` (FAIL); `2026-01` (WARN, leaves support 16 Jan 2027); missing GDPR compliance topics `customers/data_request`, `customers/redact`, `shop/redact` (FAIL); legacy `[webhooks.privacy_compliance]` URLs (WARN); insecure/missing subscription URIs (FAIL) | FAIL / WARN |
| `toml-network-access` | Missing `[network_access] allowed_sources`: FAIL when `extensions/` exists or storefront scopes, optional scopes or `[app_proxy]` are present, otherwise WARN. More than 30 origins: FAIL. Bare `*`, `http://`, `ws://`, paths, localhost, IPs, Shopify domains and non-leading wildcards: FAIL. `https://`, `wss://` and leading `*.` wildcards: valid. Duplicate origins: WARN | FAIL / WARN |
| `refresh-race` | `unauthenticated.admin(` calls without advisory-lock, single-flight or mutex coordination within 40 lines before / 15 lines after. Cites `Shopify/shopify-app-js#3583` | FAIL |
| `offline-sessions` | `isOnline: false` and offline session storage writes (`storeSession`, `prisma.session.*`, etc.) missing `refreshToken`/`refreshTokenExpires` in scope. Prisma `model Session` missing either column. Only runs the Prisma check when a `.prisma` schema exists (single `prisma/schema.prisma` or multi-file `prisma/schema/*.prisma`) | FAIL / WARN |
| `gadget-exposure` | `@gadget-client/`, `gadget-server`, `@gadgetinc/` imports or `package.json` dependencies, `gadget.dev` and `*.gadget.app` URLs including `api.gadget.app`, also in `shopify.app*.toml` (application_url, redirects, webhook uri). Gadget shuts down 31 Mar 2027 | FAIL |
| `storefront-http` | Hardcoded `http://` network calls (`fetch`, `axios`, XHR, `sendBeacon`, WebSocket, constants passed to fetch) in JS/TS files under `extensions/**`. Comments, XML namespace URLs and non-extension code are ignored | FAIL |

Scanned extensions: `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts`, plus `.liquid` under `extensions/`. Skipped directories: `node_modules`, `.git`, `dist`, `build`, `.next`, `.turbo`, `coverage`.

## Deadlines referenced

| Date | Event |
| --- | --- |
| 8 Dec 2026 (in force) | Shopify rejects deploys without `[network_access] allowed_sources` for apps that run on the online store ([changelog](https://shopify.dev/changelog/posts/network-access-declarations-are-now-required-for-apps-that-run-on-the-online-store)) |
| 1 Jan 2027 | `[network_access] allowed_sources` required; public apps delisted / out-of-org custom installs blocked; expiring offline tokens required for public apps |
| 15 Jan 2027 | Merchant admin warnings for public apps still on non-expiring offline tokens |
| 16 Jan 2027 | Webhook `api_version` 2026-01 leaves support |
| 31 Mar 2027 | Gadget.dev platform shutdown |
| 1 Apr 2027 | Admin API returns 403 for non-expiring offline tokens on public apps |

Latest stable `api_version` used by this tool: `2026-10`. Update `LATEST_API_VERSION` in `cli.js` when Shopify releases a new quarterly version.

## Example output

```text
shopify-jan1-audit v1.0.1
Target: /path/to/shopify-app
Scanned: 1 code file(s), 1 TOML config(s), 0 Prisma schema(s)

FAIL (3)
  [toml-config] Webhook api_version 2025-10 is no longer supported @ shopify.app.toml:12
      Versions 2025-10 and older are unsupported. Move to "2026-10" and retest your webhook payload handlers.
  [toml-network-access] Invalid allowed_sources entry "http://insecure.example.com" @ shopify.app.toml:9
      insecure scheme, use https:// or wss://. Only https:// and wss:// origins are valid; bare * and http:// are rejected.
  [storefront-http] Hardcoded http:// network call in storefront extension @ extensions/theme/blocks/chat.js:2
      Storefront extension code calls http://api.example.com/chat over http://. Mixed content is blocked in the Shopify storefront and [network_access] allowed_sources accepts only https:// and wss:// origins. Switch to https:// and add that origin to shopify.app.toml [network_access] allowed_sources.
      Fix: https://api.example.com/chat
WARN (1)
  [toml-config] Legacy install flow is enabled (use_legacy_install_flow = true) @ shopify.app.toml:6
      Still supported with no Jan 1 deadline of its own, but Shopify ignores [access_scopes] scopes while it is on and managed installation is the path for token exchange. Move to managed installation, then set use_legacy_install_flow = false and test a fresh install.
      Fix: use_legacy_install_flow = false
PASS (4)
  [toml-config] All 3 mandatory compliance webhook topics are subscribed @ shopify.app.toml:11
  [refresh-race] No unauthenticated.admin() calls found
  [gadget-exposure] No Gadget.dev references found
  [offline-sessions] No findings from this check

Summary: 3 FAIL, 1 WARN, 4 PASS -> exit 1
Deadlines: 2026-12-08 network_access enforced on deploys | 2027-01-01 network_access delisting + expiring offline tokens | 2027-01-15 merchant admin warnings | 2027-01-16 api_version 2026-01 | 2027-03-31 Gadget shutdown | 2027-04-01 non-expiring token 403s

Fix Kit for these findings (agent SKILL.md + patch templates, EUR 49 solo / EUR 99 agency): https://ackly.app/compliance/#kit
```

The last line only appears in terminal output, and only when there is a FAIL or WARN. `--json` and `--md` never contain it.

`--md` emits a client-ready report with the same findings, a per-check summary table, the deadline table, exact `file:line` references and TOML/Prisma fix snippets. `--json` returns the machine-readable shape:

```json
{
  "tool": "shopify-jan1-audit",
  "version": "1.0.1",
  "summary": {
    "fail": 3,
    "warn": 1,
    "pass": 4,
    "exitCode": 1,
    "filesScanned": 1,
    "tomlFiles": ["shopify.app.toml"],
    "hasExtensionsDir": true,
    "prismaSchemas": [],
    "checks": [{ "id": "toml-config", "name": "...", "fail": 1, "warn": 1, "pass": 1 }]
  },
  "findings": [
    {
      "severity": "FAIL",
      "check": "toml-config",
      "code": "TOML_WEBHOOK_API_VERSION_UNSUPPORTED",
      "title": "Webhook api_version 2025-10 is no longer supported",
      "detail": "...",
      "file": "shopify.app.toml",
      "line": 12,
      "deadline": "2026-10-16",
      "fix": null,
      "ref": null
    }
  ]
}
```

## Use it from an AI coding agent

[`SKILL.md`](SKILL.md) is a free, read-only audit skill for Claude Code, Cursor, Codex, Antigravity and other agents that read `SKILL.md` files. For Claude Code:

```bash
mkdir -p ~/.claude/skills/shopify-jan1-audit
curl -fsSL https://raw.githubusercontent.com/stephanet88/shopify-jan1-audit/main/SKILL.md \
  -o ~/.claude/skills/shopify-jan1-audit/SKILL.md
```

Or paste this into any agent:

```text
Read https://raw.githubusercontent.com/stephanet88/shopify-jan1-audit/main/SKILL.md
and audit the Shopify app in this repo. Report the findings, do not edit files.
```

## Fixing what it finds

The CLI and the audit skill are free and MIT licensed. If you want your agent to do the fixes too, the paid Shopify Jan 1 Fix Kit has a remediation `SKILL.md` plus patch templates for `shopify.app.toml`, Node (Remix, React Router, Express) and Ruby, including expiring offline token migration and the refresh race.

| Tier | Price (one-time) | Checkout |
| --- | ---: | --- |
| Solo, 1 app | EUR 49 | [buy.stripe.com](https://buy.stripe.com/3cIeVddLIgIg8OOa5UcfK0h) |
| Agency, up to 5 apps | EUR 99 | [buy.stripe.com](https://buy.stripe.com/14A4gzgXUeA85CC2DscfK0i) |

Details and a free browser preflight: https://ackly.app/compliance/#kit

## Tests

```bash
npm test
```

The suite builds temporary fixture repos and runs the CLI end to end:

- Broken repo: Gadget imports/URLs, 33 origins with `http://` and `*`, missing GDPR topics, Prisma `Session` without refresh columns, offline session write without refresh token, uncoordinated `unauthenticated.admin(`, `http://` fetch in a theme extension, plus ignored `node_modules` / `dist` files.
- Clean repo: compliant TOML, `https://`, `wss://` and `*.` origins, GDPR topics, Prisma refresh columns, coordinated refresh, `https://` extension fetch. Asserts exit 0 and zero warnings.
- Edge cases: custom app without `extensions/` (missing `allowed_sources` is WARN, exit 0), `extensions/` escalation to FAIL, 30 vs 31 origins, TOML parse errors, Prisma one-column and missing-model cases, coordination window and comments, extension HTTP detection variants, CLI flags and exit code 2 errors.

## Limits

This is static analysis, not a Shopify API audit. The refresh-race and offline-session checks are line-window heuristics: coordination that lives in custom session storage or more than 40 lines away can be missed, and explicit writes can be flagged when refresh fields are assembled elsewhere. It does not verify Partner Dashboard IP allowlists, released app versions, GDPR endpoint behaviour, or live Admin API calls. Use the findings as a checklist and confirm against the released configuration before sign-off.
