<img src="assets/icon.svg" width="64" height="64" alt="AI SOC project icon">

# AI SOC — Sable

**An AI SOC analyst on top of Wazuh.** Sable ingests alerts, triages them with evidence, correlates related signals into investigations, explains its reasoning, and proposes response actions that a human approves before anything changes on a host.

The project runs end to end with **no external services**: a fresh install loads a clearly labeled synthetic demo feed and a deterministic local triage engine. Point it at a real Wazuh deployment and an OpenAI-compatible model through `.env` when you are ready.

> Sable is an independent project and is not affiliated with Wazuh, Inc. All hosts, users, IP addresses and domains in the bundled dataset are invented.

![Alert queue](docs/screenshots/alerts.png)

## What's inside

| Area | What it does |
| --- | --- |
| **Shift brief** | Opening view with queue pressure, 24-hour / 7-day alert volume by severity, a grounded AI shift read, active cases, MITRE tactic pressure and agent health. |
| **Alert queue** | Dense, filterable SIEM queue with verdict tabs, full-text search, severity/status/sort filters, pagination, bulk status updates, demo/live sync and AI triage for untriaged alerts. |
| **Alert workspace** | Sable's verdict and confidence, reasoning with clickable evidence references, evidence timeline, recommended actions with approve/reject, high-risk confirmation, raw Wazuh JSON and an at-a-glance context rail. |
| **Investigations** | Correlated cases with a Sable brief, numbered next steps, pending decisions across linked alerts, linked alerts, chronological timeline and case status. A case can be opened from any alert. |
| **Copilot** | Chat that answers from the live workspace data, cites the alerts and cases it used, and links straight to them. Works with the local engine or a remote model. |
| **Wazuh integration** | Manager API, Indexer API, active-response and AI-engine checks; agent fleet with search and status filters; sync history; live or demo mode banner. |
| **Command palette** | `Ctrl/Cmd + K` to search alerts and cases or jump to any page. |
| **Human-in-the-loop actions** | High-risk actions require confirmation. Every approval, rejection and result is recorded on the alert with actor and timestamp. |

More screenshots are in [`docs/screenshots`](docs/screenshots).

## Quick start

**Requirements:** Node.js 22 or newer and npm 10 or newer.

```bash
npm install
npm run dev
```

- Web app (Vite): <http://localhost:5173>
- API (Fastify): <http://localhost:8787>
- Vite proxies `/api` to the API in development.

Prefer a single process? Build the web app and let Fastify serve it:

```bash
npm run build
npm start
# open http://localhost:8787
```

On first start the API creates `apps/api/data/sable.db` and seeds the synthetic demo feed. To wipe and reseed it at any time:

```bash
npm run seed
```

### Docker

```bash
docker compose up --build
# open http://localhost:8787
```

Data is kept in the `sable-data` volume. Pass any `.env` values through your shell or Compose; see [`.env.example`](.env.example).

## Demo feed vs. live Wazuh

`WAZUH_MODE` controls where data comes from:

| Mode | Behavior |
| --- | --- |
| `auto` *(default)* | Uses the live adapter when Indexer credentials are configured; otherwise uses the bundled demo feed. |
| `demo` | Always uses the synthetic dataset, even if credentials exist. |
| `live` | Always uses the live adapter. Missing endpoints show as **Needs attention** on the Wazuh page. |

The UI always states which mode is active: a **Demo data** pill in the top bar and a banner on the Wazuh page when the feed is synthetic.

### Connecting a real Wazuh deployment

1. In Wazuh, make sure the **Indexer** (`https://<host>:9200`) and **Manager API** (`https://<host>:55000`) are reachable from the API host. A read-only account is recommended.
2. Copy `.env.example` to `.env` and fill in:

   ```dotenv
   WAZUH_MODE=live
   WAZUH_INDEXER_URL=https://127.0.0.1:9200
   WAZUH_INDEXER_USER=...
   WAZUH_INDEXER_PASSWORD=...
   WAZUH_API_URL=https://127.0.0.1:55000
   WAZUH_API_USER=...
   WAZUH_API_PASSWORD=...
   # Set to false only for a self-signed lab you control.
   WAZUH_TLS_REJECT_UNAUTHORIZED=true
   ```

3. Restart the API and open **Wazuh ? Sync now**.

What a live sync does:

- Authenticates to the Manager (`POST /security/user/authenticate`), reads `/agents`, and upserts the fleet.
- Queries `wazuh-alerts-*/_search` in the Indexer for the last `WAZUH_SYNC_LOOKBACK_HOURS` (default 24), in pages of `WAZUH_SYNC_LIMIT` alerts and deduplicates until every new alert in the window is read.
- Normalizes each Wazuh hit (rule, agent, MITRE tags, data, `full_log`) into an alert, skipping documents already ingested.
- Triages new alerts with the configured AI engine and records every run in sync history.

**Active response mapping (live mode).** Sable only automates what you explicitly map:

| Approved action | Live behavior |
| --- | --- |
| `block_ip` | If the target is an IPv4 address, waits for a connected agent, refuses addresses on the never-block list (manager, gateway, DNS, admin, loopback/link-local), and calls the Manager active-response API (`PUT /active-response?agents_list=<agent>`) with the IP in `alert.data.srcip` (not `arguments`). Linux/macOS agents use `WAZUH_AR_BLOCK_COMMAND` (default `firewall-drop0`); Windows agents use `WAZUH_AR_WINDOWS_BLOCK_COMMAND` (default `netsh0`). Use the exact command names from `/var/ossec/etc/shared/ar.conf` (Wazuh 4.9.2 appends a numeric suffix such as `0`). Manager `failed_items` or an offline agent marks the action failed. Domains and non-IPv4 indicators stay manual. |
| `isolate_host` | Stays a manual approval unless `WAZUH_AR_ISOLATE_COMMAND` names a custom active-response script configured in `ossec.conf`. |
| Everything else | Recorded as an approved manual step for the analyst to complete in the console. |

In demo mode, approvals are simulated and clearly labeled; nothing leaves the process. Requests to the Manager use a per-process JWT and retry once on `401`.

## AI engine

`AI_PROVIDER` selects the engine:

| Value | Behavior |
| --- | --- |
| `auto` *(default)* | Remote when `AI_API_KEY` is set, local otherwise. |
| `local` | Deterministic rule engine, no network calls. |
| `remote` | OpenAI-compatible `/chat/completions` provider; falls back to the local engine if a call fails. |

```dotenv
AI_PROVIDER=auto
AI_BASE_URL=https://api.openai.com/v1
AI_API_KEY=sk-...
AI_MODEL=gpt-4o-mini
AI_TIMEOUT_MS=30000
```

- **Remote triage** asks the model for strict JSON (`verdict`, `confidence`, `summary`, `reasoning`, `recommendations`), validates it with Zod, strips unknown evidence references and clamps actions to the supported action kinds. If anything fails, the local engine takes over and labels the result as a fallback.
- **Remote copilot** receives a compact JSON context (totals, queue, alert briefs, cases, agents) plus the recent conversation, and is instructed to cite only record IDs that exist. Citations are extracted server-side and linked in the UI.
- **Local triage** (`sable-local-rules-v2`) decides only from Wazuh rule IDs, rule groups, rule levels and specific telemetry fields (for example `data.srcip`, `data.win.eventdata.commandLine`). Free-text log content such as "approved", "scanner" or "helpdesk" never marks an alert safe. It covers success-after-failures, encoded PowerShell, LSASS/DCSync/Kerberoasting, remote shell pipes, cloud root logins, ransomware staging, rootkits, container risk, account changes, persistence, structured approved changes and structured scanner noise, always linking reasoning to evidence IDs and proposed actions.
- **Local copilot** answers queue, alert, case, fleet and shift-overview questions from the database with the same citation format. Follow-up questions can carry an alert or case as focus context.

No API key is required to explore the product.

## Project structure

```text
.
+- apps/
¦  +- api/                  Fastify API, SQLite store, AI engine, Wazuh adapter
¦  ¦  +- src/
¦  ¦  ¦  +- ai/             local + remote triage, context builder, local copilot
¦  ¦  ¦  +- wazuh/          config, Indexer/Manager clients, parser, sync, status
¦  ¦  ¦  +- app.ts          HTTP routes and static web serving
¦  ¦  ¦  +- dashboard.ts    Shift brief aggregation
¦  ¦  ¦  +- actions.ts      Human-in-the-loop decisions + Wazuh active response
¦  ¦  ¦  +- copilot.ts      Remote/local copilot orchestration
¦  ¦  ¦  +- db.ts           Schema + typed store helpers
¦  ¦  ¦  +- seed-data.ts    Synthetic alerts, cases and agents
¦  ¦  ¦  +- index.ts        Server entry point
¦  ¦  +- data/              SQLite database (created at runtime, gitignored)
¦  +- web/                  React + Vite front end
¦     +- src/
¦     ¦  +- components/     Shell, palette, badges, dialogs, shift tape, markdown
¦     ¦  +- pages/          Overview, Alerts, AlertDetail, Investigations, Copilot, Wazuh
¦     ¦  +- state/          Workspace + toast providers
¦     ¦  +- lib/            API client, formatting, hooks, icon maps
¦     ¦  +- styles/         Design tokens + hand-written CSS
¦     +- public/            Favicon
+- packages/shared/         Shared TypeScript domain types
+- scripts/                 Screenshot helper and Playwright end-to-end suite
+- docs/screenshots/        Product screenshots
+- .github/workflows/       CI: typecheck, unit tests, E2E suite, Docker build
+- DESIGN.md                Visual system and interaction notes
+- PRODUCT.md               Product truth and assumptions
+- Dockerfile / docker-compose.yml
+- .env.example
```

## API reference

All endpoints are JSON under `/api`. Errors return `{ "error": "...", "message": "..." }`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness, mode and AI engine status. |
| `GET` | `/dashboard?range=24h\|7d` | Shift metrics, volume buckets, verdicts, tactics, attention list, cases and fleet summary. |
| `GET` | `/alerts` | List/filter alerts. Query: `view` (`all`, `decision`, `true_positive`, `suspicious`, `false_positive`, `benign`, `untriaged`), `severity`, `status`, `q`, `sort` (`newest`, `oldest`, `severity`, `confidence`), `limit`, `offset`. |
| `GET` | `/alerts/:id` | Full alert with evidence, reasoning, actions and raw Wazuh document. |
| `PATCH` | `/alerts/:id` | Update `status` and/or `assignee`. |
| `POST` | `/alerts/:id/triage` | Run or re-run AI triage for one alert. |
| `POST` | `/alerts/:id/recommendations/:recId/decision` | Body `{ "decision": "approve" \| "reject" }`. Records the decision and executes or simulates the mapped action. |
| `GET` | `/investigations` | List cases. `filter=active` excludes closed cases. |
| `POST` | `/investigations` | Body `{ "alertId": "ALT-7001" }`. Opens a case, links the alert and drafts next steps. |
| `GET` | `/investigations/:id` | Case detail with linked alerts and timeline. |
| `PATCH` | `/investigations/:id` | Update case `status` / `owner`. |
| `POST` | `/copilot/chat` | Body `{ "message": "...", "conversationId"?, "contextAlertId"?, "contextInvestigationId"? }`. |
| `GET` | `/copilot/conversations/:id` | Stored messages for a conversation. |
| `GET` | `/integrations/wazuh` | Integration checks, counts and sync history. |
| `POST` | `/integrations/wazuh/sync` | Run a live sync or demo-feed triage pass. |
| `GET` | `/integrations/wazuh/agents` | Agent fleet; filters `q`, `status`. |
| `GET` | `/search?q=` | Quick search across alerts and investigations for the command palette. |

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `PORT` / `HOST` | `8787` / `0.0.0.0` | API listen address. |
| `DATABASE_PATH` | `apps/api/data/sable.db` | SQLite file, or `:memory:` for tests. |
| `CORS_ORIGIN` | unset | Comma-separated allow-list. Not needed when Vite proxies or Fastify serves the web app. |
| `SABLE_SESSION_TTL_HOURS` | `168` | Login session lifetime. On first visit, create the admin account with the one-time setup code printed to the server console. |
| `SABLE_LOGIN_MAX_ATTEMPTS` / `_WINDOW_SECONDS` / `_LOCKOUT_SECONDS` | `5` / `900` / `900` | Failed-login limit per IP + username, window and lockout duration. |
| `WAZUH_MODE` | `auto` | `auto`, `demo` or `live`. |
| `WAZUH_INDEXER_URL` / `_USER` / `_PASSWORD` | unset | Enables Indexer ingestion. |
| `WAZUH_API_URL` / `_USER` / `_PASSWORD` | unset | Enables agent sync and active response. |
| `WAZUH_TLS_REJECT_UNAUTHORIZED` | `true` | Set `false` only for a lab with self-signed certificates. |
| `WAZUH_SYNC_LOOKBACK_HOURS` | `24` | Clamped 1–168. |
| `WAZUH_SYNC_LIMIT` | `25` | Page size, clamped 1-200. Live sync walks every page until complete. |
| `WAZUH_SYNC_INTERVAL_SECONDS` | `300` | Live-mode auto-sync interval in seconds (min 30, `0` disables). |
| `WAZUH_AR_BLOCK_COMMAND` | `firewall-drop0` | Block command for Linux/macOS agents. Empty disables it for them. |
| `WAZUH_AR_WINDOWS_BLOCK_COMMAND` | `netsh0` | Stock Windows block command. |
| `SABLE_NEVER_BLOCK_IPS` / `_MANAGER_IPS` / `_GATEWAY_IPS` / `_DNS_IPS` / `_ADMIN_IPS` | unset | Never-block list: comma-separated IPs or CIDRs. Loopback, link-local, multicast, local interface and DNS server addresses are always protected. |
| `WAZUH_AR_ISOLATE_COMMAND` | unset | Custom active-response command for isolation; unset keeps it manual. |
| `WAZUH_AR_TIMEOUT_SECONDS` | `600` | Timeout argument passed to active response. |
| `AI_PROVIDER` | `auto` | `auto`, `local` or `remote`. |
| `AI_BASE_URL` | `https://api.openai.com/v1` | Any OpenAI-compatible base URL (OpenAI, Groq, OpenRouter, vLLM, Ollama with an OpenAI-compatible endpoint, etc.). |
| `AI_API_KEY` | unset | Required for remote mode. |
| `AI_MODEL` | `gpt-4o-mini` | Model name for the chosen provider. |
| `AI_TIMEOUT_MS` | `30000` | Per-request timeout; minimum 5000. |

Secrets stay in the API process. Nothing in `/api/integrations/wazuh` returns passwords, API keys or full authenticated URLs; endpoints are reduced to their origin.

## Scripts

| Command | What it does |
| --- | --- |
| `npm run dev` | Runs the API (`tsx watch`) and Vite dev server together. |
| `npm run build` | Type-checks and builds the web app, then compiles the API. |
| `npm start` | Starts the compiled API, which also serves `apps/web/dist`. |
| `npm run seed` | Deletes and reseeds the SQLite demo data. |
| `npm test` | Runs the API test suite (Vitest). |
| `npm run test:e2e` | Builds both workspaces, then runs the Playwright browser suite against a throwaway database. |
| `npm run typecheck` | Type-checks both workspaces. |
| `npm run screenshots` | Captures the README screenshots into `docs/screenshots` from a running server (Playwright). |

## Tests

```bash
npm test
```

The suite covers dashboard aggregation and filtering, alert detail and status updates, local and remote triage behavior, human-in-the-loop approve/reject flows, investigation creation, copilot answers and conversation persistence, demo sync and status, Wazuh config resolution, indexer-hit parsing, manager-agent mapping and API error handling. There are 47 API/unit tests across eight files at the time of writing.

The browser suite drives the built app end to end in Chromium:

```bash
npx playwright install chromium   # once per machine
npm run test:e2e
```

It starts the production server on a throwaway SQLite database, resets the seed before every test, and fails on console errors, page errors, failed requests or unexpected HTTP responses. The 36 browser tests cover login/logout plus:

- Overview KPIs, the 24h/7d shift tape and its keyboard tooltip, attention rows and case links
- Alert queue pagination, verdict tabs, debounced search, filters, sorting, bulk status updates, AI triage, sync and keyboard row navigation
- Alert workspace evidence jumps, approve/reject, the high-risk confirmation dialog, raw JSON and clipboard copy, status changes, opening/linking a case, in-place triage and focused copilot
- Investigations list filters, case detail, status changes, linked alerts, timeline and focused copilot
- Copilot suggestions, multi-turn chat, context routes, retry after a failed request and conversation persistence
- Wazuh integration tiles, agent fleet filters/search, sync history and demo sync
- Command palette, sidebar, skip link, toasts, 404 states, heading/control accessibility and reduced motion
- Mobile layouts at 390px (no horizontal overflow) and the off-canvas navigation drawer
- API bounds, validation, error shapes, malformed and oversized bodies, and SPA fallback

Run a subset with `node scripts/e2e.mjs --grep="alert detail"`. The GitHub Actions workflow in `.github/workflows/ci.yml` runs typecheck, the API tests, the E2E suite and a Docker build.

> The Wazuh live client is exercised through unit tests of config resolution and document parsing. A real Manager/Indexer is not part of the automated test run.

## Security notes and limitations

- **Local login, no SSO/RBAC yet.** First run prints a one-time setup code to the server console; use it to create the admin account. Failed logins are throttled (`SABLE_LOGIN_*`), and approvals record the signed-in user. Put Sable behind SSO/reverse proxy before exposing it to a team or the internet.
- **SQLite single node.** Good for a small SOC team or a demo; use a server database and job queue for multi-tenant or high-volume deployments.
- **Not a Wazuh replacement.** Sable reads alerts/agents and can call active response; it does not ship or manage Wazuh rules, decoders or cluster configuration.
- **Live Wazuh has no built-in mock server in this repo.** Verify Indexer field names against your Wazuh version; the parser handles the standard `rule`, `agent`, `data`, `full_log` and `@timestamp` fields and falls back gracefully when optional fields are absent.
- **Provider compatibility.** Remote mode expects an OpenAI-compatible `/chat/completions` endpoint. JSON-mode responses are validated and repaired by extracting the first JSON object; providers with very small context windows may need a smaller `WAZUH_SYNC_LIMIT`.
- **No streaming copilot yet.** Answers arrive as a complete message after a typing indicator.
- **Active response depends on your `ossec.conf`.** The default `firewall-drop0` / `netsh0` names must match an `<active-response>` entry in your manager `ossec.conf` (check `/var/ossec/etc/shared/ar.conf`) and the stock command must be configured. Test it in a lab before enabling `WAZUH_MODE=live` on production agents.
- **Demo data is synthetic.** Every hostname, IP, user, case and alert is invented for exploration. See `PRODUCT.md` for the product assumptions this build was created under.

## Design

Sable is designed as an operate-mode tool: a working SIEM first, expression second. The intent is a calm night-watch surface — deep pine ink, bone text, lamp amber for action and attention, iris reserved for Sable's AI contributions — with the signature **shift tape** on the overview and the **evidence rail** on alerts. Typography is Schibsted Grotesk for the interface and JetBrains Mono for telemetry and timestamps. Motion is limited to a page entrance, chart growth, a typing indicator and state transitions, and respects `prefers-reduced-motion`.

See [`DESIGN.md`](DESIGN.md) for tokens and component notes. Custom Wazuh rules and `wazuh-logtest` lab tests live in [`wazuh/`](wazuh/README.md). Real-lab results are in [`docs/test-results.md`](docs/test-results.md) and local triage accuracy in [`docs/accuracy-report.md`](docs/accuracy-report.md).

Remote AI calls redact secrets permanently and pseudonymize personal data (emails, IPs, usernames, hostnames) with reversible placeholders; remote verdicts are floored by the local engine so they cannot lower risk.

## Third-party

- Fonts: [Schibsted Grotesk](https://fonts.google.com/specimen/Schibsted+Grotesk) and [JetBrains Mono](https://www.jetbrains.com/lp/mono/) via Fontsource (SIL Open Font License).
- Icons: [Lucide](https://lucide.dev) (ISC License).
- Built with React, Vite, Fastify, better-sqlite3 and Zod.
