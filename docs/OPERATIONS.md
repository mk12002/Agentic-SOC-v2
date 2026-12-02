# Operations runbook - CyberDome for NAM

How to run, configure, monitor and administer the platform in NAM's environment. Everything here applies to the
**NAM product scope** (`SOC_PRODUCT_SCOPE=nam`, the build's default): NAM's tools, the CyberDome modules (Dome
Connect, Dome Graph, Dome Agents, Dome Score, Dome Comply, the pilot scorecard) and the platform essentials (cases,
approvals and actions, the autonomy policy, the AI gateway and its usage policy, watch lists, ownership,
notifications, reports, access, audit). Where the inherited modules of the platform core still show through (the
`full` scope), it is said so. Architecture: [ARCHITECTURE.md](ARCHITECTURE.md); the AI and its guardrails:
[AI_AND_AUTONOMY.md](AI_AND_AUTONOMY.md); deploying into NAM's environment: [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md).

## Run

| Task | Command |
|---|---|
| API + console | `python -m soc_platform serve` (or the `api` container) |
| Scheduled jobs | Built into `serve` (on by default). For a dedicated service set `SOC_EMBEDDED_SCHEDULER=0` on the API and run `python -m soc_platform scheduler` (the `platform-scheduler` container). Any number of schedulers is safe. |
| Run every job once | `python -m soc_platform scheduler --once` |
| Create schema | `python -m soc_platform init-db` - run with the **schema owner's** credentials (production: the `platform-migrate` service / the `init-db` init container). With `SOC_DB_RUNTIME_ROLE` set it then grants that role read / write, an append-only audit log and no schema rights; the running platform signs in as that role with `SOC_SCHEMA_MANAGE=0` (it only checks the tables exist) |
| Verify the audit chain | `python -m soc_platform audit verify [--anchor SEQ:HASH ...]` - recompute the whole chain; each `--anchor` is a head shipped earlier to the log pipeline (`audit.anchor` lines) that must still be there; exit 1 on any mismatch |
| Re-encrypt stored files | `python -m soc_platform blobs reencrypt` - seal legacy plaintext and re-encrypt every stored e-mail / report under the newest `SOC_DATA_KEY`, after which an old key can be removed |
| Demo on fixtures | `python -m soc_platform demo` |
| Start a demo again from nothing | `python -m soc_platform reset-demo [--yes]` (server stopped; refuses in prod; demo databases only - the audit log goes too) |
| Check the settings and the connector configuration | `python -m soc_platform config check [FILE] [--no-env]` - every problem in the `SOC_*` settings and in the connector configuration, each with how to fix it; exit 1 on errors |
| Check a tool before it goes live | `python -m soc_platform preflight NAME ... \| --all` (also the *Preflight* button on Integrations) |
| Check every module has the tools it needs | `python -m soc_platform capabilities [--check] [--json] [--config F]` (also `GET /api/v1/capabilities`): what each switched-on tool provides and, per module in scope, any required capability no tool provides (`--check` exits 1) - the readiness check of an onboarding |
| Export / compare / import the configuration | `python -m soc_platform config export [--out F]`, `config diff F`, `config import F --by EMAIL` (import = a proposal approved in the console) |
| Add a tool | A plain REST tool: a definition file in `config/connectors.d/` (example in `config/connectors.d/examples/`), checked with `python -m soc_platform connector validate FILE`, then switched on like any tool. Anything else: `python -m soc_platform connector new NAME --category CAT --tool "Vendor Product"`, then `connector check NAME` |

`serve` and `scheduler` refuse to start when `config/connectors.yaml` has errors (a misspelled tool, key or stage,
broken YAML): those used to be ignored silently. A live tool whose secret is missing does *not* stop a start - it is
isolated and shown on Integrations, and every other tool works.

They also refuse to start when a `SOC_*` setting cannot be read - a word where a number belongs (`SOC_API_WORKERS=four`),
a value out of range, an unknown choice (`SOC_ENVIRONMENT=production`), a malformed URL, JSON, CIDR, domain or key -
and in production when sign-in is not Entra, step-up MFA is off, there is no encryption key, the database is SQLite
or its URL does not verify the server certificate (`sslmode=verify-full` or `verify-ca`), or a model provider is set
without an approved https endpoint. An Entra or live-tool deployment that does not set `SOC_ENVIRONMENT` at all is
refused too (it would otherwise run as `dev`, with those protections off); the container image defaults to `prod`.
Development sign-in (`SOC_AUTH_MODE=dev`) is refused with `SOC_CONNECTOR_MODE=live`, and every tool switched live by
any route is isolated while it is on: anyone who reaches the port can mint a token with any role, so it only ever
drives fixtures. A `SOC_DEV_JWT_SECRET` shorter than 32 characters is refused. The message lists every
problem with its fix; before, the first bad value stopped the start with a bare conversion error, and some were read
only later, mid-request. A setting name the platform does not know is reported with the nearest real one
(`SOC_RAW_RETENTON_DAYS` - did you mean `SOC_RAW_RETENTION_DAYS`?) instead of being ignored silently.

Environment: see `.env.example`. Secrets are read from `<NAME>_FILE` (vault mount) or `<NAME>`.

## LLM (optional)

Everything works without an LLM. To enable narratives, deep analysis and prompt-planned reports with Azure AI
Foundry (verified live):

```
SOC_LLM_PROVIDER=azure_foundry
SOC_LLM_ENDPOINT=https://<resource>.services.ai.azure.com/openai/v1
SOC_LLM_API_KEY=<key>                      # or SOC_LLM_API_KEY_FILE=/run/secrets/llm_key
SOC_LLM_DEPLOYMENT=gpt-4.1-mini            # the default model; SOC_LLM_DEPLOYMENT_SMALL for routine narrative
SOC_LLM_MODELS=gpt-4.1-nano,gpt-4.1-mini,gpt-4.1   # the models offered per feature (name=deployment if they differ)
SOC_LLM_APPROVED_ENDPOINTS=https://<resource>.services.ai.azure.com/openai/v1   # anything else is refused
SOC_LLM_MODEL_VERSION=gpt-4.1-mini         # pins, one per model, comma-separated; another version is logged as a mismatch
SOC_LLM_MONTHLY_TOKEN_BUDGET=50000000      # the starting monthly budget; administrators change it on the AI usage screen
```

**Budgets and limits are set by administrators on the AI usage screen** (*Govern -> AI usage*): the monthly and daily
token budgets, per-person hourly / daily limits (with role and person overrides; 0 = no model text for that person),
and per feature the model (by name, from `SOC_LLM_MODELS`), the longest answer and on/off; *Check which models
answer* confirms which listed models the endpoint serves. Each change is versioned and audited and applies to
the next model call. Over a limit the platform answers without the model and tells the person why. The same screen
shows use and cost per feature and per person and advises small or large per feature from measured quality figures.
Details: [AI_AND_AUTONOMY.md](AI_AND_AUTONOMY.md) (features, budgets, where the model may run for NAM).

**An organisation's own LLM gateway** (one internal endpoint in front of Claude, Gemini and OpenAI models) is a
configuration change, not a code change - full walkthrough in [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md) section 6. For NAM the
model runs in NAM's environment or an Indian cloud region, or is off (CLAUDE.md §0.4, rule 8):

| Setting | Default | Meaning |
|---|---|---|
| `SOC_LLM_PROVIDER` | `none` | `openai_compatible` for a gateway exposing `/v1/chat/completions`; `anthropic` for one exposing the Claude Messages API |
| `SOC_LLM_AUTH_HEADER` / `SOC_LLM_AUTH_PREFIX` | `Authorization` / `Bearer ` | header and prefix carrying `SOC_LLM_API_KEY` (openai_compatible) |
| `SOC_LLM_EXTRA_HEADERS` | empty | JSON object of fixed, non-secret headers the gateway requires |
| `SOC_LLM_MAX_TOKENS_FIELD` | `max_tokens` | request field carrying the answer cap; `max_completion_tokens` for gateways / models that need it |
| `SOC_LLM_CA_BUNDLE` | empty | CA file for an internally issued gateway certificate |
| `SOC_LLM_JSON_MODE` | `1` | `0` when the gateway or model rejects `response_format`; JSON is then requested in the instructions |
| `SOC_LLM_SERVER_FALLBACK` | `1` | `anthropic` only: `0` if the gateway does not pass the Claude API's beta refusal fallback through |
| `SSL_CERT_FILE` | empty | CA bundle for every outbound TLS connection (connectors to internal consoles too) |

**Choosing the provider in the console** (*AI usage -> AI integration*, administrators, step-up MFA): Off, the
organisation's in-house LLM gateway through its SDK with a service account, OpenRouter, an OpenAI-compatible endpoint,
Anthropic or Azure AI Foundry. Once saved, the console's choice wins over `SOC_LLM_PROVIDER`. Credentials are sealed
with `SOC_DATA_KEY`, never shown again, stored per provider, and audited by name only; endpoints come only from
`SOC_LLM_APPROVED_ENDPOINTS`. An optional expiry date gives a finding three days before. *Test connection* checks
every step (SDK, credentials, model list, an answer that passes the evidence check, token usage) and names the fix. A
refused credential is logged `auth_error` and raises a high finding that clears after a successful test.

| Setting | Meaning |
|---|---|
| `SOC_LLM_GATEWAY_SDK` | the Python module of the in-house gateway's SDK (it exposes `Session`); never written in the repo |
| `SOC_LLM_GATEWAY_SESSION_ARGS` / `_CHAT_ARGS` / `_SYSTEM_ARG` / `_MAX_TOKENS_ARG` / `_MODELS_CALL` | how the SDK is called (JSON / names) |
| `SOC_LLM_GATEWAY_AUTH_TOKEN` / `_SESSION_TOKEN` (`_FILE`) | the service account, when it is set from the vault rather than the console |

**Model versions** (*AI usage -> Model versions*): no version is hard-coded. A chosen model follows its line; the
`llm_catalogue` job reads the provider's models every 6 hours and moves a line to a newer version in the same
generation once it passes the platform's check (grounded JSON, valid citations, no invented figure); a new
generation waits for an administrator's *Approve*; *Roll back* returns a line and blocks the version. A feature can be
pinned (*newest* off) and automatic upgrades switched off in the AI usage policy.

Check: `GET /api/v1/llm/status`; live test: `SOC_LIVE_LLM=1 pytest soc_platform/tests/test_live_llm.py` (costs
tokens). Prompts (redacted) and responses are kept for `SOC_LLM_LOG_RETENTION_DAYS`.

## Jobs

| Job | Default interval | Does |
|---|---|---|
| inventory | 1 h | read the device and people baseline (directory export) and the control tools' inventories (EDR agents, DLP agents, disk encryption) - first on a fresh start, so hosts that later events only name resolve onto these records |
| incident | 5 min | ingest alerts pushed by the SIEM (generic webhook) and any incident-capable tool, cluster, investigate; commit the cases, then add the model's explanations in parallel. Cross-tool cases are never reassessed here (the `crosstool` job owns them) |
| dlp | 5 min | read the directory, sign-in risk, agent and encryption inventories and the DLP incidents; judge each new incident (computed disposition), open cases for escalations; commit in batches, then investigate each new alert with read-only look-ups and store the model's own decision per alert (at most `SOC_DLP_AI_MAX_PER_RUN`); demote a decision type whose agreement with analysts slipped; open a breach assessment for every DLP case with personal data |
| crosstool | 5 min | join each person's signals from the tools (DLP alert, risky sign-in, a control off on the sending device, an endpoint alert, a privileged group): one case per person where two or more tools agree, severity from how many agree; recommend revoke sessions / require MFA, and isolation when three or more agree (nothing runs by default) |
| config_snapshot | 24 h | read the configuration of every tool that exports it; keep a new snapshot when it changed; a change outside a recorded change window is reported on tool health |
| posture | 1 h | read what each tool reports about its own health (certificates, jobs, directory import); store the day's posture score |
| intelligence | 10 min | risk + correlation + drift, insight narration |
| weekly_reports | 7 days | the CyberDome weekly CISO brief (Word), in Reports |
| retention | 24 h | prune raw payloads / emails / prompts / access log / old telemetry events per policy |
| self_check | 1 h | platform consistency checks (see below) |
| notify | 1 min | send new findings at or above the threshold to the configured Teams / Slack / webhook channels; retry failures |
| posture_snapshot | 6 h | the executive view's headline figures for the day (one row per day in `executive_snapshots`, with the Dome Score's domain scores and penalty counts so its trend can be restated after a re-baseline) |
| llm_catalogue | 6 h | read the model provider's models; move each followed model line to its newest checked version in the same generation; raise findings for a new generation awaiting approval, a failed check, a model being retired, AI credentials expiring or expired |
| actions | 1 min | run approved actions still waiting (e.g. approved by policy inside a job item, or left by a stopped process); mark any action stuck in `executing` longer than `SOC_ACTION_STUCK_SECONDS` (900) as `unverified` with a high finding - never re-run it |

When several jobs are due at once (first start) they run in this order: inventory first, so the hosts that later
events only name resolve onto the baseline's records (found by running the demo: a laptop first created from an
event could not be matched with confidence to its directory record). `GET /api/v1/jobs` lists only the jobs of the
scope; the inherited `vulnerability`, `phishing`, `follow_up` and `daily_report` jobs are not scheduled in the NAM scope. Intervals: `SOC_JOB_<NAME>_SECONDS` (`SOC_JOB_NOTIFY_SECONDS` for notify, `SOC_JOB_ACTIONS_SECONDS` for actions). Every run is recorded (`GET /api/v1/jobs`, Integrations screen). A job
failing 3 runs in a row is marked **dead_letter** and raises a high insight; fix the cause and use
*Run now* / `POST /api/v1/jobs/{name}/run`. Jobs are idempotent, so replays never duplicate incidents or actions.

**How an action reaches a tool.** The tool call never runs inside an open database transaction: `executing` and its
audit record are committed first, then the tool is called, then the outcome and its audit record are committed. So
no lock (the audit chain's included) is held while a tool answers, and an action that reached a tool is always on
record. If the process or the database fails during the call, the action stays `executing`; the actions job then
marks it **unverified** and raises "Action outcome unknown" - check the target in the tool's own console and note
the result on the case. Autonomous actions approved by the policy inside a job are run right after the job commits;
if the kill switch came on in between, they go back to waiting for a person.

**Deferred explanations.** The incident and cross-tool jobs decide verdict, severity, evidence and recommendations
without the model, commit, and only then ask the model for the written explanations, all of a run's cases at once
(`SOC_LLM_CONCURRENCY`). A case is usable seconds earlier; its page says "the written explanation is being prepared"
until the model's text arrives. If a run stops between the two steps, the next run finishes the explanations
(cases created in the last 7 days).

## Executive view, Needs immediate attention, Dome Score baseline

* **Executive view** (`#/executive`, `GET /api/v1/executive?days=7|30|90&tz_offset_minutes=`): the CISO's screen only
  (role `ciso`, Entra app role `SOC.CISO`; it reads every screen and changes nothing). Headline figures against the
  period before, the agenda by real due date in the viewer's day (response targets: critical 4 h, high 1 day, medium
  3 days; approvals per case; tuning rules ending; tools not delivering; AI credentials expiring), and the detail
  sections. In the NAM scope the vulnerability, phishing and third-party sections are not shown. *Write a brief*
  (`POST /api/v1/executive/brief`) narrates only these figures; without a model the platform writes it.
* **Needs immediate attention** (`GET /api/v1/dashboard/urgent`): open incident, phishing and DLP cases from the last
  `SOC_URGENT_WINDOW_HOURS` (24; 1-168) with no owner that are critical, or high with an urgency signal on the person or
  host; attack findings. Fixed rules, never the model. Gauges `soc_urgent_waiting`, `soc_urgent_oldest_wait_minutes`;
  alert `SocUrgentUnattended` (an item waiting over an hour).
* **Dome Score baseline** (`#/dome-score`, `/api/v1/dome-score/*`): one lead (all domains, step-up MFA) fixes the
  first baseline - manual, or the published formula's suggestion from the setup answers the lead confirms - weights
  5-40 adding to 100; the weights are then locked. A re-baseline needs a reason and a different lead; it is the same
  proposal as *Weights* on the Dome Score screen (`/api/v1/posture/weights`), and every approval is a new baseline
  version. The trend is recalculated under the weights in force; the archive keeps each day as reported.

## Notifications

Findings at or above a severity are pushed to where people already are.

```
SOC_NOTIFY_WEBHOOKS=teams|https://<tenant>.webhook.office.com/...,slack|https://hooks.slack.com/services/...,json|https://siem.example/hook
SOC_NOTIFY_MIN_SEVERITY=high          # informational | low | medium | high | critical
SOC_PUBLIC_URL=https://soc.example    # optional: messages link to the console
```

* Destinations come only from this setting and must be `https://` (`http://` only to localhost for testing).
* Each finding is sent once per channel; an escalation to a higher severity is sent again.
* Operational alerts are findings too, so a dead-lettered job, break-glass use, a failing self-check and the LLM
  budget reach the channel as well.
* A failed delivery is retried every run, up to 5 attempts, then left recorded as failed. The `notifications`
  table stores the channel as `kind:host` only - the webhook URL (which contains its secret) is never stored or
  shown.
* Check: Integrations → *Notifications* card, or `GET /api/v1/admin/notifications` (auditor / admin, all-domain scope).
* Prove a channel: **Send test message** on that card, or `POST /api/v1/admin/notifications/test` (`manage_connectors`:
  admin or automation admin). One marked test message per channel, a result per channel; audited as `notify.test`
  and not counted as a delivery.
  The webhook URLs carry their own credentials: keep them in the vault and mount them as `SOC_NOTIFY_WEBHOOKS_FILE`.

## Resilience settings

| Setting | Default | Purpose |
|---|---|---|
| `SOC_LLM_TIMEOUT_SECONDS` / `SOC_LLM_TIMEOUT_LARGE_SECONDS` / `SOC_LLM_CONNECT_TIMEOUT_SECONDS` | 30 / 120 / 10 | Read timeout for smaller models / routine text (short) and larger models / reports (long answers, ~2,000 tokens) calls; connect timeout. One retry on 429 / 5xx |
| `SOC_LLM_BREAKER_FAILURES` / `SOC_LLM_BREAKER_SECONDS` | 3 / 60 | Circuit breaker: skip the model after repeated failures, answer from the deterministic path |
| `SOC_LLM_CONCURRENCY` | 4 | Model calls in flight at once for batches (finding narratives, report sections); keep under the provider's rate limit |
| `SOC_BRIEF_CACHE_SECONDS` | 900 | Reuse an unchanged situation brief |
| `SOC_LLM_EXPLAIN_AUTO_CLOSED` | 0 | 1 = the model also explains reports that auto-close |
| `SOC_JOB_CROSSTOOL_SECONDS` | 300 | interval of the `crosstool` job |
| `SOC_PRODUCT_SCOPE` | nam | What this deployment offers (`core/scope.py`). `nam`: CyberDome for NAM - NAM's tools (Forcepoint DLP, Silverfort, Trend Micro, Trellix ePO, the directory export, ServiceNow / Jira / ownership CSV, the generic SIEM / SOAR webhook) and their modules, plus the platform essentials. `full`: every inherited module too (phishing and its ML engine, vulnerability management, cloud posture, shadow IT, supplier risk, ATT&CK coverage, the earlier estate's tools). Out of scope = not listed, built or synced; jobs not scheduled; routes 404; screens hidden; report sections not offered. No data changes when it is switched |
| `SOC_EMBEDDED_SCHEDULER` | 1 | The API server runs the scheduler itself; 0 when a separate scheduler service runs the jobs |
| `SOC_SCHEDULER_START_DELAY` | 5 | Seconds after start-up before the built-in scheduler begins |
| `SOC_SCHEDULER_STALE_SECONDS` | 180 | No scheduler heartbeat for this long: `/health` reports `stale` and every screen shows "Scheduler stopped" |
| `SOC_SCHEDULER_LIVENESS_FILE` | unset | A scheduler-only process touches this file every 30 s while its threads are alive, for an orchestrator's liveness probe (the Kubernetes package uses `/tmp/soc-scheduler.alive`) |
| `SOC_SCHEDULER_STUCK_SECONDS` | 1800 | A job running longer than this: `/health` reports `stuck` and every screen shows "Scheduler stuck (job)" |
| `SOC_SYNC_LOCK_WAIT_SECONDS` | 120 | A sync of a tool stream that another replica is already syncing waits this long for it to finish, then continues from its checkpoint (or skips, saying so) |
| `SOC_JOB_LEASE_SECONDS` | 120 | A job's lease, renewed every third of it while the job runs: how long a job whose scheduler died waits before another scheduler takes it (30-86400) |
| `SOC_STORE_RAW_PAYLOADS` | 0 | Keep each record's original vendor payload, encrypted, in the blob store for `SOC_RAW_RETENTION_DAYS`. Off by default: the normalised record and the vendor deep link are kept; originals add a write per record and grow with event volume |
| `SOC_BLOB_STORE` | file | Where reported e-mails and reports are stored: `file` (`SOC_RAW_PAYLOAD_DIR` / `SOC_REPORT_OUTPUT_DIR`; one host or a shared volume) or `database` (PostgreSQL; every replica, covered by the database's HA and backups). `config check` warns about `file` in production. Move existing files with `python -m soc_platform blobs migrate` (HIGH_AVAILABILITY.md section 5) |
| `SOC_SELF_CHECK_CONFIRM_SECONDS` | 2 | The self-check re-runs a failing check before alerting |

Failure behaviour for each dependency: [FAILURE_MODES.md](FAILURE_MODES.md). Model budgets:
[AI_AND_AUTONOMY.md](AI_AND_AUTONOMY.md).

## Sample estates

`scripts/build_estate_variant.py OUT --seed N [--scale X] [--messy] [--handoff | --amc]` generates a different
organisation (`--amc`: an Indian asset manager - fund-house departments, investor database, registrar and custodian; names,
machines, IP plan, volumes - the NAM tools' fixtures included) with its own tenant connector settings (`fixtures/settings.json`). `--messy`
adds what a real tenant has and a demo does not: event volume (sign-ins, DNS, low-severity EDR alerts, more findings),
accented and non-Latin names, renamed users, leavers with live devices, re-imaged and stale machines, hostname case
and FQDN differences between tools, missing and null optional fields, epoch-millisecond times, ServiceNow custom
fields and a CVE no feed knows. Run the platform on it
with `SOC_FIXTURES_DIR=OUT/fixtures SOC_SUPPLIERS_FILE=OUT/suppliers.yaml SOC_ORG_DOMAINS=<org>`, and the browser tour
with `SOC_TOUR_ESTATE=OUT/estate.json`.

## Testing on PostgreSQL and across time

- **PostgreSQL (the production engine):** `SOC_TEST_POSTGRES=postgresql://user:pw@host:port/postgres pytest
  soc_platform/tests` runs the whole suite on PostgreSQL. Each test database becomes a fresh PostgreSQL database.
  Without a server, `pip install pgserver` gives an embedded one. The normal SQLite run already enforces
  PostgreSQL's rules: text wider than its column, 32-bit integer overflow and NUL characters fail the test. So bugs
  that only production would show are caught on every run.
- **Time travel (tests only):** `SOC_CLOCK_OFFSET_SECONDS` moves the platform clock forward. It is ignored when
  `SOC_ENVIRONMENT=prod`. `test_time.py` uses it to check:
  - SLAs falling due, with every screen agreeing at each point in time
  - the token budget rolling over at the month boundary
  - retention pruning old mail while keeping mail of open cases
  - risk decay
- **Schema upgrades:** start-up creates new tables and adds new *optional* (nullable) columns to existing tables,
  on SQLite and PostgreSQL. On PostgreSQL it also widens any text column that the model defines wider than the
  table. All of this is safe and loses no data. Columns are never narrowed, renamed or dropped automatically; a new
  required column is logged as needing a scripted migration. `test_schema.py` checks it on both engines.
- **Accessibility:** the browser tour runs axe-core (WCAG 2.1 A/AA) on every screen in both themes. Serious and
  critical findings fail the tour.

## Platform self-check

`self_check` runs hourly (`SOC_JOB_SELF_CHECK_SECONDS`). It recomputes each shared figure through every code path,
resolves every stored reference, looks for duplicates re-runs must never create, and verifies the audit chain. A
failure raises a high-severity *Platform self-check* finding (resolved automatically when consistent again). On
demand: `GET /api/v1/admin/self-check` (auditor / admin, all-domain scope) or the card on the Integrations screen.

## Network edge (reverse proxy, rate limit)

The application's rate limit is per process. With several replicas, set the shared limit at the ingress / WAF
(both Kubernetes overlays do; HIGH_AVAILABILITY.md).

| Setting | Default | Meaning |
|---|---|---|
| `SOC_TRUSTED_PROXIES` | empty | Comma-separated addresses **or CIDR ranges** (`10.0.0.0/24`, the gateway subnet) of your reverse proxies / gateways. Before the go-live review a range never matched, so behind a gateway every analyst shared one rate-limit bucket and the logs held the gateway's address. Only a request whose direct peer is listed has its `X-Forwarded-For` read, and then the client is the **right-most** hop that is not itself a listed proxy (proxies append to the header, so its left-most entries are whatever the caller sent). The same peers' `X-Forwarded-Proto: https` turns on HSTS. List only real proxies. |
| `SOC_RATE_LIMIT_RPS` / `SOC_RATE_LIMIT_BURST` | 20 / 120 | Per-client token bucket, in process. Put a gateway / WAF limit in front for several replicas. |

## Server and database under load

Measured with `scripts/load_test.py` (a real server on the demo organisation, analysts clicking every 0.05-0.4 s,
the incident job replayed meanwhile): one server process reached 43 requests/s with every request queueing (median
276 ms even for `/health`); four processes served 128 requests/s to 40 analysts with medians of 5-56 ms and no error,
and 150 requests/s to 100 analysts with no error or timeout (laptop, SQLite; PostgreSQL 127 requests/s, also no error).
On its own each screen takes 6-50 ms. Real analysts click every few seconds, so this is several times a real SOC's
load. SQLite allows one writer at a time: under that load note and search writes waited up to seconds (p99), so use
PostgreSQL in production.

| Setting | Default | Meaning |
|---|---|---|
| `SOC_API_WORKERS` | 1 (`serve`), 4 (container image) | Server processes on the port. One process uses one CPU core; give one per core. Jobs stay safe with any number (database leases). |
| `SOC_API_THREADS` | 40 | Request threads per process |
| `SOC_DB_POOL_SIZE` / `SOC_DB_MAX_OVERFLOW` | 20 / 20 | Database connections per process (request threads, scheduler, access-log writer). PostgreSQL: keep `workers x (size + overflow)` under its `max_connections` |
| `SOC_DB_POOL_TIMEOUT` | 10 | Seconds a request waits for a connection; then it answers **503** with `Retry-After` (not a hang, not a 500). A locked SQLite database or an unreachable database also answers 503 |
| `SOC_DB_POOL_RECYCLE` | 1800 | Seconds before a connection is replaced. Connections are also checked before use, so a database restart or failover, or a firewall dropping idle connections, does not surface as errors |
| `SOC_DB_STATEMENT_TIMEOUT_SECONDS` | 300 in prod, else 0 (no limit) | PostgreSQL: the longest one SQL statement may run before the database cancels it, so a runaway query releases its connection and locks instead of holding them. Every statement is per page or per item, so a large backfill is never one statement. A production value of 0 is reported by `config check` |
| `SOC_DB_IDLE_TX_TIMEOUT_SECONDS` | 600 in prod, else 0 | PostgreSQL `idle_in_transaction_session_timeout`: a transaction left open by a stuck process is ended, so it cannot hold the audit chain's lock (and with it every audited write) for ever |
| `SOC_SCHEMA_MANAGE` | 1 | 0 = this process never changes the schema; it checks the tables exist and stops with "run init-db" otherwise. Production sets 0: the runtime role has no schema rights |
| `SOC_DB_RUNTIME_ROLE` | unset | read by `init-db`: the PostgreSQL role the platform runs as, granted read / write on every table, SELECT + INSERT only on `audit_log`, no schema rights |
| `SOC_ACTION_STUCK_SECONDS` | 900 | an action `executing` longer than this lost its process: marked `unverified` by the actions job |
| `SOC_SHUTDOWN_GRACE_SECONDS` | 20 | On SIGTERM (a deploy, `docker stop`) requests in flight get this long to finish; the scheduler service finishes the job in hand. The server then writes its last access-log rows and stops. Keep it below the orchestrator's grace period (compose: `stop_grace_period: 30s`) |
| `SOC_RISK_CACHE_SECONDS` | 300 | The user / host risk ranking (brief, Intelligence screen) is reused while the data it reads is unchanged - exact within a process, and this is the age limit for changes made by other processes. Ranking 22,000 entities took 9.4 s per request before; now 4.7 s once, then 20 ms |

## Connector sync and volume

| Setting | Default | Meaning |
|---|---|---|
| `SOC_WATERMARK_OVERLAP_MINUTES` (or a connector's `watermark_overlap_minutes` setting) | 30 | Event streams (DLP incidents, risky sign-ins, endpoint alerts, health reports) resume from the newest change time seen, minus this overlap: logs are indexed minutes late, and asking exactly from the mark would lose them. Re-read records are de-duplicated. A time more than an hour in the future (a device with a wrong clock) never moves the mark |
| `SOC_SYNC_MAX_PAGES` | 1000 | Pages one stream reads per sync. A larger backlog is not dropped: the stream keeps its place and the next sync continues (the sync report says `truncated`) |
| `SOC_RESOLUTION_AUTO_THRESHOLD` | 0.85 | Score at which a weak-hint host match merges without analyst review. 0.75 lets "same unique hostname and OS, nothing else" merge: on the 400-host stress estate the unresolved share fell from 5.4 % to 2.2 % with no false merge. Decide on the client's shadow-mode review queue; 0.6 is the floor |
| `SOC_CONNECTOR_RATE_SHARE` | 1 (5 in the compose file) | How many processes call the tools at once (API workers + a separate scheduler service). Each process holds its own request budget per tool, so each takes 1/N of it and together they stay within the rate the vendor allows |

Each page of a sync is committed as it is stored: an interrupted backfill resumes after its last page, and a long
sync never holds one database transaction open (on PostgreSQL a sync of tens of thousands of records once ran the lock
table out; on SQLite it blocked every other writer). One page is one savepoint; if it fails, the page is stored record
by record so one bad record is isolated, and 20 identical failures in a row stop the retries (a systematic fault).

**Records that do not match the vendor's documented shape** - a field as an object where text belongs, a single
object where a list belongs, a number as text, `"N/A"` for a list - are brought to that shape before they are parsed
(the shape is learned from the connector's own fixtures). The record is kept; only the unreadable field is emptied.
Each sync then logs one `connector.data_quality` warning naming the fields and how often (never their values), so a
vendor API change shows up instead of being absorbed. A record whose identifier is unusable is still refused with
the reason. Vendor times are read in every form vendors send (ISO 8601 with any fraction, offsets with or without a
colon, epoch seconds or milliseconds as a number or text); placeholder dates (`0001-01-01`, epoch 0) count as no
time, and a time more than 24 hours in the future (a device with a wrong clock, `9999-12-31`) is stored as seen now
with the vendor's value kept as `reported_time` - it would otherwise become the "latest observation" that every
risk figure decays from.

`scripts/measure_scale.py --scales 1,20,40 [--db postgresql://...]` builds messy estates of growing size (see Sample
estates) and reports, per stage, time and SQL statements, statements per synced record and the open review queue.
Measured on the platform core before the NAM modules (laptop, SQLite, full scope): 40x = 250 people, 192 laptops,
21,675 records - sync 149 s (about 146 records/s, flat from 20x), 29 statements per record at every size. The NAM
jobs (`dlp`, `crosstool`, `posture`) have not been measured at that scale yet: run `measure_scale.py` on a messy
estate before the pilot and record the figures here.

## Recording NAM's real responses (record-and-sanitise)

The demo fixtures are built from vendor documentation. To test against the shapes of NAM's real tenants, put a
tool in the **Recording** stage (Integrations -> Configure; it reads live and records, and offers no actions), or set
`SOC_RECORD_FIXTURES_DIR=<folder>` to record every live tool. Recordings go to `SOC_RECORD_FIXTURES_DIR`, else to
`recordings/` next to the raw payload folder. The pseudonyms are keyed with `SOC_RECORD_SALT` (random, at least 16
characters, never stored with the recording) or, when that is unset, with a key derived from `SOC_DATA_KEY` - so the
Recording stage needs no extra secret in production. Each recorded connector writes `<folder>/<connector>.json` in
the fixture format, sanitised as it is written: request headers and any token / secret / password / key field are
never recorded; people, accounts and machines become stable pseudonyms (keyed with the salt - not reversible); the
NAM's own domains and the host names under them are pseudonymised wherever they appear; internal IPs map into
10.250.0.0/16 and public ones into 198.18.0.0/15; ids keep their shape; free text becomes `[text, N chars]`. Vendor
vocabulary (severities, categories, states), timestamps, counts, file hashes and external (attacker) domains are
kept: they are what tests need. `_scan.json` lists anything still looking like an e-mail address or IP - review it,
and the files, before a recording leaves NAM. `SOC_RECORD_MAX_CALLS` (default 200) caps each file. Unset the
folder when done.

## Logs, traces and diagnostics

**What is recorded, and where**

| Record | Where | What it holds | Kept |
|---|---|---|---|
| Audit log | database, hash-chained | every change and decision: actions, approvals, policy and configuration changes, access grants, case work, agent recommendations, model use, exports. **Every successful write request leaves at least one event** - where a route's own code wrote none, a generic `api.<method>` event (who, which route, which ids) is added in the same transaction. | never pruned by the platform |
| Access log | database | every API request: who, method, path, status, latency, client address | `SOC_ACCESS_LOG_RETENTION_DAYS` (400) |
| Model calls | database (`llm_calls`) | every model call or refusal: feature, model chosen and size, who asked (or scheduled), prompt as sent (identities pseudonymised), answer, tokens, time, status, answer cap, statements the evidence check kept and removed **with the reason for each removal** | text `SOC_LLM_LOG_RETENTION_DAYS` (180), figures kept |
| Job runs | database | every scheduled or replayed run: outcome, attempts, error, summary | |
| Application log | stdout (and `SOC_LOG_FILE`) | one structured line per request, audit event, model call, outbound call to a tool (host and path - never the query string, headers or body), job start and end, CLI command, warning and error | your log collector's retention |

**One trace id ties them together.** Every API request gets one - the caller's `X-Request-ID` if it is a safe value
(8-64 letters, digits, `._:-`), else a new `req-...` - and every job run gets `job-<name>-...`, every CLI command
`cli-<command>-...`. It is returned in the `X-Request-ID` response header and stored on the access-log row, every
audit event, every model call and the job run, and printed on every log line.

**Diagnosing**: *Audit log* -> a row's *Trace* link, or `GET /api/v1/admin/trace/{id}`, shows everything that request
or job did in order: the request, its audit events, each model call with the prompt, the answer and what the evidence
check removed and why, and the job run. *AI usage -> Recent model calls* lists calls by feature and outcome
(`GET /api/v1/admin/llm/calls`, detail `/calls/{id}`). Both need `read_audit` with all-domain access. A user can quote
the `X-Request-ID` of a failing screen (browser developer tools) and the support engineer opens that trace.

| Setting | Default | Meaning |
|---|---|---|
| `SOC_LOG_LEVEL` | INFO | DEBUG, INFO, WARNING, ERROR |
| `SOC_LOG_FORMAT` | `json` in prod, `text` otherwise | JSON lines for a collector / SIEM; text for a console |
| `SOC_LOG_FILE` | unset | also write to this file, rotated at `SOC_LOG_FILE_MAX_MB` (50) keeping `SOC_LOG_FILE_BACKUPS` (10) |
| `SOC_LOG_CONFIGURE` | 1 | 0 = leave Python logging to the host (the test suite sets it) |

Log lines never carry secrets: values under keys that look like one (token, secret, password, key, authorization,
cookie, credential) are masked, long values are cut, and outbound calls are logged without their query string.
Forward stdout to the SIEM; alert on `level` WARNING / ERROR, `job.end` with status other than ok, `llm.call` with
status `error`, `connector.http` errors, `connector.data_quality` (a tool sent fields in an unexpected shape) and
`ingest.rejected` (alerts pushed by a SIEM were refused - the reasons are in the line and in the push response).
`server.start` / `server.stop` mark each process's life; `server.stop` reports `access_log_dropped` if any access-log
rows could not be written.

## Value scorecard

`GET /api/v1/value/scorecard?days=30` (and the Overview card) measures the benefit KPIs against the baseline. Before
the pilot, a lead records the baseline for each KPI - from ServiceNow and scanner history, and a short time study for
analyst effort - with its source (`PUT /api/v1/value/inputs`, `{"kpi", "kind": "baseline" | "target" | "measured",
"value", "note"}`). During the pilot, time-study figures are entered as `measured`; everything else is measured by the
platform. The monthly board pack and the CISO weekly brief include the scorecard. Definitions: [FEATURES.md](FEATURES.md), *Value scorecard*. NAM's own pilot KPIs are on the *Pilot scorecard* (below).

## Monitoring

* `/health` - anonymous callers get `{"status": "ok"}` only. Signed in (any role with read, or an auditor
  key): version, audit-chain state, kill switch, scheduler state (`running` / `stuck` / `stale` / `never`, number of
  live schedulers), and `capabilities` (`ok`, or `degraded` with the names of what cannot run - the top-level
  `status` then reads `degraded`; `/health/ready` is unaffected). The audit chain is fully re-hashed by the hourly self-check, which stores where it reached;
  `/health` re-hashes only the records added since, at most once a minute (the full pass on every call grew with
  the log and anyone could trigger it). A failed full pass stays reported until a later one succeeds. The last verified head is kept per database, and after
  a restore from backup the chain is re-verified from the checkpoint (or in full) before anything is reported broken.
* `/health/live` (liveness: the process answers, no database) and `/health/ready` (readiness: the database answers,
  503 + Retry-After otherwise) - for load balancers and orchestrator probes.
* `/metrics` - Prometheus: open cases, actions by status, insights, unresolved entities, per-stream sync age,
  kill switch, scheduler heartbeat age (`soc_scheduler_heartbeat_age_seconds`), audit chain
  (`soc_audit_chain_ok`), failing jobs (`soc_job_failing{job_name}`), break-glass uses in 24 h,
  `soc_capability_ok{capability}` (1 working, 0 broken, -1 off or not installed), `soc_urgent_waiting` and
  `soc_urgent_oldest_wait_minutes` (serious cases nobody has taken). Scrape with an
  **all-domain auditor service-account key**, as `X-API-Key` or as `Authorization: Bearer sk_soc_...` (what a
  ServiceMonitor can send). It carries every domain's counts, so a domain-scoped key gets 403.
* Kubernetes with the Prometheus Operator: `kubectl apply -k deploy/kubernetes/monitoring` adds the ServiceMonitor
  and the alert rules below (create the Secret `soc-metrics-key`, key `token`, holding the auditor key first).
* Every hour the self-check logs `audit.anchor` (the chain's head sequence and hash). Keep those lines in the log
  pipeline's write-once retention (SIEM / Log Analytics): someone able to rewrite the whole audit table and every
  hash still cannot match heads already shipped. Verify with `python -m soc_platform audit verify --anchor SEQ:HASH`.
* Integrations screen - connector state (healthy / stale / error / misconfigured), freshness per stream against
  its expected cadence, reconciliation, job runs, and - when a capability is broken - the **Platform capabilities**
  card (`GET /api/v1/admin/capabilities`): QR decoding, fuzzy hashing, the phishing ML engine and its models, YARA,
  each `ok`, `off`, `not_installed` or `broken` with the error, what is lost and the fix (also a red pill in the top
  bar, a `capability.broken` log line at start-up, a warning in `config check` and a high finding per host).
* Overview - enrichment latency (median/p95 per domain and per tool) and verdict-quality drift.

Alert on (deploy/kubernetes/monitoring/alerts.yaml has these rules): an API replica down, scheduler heartbeat
older than 10 minutes, `soc_audit_chain_ok == 0`, any break-glass use, `soc_kill_switch == 1` for 30 minutes, a job
failing for 30 minutes, any action `unverified`, `soc_connector_last_success_age_seconds` above 6 hours,
`soc_capability_ok == 0` for 10 minutes (`SocCapabilityBroken`), `soc_urgent_oldest_wait_minutes` above 60
(`SocUrgentUnattended`); also audit
events `*.processing_failed` with `final: true` (an item left to an analyst after its retries).

## Access management

* **Console sign-in (production):** `SOC_AUTH_MODE=entra` with `SOC_ENTRA_TENANT_ID` and `SOC_ENTRA_AUDIENCE`
  (`api://<app-id>`). The console runs the Entra ID authorization-code flow with PKCE itself (SPA redirect URI =
  the console's origin + `/`); `SOC_ENTRA_SPA_CLIENT_ID` / `SOC_ENTRA_SCOPE` override the client id and scope when
  the console has its own app registration. v2.0 (`requestedAccessTokenVersion: 2`) and v1 access tokens of the
  tenant are both accepted, with a minute of clock-skew leeway. An application's own token (client credentials: no
  delegated `scp`, or `idtyp=app`) is treated as a **service** - it never gets approve, policy or access permissions
  whatever app roles it holds. Step-by-step: [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md) section 4.
* The console keeps the access token for the browser tab only (sessionStorage): closing the tab ends it.
* Roles come from Entra app roles `SOC.<Role>` or `SOC.<Role>.<Domain>` (Domain = Dlp | Incident; the inherited Phishing
  and Vulnerability domains exist only in the full scope) plus platform grants (Access screen / `/api/v1/admin/roles`), which are time-bound and audited.
  Nobody can grant or revoke their own access, and a domain-scoped administrator can grant only their own domains.
  A **privileged** grant (lead, admin, automation_admin) must end within 90 days and takes effect only when a
  *second* administrator - not its proposer, not its recipient - approves it (Access screen *Approve* /
  `POST /api/v1/admin/roles/{id}/approve`): one administrator cannot make a second account of their own a lead.
  Prefer Entra PIM for standing privileged roles.
* **Each role keeps its own scope.** A user *sees* every domain any of their roles covers, but a permission counts
  only where the role that grants it applies. For example, `SOC.Lead.Dlp` plus `SOC.Auditor` reads all domains
  but approves data-protection decisions only, and a platform grant of auditor on all domains never widens a scoped lead.
  Decisions that span domains (the autonomy policy, compliance evidence export, correlated findings) need an
  all-domain role. `GET /api/v1/me` shows `role_scopes`.
* Step-up MFA: with `SOC_REQUIRE_MFA=1` (default in prod) approvals, policy, kill switch, access management and
  watch-list changes need a token whose `amr` contains `mfa` (or the Conditional Access auth context `SOC_MFA_AUTH_CONTEXT`).
* Service accounts: API keys (Access screen) - hashed, expiring (≤ 365 days), roles limited to analyst / auditor
  / automation_admin, and never able to approve, change policy or manage access. Shown once.
* Suspected compromise of an operator: `POST /api/v1/admin/revoke-sessions` (all their tokens become invalid);
  a single token: `POST /api/v1/auth/logout`.

## Ownership mapping (cloud resources and hosts the CMDB does not hold)

* API (the Cloud posture screen that carries it is not offered in the NAM scope): `GET /api/v1/ownership`, any reader; `GET /api/v1/ownership/export` as CSV).
  Changing it needs `manage_ownership` - the **lead**, **admin** and **automation_admin** roles; a person, never an
  API key.
* **Upload** (`POST /api/v1/ownership/upload`, body `content_b64`, `filename`, `note`, `dry_run`): .xlsx or CSV, 5 MB,
  10,000 rows. Columns (header, any case or spacing): `Resource` / `Hostname` / `Name` (wildcards) and / or
  `Subscription` / `Account` / `Project`, `Team` (required), optional `Owner`, `Environment`, `Criticality`, `Cloud`,
  `Resource type`, `Note`. `dry_run` returns every unusable row and the coverage (unowned misconfigurations and
  findings it would give an owner). An upload replaces the mapping as a new version and re-applies ownership to
  open items at once; case enrichment reads it whenever a host's owner is looked up.
* **Clear** (`POST /api/v1/ownership/clear`, body `reason`). Versions are kept (`ownership_mappings`).
* Precedence: ServiceNow and the `cmdb_csv` connector first; the mapping only where they give no team. Within the
  mapping: exact name > name pattern > subscription; ties go to the earlier row.

## Report style (templates, logo, brand, writing guide)

* *Reports -> Report style* (`GET /api/v1/reports/style`, any reader). Changing it needs `manage_report_style` - the
  **lead** and **admin** roles; a person, never an API key.
* **Upload** (`POST /api/v1/reports/style/upload`, body `content_b64`, `filename`, `note`): a Word template
  (.docx / .dotx), a PowerPoint template (.pptx / .potx, 16:9), a logo (.png / .jpg, at most 3 MB and 5000 px a side;
  re-encoded as PNG), a writing guide (.md / .txt, at most 8,000 characters), brand settings (`brand.json` /
  `brand.yaml`: organisation, primary, accent, font, classification, footer, guide), or a `.zip` style pack with any
  of them (one per kind). Files up to 15 MB. Refused: macro-enabled files (.docm / .dotm / .pptm / .potm, or a
  `vbaProject.bin` inside), XML parts declaring a DTD or entity, Office files or packs unpacking to more than 60 MB,
  4:3 deck templates. A pack is applied as one version or not at all.
* **Brand** (`POST /api/v1/reports/style`): `organisation`, `primary` / `accent` (six hex digits), `font`,
  `classification`, `footer`, `guide`, `note`. `POST /api/v1/reports/style/remove` (`slot`: word, deck, logo, guide)
  and `/reset` (back to the house style) are new versions too. Every change is audited (`report_style.changed`).
* **Preview**: `GET /api/v1/reports/style/preview?format=docx|pptx` - a sample in the style in force; nothing stored.
* With a Word template, its own fonts and paragraph styles apply to Word reports (the brand font is used where there
  is no template, and on slides); the brand colours still colour the cover band, tiles and table headers. Heading
  styles a template lacks are added in the house form.
* Style files are kept in the database (`blobs`, under `report_style/`), encrypted with `SOC_DATA_KEY` like every
  stored blob, whatever `SOC_BLOB_STORE` is: every replica and the scheduler render with the same files, and
  `blobs reencrypt` re-keys them. A style file that cannot be read is skipped (that part uses the house style) and
  logged as `report_style.file_unreadable`; the report is still produced.

## Data protection, control coverage and posture

These modules read the data-protection stack: the directory export (the device and people baseline), Forcepoint
DLP, Silverfort, Trend Micro and Trellix ePO. All five connectors run in **fake mode only** for now: their endpoint
paths and response shapes are placeholders until each tool's version and licensed API are confirmed (every path is
a `<stream>_path` setting; `python -m soc_platform preflight NAME` lists what is still to confirm). None of them adds
an enrichment look-up or an alert kind to the incident workflow (Trend Micro alerts are their own kind, `edr_alert`).

**Jobs.** `inventory` (1 h, `SOC_JOB_INVENTORY_SECONDS`, first in the order), `dlp` (5 min, `SOC_JOB_DLP_SECONDS`), `crosstool` (5 min, `SOC_JOB_CROSSTOOL_SECONDS`) and `posture` (1 h, `SOC_JOB_POSTURE_SECONDS`) and `config_snapshot` (24 h, `SOC_JOB_CONFIG_SNAPSHOT_SECONDS`) - see the Jobs table.

**Settings.**

| Setting | Default | Meaning |
|---|---|---|
| `SOC_AGENT_SILENT_HOURS` | 24 | an agent that has not reported for this long, measured from the newest check-in its tool reported for any device, is "silent" |
| `SOC_INVENTORY_STALE_HOURS` | 48 | a device a tool's newest full read no longer lists, by this much, stops counting as listed by that tool (agent removed, object deleted) |
| `SOC_CERT_WARN_DAYS` | 30 | a certificate with this many days left (or fewer) is a warning |
| `SOC_CERT_CRITICAL_DAYS` | 14 | ... and with this many (or fewer) is critical; an expired one always is |
| `SOC_DLP_AI_MAX_PER_RUN` | 200 | per job run, at most this many DLP alerts are investigated and at most this many decided by the model (0 = none); the rest wait for the next run |
| `SOC_DLP_INVESTIGATION_SECONDS` | 20 | the time budget of one alert's investigation (look-ups and the model's planning) |

**Data protection (DLP)** - *Domains -> Data protection*; data scope `dlp`.

* `POST /api/v1/dlp/run` (`investigate`) reads the incidents and their context now and judges the new ones; the `dlp`
  job does the same on its schedule. A second run changes nothing.
* `GET /api/v1/dlp/summary`, `GET /api/v1/dlp/alerts?status=open|escalated|closed&limit=&offset=`,
  `GET /api/v1/dlp/alerts/{id}` (`read`): the queue, each alert with the numbered facts it was judged on, the computed
  disposition and its reasons, the AI's decision when there is one, and the analyst's ruling. The "rules to tune" list
  covers the 30 days up to the newest alert; every other count covers all alerts.
* `POST /api/v1/dlp/alerts/{id}/decision` (`investigate`; `outcome`: `close_benign` or `escalate`, `reason`): the
  analyst's ruling. Escalating opens (or joins) a data-protection case. A ruling given in the DLP tool itself is
  carried over as the analyst's outcome and is never written over one given here.
* The computed disposition is a published decision table (`domains/dlp/service.py:dispose`): escalate, close as
  benign, or "needs a person". Severity is the tool's own, raised only by what other tools corroborate. **Nothing is
  closed automatically in this version, at any stage.**
* Never closed automatically, whatever a later stage allows: high / critical alerts, privileged senders, a person or
  device on the block watch list, a device with a known-exploited vulnerability, a deception hit.
* The subject and file names are text the sender wrote. They are shown to the analyst and passed to the model inside
  a fence, as data. No rule reads them, so they cannot change an outcome or a severity.

**The AI investigator.** Each new alert is investigated once by the `dlp` job, and again on request
(`POST /api/v1/dlp/alerts/{id}/investigate`, `investigate`; the person's AI limits apply). The model chooses
read-only look-ups from a fixed menu - sign-in history, the sender's other DLP alerts, who else sent to the
destination, alerts and deception hits on the device, privileged-access events, open cases, watch lists - at most
5 look-ups in 2 rounds within `SOC_DLP_INVESTIGATION_SECONDS`. A name not on the menu is dropped. The look-ups read
what the platform already holds; none calls a tool. Without the model (off, refused, failing, or no usable plan) the
platform runs its own standard checks. The findings are numbered I1, I2 ... and shown on the alert; the AI's decision
may cite them; the computed disposition never reads them. Model feature: `dlp.investigate` (small, scheduled).
Audited as `dlp.investigated`.

**Rule changes for the DLP tool** - the card at the foot of *Data protection*; `GET /api/v1/dlp/tuning`.

* Suggestions are computed from analysts' rulings in the 30 days up to the newest alert: a rule closed as benign at
  least four times in five gets one suggestion - exclude the destination most closures share, or raise its match
  threshold above every closed alert - when the preview allows it. A rule with a change in progress or made gets
  no other suggestion.
* `POST /api/v1/dlp/tuning/preview` (`rule`, `kind`: `exclude_destination` / `raise_threshold`, `params`) shows what
  the change would have hidden among the rule's alerts in the last 90 days and stores nothing.
* `POST /api/v1/dlp/tuning` (`tune_detections` in `dlp`: a lead, in person) proposes it. **Refused** - at proposal and
  again at approval - when it would have hidden an alert an analyst escalated, an alert with personal data in bulk, a
  high or critical alert, an alert on the never-automatic list, or nothing at all.
* `POST /api/v1/dlp/tuning/{id}/approve | reject` (a second lead; rejecting your own proposal withdraws it), then
  `.../applied` (`manage_connectors`: an engineer, with the change's `reference`) once the change was made in the DLP
  tool. **The platform never edits a rule in the tool.**
* An applied change is checked on read: the newest configuration snapshot of the DLP tool since the change shows it
  (or not), and the number of alerts the change should have stopped that still arrived.

**Configuration snapshots** - *Insight -> Dome Connect · changes*; `GET /api/v1/config-snapshots`,
`GET /api/v1/config-snapshots/{id}`.

* Tools that export their configuration (now: Forcepoint DLP rules, Silverfort policies, Trellix ePO policies; paths are
  placeholders like the rest of these connectors, setting `config_path`) are read in full by the `config_snapshot`
  job; a new snapshot is kept only when something changed. Tools that cannot are shown as "not exported".
* `POST /api/v1/config-snapshots/{tool}/before-change` (`reference`, `note`), make the change in the tool, then
  `.../after-change`: the difference field by field and the Dome Score before and after. `.../take` snapshots now.
  All need `manage_connectors` (an engineer, in person) and are audited (`config.snapshot`).
* A difference between two snapshots is a *recorded change* when it is a change's after-change snapshot or falls
  inside an open change window; otherwise it is *unplanned* and shows on tool health (last 7 days).

**How far the AI is trusted** - shown at the foot of the Data protection screen; `GET /api/v1/decisions` (`read`).

* A decision type is narrow (`dlp.email`, `dlp.web`, `dlp.removable_media`, `dlp.other`) and each has its own stage:
  `shadow` (the AI decides, nothing happens, its decision is stored beside the computed one and the analyst's),
  `recommend` (its decision is pre-filled for the analyst; overruling it needs a reason). `decide` is **refused in
  code** in this version.
* `PUT /api/v1/decisions/{type}/target` (`approve_policy` in `dlp`: a lead, in person; `agreement_percent` 50-100,
  `min_sample` 20 or more): the agreement the AI must reach with analysts, over how many decided alerts. There is no
  default: until the SOC lead sets one, nothing can be promoted.
* `POST /api/v1/decisions/{type}/stage` (`stage`, `reason`): moving up proposes a promotion - refused unless the
  measured agreement meets the target - which a second lead approves with
  `POST /api/v1/decisions/proposals/{id}/approve` (agreement is measured again then) or `.../reject`. Moving down
  takes one lead and is immediate.
* The `dlp` job demotes a type by itself when, over the newest decided alerts since its promotion, agreement falls
  below the target or the mix of its outcomes shifts (PSI above 0.25).
* The model feature is `dlp.disposition` (small, scheduled): switch it off, cap it or choose its model on *AI usage*.
  With the model off, refused or failing, no AI decision is stored and every other figure is identical.
* Every AI decision is stored with its decision type, stage, model, prompt version, a hash of the facts it was
  given, its outcome and cited reasons (`ai_decisions`), and audited (`decision.recorded`).

**Coverage and tool health** - *Insight -> Coverage and tool health*.

* `GET /api/v1/dashboard/control-coverage` (`read`): every device of the baseline checked against each control that
  applies to it (EDR agent: every device; DLP agent reporting and disk encryption: workstations). A device is covered
  only when every expected control is in place and reporting. Also listed: devices a tool sees that the baseline
  does not, and controls not measured because their tool is not connected (never counted as missing). Devices short
  of a control are ranked by the DLP alerts with personal data on them and their main user (that figure is shown only
  within `dlp` scope).
* `GET /api/v1/dashboard/tool-health` (`read`): findings from what each tool reports about itself - certificates,
  sync and deployment jobs, the directory import, silent agents - each with the next step. A tool that reports none of
  this is shown as "not reported", never as healthy. Days to expiry and lateness are counted from the tool's own
  newest report.

**Posture score and the CISO view** - *Operate -> Dome Score* (the home screen of an all-domain user in the NAM
scope); needs all-domain scope.

* `GET /api/v1/dashboard/posture`, `GET /api/v1/dashboard/ciso` (`read`, all domains). The score's formula is in
  `intelligence/posture.py`; it is version `v1-draft` and **its weights are a draft to be agreed with the CISO** (the
  API and the screen say so). Domains no connected tool can measure (privileged access, web) are "not measured" and
  left out of the mean. Each response carries the factors, so the score can be recomputed by hand.
* The `posture` job stores one score per day (`posture_snapshots`); the change shown is between the oldest and the
  newest stored day of the last 30. Until two days are stored, no change is shown.
* **What would raise the score most** (`levers`): every reduction with the points the whole score would regain if it
  were removed - a domain factor by its domain's share of the measured weight, a whole-score penalty in full - and the
  screen where it is fixed. An upper bound: a domain held at 0 or 100 regains less.
* **Why the score moved** (`movement`): today's computed score against the oldest stored day of the last 30, per
  domain, with each domain's contribution; the rest is the whole-score penalties and which domains are measured.
* The view also carries the DLP week (the 7 days up to the newest alert against the 7 before; the share the computed
  check would not close), the people with the most escalated DLP alerts in 30 days, every decision type's stage and
  agreement, configuration changes, governance (the audit chain as last verified by the self-check, approvals
  waiting, kill switch, autonomy policy version, the model's use in 30 days) and personal-data escalations awaiting a
  person's reportability decision.
* **In plain words**: written by rule from the computed figures (P1, P2 ...) on every load; *Explain with AI*
  (`POST /api/v1/dashboard/ciso/explain`, the person's AI limits apply; feature `posture.explain`, small) has the model
  write it from the same figures, every statement cited, uncited statements and figures removed.
* **Reports**: *Weekly brief* (`cyberdome_ciso_weekly`, Word) and *Board report* (`cyberdome_board_monthly`,
  PowerPoint) are standard reports built from the same document; report sections `posture`, `control_coverage`,
  `tool_health`, `data_protection`, `ai_autonomy`, `config_changes`, `governance`.

**Cross-tool cases (M8)** - `GET /api/v1/crosstool` (`read` in `incident`), `POST /api/v1/crosstool/run`
(`investigate`); the cards on the Dome Score screen; the cases themselves are incident cases.

* Signals are structured facts only: an escalated or personal-data DLP alert (Forcepoint), a high / critical risky
  sign-in within 24 h of it (Silverfort), a control off on the sending device (encryption, EDR or DLP agent), an
  endpoint alert on that device or by the person within 24 h (Trend Micro `alerts` stream, record kind `edr_alert`), a
  privileged group in the directory. Message text never counts.
* Rules: X1 risky sign-in + leak, X2 leak from a device with a control off, X3 endpoint alert + leak, X4 privileged
  person + personal data. A case needs two different tools; severity is high for 2, critical for 3 or more.
* One open case per person (`crosstool_cases`); new signals join it; a re-run adds nothing; a closed case is not
  reopened (a new one is).
* Actions go through `ActionService` and the policy: `identity.revoke_sessions`, `identity.require_mfa` (reversible,
  reverse `identity.release_mfa`) on Silverfort; `endpoint.isolate` on Trend Micro only when three or more tools agree,
  four-eyes always. All L2 (recommend) by default. The vendor calls are placeholders (fake mode) until the APIs are
  confirmed.

**Dome Score weights** - the *Score formula* card on the Dome Score screen; `GET /api/v1/posture/weights`,
`POST .../preview` (stores nothing), `POST /api/v1/posture/weights` (`document`, `reason`; a lead or automation admin
with all-domain scope), `POST .../{id}/approve | reject` (a second lead; the proposer may withdraw). The document holds
the five domain weights (0-100, whole numbers; 0 leaves a measured domain out) and five penalties (points per item and
a cap). Until a version is approved the built-in draft applies and every screen says so. Audited as
`posture.weights_*`; the daily score stores the version it used and "why it moved" says when the weights changed.

**Pilot scorecard (M13)** - *Operate -> Pilot scorecard*; `GET /api/v1/pilot`. DLP alerts reaching an analyst (the
week up to the newest alert), DLP alerts per day, outages found by users first (from the outage log), the share the
model decided, model cost per alert, AI agreement per decision type and re-checks of AI closures (reported apart).
`POST /api/v1/pilot/baseline/{kpi}` takes the current value as the baseline (week 2); `POST /api/v1/pilot/figures`
sets a baseline or target (`approve_policy`, all domains) - no target is preset. `GET | POST /api/v1/pilot/outages`
(`investigate`) is the outage log.

**Dome Comply (M12)** - *Govern -> Dome Comply*; `GET /api/v1/comply` (`read`, all domains).

* The control catalogue is a versioned document (`compliance_catalogues`): the built-in one is a DRAFT of control
  areas to be replaced or validated by NAM's compliance team; it quotes no clause. `GET | POST
  /api/v1/comply/catalogue`, `.../{id}/approve | reject` (two leads). Each control maps to evidence tests the platform
  computes (coverage, tool health, log retention, MFA policy for privileged accounts, recorded changes, DLP triage
  time, reportability decisions, report deadlines, audit chain) or to the platform's own governance tests. A test is
  pass, fail or no evidence; the screen shows the share of controls with current evidence and names the rest. The
  platform never states compliance.
* Personal-data incidents: every DLP case with personal data gets a breach assessment (`compliance_assessments`). A
  lead decides, in person and with a reason, whether it is reportable (`POST /api/v1/comply/assessments/{id}/decide`);
  that decision starts the deadlines in the catalogue's `clocks` and cannot be changed afterwards. Deadlines carry
  their source and stay "to verify" until NAM's compliance team confirms them; one without hours shows "not set".
  `.../draft` writes the report from the case's structured facts (the model when allowed, every sentence cited -
  feature `compliance.draft`, large - else by rule); `.../report` records each submission with its reference. The
  platform sends nothing.
* `POST /api/v1/comply/pack` (`export_evidence`): the audit pack - controls (JSON and CSV), assessments, the catalogue,
  the full audit trail and a Word summary - downloaded like any report.

## Tuning of the incident workflow (noise, attention, exercises)

* *Govern -> Tuning* (`GET /api/v1/tuning`, any reader; it shows the rules of the domains in the reader's scope): rules proposed, in force and past; the noise threshold and auto-close settings in force; suggestions computed from analysts' decisions; the kinds this person may propose; and the detections and tools a rule may name.
* Changing tuning needs `tune_detections` - the **lead** role, a person, never an API key, with step-up MFA - in the rule's domain. In the NAM scope the rules apply to the incident domain (the SIEM's alerts and the cross-tool cases); DLP rule changes are a separate, engineer-made lifecycle (*Rule changes for the DLP tool* above). An `action_demote` rule belongs to the domain it names; every other kind is an incident rule. Proposer and approver must be **different leads**.
* `POST /api/v1/tuning/draft` (`request`: the change in words) returns a draft rule and stores nothing. It uses the model feature `tuning.draft` (small, person-triggered; switch it off or cap it on *AI usage* like any feature) and falls back to the platform's own reading of the request. When the model does not answer (a usage limit, an outage, or the endpoint's content filter refusing a prompt-injection attempt), the draft says so in its notes. A person without incident scope gets no alert titles in the prompt.
* `POST /api/v1/tuning/preview` (`kind`, `params`) shows the effect on past data and stores nothing. Incident kinds look at the last 90 days of alerts (ending at the newest alert).
* `POST /api/v1/tuning` proposes (with `reason`; the preview is computed again and kept with the rule for the approver).
* `POST /api/v1/tuning/{id}/approve | reject | revoke` (`note`; a reason is required to reject or revoke). Revoking needs one lead and takes effect at once.

**Rule kinds and settings**

* `suppress_detection`: `detection` (an alert title the platform has seen); optional `tool`, and `host` / `user` patterns with `*` / `?`; `max_severity` informational | low | medium (default low).
* `noise_threshold`: `benign_percent` 60-100, `min_decisions` 2-50, `days` 7-180.
* `raise_severity`: `host` and / or `user` (required), optional `detection` and `tool`, `levels` 1 or 2. It applies when an incident is assessed or re-assessed. Severity is raised after the verdict is judged, and the scoring factors record `raised_by_tuning_rule`.
* `exercise`: `host` and / or `user` (required), optional `detection` and `tool`; `expires_days` 1-30, default 7. It applies when new incidents are clustered: the title gets the prefix `[Exercise]` and the case attribute `exercise` holds the rule id.
* `action_demote`: `domain` (incident), `action_type` (one the platform has recommended), optional `detection` (incident actions), `host`, `user`. It applies to new recommendations: they are capped at recommend (L2), carry `result.tuning_demoted` (rule id and description) and the policy reason "usually rejected here (tuning rule #N)". Critical and deception cases are not covered. Suggestions need at least 5 human decisions on that action in that context in 30 days (ending at the newest decision), at least 80 % rejected.
* Every kind takes `expires_days` (1-365, default 90; exercises 1-30, default 7). A newer noise threshold supersedes the one in force.

**Guardrails (in code)**

* high and critical alerts, deception alerts, exercises and alerts on a host with a KEV-listed vulnerability are never suppressed.
* 1 in 10 incidents a rule would suppress stays open (a stable hash of its alerts) and is investigated in full.
* An analyst disposition of malicious or suspicious on a case a rule suppressed or sampled pauses the rule (`tuning.paused`). A paused rule is proposed again if it is still wanted.
* An incident is always scored from its alerts' own severity (`alert_severity`), so re-assessing it never stacks a raise.

**Audit events:** `tuning.drafted`, `tuning.proposed` (rule, settings, reason, preview), `tuning.activated`, `tuning.rejected`, `tuning.revoked`, `tuning.paused`. Rules live in the `tuning_rules` table (created automatically on start-up).

## Watch lists (block and exception lists)

* *Govern -> Watch lists* (`GET /api/v1/watchlists`, any signed-in reader). Changing a list needs
  `manage_watchlists` - the **lead** role; a person, never an API key, with step-up MFA.
* **Upload** (`POST /api/v1/watchlists/{block|exception}/upload`, body `content_b64`, `filename`, `mode` add |
  replace, `note`, `dry_run`): an Excel workbook (.xlsx; every sheet) or CSV / text, up to 5 MB and 10,000 entries a
  list. Header names recognised (case and spacing ignored): user (`Username`, `UPN`, `Account`, `sAMAccountName`...),
  e-mail (`Email`, `Sender`, `Address`), host (`Hostname`, `Computer`, `Device`, `Asset`, `FQDN`...), IP (`IP
  address`...), `Domain`, `URL`, hash (`Hash`, `SHA256`, `MD5`...), untyped (`Value`, `Indicator`, `IOC`...) with an
  optional `Type` column, and `Note` / `Reason` / `Comment`. Every identifier column of a row is read. No header:
  first column = the value (its type recognised), the rest = the note. Old .xls files are refused (save as .xlsx).
  Workbooks declaring a DTD or entity are refused, and parts are size-capped against zip bombs.
* `dry_run` (the console's *Preview*) reports what would be added and removed and every rejected value with its
  sheet and row, changing nothing. A value already on the other list is refused. `replace` removes entries the file
  no longer has; removed entries stay in the table (`removed_at`, `removed_by`). Remove one entry:
  `DELETE /api/v1/watchlists/entries/{id}?reason=`. Export a list: `GET /api/v1/watchlists/{name}/export` (CSV).
* Matching (when a case or the case list is read, so a change applies to every case at once): users on their
  address, account name or - for a bare user name - the local part of an address in `SOC_ORG_DOMAINS`; hosts on
  name, FQDN, short name, IP and device ids; indicators on their value; a domain also matches its sub-domains, a
  sender address in it and a link to it. A typed entry matches only its kind; an untyped one matches any.
* A match is context only (case page, case list badge, investigation record): no severity, verdict, confidence or
  action depends on it. Audit events: `watchlist.uploaded` (file, mode, values added / removed, counts),
  `watchlist.entry_removed` (value, reason).

## Break-glass

For Entra outages only. Generate a long random secret (32+ characters: `python -c "import secrets;
print(secrets.token_urlsafe(32))"`), store it sealed (two custodians), and configure only its hash:
`SOC_BREAKGLASS_SHA256=$(printf %s "$SECRET" | sha256sum | cut -d' ' -f1)`. Exchange it once for a 15-minute session:
`curl -X POST -H "X-Break-Glass: <secret>" https://<console>/api/v1/auth/break-glass` returns a Bearer token; use
that token, and exchange again after it expires. The secret itself is accepted nowhere else, so it is not repeated in
every request or proxy log. Every use and every failed attempt is audited and raises a critical insight (and the
`SocBreakGlassUsed` alert); five failures from one address in 15 minutes and that address is refused unseen for the
rest of the window. Rotating the secret ends every break-glass session. A session is valid only if the platform
recorded it at the exchange, so the configured hash by itself gives no access. After use: review the access log, rotate the
secret, record the incident.

## Kill switch

Console *Policy* → kill switch, or `POST /api/v1/kill-switch?on=true` (lead / admin / automation admin, MFA).
Turning it **off** again re-enables autonomous actions, so it needs a lead (`approve_policy`), not an administrator
alone.
It is stored in the database, so every API replica and the scheduler stop executing actions **autonomously**
immediately, and it survives restarts: every action then waits for a person's approval (it caps the policy at L3), while
recommendations continue. A human-approved action still executes - analysts may still need to contain. To stop every
write to a tool, also **pause** that tool (Integrations). `SOC_KILL_SWITCH=1` forces it on from configuration.

## Where data is stored

| Data | Store | Protection |
|---|---|---|
| Cases, entities and relations, actions, findings, insights, jobs, policies, grants, saved report templates | Database (`SOC_DATABASE_URL`; PostgreSQL in prod) | DB access control (runtime role: no schema rights); verified TLS in transit; the database's own encryption at rest (Azure: always on; on-prem: encrypted volumes) |
| Audit chain, access log, LLM call log (redacted prompts + responses) | Database | Hash chain (audit), refused UPDATE / DELETE / TRUNCATE by a database trigger and by the runtime role's grants, heads anchored hourly in the log pipeline; retention jobs for access / LLM logs |
| Reported emails (and raw vendor payloads when enabled) | `SOC_BLOB_STORE`: the `blobs` table, or `SOC_RAW_PAYLOAD_DIR` | Encrypted (Fernet), SHA-256 checked on read (database store), retention with legal hold |
| Generated reports, post-incident reports, compliance packs | `SOC_BLOB_STORE`: the `blobs` table, or `SOC_REPORT_OUTPUT_DIR` (on the database store the folder is scratch only) | Encrypted; decrypted only on an authorised, scope-checked download |
| Attack stories | Not stored - rebuilt from records on request; only the deep-analysis result is cached on the case | - |

## Data protection

* `SOC_DATA_KEY` (Fernet; comma-separated for rotation, first encrypts) encrypts raw payloads and reported
  emails, generated reports and evidence packs at rest; mandatory in prod. In prod a stored file without the
  encryption marker is **refused** (it used to be returned as "legacy plaintext", so anyone able to write to the store
  could substitute content). Rotate: prepend a new key, run `python -m soc_platform blobs reencrypt` (seals legacy
  plaintext, re-encrypts everything under the new key), then remove the old key.
* Before a model call, internal identities are pseudonymised: addresses in `SOC_ORG_DOMAINS` (include the tenant's
  `<name>.onmicrosoft.com`), `DOMAIN\user` accounts, host names under the organisation's domains, the case's own
  device names, and internal IP addresses (RFC 1918, carrier-grade NAT, link-local). Public IPs, external domains and
  URLs stay - they are the evidence.
* Retention: `SOC_RAW_RETENTION_DAYS` (180), `SOC_LLM_LOG_RETENTION_DAYS` (180), `SOC_ACCESS_LOG_RETENTION_DAYS`
  (400), `SOC_EVENT_RETENTION_DAYS` (400; 0 keeps everything). Emails of open cases are kept (legal hold). The audit
  log is never pruned by the platform.
* Event retention keeps the context store bounded at client volume: sign-ins, DNS, mail events, secret accesses and
  elevations last seen longer ago than the setting are deleted with their keys, hints, relations and source records,
  in batches of 500. An event a case, evidence, an insight or a resolution override refers to is kept; alerts,
  findings, assets, people and indicators are never pruned. The retention run's report (`events`) and audit entry
  say how many went; `dry_run` counts without deleting.
* Audit export (`GET /api/v1/audit/export`, `export_evidence` with all-domain scope: lead, admin, auditor; the
  *Audit log* screen's *Export* card): `format=jsonl` (default; the last line is the chain verification - for the
  SIEM / archive), `json`, `csv`, `xlsx` (with an *About this export* sheet) or `docx` (a readable report with the
  first 1,000 records). Filters: `start` / `end` (UTC dates or times; a date as `end` includes that day),
  `event_type` (`case.*` = prefix), `actor_id`, `subject_id`, `since_seq`. Every format but Word carries each
  record's `prev_hash` / `hash`; a filtered export says it is a selection. CSV cells starting `=`, `+`, `-`, `@` are
  prefixed with `'`; Excel cells are text, never formulas (cells over 32,000 characters are cut, the JSON export has
  them whole). Each export is audited as `audit.export` with its format and filters.
* `GET /api/v1/audit/info` (readers of the audit log): the figures the *Audit log* screen states - records, period,
  records by actor type and by kind, the last full verification, retention of the audit log and every other kind of
  data (from the settings in force), protections, who may read and export, the export formats.
* Compliance evidence pack: *Reports* → compliance (`POST /api/v1/reports/compliance`, auditor / lead / admin).

## Backups

Back up the database (point-in-time; Azure: 35 days, geo-redundant in deploy/azure/main.bicep; on-prem:
CloudNativePG base backups + WAL, encrypted in the bucket; single host: `docker compose --profile backup` writes a
nightly dump kept 14 days - copy it off the host, encrypted). With `SOC_BLOB_STORE=database` that is everything; with the file store, also
the raw payload and report folders. Escrow `SOC_DATA_KEY` in two places: without it stored e-mails and reports cannot
be decrypted. After a restore: `GET /api/v1/audit/verify` (the chain is intact) and `python -m soc_platform blobs
check` (every stored file resolves). Recovery targets, the failover drill and the reference HA deployments are in
HIGH_AVAILABILITY.md.

## Connecting and changing tools

The configuration in force is `config/connectors.yaml` (deployed with the platform) **plus** the approved console
changes layered on top. Admins change tools on **Integrations**, without editing files or restarting:

| Step | Who | What happens |
|---|---|---|
| 1. Secrets | platform engineer | Put the tool's secrets in the vault (`<NAME>_FILE`) or environment under the names *Configure* shows (convention `<CONNECTOR>_<SETTING>`, e.g. `SILVERFORT_API_KEY`). The console never asks for, stores or shows a secret: it shows *set / not set* and when the vault file last changed. |
| 2. Configure | `automation_admin` or `admin` (manage_connectors) | Non-secret settings (URLs, tenant ids, mailbox, field mappings...), the **stage**, on/off, and a note for the approver. Every value is checked (URL, true/false, number, one of a list, JSON mapping); a misspelled setting gets "did you mean ...?". |
| 3. Preflight | automatic | Proposing a live stage, switching a live tool on, or changing a live tool's settings runs the preflight on the *proposed* configuration: configuration, start-up, sign-in, every stream (the permission it needs, parsing, how fresh the newest record is, expected volume) and the write permissions actions will need. Errors refuse the proposal and show what to fix; warnings go to the approver. |
| 4. Approve | `lead` (approve_policy, MFA), never the proposer | The approval re-checks the configuration and that the preflight still matches it (same settings, same secrets present, less than 7 days old). A proposal made before another change was approved must be proposed again. |
| 5. In force | - | The approving process applies it at once; every other API process and the scheduler within `SOC_CONFIG_RELOAD_SECONDS` (default 5). No restart. |

**Stages** (a tool moves forward one at a time; each step is a proposal):

| Stage | Reads | Actions |
|---|---|---|
| Fixtures (`fake`) | vendor-shaped sample data | under the automation policy (demo) |
| Recording (`record`) | live; responses also saved, sanitised, as fixtures | none (recommendations appear as manual steps) |
| Read-only (`read`) | live | none (manual steps) |
| Recommend (`recommend`) | live | offered, **never above L2**: a person approves every one, whatever the policy says |
| Automate (`automate`) | live | follow the approved autonomy policy (default still L2) |

The older `mode: fake | live` in the file still works (`live` = Automate).

**Plug-and-play by capability.** No workflow names a product. Each connector declares the capabilities it provides
(for example `edr.inventory`, `dlp.incidents`, `identity.risk_events`, `encryption.inventory`; the catalogue is
`soc_platform/connectors/capabilities.py`), and each module reads whichever switched-on tools provide what it needs:
switching on a second EDR product, or replacing one with another, changes coverage, DLP context, cross-tool cases,
risk and tool health with no code change. Before go-live, `python -m soc_platform capabilities --check` names any
module whose required capability no switched-on tool provides; optional ones missing are listed as reduced features.

**Declared connectors.** A tool with a plain REST / JSON API can be added without code: a definition file (YAML or
JSON) in `config/connectors.d/`, or in a folder named by `SOC_CONNECTOR_DEFINITIONS` (several separated by `;` on
Windows, `:` elsewhere), describes its sign-in, endpoints, paging and field mapping per capability. Check it with
`python -m soc_platform connector validate FILE` (it reads the definition's fixture file in fake mode), then
configure and promote it on *Integrations* like any tool: its settings are `base_url`, the credentials its sign-in
type needs (always `${VAR}` references or the vault) and `user_domain`. A definition with a problem is left out and
the problem logged (`connector definition ... left out`); every other tool loads. A declared connector only reads.

**Pause** (manage_connectors or kill_switch) switches one tool off **at once**, with a reason, audited - for a tool that
misbehaves. Switching it back on is a normal proposal. Everything a paused, misconfigured or read-only tool would have
done becomes a manual recommendation; approving an action whose tool is no longer able to act is refused with that
reason.

**Organisation lists**: the **partners** (`config/suppliers.yaml`: each partner's domains) and the **sanctioned
services** (`config/sanctioned_services.yaml`) are what the DLP triage classifies a destination by - data sent to a
partner's domain is `partner`, to a sanctioned service `sanctioned`, to neither `external` (or `personal_mail`).
They are edited on Integrations (*Suppliers & sanctioned services*) and approved like a tool change; an approved list
replaces the file's everywhere, and proposing it empty-handed (`null` through the API) gives the file's list back.
Domains are checked.

**History**: every version is kept (who proposed, who approved, what changed). *Restore* proposes an earlier version
(approved like any change). **Export** gives the configuration in force as one YAML file (secrets only as `${VAR}`
references) for review, a staging copy or disaster recovery; **Import** proposes such a file as one change (tools
absent from it are switched off).

**One broken tool never stops the others**: a connector with a missing secret, an invalid entry, a constructor that
fails or a module that does not import is left out of every workflow, with the reason on Integrations; the rest keep
working.

| Setting | Default | Meaning |
|---|---|---|
| `SOC_CONNECTORS_CONFIG` | `config/connectors.yaml` | The file layer |
| `SOC_CONFIG_RELOAD_SECONDS` | 5 | How often each process re-reads which console version is in force |
| `SOC_CONNECTOR_MODE` | fake | Mode of a tool listed without `stage` / `mode` |

See [CONNECTORS.md](CONNECTORS.md) for each tool's settings and permissions, and ENGINEERING.md §5.5 for adding one.
