# Engineering reference - CyberDome for NAM: architecture, design and every technical decision

This document explains how CyberDome for NAM is built and why: the platform core it runs on (connectors, entity
resolution, cases, actions, the LLM gateway, governance) and the NAM modules built on it (section 9A). It covers
architecture, runtime and deployment; every subsystem, its data model and algorithms; security, reliability,
performance and testing; and a log of the engineering decisions, with the alternatives considered.

Every statement was checked against the code at the time of writing. File references are relative to the repository
root. Companion documents: [ARCHITECTURE.md](ARCHITECTURE.md) (diagram-level overview and flows),
[FEATURES.md](FEATURES.md) (what each screen does), [AI_AND_AUTONOMY.md](AI_AND_AUTONOMY.md), [SECURITY.md](SECURITY.md),
[FAILURE_MODES.md](FAILURE_MODES.md), [OPERATIONS.md](OPERATIONS.md), [TEST_REPORT.md](TEST_REPORT.md).

---

## Contents

- [1. What the system is, and the constraints that shaped it](#1-what-the-system-is-and-the-constraints-that-shaped-it)
- [2. Architecture](#2-architecture)
- [3. Technology stack and why](#3-technology-stack-and-why)
- [4. Code organisation](#4-code-organisation)
- [5. Connector SDK](#5-connector-sdk)
- [6. Canonical schema and the context store](#6-canonical-schema-and-the-context-store)
- [7. Entity resolution](#7-entity-resolution)
- [8. Data model and persistence](#8-data-model-and-persistence)
- [9. Workflow domains of the platform core](#9-workflow-domains-of-the-platform-core)
- [9A. The CyberDome modules (NAM build)](#9a-the-cyberdome-modules-nam-build)
- [10. Intelligence layer](#10-intelligence-layer)
- [11. Action layer and autonomy policy](#11-action-layer-and-autonomy-policy)
- [12. LLM gateway](#12-llm-gateway)
- [13. Security architecture](#13-security-architecture)
- [14. Reliability](#14-reliability)
- [15. Consistency and correctness mechanisms](#15-consistency-and-correctness-mechanisms)
- [16. Performance and scale](#16-performance-and-scale)
- [17. API design](#17-api-design)
- [18. Frontend](#18-frontend)
- [19. Reporting](#19-reporting)
- [20. Configuration and secrets](#20-configuration-and-secrets)
- [22. Testing strategy](#22-testing-strategy)
- [23. Code quality tooling](#23-code-quality-tooling)
- [24. Deployment and operations](#24-deployment-and-operations)
- [25. Decision log](#25-decision-log)
- [26. Known limitations and trade-offs](#26-known-limitations-and-trade-offs)
- [27. Glossary](#27-glossary)

---

## 1. What the system is, and the constraints that shaped it

**Purpose.** CyberDome is an AI-first layer above the security tools of an Indian asset manager (NAM): Forcepoint DLP,
Silverfort, Trend Micro, Trellix ePO, the directory / CMDB export, and later Arcon, Cloudflare and NAM's SIEM and SOAR.
It reads those tools, resolves every device and person to one record across them, and on that picture:

- shows which devices miss a control and which tools are unhealthy (Dome Connect, Dome Graph);
- triages DLP incidents with a computed disposition and an AI whose authority is earned decision type by decision
  type (Dome Agents);
- joins one person's signals from several tools into one case (cross-tool cases);
- scores the security posture with a published, adjustable formula and explains why it moved (Dome Score);
- maps evidence to SEBI CSCRF, DPDP and CERT-In and runs the reportability workflow (Dome Comply);
- measures the pilot against its baseline (pilot scorecard).

It recommends actions; a person approves them by default, and containment always needs two people.

**The code base** is the platform core (connectors, schema, resolution, cases, actions, policy, audit, LLM gateway,
reporting) plus the NAM modules. The core's inherited modules (phishing and its ML engine, vulnerability management,
cloud posture, shadow IT, supplier risk, ATT&CK coverage) are switched off in the NAM scope, not deleted (9A.1).

**The constraints that drove the design:**

| Constraint | Design consequence |
|---|---|
| Figures, scores and severity are computed; the AI explains (CLAUDE.md hard rule 7, §0.4) | Every figure, score and severity is computed in code; the model writes narrative from evidence it must cite. Dispositions and reversible actions only may be decided by the AI, under the earned-autonomy ladder (9A.6) |
| Text an insider can write must not steer a decision | Decisions read structured facts; message text, subjects and file names are fenced as data and read by no rule (9A.4) |
| Containment is decided by people, four-eyes, always | `policy.CONTAINMENT`, enforced by the engine whatever a policy document says (11.2) |
| Every conclusion explainable and auditable | Numbered evidence (F#, I#, P#), citations validated, an append-only hash-chained audit log, every AI decision stored with model, prompt version and evidence hash |
| Phase discipline: read first, act later | Connector stages `fake` → `record` → `read` → `recommend` → `automate`; Phase 1-2 tools run at `read` / `recommend` |
| Personal data (PAN, Aadhaar, investor records) stays in India | The model runs in NAM's environment or an Indian region, or is off; pseudonymisation before every prompt; raw vendor logs stay in the deployment's region |
| NAM's tool versions and APIs are not yet known | Every NAM connector runs in fake mode on placeholder paths and shapes, each path a setting; only `fetch_page` / `_live` change when the vendor's documentation is in hand |
| Must degrade, not fail | Per-source timeouts, partial results named, LLM circuit breaker, job retries and dead letters, a platform self-check; with every tool down every screen still answers |
| Demonstrable before tenant access | Every connector has a fake mode feeding vendor-shaped fixtures through the same parsing code as live mode |

---

## 2. Architecture

### 2.1 Layers

```text
                +--------------------------------------------------------------+
  Browser  ---> |  API (FastAPI) + web console (static SPA, strict CSP)        |
                |   auth, RBAC + domain scope, rate limit, access log          |
                +--------------------------------------------------------------+
                |  Intelligence: risk engine, 13 correlation rules, attack     |
                |  story, deep analysis, analyst Q&A, brief, coverage,         |
                |  shadow IT, drift, report builder                            |
                +--------------------------------------------------------------+
                |  Domains: phishing | incident | vulnerability (+ cloud)      |
                +--------------------------------------------------------------+
                |  Core: context store + entity resolution, cases & evidence,  |
                |  enrichment orchestrator, action layer + autonomy policy,    |
                |  audit chain, access mgmt, crypto, retention, self-check,    |
                |  jobs + scheduler                                            |
                +--------------------------------------------------------------+
                |  Connector SDK: 21 connectors, live (HTTP) or fake (fixtures)|
                +--------------------------------------------------------------+
                |  LLM gateway (optional): providers, redaction, grounding,    |
                |  guardrails, breaker, budget, call log                       |
                +--------------------------------------------------------------+
                |  PostgreSQL (prod) / SQLite (dev)  +  encrypted file store   |
                +--------------------------------------------------------------+
```

The dependency direction is strictly downward:
- Connectors know nothing about domains.
- Domains use the core and connectors.
- Intelligence reads everything.
- The API composes services.
- The LLM gateway is a leaf dependency that any layer may call, and every layer works without it.

### 2.2 Processes

| Process | What it runs | Scaling |
|---|---|---|
| `platform-api` (`python -m soc_platform serve` or `uvicorn soc_platform.api.app:app`) | HTTP API, the console, and by default the embedded scheduler | Stateless. Scale horizontally; every replica may also run a scheduler safely. |
| `platform-scheduler` (`python -m soc_platform scheduler`), optional | The same scheduler code as a separate service | Any number (the database coordinates). |
| PostgreSQL | All records | Managed service in production. |
| Blob store (`core/blobstore.py`, `SOC_BLOB_STORE`) | Encrypted reported e-mails and generated reports (raw vendor payloads when enabled) | `database`: rows in `blobs`, covered by the database's HA and backups - for several hosts. `file` (default): `SOC_RAW_PAYLOAD_DIR` / `SOC_REPORT_OUTPUT_DIR`, one host or a shared volume. |
| Optional: phishing ML engine (RabbitMQ, Redis, agent workers) and an isolated detonation host | §21 | Separate compose profile. |

### 2.3 Data flow

1. **Ingest.** A connector pulls a page, normalises each raw record into a `NormalizedRecord`, and the context store
   ingests it: entities resolved, events linked (the original payload kept, encrypted, when `SOC_STORE_RAW_PAYLOADS` is on).
2. **Investigate.** A domain service builds a case, fans out enrichment lookups in parallel, and stores evidence
   rows. It then computes the verdict, severity or priority deterministically. If an LLM is configured, it writes a
   cited narrative.
3. **Recommend.** The domain proposes action requests. The policy engine decides each one's effective level; nothing
   executes without approval unless policy promotes that action type.
4. **Correlate.** The intelligence layer recomputes risk and the correlation rules across domains, and builds the
   situation brief.
5. **Prove.** Every state change is appended to the audit chain. Reports and compliance packs are generated from the
   same records.

### 2.4 Request lifecycle (API)

```text
request
 -> BodyLimitMiddleware (byte-stream cap, 30 MB)
 -> SecurityMiddleware: reject NUL in path/query (400) -> Content-Length cap (413) -> per-client token bucket (429)
 -> route dependency: current_user (Bearer: Entra / dev / service key / break-glass session; X-API-Key) -> revocation check -> need(permission, domain)
 -> handler: service calls inside one DB session (commit on success, rollback on error)
 -> response: security headers added; access-log row queued (written in batches by a background thread)
exceptions: DataError -> 400; KeyError from services -> 404; PermissionError -> 403
```

---

## 3. Technology stack and why

| Component | Choice | Why | Alternatives considered |
|---|---|---|---|
| Language | Python 3.11 (image); 3.11-3.13 supported | The security-tooling ecosystem (vendor SDKs, email parsing, ML) is Python-first. The ML engine is Python. 3.11 has `datetime.UTC`, `tomllib` and performance gains. Both test suites pass on Linux 3.11 and 3.13 with the locked platform versions; no removed standard-library module is used. The image stays on 3.11 until its locks are re-resolved and the trained models re-validated on 3.13 (no failure found, but the image is what was measured). | Go (faster, weaker ecosystem for email/ML); TypeScript. |
| Web framework | FastAPI 0.1xx + Uvicorn | Typed request models (Pydantic), dependency injection for auth/permissions, async where useful, OpenAPI in dev. | Flask (less typing), Django (heavier ORM/admin not needed). |
| ORM | SQLAlchemy 2.0 (typed `Mapped[]`) | Same code on SQLite and PostgreSQL; explicit sessions and transactions; conditional updates for exactly-once transitions. | Django ORM; raw SQL. |
| Production database | PostgreSQL 16 | Row-level locking, transactional DDL, JSON, mature managed offerings. | SQL Server (possible via SQLAlchemy; not tested). |
| Dev database | SQLite (WAL, busy timeout) | Zero setup for demos and fast tests. Tests enforce PostgreSQL's rules (§22.2) so SQLite never hides production bugs. | Docker PostgreSQL for everything (slower loop). |
| Validation | Pydantic 2 | Request bodies, settings. | Marshmallow. |
| HTTP client | httpx | Sync client with timeouts and connection pooling; `Timeout(read, connect=)` for LLM tiers. | requests (no fine-grained timeouts). |
| Auth tokens | PyJWT (`[crypto]`), MSAL | RS256/JWKS validation for Entra; MSAL for the confidential-client flow. | python-jose. |
| Fuzzy matching | rapidfuzz | Fast string similarity for hostnames and look-alike domains. | difflib (slow). |
| Crypto | `cryptography` Fernet / MultiFernet | Authenticated encryption (AES-128-CBC + HMAC-SHA256) with built-in key rotation. | AES-GCM directly (more foot-guns). |
| Documents | python-docx, python-pptx | Native Word/PowerPoint output; client templates can be used as the base. | PDF only (clients edit Word). |
| Email parsing | Python stdlib `email` (policy.default) | No dependency, handles MIME fully. Hardened for malformed headers (§9.1). | flanker, mail-parser. |
| QR / fuzzy hash | pyzbar + Pillow, ppdeep | QR phishing detection; ssdeep-compatible attachment similarity. | - |
| Frontend | Vanilla JavaScript SPA, no build step | Strict CSP (no inline script) is easy to hold; no supply chain of npm runtime dependencies; one file per concern; fast to audit. | React/Vue (build tooling, larger dependency surface). |
| Browser automation (tests only) | playwright-core against the installed Chrome/Edge, axe-core | Real-browser tour, layout audit, accessibility scan, XSS probe. | Selenium. |
| Property-based testing | Hypothesis | Finds edge cases in parsers and redaction. | - |
| Lint / security scan | ruff, bandit, pip-audit, npm audit, pyright (triage) | §23. | flake8+isort+black (ruff replaces them). |
| Containers | Docker multi-stage, `python:3.11-slim`, non-root user | Small image; the optional ML engine is a build argument. | - |

---

## 4. Code organisation

```text
soc_platform/
  __main__.py            CLI: init-db, demo, reset-demo, serve, scheduler, token, fixtures
  config.py              Settings (env-driven), secret() with *_FILE support
  jobs.py                job registry, run_job (lease, retries, record, dead letter)
  scheduler.py           embedded/standalone scheduler, heartbeat, status()
  api/
    app.py               FastAPI app: middleware, auth dependencies, all routes
    dashboards.py        read models: overview, coverage, shadow IT, Prometheus text
    static/              index.html, app.js (shell, router, auth), views.js (screens), theme.js, styles.css
  connectors/
    base.py              BaseConnector, TokenBucket, with_backoff, SyncRunner, Page, LookupResult
    http.py              Transport protocol; HttpTransport; FixtureTransport; auth strategies
    registry.py          discovery (modules + entry points), manifests, config, ConnectorRegistry
    tools/*.py           one module per tool (21 connectors), shared helpers in _common.py / _microsoft.py
  core/
    schema.py            NormalizedRecord, EntityRef (canonical schema)
    models.py            ORM tables for the core; utcnow() (the platform clock); new_id()
    db.py                Database, sessions, UTCDateTime, BoundedText, NUL stripping, schema widening
    context_store.py     ingest(), neighbours, timelines
    entity_resolution.py EntityResolver (deterministic -> probabilistic -> queue)
    identity.py          user_ref(): cross-tool user identity normalisation
    cases.py             CaseService: cases, evidence, recommendations, decisions
    enrichment.py        EnrichmentOrchestrator: parallel lookups with per-source timeouts
    actions.py           ActionSpec, ActionRegistry, ActionService (the only execution path)
    policy.py            autonomy levels, PolicyEngine.decide(), PolicyStore (propose/approve)
    auth.py              roles, permissions, token validation, dev tokens
    access.py            role grants, API keys, revocation, break-glass, kill switch
    audit.py             hash-chained audit log
    crypto.py            DataCipher (Fernet/MultiFernet), write_protected (atomic)
    retention.py         retention and legal hold
    selfcheck.py         cross-surface consistency proof, budget alert
    notify.py            Teams / Slack / webhook notifications for findings (notifications table)
    asset_types.py       which assets are expected to run an EDR agent
  domains/
    phishing/            service.py, models.py, supplier.py, agents/{decompose,analyzer,investigation}.py, engine/ (optional ML)
    incident/service.py
    vulnerability/       service.py, misconfig.py, models.py
  intelligence/          risk.py, correlation.py, analyst.py, story.py, deep_analysis.py, attack_coverage.py,
                         shadow_it.py, drift.py, models.py
  llm/                   gateway.py, redaction.py, providers/{openai_compatible,anthropic_provider}.py
  reporting/             builder.py, reports.py, compliance.py, models.py
  fixtures/              vendor-shaped fixtures per connector (fake mode)
  tests/                 platform test suite
config/                  connectors.yaml, suppliers.yaml, sanctioned_services.yaml
scripts/                 fixture/corpus builders, variant estates, verification, ui_tour/, measure_llm_usage.py, load_env.ps1
deploy/                  Dockerfile, docker-compose.yml, docker-compose.dev.yml, sandbox/
artifacts/phishing/      labelled e-mail corpus, ML model artifacts (engine)
docs/                    this and the other documents
```

**Conventions:**
- Services take a SQLAlchemy `Session` and never commit. The caller's unit of work (an API request, a job run)
  commits or rolls back.
- Every timestamp comes from `core.models.utcnow()`.
- Every id is `uuid4().hex` (32 characters).

---

## 5. Connector SDK

### 5.1 Interface (`connectors/base.py`)

A connector subclasses `BaseConnector` (via `ToolConnector` in `tools/_common.py`) and implements:

| Member | Purpose |
|---|---|
| `streams` | Named datasets it can pull (`alerts`, `hosts`, `vulnerabilities`...) |
| `fetch_page(stream, cursor) -> Page` | One page of raw records, the next cursor, and optionally the tool-reported total |
| `normalize(stream, raw) -> list[NormalizedRecord]` | Raw vendor record → canonical records (entities and/or events) |
| `lookup(entity_type, value) -> LookupResult` | On-demand enrichment (per IP, domain, hash, user, host...) |
| actions (`ConnectorAction`) | Write operations with optional pre-conditions and a `reverse_type` |
| `health()` | One page of the health stream (`POST /connectors/{name}/test`); the full check is the preflight (§5.5) |

**Malformed records** (`connectors/conform.py`). Every subclass's `normalize` is wrapped (`__init_subclass__`) so the
raw record is first brought to the stream's documented shape: the shape is learned once per stream from the
connector's own fake-mode fixtures (live mode included), and a field of the wrong type is coerced (object expected
-> `{}`, list expected -> `[obj]` or `[]`, text expected -> a number as text, number / boolean expected -> parsed text
or empty). The vendor's record is copied on first change, never modified; a record that already conforms is returned
as is. Coercions are counted per field path (never with values) and returned by `take_quality(stream)`;
`SyncRunner.sync` puts them on the `SyncReport` (`coerced`) and logs one `connector.data_quality` line. The canonical
schema also accepts a numeric `source_id` as text and empties an odd `title`, `severity`, `deep_link` or
`attributes`. `parse_ts` (`tools/_common.py`) never raises: placeholder dates before 1990 and out-of-range epochs are
no time; `ContextStore.ingest` stores a time more than 24 h ahead as now (vendor value kept as `reported_time`).
`SyncRunner.ingest_records` gives records that arrive without a sync (the SIEM push) the same per-record isolation.

### 5.2 Rate limits and retries

- **`TokenBucket(rate_per_sec, burst)`** per connector (default 5/s, burst 10; tuned per tool under each vendor's
  documented limits, for example 50/s for threat-intel fusion). Every outbound call is wrapped by
  `connector.call()`, which acquires a token. The bucket lives in the process, so each of N processes calling the
  tools takes 1/N of it (`SOC_CONNECTOR_RATE_SHARE`); a limiter shared across processes would need Redis or the
  database on every call.
- **`with_backoff`** retries up to 5 times:
  - on `TransientError` (network errors and 5xx): exponential backoff (0.5 s × 2ⁿ, capped at 30 s) with jitter
  - on `RateLimited` (429): the vendor's `Retry-After` is honoured, capped at `MAX_RETRY_AFTER` = 120 s, so one
    answer can never stall a job for hours

  After that it raises `ConnectorError`. 4xx other than 429 is not retried (it will not get better), with two
  distinctions: **401** (`AuthExpired`) - the token is renewed once (`transport.reauthenticate()`, which drops the
  cached OAuth token) and the call repeated, fake mode included; **403** (`PermissionDenied`) stops at once and the
  health check reports `missing_permission` with the connector's `required_scopes`. `Retry-After` may be seconds or an
  HTTP date.

### 5.3 Transports and authentication (`connectors/http.py`)

Connectors talk to a `Transport` protocol, never to httpx directly. That is what makes fake and live modes run the
same code:
- **`HttpTransport`:** base URL, auth strategy, timeout (30 s), TLS verification, error mapping shared with the
  fixture transport (`raise_for_status`: 429 → `RateLimited`, 5xx and transport errors → `TransientError`, 401 →
  `AuthExpired`, 403 → `PermissionDenied`, other 4xx → `ConnectorError`). An HTML page answering instead of JSON (a
  proxy or login page) is a clear `ConnectorError`; an unparsable JSON body is retried.
- **`FixtureTransport`:** routes loaded from `fixtures/<tool>.json`. Each route matches method, path regex, listed
  parameters (only the listed ones; `~` means regex, `*` means any value) and optional body substrings. Routes can
  answer any status (429 / 401 / 403 / 5xx raise exactly what the live transport raises), carry `headers`
  (`Retry-After`), answer only `times` times before the next matching route answers (pages in order, "throttled once"),
  and can select fields from the request.
- **`RecordingTransport`** (`connectors/recording.py`): wraps a live transport when `SOC_RECORD_FIXTURES_DIR` is set and
  writes each response, sanitised, as a replayable fixture (#43 in the decision log).
- **`RoutingTransport`:** several upstreams behind one connector (threat-intel fusion).
- **Auth strategies:**
  - `NoAuth`
  - `ApiKeyHeader`
  - `ApiKeyQuery`
  - `BasicAuth`
  - `OAuth2ClientCredentials`, with token caching and refresh (form or JSON body; `entra_app_auth()` for Microsoft
    tenants)

### 5.4 Sync runner (`SyncRunner.sync`)

- **Incremental.** It resumes from the stored cursor (`ConnectorCheckpoint`) and checkpoints and **commits** after
  every page, so an interrupted backfill resumes rather than restarts. `full_backfill=True` starts from scratch. A
  page marked `reset` ends the stream: its cursor is what the next sync starts from - a time watermark
  (`since:<time>`, the newest change seen; queried minus `SOC_WATERMARK_OVERLAP_MINUTES` for late logs; times more
  than an hour in the future ignored) or nothing (read the inventory in full). Continuation tokens are never kept
  between syncs. `SOC_SYNC_MAX_PAGES` (1,000) bounds one sync; a larger backlog continues next time (`truncated`).
- **Fault isolation without a savepoint per record.** A page is normalised record by record (a normaliser error
  fails only that record) and stored in **one** savepoint; only if that fails is the page replayed record by record,
  and 20 identical failures in a row end the replay as a systematic fault. (A savepoint per record exhausted
  PostgreSQL's lock table on large streams.)
- **Bounded parallel download.** `sync_many` downloads every stream at once but keeps at most 8 pages per stream ahead
  of ingestion; pages ingestion did not take are drained so a download never blocks.
- **Reconciliation.** Source records, ingested and failed counts are accumulated on the checkpoint. Where the tool
  reports a total, `SyncReport.reconciled` compares them.
- **Freshness.** `last_success_at` per stream is compared with the stream's expected cadence for the Integrations
  screen (fresh/stale/error).

### 5.5 Registry (`connectors/registry.py`)

- **Discovery.** Every module in `connectors/tools` that exports `MANIFEST`/`MANIFESTS`, plus any installed package
  exposing the `soc_platform.connectors` entry-point group. A third-party connector needs no platform change.
- **`ConnectorManifest`:** name, kind, config fields, factory, fake settings, fixture file, action factory. Each
  `ConfigField` declares whether it is secret or required and its **kind** (`url`, `bool`, `int`, `choice`, `map`,
  `list`, `email`, `path`, `text`) - used to check values and to draw the console form. Every setting a connector reads
  must be declared (`COMMON_FIELDS` holds the ones the shared code reads, e.g. `watermark_overlap_minutes`).
- **Configuration.** `config/connectors.yaml` sets `enabled`, the rollout **stage** (`fake`, `record`, `read`,
  `recommend`, `automate`; the older `mode: fake | live` still works) and settings per tool, with `${ENV}`
  substitution; secrets can come from `<NAME>_FILE`. Approved console changes are layered on top
  (`core/connector_config.py`). `SOC_CONNECTOR_MODE` sets the default mode. `SOC_FIXTURES_DIR` points fake mode at
  another estate, which may carry `fixtures/settings.json` for its tenant-specific settings.
- **Strict checking** (`connectors/config_schema.py`): unknown tools, keys, stages and settings ("did you mean ...?"),
  malformed values, a secret written in clear, and missing secrets of a live tool (naming the variable). `serve` and
  `scheduler` refuse to start on file errors; a missing secret only isolates that tool.
- **`ConnectorRegistry`:** `configured_names()` (switched on), `enabled_names()` (switched on *and* usable),
  `get(name)`, `construct(name)` (an uncached instance, for preflight) and `action_registry()` (every usable
  connector's actions in one `ActionRegistry`). **Isolation:** a connector whose entry is invalid, whose secret is
  missing, whose constructor or action factory fails, or whose module does not import is left out of every workflow
  with the reason (`problems_of`); it used to raise `ConfigError` out of `action_registry()` and stop every domain.
- **Stages in code:** `record` wraps the live transport for record-and-sanitise; `record` and `read` offer no
  actions (the recommendation becomes a manual step); `recommend` wraps each action in a `StagedAction` with
  `max_level = 2`, passed to `PolicyEngine.decide(..., ceiling=)` so the policy can never take it above L2.
- **Preflight** (`connectors/preflight.py`): configuration, start-up, sign-in, one page of every stream (the
  permission each needs, parsing of up to 20 records, freshness of the newest event, a clock or time-zone fault, the
  volume to expect) and the write scopes actions need. It builds its own instance (no shared paging state) and writes
  nothing to the context store; results are kept in `connector_preflights`.
- **Development kit** (`connectors/devkit.py`): `connector new` writes a connector that already follows the sync
  rules, its fixtures, its paging test and a switched-off config entry; `connector check` runs it through the shared
  conformance suite. The coverage test reads `PAGING_TESTED` from every `test_connector_<name>.py`.

### 5.5A Plug-and-play: capabilities and declared connectors

**Capabilities** (`connectors/capabilities.py`). A capability names what a kind of tool provides - `edr.inventory`,
`edr.alerts`, `dlp.incidents`, `dlp.agents`, `encryption.inventory`, `identity.risk_events`, `directory.devices`,
`directory.users` and 24 more - as a contract: the record kinds its stream delivers and the attribute names a
workflow may read. Every manifest declares `provides={capability: stream}`, or a `Provides(stream, {contract_field:
own_field})` where the tool's field names differ (Trend Micro's `last_connected` and Forcepoint's `last_checkin` both
map onto `last_seen`). Workflows ask `registry.providers(*capabilities)` for the switched-on streams and read fields
through `capabilities.read_field`; no workflow names a product. Read this way: the control catalogue
(`core/controls.py`: the EDR control is whichever tools provide `edr.inventory`, and with two EDR products a device
counts once with the better state), DLP intake and facts, cross-tool cases (any `edr.alerts` provider), posture,
tool health and the CISO view's watched tools, risk's "has an EDR" (`risk.edr_tools()`), incident and vulnerability
ingestion. Still product-specific by nature: the phishing investigation's vendor look-ups, ATT&CK coverage per
product, report short names.

**Readiness.** `MODULE_NEEDS` states what each module requires (any-of groups) and uses when present; `matrix()` turns
it into a per-deployment view - which switched-on tool provides each capability, which module is not ready and what
it would gain. `python -m soc_platform capabilities --check` (exit 1 when a module in scope lacks a required
capability) and `GET /api/v1/capabilities` serve it.

**Declared connectors** (`connectors/declarative.py`). A tool with a plain REST / JSON API is connected by a
definition file (YAML or JSON) in `config/connectors.d/` or a folder named in `SOC_CONNECTOR_DEFINITIONS`: sign-in
(`none`, `bearer`, API key in a header or the query, `basic`, OAuth client credentials), and per capability the
path, where the list sits, paging (`next_link`, `page_token`, `offset`, `page`, `none`), the watermark for an event
stream, the identifier, the record's time, keys, and a field map whose values pass only through a fixed set of
converters (`str`, `lower`, `bool`, `int`, `float`, `device_type`, `label`, `fqdn`, `list`, `severity`). It runs on
the ordinary framework - the same `HttpTransport`, rate budget, retries, watermarks, shape conformance, fake mode on
the definition's own fixture file, preflight, stages and four-eyes configuration. What a definition cannot do: write
to a tool (no actions, no look-ups), run code (no expressions or templates), hold a secret (credentials are settings),
or reach another host (paths are relative, `//` and `..` refused; a next link to another origin is refused by the
transport). A definition with a problem is left out and reported while every other tool loads; a definition never
replaces a code connector of the same name; a declared connector is in every product scope. Proof: the Trellix
connector's `systems` stream re-expressed as a definition yields the same records as its code
(`test_declarative.py`). An example lives in `config/connectors.d/examples/` (a hypothetical EDR);
`python -m soc_platform connector validate FILE` checks a definition and reads its fixtures.

### 5.6 NAM's connectors

| Connector | Category | Streams | Actions | State |
|---|---|---|---|---|
| `directory_export` | directory | `devices`, `users` (AD-joined devices, people, DLP policy-group membership) - the baseline | none | fake mode, placeholder file shape |
| `forcepoint_dlp` | dlp | `dlp_incidents` (events, from the newest change), `endpoints` (agent inventory, in full), `health` (certificates, sync and deployment jobs, the directory import); configuration export (rules) | none - rule changes are made by an engineer | fake mode, placeholder API |
| `silverfort` | identity | `risk_events` (risky authentications, kind `auth_risk`); configuration export (policies) | `identity.revoke_sessions`, `identity.require_mfa` / `identity.release_mfa` (reversible; L2) | fake mode, placeholder API |
| `trend_micro` | edr | `endpoints` (agent inventory), `alerts` (`edr_alert`) | `endpoint.isolate` / `endpoint.release` (containment: four-eyes) | fake mode, placeholder API |
| `trellix_epo` | encryption | `systems` (devices and encryption state), `health`; configuration export (policies) | none | fake mode, placeholder API |
| `generic_siem` | siem | alerts pushed by NAM's SIEM (webhook) | none | product unknown |
| `servicenow`, `jira` | itsm | tickets | `ticket.create` / `ticket.update` | inherited, unchanged |
| `cmdb_csv` | itsm | the ownership mapping file | none | inherited, unchanged |

The five new connectors share `connectors/tools/_paged.py`: every endpoint path is a `<stream>_path` setting, the
page shape `{"items", "next_page_token"}` is a placeholder and `confidence="Unknown"`. `test_connector_nam_stack.py`
checks paging and resume, one device across four tools resolving to one record, and that none of them adds a
look-up, an action or an alert kind other workflows read beyond the planned ones. New record kinds: `dlp_incident`,
`auth_risk` (deliberately not `signin`, which the incident and risk code read in Entra's shape), `tool_health`,
`edr_alert`; new dimensions `data_protection` and `web`. Not yet built: Arcon (privileged access; `delinea.py` is the
pattern), Cloudflare, the SIEM and SOAR products.

## 6. Canonical schema and the context store

### 6.1 Canonical schema (`core/schema.py`)

A `NormalizedRecord` is either:
- **an entity observation:** kind `asset`, `identity` or `indicator`, with strong **keys** (vendor ids, serial,
  UPN...) and weak **hints** (hostname, IP, OS), or
- **an event:** kind `alert`, `finding`, `email`, `signin`, `click`, `dns`, `secret_access`, `elevation`,
  `cloud_issue`, `deception`... It carries:
  - tool and source type/id
  - `observed_at`
  - title and severity
  - dimension (identity, endpoint, email, dns, privileged_access, exposure, cloud...)
  - attributes and a deep link
  - `refs`: `EntityRef`s to the entities it mentions, each with a role (host, user, sender, recipient,
    destination...)

User naming differs between tools. `core/identity.py:user_ref` turns `ACME\jane.doe`, `jane.doe@acme.com`,
`Jane Doe <…>` and a bare `jane.doe` + domain into an `EntityRef` with `upn` and/or `sam` keys. It returns `None`
for built-in and machine accounts (SYSTEM, root, www-data, `HOST$`), so they never become phantom people.

### 6.2 Context store (`core/context_store.py`)

`ingest(rec)`:
1. Stores a `SourceRecord` with full provenance; with `SOC_STORE_RAW_PAYLOADS` on (off by default: a write per record, growing
   with event volume) it also writes the original payload to the encrypted blob store (`raw_ref`).
2. Resolves each referenced entity (§7).
3. Creates an event entity and `Relation` rows linking it to the resolved entities.

It also serves:
- **neighbour and pivot queries**, which the domains, risk engine, story and 360 view use
- **timelines** (events for an entity in a window)
- **`keys_of`** (every identifier for an entity)

`first_seen`/`last_seen` on entities track observation time (the record's `observed_at`, or ingest time when the tool
gives none).

---

## 7. Entity resolution

`core/entity_resolution.py:EntityResolver`. This is the hardest problem in the system: wrong merges route alerts and
tickets to the wrong people and cannot be undone safely; splits are recoverable.

**Order of precedence for every observation:**
1. **Analyst override** for (tool, source type, source id): durable and audited.
2. **Deterministic match on strong keys:** CrowdStrike agent id, MDE device id, cloud resource id, serial, MAC, Entra
   object id, UPN, SAM... Keys pointing at two different entities are a **conflict** and go to the unresolved queue.
   Vendor ids are conflict keys: two different CrowdStrike AIDs are never merged, even with the same serial. Cloned
   VMs share serial numbers; this was a real bug found in testing.
3. **Scored probabilistic match on weak hints:**
   - normalised hostname or FQDN: +0.75 if seen in the last 30 days, else +0.6
   - fuzzy hostname similarity ≥ 0.9: up to +0.5
   - IP within the time window (default 3 days): +0.2; an IP match outside the window is ignored
   - OS family agreement: +0.1; disagreement: −0.4

   Auto-match needs a score ≥ **0.85** and a clear **0.1 margin** over the runner-up. Scores between **0.55** and the
   auto threshold go to the unresolved queue, never silently merged.
4. **Otherwise** a new canonical entity.

**Identities are never fuzzy-merged automatically.** Likely matches are queued for an analyst.

**Measured:** 0 false merges on 400 hosts and on 300 people across 6 naming conventions in random order (stress
tests in `scripts/eval_*_at_scale.py`, run by the verification report). Asset split rate is 7.8 % and 5.4 % are
unresolved, by design.

---

## 8. Data model and persistence

### 8.1 Tables (64)

| Area | Tables |
|---|---|
| Context store | `entities`, `entity_keys`, `entity_hints`, `source_records`, `relations`, `evidence` |
| Resolution | `resolution_overrides`, `unresolved_items` |
| Cases | `cases`, `case_entities`, `case_notes`, `dispositions` |
| Actions and policy | `action_requests`, `policy_versions` |
| Governance | `audit_log`, `llm_calls`, `llm_usage_policies`, `access_log`, `role_assignments`, `api_keys`, `token_revocations`, `system_flags` |
| Operations | `connector_checkpoints`, `connector_config_versions`, `connector_preflights`, `enrichment_cache`, `job_runs`, `notifications` |
| Phishing | `ph_submissions` |
| Vulnerability | `vm_findings`, `vm_vuln_intel`, `vm_campaigns`, `vm_action_plans`, `vm_exceptions`, `vm_risk_register`, `vm_validations`, `vm_misconfigurations` |
| Intelligence | `insights` |
| Reporting | `report_runs`, `report_templates`, `report_styles`, `value_inputs` |
| Lists | `watchlist_entries`, `ownership_mappings`, `tuning_rules`, `blobs` |
| NAM build | `dlp_alerts`, `ai_decisions`, `decision_stages`, `dlp_rule_proposals`, `config_snapshots`, `posture_snapshots`, `posture_weights`, `crosstool_cases`, `compliance_catalogues`, `compliance_assessments`, `pilot_outages` |
| Parity (round 41) | `dome_score_baselines`, `dome_score_analyses`, `executive_snapshots`, `llm_integrations`, `llm_secrets`, `llm_catalogue_models`, `llm_line_adoptions` |

`system_flags` is a small key/value table for durable cross-replica state:
- the kill switch
- job leases (`job_lease:<job>`)
- scheduler heartbeats (`scheduler:<hash>`)
- the audit chain lock (`audit_chain_head`)

### 8.2 Column types and rules

- **`UTCDateTime`** (a TypeDecorator in `core/db.py`). Every timestamp is stored as UTC and returned timezone-aware.
  SQLite drops offsets; without this, naive datetimes serialised without a zone and browsers rendered them in local
  time, so one event showed different times on different screens.
- **`BoundedText(n)`**, for free text from vendors and people: titles, subjects, senders, display names, user agents,
  request paths, product names, owners. It keeps values to the column width (cut with "…") and strips NUL.
  PostgreSQL rejects over-long text and NUL and fails the whole write; SQLite accepts both, so this only ever failed
  in production. **Identifiers are never `BoundedText`:** cutting an id would silently break matching, so those fail
  loudly instead.
- **NUL stripping for every text column.** A `before_flush` listener in `core/db.py` (`_strip_nul`) removes NUL from
  every string attribute of every new or changed row, on every table and code path.
- **JSON columns** for structured payloads: case assessments, evidence details, action params and results, insight
  evidence, policy documents.
- **IDs** are `uuid4().hex` strings. They are globally unique, never guessable in sequence, and portable across
  databases.
- **Constraints doing correctness work:**
  - `action_requests.idempotency_key` UNIQUE
  - `ph_submissions.source_ref` UNIQUE (one case per reported message)
  - `audit_log.hash` UNIQUE
  - the `vm_findings` asset+CVE uniqueness

### 8.3 Sessions and transactions

- `Database.session()` is a context manager: commit on success, rollback on any exception, always close.
- The API uses one session per request (the `db_session` dependency). A job run uses one session per attempt.
- **The request commits before the response is sent.** Every `Depends(db_session, scope="function")` ends the
  session - commit or rollback - when the handler returns, before FastAPI sends the reply. FastAPI's default
  (`request` scope) ends it *after* the reply. A real-server check found an uploaded report's case missing from the
  very next case list in 28 of 40 tries (the upload is an `async` handler; sync handlers raced far less often but
  the same way), and a failed commit would have been reported to the client as success. Guarded by
  `test_commit_before_response.py`: every route's session scope is checked, and a real server must show each
  upload in the next list.
- **One service commits on its own: `ActionService` around a tool call.** It commits `executing` and its audit record
  before calling the tool and the outcome after, so no transaction (and no audit-chain lock) is open while a vendor
  answers, and an action that reached a tool is always on record. Inside a caller's savepoint (a job's per-item
  isolation) it cannot commit, so the action stays `approved` and runs after the caller commits
  (`execute_pending`). Every other service leaves the transaction to its caller.
- **Exactly-once state transitions use conditional updates:** `UPDATE action_requests SET status=… WHERE id=… AND
  status IN (approvable)` and check `rowcount`. Six simultaneous approvals of one action execute it exactly once
  (tested).

### 8.4 Schema management

- `Database.create_all()` creates missing tables.
- `_add_missing_columns()` (both engines) then compares each existing table with the model and adds every column
  the model defines that the table lacks, **when that is safe: the column is nullable**, so existing rows simply
  get NULL. The DDL type is compiled for the running dialect and identifiers are quoted by the dialect. A new
  NOT NULL column is not added; it is logged as needing a scripted migration. This is how an existing database
  gained `llm_calls.latency_ms` (§12.2) with no manual step.
- On PostgreSQL, `_widen_columns()` then compares every VARCHAR column's length with the model and widens columns
  the model has made longer. That is always safe and loses no data. **Nothing is ever narrowed, renamed or dropped
  automatically.**
- Tested on both engines (`test_schema.py`): an "old" database loses a column, the new release starts, the column
  is back, existing data is intact, and a second start is a no-op.
- There is no migration framework yet (see §26). Additive changes (new tables, new optional columns, wider
  columns) are handled automatically; anything else needs a scripted migration.
- **Who may change the schema.** In production only `init-db`, signed in as the schema owner (the `platform-migrate`
  service / the `init-db` init container), creates or extends it; with `SOC_DB_RUNTIME_ROLE` it then grants the
  runtime role read / write on every table and sequence, SELECT + INSERT only on `audit_log`, and revokes schema
  creation. The platform's processes run as that role with `SOC_SCHEMA_MANAGE=0`: they only check the tables exist.
  `_create_schema` also installs the audit log's append-only trigger (both engines) and, on PostgreSQL, the
  `pg_trgm` indexes behind the search box (best effort: without the extension search scans).

### 8.5 SQLite specifics (dev and demo)

On connect:
- `PRAGMA foreign_keys=ON`
- `PRAGMA busy_timeout=30000`: a writer waits up to 30 s for a busy database instead of failing at once
- `PRAGMA journal_mode=WAL`: readers are not blocked by a writer

The embedded scheduler writes alongside request threads; measured under load, 90/90 requests succeeded during job
runs. In-memory databases use `StaticPool` so every session sees the same data.

---

## 9. Workflow domains of the platform core

In the NAM scope the incident domain runs (it receives the SIEM's alerts and holds the cross-tool cases); the
inherited phishing and vulnerability domains are switched off (9A.1).


### 9.2 Incident (`domains/incident/service.py`)

1. **Ingest** from every alert-producing connector through the SyncRunner.
2. **Cluster** with union-find over alerts that share a resolved user or host within **24 hours** (a 30-day
   lookback). Detections with a poor track record in analyst dispositions are flagged as noisy.
3. **Investigate:** extract principals (a host carries its vendor device ids, so EDR look-ups go by id - a name
   difference such as short name vs FQDN can no longer make a host the EDR itself alerted on "not found", and a
   name-prefix search can never pick up a similarly named machine); `EnrichmentOrchestrator` fans out lookups to every enabled connector that
   supports each entity type, in a `ThreadPoolExecutor` (16 workers). Each lookup has a **20 s deadline** and a
   30-minute cache. Timeouts and failures become named "unavailable" results, and the case is marked incomplete
   rather than failing.
4. **Severity:**
   - base: the alert severity
   - critical on a deception hit
   - +1 level for KEV exposure on the host
   - at least high for KEV exposure on an internet-exposed or business-critical host (entity attributes from Wiz and
     the CMDB; criticality read with the vulnerability domain's `CRIT_WEIGHT`), recorded as
     `exposed_or_critical_host_with_kev` in the scoring factors
   - at least high with 3+ corroborating dimensions

   **Confidence:** 0.35 + 0.10 per dimension, capped at 0.95. **Verdict:** true positive if ≥ high and ≥ 0.6
   confidence.
5. **MITRE:** alert metadata plus evidence rules (deception token → T1039, forwarding rule → T1114.003, risky
   sign-in → T1078, secret copied → T1555...).
6. **Recommendations**, ranked and policy-gated; similar past incidents by signature; handover report.

### 9.2.1 Deferred explanations (incident and cross-tool jobs)

The written explanation is the only part of an investigation that needs the model, and it is the slowest part
(§16.1). Nothing else depends on it: verdict, severity, confidence, MITRE mapping, evidence numbering and
recommendations are all computed in code. So the scheduled jobs split the work:

1. `investigate(case_id, narrate=False)` / `process(sub_id, narrate=False)` do everything, store the deterministic
   cited explanation (`deterministic_grounded`), and record in `case.assessment["narration_pending"]` what the model
   will need: the workflow, the question, the tier and **the exact evidence row ids** the case was assessed on.
2. The job **commits**. The cases are on screen and actionable, with recommendations waiting for approval.
3. `narrate_pending(ids)` (`CaseService.narrate_pending`, shared by both domains) rebuilds the evidence list from
   the stored row ids - so the E-numbers are identical, even if evidence was added since - and asks the model for
   all cases at once in a thread pool (`SOC_LLM_CONCURRENCY`). Results are applied in order on the job's thread.
   A grounded answer replaces the summary and claims and is audited as `case.narrated`; an answer that fails
   grounding, or no model, leaves the deterministic explanation. Either way the pending marker is removed.
4. If a job stops between steps 2 and 3, the next run picks up every pending case of the last 7 days
   (`pending_narration`).

The bulk API endpoints (`POST /incidents/run`, `POST /phishing/ingest`) use the same two steps within the request,
so a batch's explanations are generated in parallel instead of one after another. Single-case calls (investigate
one incident, upload one e-mail) still narrate inline. Tested: decisions are identical before and after
narration, calls overlap, evidence ids match, and nothing is left pending (`test_incident.py`,
`test_phishing.py`).

### 9.4 Shared case work: ownership, notes and search

- **Ownership.** `cases.assignee` (a work e-mail, lower-cased). `CaseService.assign`:
  - taking a case yourself needs `investigate`
  - giving it to someone else, or taking it off someone else, needs `approve_high_impact` (a lead)
  - releasing your own case needs only `investigate`
  - every change is audited (`case.assigned`, with the previous owner)

  `GET /cases?assignee=me|unassigned|<email>` filters; `GET /cases/summary` adds `mine` and `unassigned` counts.
  The case list has an *Owner* column and Everyone / Mine / Unassigned filters; the case page has *Take case* and
  *Unassign*.
- **Notes.** `case_notes` (case, author, text up to 4,000 characters, time). Append-only like an investigation log:
  a correction is a new note, nothing is edited or deleted. `POST /cases/{id}/notes` needs `investigate` and the
  case in scope; audited as `case.note_added` (length only, not the text). Shown newest first on the case page;
  each note's time is forced strictly after the case's previous note, so the order holds even for two notes in one
  clock tick (Windows' clock advances in ~15 ms steps; a full-suite run caught the random order).
- **Global search.** `GET /search?q=` (2-200 characters) from the box in the top bar. One query per group, each
  limited (default 10, max 50) and **each limited to what the caller may see**:
  - cases, by title or exact id (domain scope applied)
  - people, hosts and indicators, by display name **or any identifier from any tool** (UPN, e-mail, hostname,
    serial, MAC, cloud id...) through `entity_keys` - all-domain users only, because entities span domains
  - correlated findings (all-domain users)
  - vulnerabilities, by CVE or asset name (all-domain or vulnerability scope)

  Matching is case-insensitive substring with `LIKE ... ESCAPE '\'`; the user's `%`, `_` and `\` are escaped, so
  input is always literal (tested with `%` and `_`, which must not match everything). Each search is audited with
  its length only.

## 9A. The CyberDome modules (NAM build)

The NAM build adds a data-protection workflow, a coverage and health picture, a posture score, cross-tool cases,
compliance evidence and a pilot scorecard on top of the platform core. Each module follows one order: fixtures and
fake mode, computed behaviour with tests, the model's part with its fallback, the screen, then the docs (CLAUDE.md
§0.3). Layering is unchanged: API → intelligence → domains → core → connectors.

### 9A.1 Product scope (`core/scope.py`)

`SOC_PRODUCT_SCOPE` (`nam` by default in this build, or `full`) decides what a deployment offers. Out of scope means
**switched off, not deleted**:

| Surface | How it is switched off |
|---|---|
| Connectors | `ConnectorRegistry` filters manifests by `scope.connector_in_scope` (in `__init__` and `all_fake`); `config_schema.check_entry` ignores an entry for an installed but out-of-scope tool, while a name no installed connector has is still an error (`name in discover()`) |
| Jobs | `jobs.active()` lists the scope's jobs; `due()` and the scheduler use it; `FULL_ONLY_JOBS` = vulnerability, phishing, follow_up, daily_report |
| Routes | middleware answers 404 for `FULL_ONLY_ROUTES` (phishing, vm, attack coverage, shadow IT) |
| Screens | `/me` returns `product.hidden_screens`; the console's `offered(id)` hides menu items, domain tabs and buttons |
| Report sections | `builder.sources()` and `_offered()` drop `FULL_ONLY_SOURCES`; NAM keywords and audience defaults steer the planner |
| The phishing ML engine | `engine_enabled()` is False outside `full` - it never loads |

`NAM_CONNECTORS` = forcepoint_dlp, silverfort, trend_micro, trellix_epo, directory_export, servicenow, jira,
cmdb_csv, generic_siem. The inherited test suite runs in `full` (conftest); `test_scope.py` checks `nam`.

### 9A.2 Controls and coverage (`core/controls.py`, `intelligence/control_coverage.py`) - Dome Graph

* **Snapshot.** `controls.snapshot()` builds what each tool's newest read lists: per tool, the devices it lists and
  when it last read them. Whether a tool *still lists* a device is read from the sync time (`SourceRecord.fetched_at`):
  a device the newest full read no longer lists, by `SOC_INVENTORY_STALE_HOURS`, stops counting. Inventory records
  are dated by the vendor's own last-seen time, as every inventory connector is. A device merely *named* in a tool's
  event does not count as listed by that tool.
* **Baseline first.** The `inventory` job is first in `jobs.JOBS`, and `demo` calls the same sync first: when a
  laptop is first created from an event (name and address only) before the directory is read, the directory record
  cannot be matched with confidence, waits in the review queue, and the device drops out of the baseline - found by
  running the demo.
* **Controls per device.** EDR agent (every device), DLP agent reporting and disk encryption (workstations). Each
  state is `ok`, `missing`, `silent` (no report for `SOC_AGENT_SILENT_HOURS`, measured from the newest check-in that
  tool reported for any device - never from the wall clock), `off` (encryption) or `unknown`. A control whose tool is
  not connected is *not measured*, never *missing*.
* **Coverage** = devices of the baseline with every expected control in place and reporting / devices of the
  baseline. Devices short of a control are ranked by the personal-data DLP alerts on them and their main user (that
  figure only within `dlp` scope). Devices a tool sees that the baseline does not, and users in no DLP policy group,
  are listed separately.

### 9A.3 Tool health (`intelligence/tool_health.py`) - Dome Connect

Findings from what each tool reports about itself, on its `health` stream: certificates (days left counted from the
tool's own newest report; warning at `SOC_CERT_WARN_DAYS`, critical at `SOC_CERT_CRITICAL_DAYS`, expired always
critical), sync and deployment jobs (failed, or late against their own interval), the directory import (people left
out of every policy), silent agents, and unplanned configuration changes (from 9A.8). Each finding carries the next
step (a ticket, an agent re-push). A tool that reports none of this is "not reported" - never "healthy". The
capability matrix (which tool reports health, which exports configuration) is shown on screen, not assumed.

### 9A.4 Data protection (`domains/dlp/`) - Dome Agents

* **Intake.** `DlpService.ingest` reads the directory, sign-in risk, agent and encryption inventories and the DLP
  incidents (`CONTEXT_STREAMS`, including Trend Micro's `alerts`). One `DlpAlert` per incident (`source_ref` unique).
* **Facts, not text.** `_facts` builds the numbered evidence (F1 ...) every decision cites: severity, channel, the
  tool's action, policy and rule, classifiers (name, matches, type, OCR origin), personal-data classes (PAN, Aadhaar,
  account numbers... from classifier names), the largest match count and `bulk`, the destination class (internal,
  partner, sanctioned, personal mail, removable media, external, unknown - from the organisation's own lists), the
  user (department, privileged from the directory), identity risk (Silverfort, 24 h around the alert) and the device
  (controls short, known to an inventory). The subject and file names are kept apart as `untrusted`. The destination
  domain is kept only when it is a real host name (round 39).
* **Computed disposition** (`dispose`): a published decision table - escalate, close as benign, or needs a person -
  with its reasons. Severity is the tool's own, raised only by what other tools corroborate. The never-automatic list
  (high / critical, privileged sender, block watch list, a device with a known-exploited flaw, a deception hit)
  reuses `tuning.guard`.
* **Cases.** An escalation opens or joins a data-protection case (domain `dlp`). Batches are committed as they are
  judged (`process_committing`), so a backfill of thousands never holds one transaction.
* **The AI's decision** (`ai_decide_committing`, after the job's commit - no write lock across model calls; capped by
  `SOC_DLP_AI_MAX_PER_RUN`): the model gets the facts (and the investigator's findings) with the untrusted text
  fenced; its JSON is read with `model_choice` / `model_ids`; without a valid outcome and citation it is discarded.
  Stored in `ai_decisions` keyed by (item, evidence hash) with model, prompt version, output and stage.

### 9A.5 The AI investigator (`domains/dlp/investigator.py`)

A fixed menu of seven read-only look-ups over what the platform already holds (sign-in history, the sender's other
DLP alerts, who else sent to the destination, alerts and deception hits on the device, privileged-access events, open
cases, watch lists). The model plans at most 5 look-ups in 2 rounds within `SOC_DLP_INVESTIGATION_SECONDS`; a name not
on the menu is dropped; without a usable plan the platform runs its own. Findings are numbered I1 ...; they enter
`evidence_hash` (so a new investigation makes the AI decide again) but no rule reads them - investigation is not
disposition.

### 9A.6 Earned autonomy (`core/decisions.py`)

* Decision types are narrow: `dlp.email`, `dlp.web`, `dlp.removable_media`, `dlp.other`. Stages: `shadow` (stored
  beside the computed and the analyst's), `recommend` (pre-filled; overruling needs a reason), `decide` (**refused in
  code** in this version - `AVAILABLE_STAGES`).
* Targets (agreement 50-100 %, minimum sample ≥ 20) are set by a lead; there is no default. Promotion is proposed by
  one lead, refused unless the measured agreement meets the target, and approved by a second (measured again then).
  Demotion takes one lead, or none: `check_drift` demotes when agreement falls below target, or the outcome mix shifts
  (PSI > 0.25), over the newest decided items since the promotion.
* **Strict time order on Windows.** The clock advances in ~15 ms steps, so rulings and stage changes in one tick
  were ordered at random. `_after(now, other)` returns `now`, or `other` + 1 µs when the clock has not moved past it:
  a stage change is later than every ruling before it, a ruling later than the stage change, a decision later than
  the item's previous one.
* Every transition (approve / reject) is an exactly-once claim (`core/db.claim`).

### 9A.7 DLP rule changes (`domains/dlp/tuning.py`)

Five fixed shapes: `exclude_destination`, `raise_threshold`, `exclude_ocr` (narrow what fires), `use_edm`,
`use_fingerprint` (classification quality: hide nothing themselves). Suggestions from analysts' rulings (a rule
closed as benign four times in five over 30 days); classification findings from the classifier type and OCR origin
the tool reports. Preview over 90 days; refused if it would have hidden an escalated alert, personal data in bulk, a
high / critical alert or one on the never-automatic list, or nothing. Second lead approves; an engineer records it
as made (`manage_connectors`); verified from the newest configuration snapshot (exclusion listed, threshold, OCR off,
the replaced classifier gone and an EDM / fingerprint classifier present) and the alerts since. The platform never
calls the DLP tool to change a rule.

### 9A.8 Configuration snapshots (`intelligence/config_snapshots.py`) - Dome Score / Dome Connect

`PagedConnector.config_items()` reads a tool's configuration export in full, outside `SyncRunner` - nothing of it
enters the context store. The daily job keeps a snapshot only when something changed; the diff compares items by id,
field by field. A change is *planned* when it is a recorded change's after-change snapshot or inside an open change
window; otherwise *unplanned* (tool health, 7 days). A recorded change reports the Dome Score before and after.

### 9A.9 Dome Score (`intelligence/posture.py`, `posture_weights.py`)

* Five domains (identity, privileged access, endpoint, data protection, web), each scored from computed factors
  (coverage shares, health findings, open cases); a domain no connected tool measures is "not measured" and left out
  of the weighted mean, as is a measured domain with weight 0. Whole-score penalties (open critical cases, critical
  health findings) apply after.
* The weights are a **document**: weights 0-100 per domain and penalties (points, cap); `clean()` refuses unknown
  parts, non-integers, non-finite values, booleans and an all-zero document. Preview, propose with a reason,
  approve by a second lead with all-domain scope (`same_person` refuses the proposer), every step audited. Only
  `posture()["weights"]` is read; `posture(config=...)` previews.
* Each day's score is stored with its weights version (`posture_snapshots`). **Levers**: every reduction with the
  points it would regain (a domain factor by its domain's share of the measured weight; a penalty in full) - an upper
  bound. **Movement**: today against the oldest stored day of 30, per domain, naming a weights change when there was
  one. Arithmetic on the formula's own factors; the model never produces a figure.

### 9A.10 The CISO view (`intelligence/ciso.py`)

One document read by the Dome Score screen, the CyberDome reports (board monthly deck, CISO weekly brief) and the
plain-words brief: posture with levers and movement, coverage, tool health, the DLP week, people to look at, the
autonomy ladder, recent changes, cases, governance (audit chain as last verified, approvals waiting, kill switch) and
the regulatory picture. The brief is written by rule on every load; the model writes it only when a person asks
(`posture.explain`), from P-numbered evidence it must cite.

### 9A.11 Cross-tool cases (`intelligence/crosstool.py`)

* Signals per person, from structured facts only: the DLP alert's facts (identity risk, device controls short,
  privileged user) and Trend Micro `edr_alert` events (their own kind, so the incident pipeline is unchanged).
* Rules X1 (risky sign-in then data sent out), X2 (data sent from a device with a control off), X3 (an endpoint
  alert on that device), X4 (a privileged person sending personal data). A case needs two or more distinct tools;
  2 tools → high, 3+ → critical (`severity_for`).
* One open case per person (`crosstool_cases`), in domain `incident`; a re-run with nothing new changes nothing; a
  new signal joins the open case. `reassess_open` and `/incidents/{id}/investigate` leave these cases alone (a re-run
  once added unrelated actions).
* Recommends `identity.revoke_sessions` and `identity.require_mfa` (Silverfort) and, only at 3+ tools,
  `endpoint.isolate` (Trend Micro; containment: four-eyes always). Nothing runs by default. Narration is deferred
  (`crosstool.summary`). The risk engine's `EDR_TOOLS` lists every EDR connector (it once called a Trend Micro laptop
  "without EDR").

### 9A.12 Dome Comply (`reporting/regimes.py`, `reporting/breach.py`)

* The control catalogue (SEBI CSCRF, DPDP, CERT-In) is **versioned data** (`compliance_catalogues`), a DRAFT until
  NAM's compliance team validates it, changed by two people. `check_catalogue` bounds it: ids from a fixed character
  set, texts ≤ 4,000 characters (titles 300), nesting ≤ 6, finite numbers, 1-500 controls, 400 KB, tests only from the
  fixed list.
* Evidence tests (11 NAM tests plus the platform's `platform:` tests from `build_evidence`) answer pass / fail / no
  evidence; the share of controls with current evidence is shown and the rest named. The platform never says
  "compliant".
* A breach assessment opens for every DLP case with personal data (`compliance_assessments`). A lead decides
  reportability in person (strict boolean, a reason); once reportable it stands. Clocks are copied from the catalogue
  with their source and stay "to verify"; a clock without hours shows "deadline not set". Decision and each recorded
  submission compare-and-swap a revision. The AI drafts from the case's structured facts (F-numbered, cited) or the
  draft is written by rule; the platform sends nothing.
* The audit pack (zip): controls and evidence (JSON, CSV), assessments, the catalogue, the full audit trail and a
  Word summary.

### 9A.13 Pilot scorecard (`reporting/pilot.py`)

KPIs measured over the 7 days up to the newest DLP alert: DLP alerts reaching an analyst, alerts per day, outages
found by users first (outage log, a known tool within 400 days), the model's share of decisions and cost per alert,
AI agreement per decision type, QA re-checks reported apart. Baselines captured with one click from the current
measurement; targets set by a lead (stored as `ValueInput` with the `pilot.` prefix) - none preset.

### 9A.14 Exactly-once decisions and manual runs

* `core/db.claim(session, row, statuses, **values)`: `UPDATE ... WHERE id = ? AND status IN (...)`, True when this
  caller made the change. Used by every governed approval (weights, catalogue, DLP rule changes, decision-type
  promotions, the autonomy policy, tuning rules). Checking a status in Python and then writing it let two people
  approving at once both succeed (round 39).
* `jobs.held(name)`: a manual run (`POST /dlp/run`, `/crosstool/run`) holds the job's renewed lease, so the click
  and the scheduled job never run at once; 409 while busy.

### 9A.15 Parity with the original platform (round 41)

The original platform kept growing after this build was taken from it. Everything it gained was merged in three-way
from the fork point (the merge base is the commit both trees share), then adapted:

* **Dome Score governance over the posture score** (`intelligence/dome_score.py`, `dome_baseline.py`). The original's
  eight-pillar score was *not* brought in: this build's score is `posture.py`'s five domains plus penalties, and the
  CISO view reads it. What came is the governance: `dome_score.py` presents the domains as pillars (weight, counted,
  share, points - recomputable), and `dome_baseline.py` adds the fixed-once baseline (one lead, manual or the
  published formula `suggest()` over the measured domains, coverage gaps, risky sign-ins, case mix and confirmed setup
  answers; weights 5-40 adding to 100), the AI's review / answers / drafted answers (cited words; `_PROPOSES_VALUE`
  drops a statement choosing a figure), and the history: `slim()` stores each day's domain scores and penalty counts in
  `posture_snapshots.document`, `restate()` recalculates a day under any weights document, the archive keeps the score
  as reported. A re-baseline is `WeightsStore.propose` / `approve` itself: `propose` records the baseline it was made
  against, `approve` refuses it when the baseline moved (`check_still_current`) and appends the next
  `dome_score_baselines` version (`on_weights_approved`) - so the two routes into the document cannot disagree.
* **Executive view** (`api/executive.py`): its daily figures are `executive_snapshots` (the Dome Score's own table name
  was taken). Threat cases are `incident` + `dlp`; the vulnerability, phishing and supplier parts run only when
  `scope.is_full()` and are `None` otherwise; EDR coverage comes from `control_coverage` in the NAM scope.
* **Needs immediate attention** (`api/urgent.py`): `CASE_DOMAINS` includes `dlp`.
* **AI integration and model lines** (`llm/integration.py`, `model_lines.py`, `catalogue.py`,
  `providers/enterprise_gateway.py`), **platform capabilities** (`core/capabilities.py`; not the connector capability
  matrix), the **Windows host package** and its locks, the Ask CyberDome panel, the restore-safe audit check and
  `path_part`'s refusal of empty and dot segments came as they were.
* **Threat intelligence removed**: the fusion connector, its fixture and the `intel.indicators` capability; the ML
  engine's data files are the original's cleaned ones.

## 10. Intelligence layer

### 10.1 Risk engine (`intelligence/risk.py`)

- **Formula:** `score = round(100 × (1 − e^(−Σ decayed / 60)))`. It saturates towards 100, so one noisy signal can't
  max it out. Bands: critical ≥ 80, high ≥ 60, medium ≥ 30.
- **Weights:**
  - deception 50; phishing identity compromise 30 (once per person); risky sign-in 30/15
  - alerts 40/25/10/3 by severity; click 20; privileged credential access 15; KEV exposure 15
  - malicious destination 12; privileged user at risk 10; elevation denied 8; P1/P2 vulnerability 8/4
  - no EDR 5 (machines only); internet-exposed vulnerable 5; recipient 4
  - open incident: half its severity weight
- **Decay:**
  - Activity decays with a 7-day half-life (`HALF_LIFE_DAYS`).
  - `STANDING_SIGNALS` (open KEV/priority/exposed vulnerabilities, open incidents) count in full until closed.
  - `AMPLIFIER_TRIGGERS` fade with the signals that triggered them.
  - Found by time-travel testing: open exposure used to fade while still open, and the privileged amplifier never
    faded.
- **"Now"** is the latest *event* in the data (`max(last_seen)` over alerts, sign-ins, e-mail, DNS, deception, secret
  access and elevation - `EVENT_KINDS`), so replayed or historic data decays
  sensibly. `as_of` evaluates at any instant. If every feed stops, scores freeze; stale connectors raise the alarm.
- **Rules:** each case counts once per entity whatever its roles; decoys are never scored.
- **Scale:** `candidates()` pre-filters to entities with a risk source (relations, case links, open findings) instead
  of profiling every entity. At 20,000 entities: 16 s → 0.06 s.

### 10.2 Correlation (`intelligence/correlation.py`)

12 deterministic rules emit `Insight` rows with the exact evidence relied on, a dedupe key, severity, score and next
steps:
- phishing → endpoint → identity chain
- privileged access after compromise
- deception corroborated
- exposed host under attack
- attacked host without EDR
- control gap
- repeat clicker
- new KEV exposure
- shared infrastructure
- high entity risk
- supplier risk
- model drift

Insights are upserted by dedupe key; a narrative is rewritten only when the evidence basis or severity changes, which
saves tokens. Operational insights come from elsewhere: job dead-letter, break-glass used, platform integrity, LLM
budget. A failing rule is logged and the other rules still run.

### 10.5 Analyst Q&A and brief (`intelligence/analyst.py`)

- **The planner** chooses tools from a fixed read-only catalogue: find_entity, search_entities, entity_risk,
  entity_timeline, top_risky, list_insights, search_cases, case_summary, vulnerability_query, affected_devices,
  pending_approvals, attack_story, entity_context.
  - The platform executes the calls: unknown tool names are ignored and arguments are type-checked; a failing tool
    is reported in the answer.
  - The answer must cite result ids (R#).
  - Without an LLM, a deterministic planner and a fact-list writer give the same interface.
- **The situation brief** is computed facts plus a cited narrative. It is cached for up to 15 minutes by a
  fingerprint of its facts, so opening the screen repeatedly costs one call per change. The intelligence job prepares
  it after every re-correlation, so with the built-in scheduler the first viewer does not wait either. The screen never
  waits for it: the findings and risk list render first and the brief fills in. A model failure gives the same
  platform text as no model, and that text is kept for at most 60 s, so the model is tried again soon.
- **No write lock across model calls.** The intelligence job and the bulk routes correlate, commit, then narrate in
  batches of `SOC_LLM_CONCURRENCY`, committing after each (`IntelligenceService.narrate_committing`). Holding one transaction
  across the batch kept SQLite's only write lock for 64 s on a demo's first run: requests answered 503 and the job lost its
  lease. `reset-demo` narrates up front, so the first scheduler pass after `serve` has no model work.
- **Counts are true totals** (`Page` totals), never the length of a capped list; a real bug once said "30" where
  there were 34.

## 11. Action layer and autonomy policy

### 11.1 Action requests (`core/actions.py`)

`ActionService` is **the only path to execution**.
- **`request()`** computes an **idempotency key**: `action_type:` + SHA-256 of the canonical JSON of (type, params,
  targets, case). An existing request with that key is returned, not duplicated. The policy then decides the
  outcome: observed, recommended, pending_approval, execute or blocked.
- **`approve()`:**
  - checks the permission: `approve_action`, or `approve_high_impact` when the decision is high-impact
  - refuses self-approval (the requester)
  - refuses non-human principals
  - then performs a **conditional update** (`status IN approvable`, check `rowcount`), so concurrent approvals
    execute exactly once
- **Execution** re-checks pre-conditions, commits `executing` with its audit record, calls the connector action with
  no transaction open, then commits the result or error (`failed` is a recorded status, never swallowed). An action
  left `executing` (crash, failover) is marked `unverified` with a finding by the `actions` job - never re-run, since
  a containment is not idempotent. Autonomous actions deferred inside a savepoint are held for a person if the kill
  switch came on before they ran.
- **`rollback()`** requests the reverse action (`reverse_type`, e.g. `endpoint.isolate` → `endpoint.release`)
  through `request()`, so the policy, its four-eyes rule, the tool's stage and the pre-conditions apply as to any
  action; the original becomes `rolled_back` when the reverse executes. It needs `rollback_action`.
- **Per-case actions** (tickets, notifications, reporter feedback) are never merged across cases. Other identical
  requests for the same targets are shared.
- Every transition is audited.

### 11.2 Policy (`core/policy.py`)

- **Levels:** L0 observe, L1 enrich, L2 recommend (default), L3 approve, L4 autonomous.
- **The per-action document** holds level, `max_targets` (default 25), `hard_limit` (default 5,000) and `four_eyes`.
- **`decide()` order:**
  1. precondition failure → blocked
  2. more targets than the hard limit → blocked
  3. kill switch → cap at L3
  4. destructive → cap at L3
  5. VIP/critical target → L3 + high-impact
  6. more targets than `max_targets` → L3 + high-impact
  7. four-eyes → high-impact

  All reasons are returned for display. Four-eyes means two different people: a person who requests the action is
  the first, so a different lead approves; an agent's recommendation needs two different leads (the first approval is
  recorded and audited as `action.first_approval`, the second executes).
- **`PolicyStore`:** versioned documents; propose (automation admin) → approve (a different person with
  `approve_policy`) → active. Every version is kept.
- **Kill switch:** a durable flag in `system_flags` (or `SOC_KILL_SWITCH`), read by every replica. It halts
  autonomous execution immediately.
- **Containment (NAM build, round 39):** `CONTAINMENT` = `endpoint.isolate`, `identity.disable_account`,
  `identity.reset_password`, `identity.confirm_compromised`, `pam.rotate_secret`. Whatever the document says these
  are four-eyes and capped at L3, and `policy_problems` refuses a document that makes one L4 or single-approver.
  Every four-eyes action is capped below L4 too: before, `four_eyes` only added a reason, so a version setting an
  action to L4 with four-eyes would have executed it with nobody involved. Approving a version is an exactly-once
  claim (`core/db.claim`).

---

## 12. LLM gateway

### 12.1 Structure (`llm/gateway.py`)

`LLMGateway` wraps a `Provider` (`complete(system, user, *, tier, max_tokens=None, model=None) ->
Completion(text, prompt_tokens, completion_tokens, model)`).

**Providers:**
- `openai_compatible` (OpenAI, vLLM, Ollama, LM Studio)
- `azure_foundry` (the same protocol on Azure AI Foundry / Azure OpenAI v1, `api-key` header): the live-tested one
- `anthropic` (official SDK; server-side refusal fallback for the large tier)

**Models:** each feature uses a model **by name**, chosen by an administrator on the AI usage screen from the
deployment's list (`SOC_LLM_MODELS`; default gpt-4.1-nano, gpt-4.1-mini, gpt-4.1). The code asks only for a size -
`large` for summaries, deep analysis and reports, `small` for routine narrative and planners - which sets the default
model (`SOC_LLM_DEPLOYMENT` / `SOC_LLM_DEPLOYMENT_SMALL`), the timeout and the default answer cap. The cap follows the
size of the work unless an administrator chose the feature's model (then that model's size): one small deployment serving
both sizes once capped a deep analysis at 1,500 tokens and cut its answer off mid-JSON. The gateway passes the
chosen deployment to the provider (`model=`); a model the endpoint does not serve fails that call and the
deterministic text is used, so *Check which models answer* exists to find that before choosing.

### 12.2 Controls on every call

1. **Approved endpoints only.** A provider refuses an endpoint not in `SOC_LLM_APPROVED_ENDPOINTS` (fail closed).
2. **Pinned models.** `SOC_LLM_MODEL_VERSION` pins one version per model (comma-separated, `<name>-<version>`); a
   response from another version of the chosen model is logged as a mismatch.
3. **Pseudonymisation** (`llm/redaction.py`):
   - Internal e-mails, known names, phone numbers, Indian PAN and Aadhaar, and Luhn-valid card numbers become tokens
     (`<USER_1>`...), restored in the answer, including when the model drops the brackets.
   - IPs and attacker indicators are kept, because they are the evidence. IPs are shielded *first*, with random-tagged
     private-use markers, so no number pattern can swallow an octet. Card detection runs before the 12-digit Aadhaar
     pattern so spaced card numbers are masked whole.
   - Fuzzing found three bugs here: a marker lookalike crash, partial card masking, and IP corruption.
4. **Grounding** (`grounded()`, `complete_json()`). The model receives evidence with ids and must cite them.
   Uncited claims or claims with invented ids are dropped. No evidence means an explicit "insufficient evidence"
   answer with no model call.
5. **Numeric fidelity** (`unsupported_numbers`, `supported_summary`). A sentence stating a figure (a count, score,
   percentage or time) not present in the evidence it cites is removed. Identifiers (hostnames, IPs, CVE ids, dates)
   are not treated as figures. Removals are counted and shown.
6. **Timeouts** (`llm_timeout(tier)`): connect 10 s; read 30 s (small) / 120 s (large). A single 30 s limit once
   broke deep analysis on the real model, and the live suite caught it.
7. **Retry** (`post_with_retry`): one retry on 429/5xx after `Retry-After` (capped at 5 s).
8. **Circuit breaker** (`_Breaker`): after 3 consecutive failures, calls are skipped for 60 s (logged as
   `circuit_open`) and callers use the deterministic path instantly. The next success closes it. Before this, a hung
   endpoint could make an 8-section report take about 16 minutes.
9. **Diagnostics**: each call stores its trace id (the request or job that caused it), the answer cap, and for
   grounded answers every statement the evidence check removed with the reason (`guardrail`); each call is also a
   structured log line (`llm.call`). See OPERATIONS.md "Logs, traces and diagnostics".
9b. **Usage policy** (`llm/usage_policy.py`, set by administrators on the AI usage screen, versioned and audited,
   read once per gateway - one request or job run): monthly and daily token budgets; per-person hourly / daily limits
   (person override > most generous role override > default; 0 = no model text) for calls made on a person's behalf
   (`LLMGateway(actor=)`, set by `api/app.py:llm(s, p)` for questions, deep analysis and reports); per feature the
   tier, the answer cap (passed to providers as `max_tokens` when their `complete()` accepts it) and on/off. A refused
   call raises `BudgetExceeded` (`UserLimitExceeded` for a person's limit), logged with its reason; every caller
   already falls back to deterministic text, and `gateway.notice` tells the person why. Findings at the warning level
   and at 100 % of the month, and while a day's budget is used up, come from the self-check job.
10. **Logging.** Every call goes to `llm_calls`: workflow, tier, actor (None = scheduled), provider, model, tokens,
    status (`unparseable` when the answer was not JSON), the statements the grounding guardrail kept and removed,
    grounded flag, redacted prompt and response. `usage_report` turns it into per-feature use, cost, quality and a
    tier recommendation computed from those figures. The text is purged after `SOC_LLM_LOG_RETENTION_DAYS`; token counts are kept.

### 12.3 Concurrency

- **Thread-safe gateway.** A gateway's database use (the budget check and the call log) is serialised by a lock.
  The model calls themselves run outside it, so several can be in flight at once. The circuit breaker's counters
  have their own lock.
- **Batches run in parallel.** Finding narratives in a re-correlation, and the sections of a report, are sent to
  the model in parallel (`SOC_LLM_CONCURRENCY`, default 4; keep it under the provider's rate limit). The data for
  each item is computed first, in order and on the caller's session. Results are applied in order on the calling
  thread, so the output is the same as sequential.
- **Measured:** a first full re-correlation with 19 new narratives went from 67 s to 19 s, and a CISO report from
  22 s to 7 s.
- **Case explanations are deferred** in the incident and phishing jobs and batched in parallel (§9.2.1).
- **Response times are recorded.** Every call's duration is stored in `llm_calls.latency_ms`, and
  `GET /api/v1/llm/status` returns the median and 95th percentile per workflow over 30 days
  (`LLMGateway.latency_status`), so the figures in §16.1 can be checked against production.

**Design rule:** callers pass computed figures in as evidence; the model never produces figures. Turning the LLM off
changes no number, verdict or action; the test suite proves it on three estates.

---

## 13. Security architecture

### 13.1 Authentication (`core/auth.py`, `api/app.py:current_user`)

- **Production:** Entra ID. RS256 tokens verified against the tenant's JWKS (`PyJWKClient`), with audience, issuer
  (the tenant's v2.0 `https://login.microsoftonline.com/<tenant>/v2.0` or v1 `https://sts.windows.net/<tenant>/`)
  and tenant id enforced, **`exp` and `iat` required**, and one minute of clock-skew leeway. A token without a
  delegated scope (`scp`) or with `idtyp=app` - an application's own - is a **service** principal: never approve,
  policy or access. Missing tenant or audience configuration fails closed.
- **Development:** HS256 tokens signed with `SOC_DEV_JWT_SECRET` (32+ characters), also requiring `exp`/`iat`.
  - Refused entirely when `SOC_ENVIRONMENT=prod`; a deployment using Entra or live tools must set its environment.
  - `/api/v1/dev/token` answers only on loopback unless `SOC_DEV_TOKENS_REMOTE=1`.
  - **Never in front of a real tool:** while dev sign-in is on (outside the test suite), every connector in a live
    stage is isolated by the registry, however it was configured.
- **Algorithms are pinned per mode.** `alg: none`, HS256 signed with the public key (algorithm confusion), HS512,
  other keys, wrong audience/issuer, expired and not-yet-valid tokens are all refused (tested).
- **Service accounts:** `X-API-Key` (or `Authorization: Bearer`, for scrapers) of the form `sk_soc_<id>_<secret>`.
  - Only SHA-256 of the secret is stored, and comparison is constant-time even for unknown ids.
  - Keys expire (at most 365 days).
  - They may hold only analyst, auditor or automation-admin roles.
- **Break-glass:** `POST /api/v1/auth/break-glass` with the `X-Break-Glass` header exchanges the sealed secret for a
  15-minute HS256 session token (`bg.` prefix; key derived from the configured hash, so rotating the secret ends every
  session; revocable by `jti`). The session is recorded when it is issued (`bg_session:<jti>` in `system_flags`,
  removed once expired) and only a recorded session is honoured: the configured hash alone cannot sign one. The
  header is refused on every other route. Only the credential's SHA-256 is
  configured (`SOC_BREAKGLASS_SHA256`), compared in constant time. Every use and every failed attempt is audited, a
  use raises a critical insight, and five failures per address in 15 minutes (per process) are then refused unseen.
- **Revocation:** per token (`jti`, used by logout) and per principal (`not_before`, "revoke all sessions").
- **Step-up MFA:** `approve_action`, `approve_high_impact`, `approve_policy`, `kill_switch`, `manage_access` and
  `rollback_action` need `amr` containing `mfa`, or the configured Conditional Access auth context. It's on by
  default in production.

### 13.2 Authorisation

- **Roles → permissions** (`ROLE_PERMS`): analyst, lead, automation_admin, admin, auditor (PRESENTER_GUIDE.md.3).
- **Human-only permissions** (`HUMAN_ONLY_PERMS`: approvals, policy, access management, rollback) are never granted
  to API-key principals, whatever roles they hold.
- **Domain scope:** a principal may be limited to phishing / incident / vulnerability.
  - Every list is filtered.
  - Every id route checks the record's domain and answers **404** out of scope, which also hides existence.
  - The audit log, access log and reports are scoped too. Cross-domain views (intelligence, brief, `/metrics`) need
    all-domain scope.
  - Tested for every id route with a phishing-only user.
  - **Scope is per role.** What a principal may *see* is the union of its roles' scopes; what it may *do* in a
    domain comes only from roles covering that domain (`Principal.role_domains`, `acting_in`). `need(perm, domain)`
    hands the handler the principal as it acts in that domain; case writes act in the case's domain; `ActionService`
    judges every approval, rejection, rollback and request-time self-approval in the action's domain. An action
    requested on a case belongs to the case's domain; case-less actions are `platform` (all-domain roles only).
    Platform grants add a role with its own scope; a scoped administrator grants only their own domains.
- **Separation of duties:** nobody approves their own action, policy, exception or access grant; the proposer of a
  policy cannot approve it. A privileged platform grant (lead, admin, automation_admin) is `proposed` until a second
  administrator - neither proposer nor recipient - approves it, and must end within 90 days. Turning the kill switch
  off needs `approve_policy`. The default policy makes isolate / release, disable account, password reset, campaign
  purge, secret rotation and domain block four-eyes.

### 13.3 Web and input hardening

- **Headers on every response:**
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src
    'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`
  - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
    `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy`, `Cache-Control: no-store`
  - HSTS on HTTPS (including `X-Forwarded-Proto: https` from a trusted proxy)
- **No CORS grants.** The console is same-origin.
- **Limits:**
  - body size 30 MB, enforced on the byte stream (chunked uploads without Content-Length too)
  - per-client token bucket (20/s, burst 120). `X-Forwarded-For` is read only from `SOC_TRUSTED_PROXIES` (addresses
    or CIDR ranges), and the client is its right-most hop that is not a proxy (the left-most is caller-controlled).
    Past 50,000 tracked addresses, idle buckets are evicted.
  - no blocking work on the event loop: every route is a plain `def` (the thread pool), the upload route included -
    as `async def` it froze its process for the length of an analysis
  - linear-time content parsing: every regex over e-mail content is bounded (§25 #36); unknown ids answer 404 and
    programming errors a generic 400, never interpreter internals
- **Input handling:**
  - NUL in path or query is refused (400)
  - database `DataError` → 400, never 500
  - Pydantic validation on bodies
  - query parameters bounded (`Query(le=…)`, patterns)
- **Output escaping in the console:** every interpolated value goes through `esc()`. Clicks are dispatched only to
  an allow-list (`ALLOWED`) of functions via `data-fn`, never `eval` or inline handlers. The stored-XSS probe (8
  screens, CSP disabled) executed nothing.
- **No SSRF surface.** No code path fetches URLs taken from e-mail content; outbound calls go only to configured
  vendor endpoints and configured notification webhooks (HTTPS only, from settings, never from data). A vendor's
  next link is followed with the connector's credentials only on the connector's own origin. The unwired visual-URL scaffold returns "unavailable" instead of a made-up verdict.
- **No template injection.** No template engine renders user text.

### 13.4 Data protection

- **Encryption at rest** (`core/crypto.py`): raw payloads, reported e-mails, generated reports and evidence packs.
  - Fernet (AES-128-CBC + HMAC-SHA256) via **MultiFernet**. `SOC_DATA_KEY` holds comma-separated keys: the first
    encrypts, all decrypt, so keys rotate without bulk re-encryption.
  - Files carry a `SOCENC1:` prefix. Outside production legacy plaintext is still readable; in production it is
    refused (`DataCipher(strict=True)`), and `blobs reencrypt` seals it and moves everything to the newest key.
  - `write_protected()` writes atomically with owner-only permissions (0600).
  - A key is mandatory in production.
- **Retention** (`core/retention.py`), all configurable, each run audited:
  - raw payloads pruned after 180 days
  - e-mails of closed cases after 180 days; open cases are on legal hold
  - LLM prompt text purged after 180 days (token counts kept)
  - the access log after 400 days
  - **the audit log never**
- **The audit chain** (`core/audit.py`): each record's SHA-256 covers the previous record's hash and the record's
  canonical fields. The ORM refuses UPDATE/DELETE on the table. `verify()` recomputes the chain and reports the first
  bad sequence.
  - **Concurrent appends are serialised** by updating a chain-head row first (`_lock_chain`): a row lock on
    PostgreSQL, the write lock on SQLite. This was found by a concurrency test: 8 simultaneous writers forked the
    chain on both databases before the fix.
  - The database refuses UPDATE / DELETE / TRUNCATE on `audit_log` (trigger) and the runtime role holds INSERT /
    SELECT only (`grant_runtime`). The hourly self-check re-hashes the whole chain, stores a checkpoint (head seq and
    hash, or the failure) and logs `audit.anchor`; `/health` re-hashes only records after the checkpoint.
    `audit verify --anchor SEQ:HASH` checks the chain against heads already shipped to the log platform.
- **The access log** records every API request (principal, auth method, method, path, status, client IP, user
  agent, latency). Rows are queued and written in batches by a background thread, **bound to the database of the
  request that produced them**, which fixed rows landing in the wrong database when the default changed before a
  flush.

### 13.5 Secrets

- No secret has a default.
- Every secret can come from `<NAME>_FILE` (vault or CSI mounts).
- `.env` is gitignored, and a scan before every push checks no configured secret value appears in any tracked file.

---

## 14. Reliability

### 14.1 Jobs (`jobs.py`)

Ten jobs:

| Job | Default interval |
|---|---|
| notify | 1 min |
| phishing | 2 min |
| incident | 5 min |
| intelligence | 10 min |
| self_check | 1 h |
| vulnerability | 6 h |
| follow_up | 1 day |
| daily_report | 1 day |
| weekly_reports | 7 days (weekly VM report + weekly management deck) |
| retention | 1 day |

Intervals are set by `SOC_JOB_*_SECONDS`.

`run_job(name)`:
1. **Lease:** `system_flags[job_lease:<name>]` with holder = `hostname:pid:thread-id` and an expiry of
   `SOC_JOB_LEASE_SECONDS` (120). A keeper thread renews it every third of that while the body runs (its own
   connection, the job thread's holder), so a live job is never taken over and a dead scheduler's job is free again
   one lease later; a renewal that finds the lease gone logs `job.lease_lost`. A job running past
   `SOC_SCHEDULER_STUCK_SECONDS` stops being renewed (`job.lease_released_stuck`), so a hung job can still be
   retried by another scheduler, as with the old fixed lease. (It was a fixed 30 minutes: a crashed
   scheduler stalled even the 2-minute phishing job for half an hour.) If
   another holder has a live lease, skip. Taking it is atomic: an existing row is changed with a compare-and-swap
   (`UPDATE ... WHERE updated_at = <value read>`, one row changed or the lease is lost), and the first-ever lease is
   an insert that only one scheduler can win; the loser gets "not acquired", never an exception. (A first version
   read then wrote: two schedulers starting together both inserted the row and one pass crashed. It hid behind a
   thread warning in a passing test; the scheduler tests now fail on any exception in a background thread.)
2. **Check again once the lease is held** (`still_due`). If someone ran the job between the due check and the lease,
   skip.
3. **Run** the body in its own session, retrying up to 3 attempts with exponential backoff (2ⁿ s, capped at 60 s).
   Inside the incident and phishing bodies each case / reported e-mail runs in its own savepoint (`_isolated`): one
   that raises rolls back alone, is marked (`processing_failure` with attempts and error; a submission becomes
   `failed`), audited and logged, and is retried on the next `ITEM_ATTEMPTS` (3) runs before it is left to an analyst.
   Submissions a stopped run left in `new` are picked up by the next run.
4. **Record** a `JobRun` (start, end, attempts, status, error, JSON summary, strictly increasing ordinal).
   `dead_letter` after 3 failing runs in a row raises a `job_dead_letter` insight. It keeps being attempted on
   schedule, so it recovers on its own.
5. **Release** the lease. This happens **after** the record is written; releasing before it let a second scheduler
   run the job again, which a race test found.

### 14.1.1 Notifications (`core/notify.py`)

Important findings are pushed to Teams, Slack or any webhook by the `notify` job (every minute):

- **What:** every finding (`insights`) with status `new` and severity at or above `SOC_NOTIFY_MIN_SEVERITY`
  (default `high`). Operational alerts are findings, so a dead-lettered job, break-glass use, a failing self-check
  and the LLM budget are sent too - no separate alerting path.
- **Where:** only the channels in `SOC_NOTIFY_WEBHOOKS` / `SOC_NOTIFY_WEBHOOKS_FILE` (`kind|url`, kinds `teams`,
  `slack`, `json`). Only `https://` is accepted (`http://` only to localhost). No address ever comes from data,
  so an e-mail or alert cannot make the platform call out somewhere (no SSRF path). Invalid entries are skipped
  with a warning, never a start-up failure.
- **Once per channel:** `notifications` has a UNIQUE (`dedupe_key`, `severity`, `channel`). The same finding is not
  repeated; an escalation to a higher severity is a new row, so it is sent again.
- **Failures:** recorded on the row (`failed`, `attempts`, `last_error`) and retried each run, up to 5 attempts.
  10 s read / 5 s connect timeout. A delivery failure never affects the job that raised the finding.
- **Secrets:** the channel is stored and shown as `kind:host` only. The webhook URL, which contains its credential,
  is never stored, logged or returned by the API.
- **Payload:** Teams and Slack get `{"text": "[HIGH] title\n- next step..."}` with a link to the console when
  `SOC_PUBLIC_URL` is set; `json` gets a structured record (id, rule, severity, title, status, domains, next steps,
  first seen) for a SIEM or SOAR.
- **Visible:** Integrations → *Notifications* card and `GET /api/v1/admin/notifications` (audit-read, all-domain).
- **Test message:** `POST /api/v1/admin/notifications/test` (*Send test message*, `manage_connectors`) posts a marked
  test message to every channel and returns a result per channel (`kind:host`, ok, error). Audited, not recorded
  as a delivery, and it never returns the URL.
- Tested in `test_notify.py`: threshold, once per channel, escalation, retry cap, HTTPS-only parsing, secret file,
  and the job wiring.

### 14.2 Scheduler (`scheduler.py`)

- **Embedded by default:** the API's lifespan starts it (`SOC_EMBEDDED_SCHEDULER=1`) and stops it on shutdown. One
  process is the whole platform. `python -m soc_platform scheduler` runs the same code standalone.
- **The database decides what is due:** a job is due when no run of it, by anyone, started within its interval. A
  restart does not re-run everything, and extra schedulers do not double-run.
- **Threads:** a supervisor restarts the heartbeat and job threads if either stops. The job loop catches every
  exception per pass. Retry backoff waits on the stop event, so shutdown is prompt.
- **Heartbeat:** `system_flags[scheduler:<sha256(holder)[:24]>]` records the holder, mode and `at` (every 30 s from
  a separate thread), plus `loop_at` and the current job from the loop. The key is hashed because the flag key column
  is 64 characters. Rows gone for a day are pruned. Both threads write the same row, so each write merges its own
  fields into the latest version with a compare-and-swap on `updated_at` (retried on conflict). A plain
  read-modify-write let the heartbeat put back an older copy, so the "running job" could briefly be wrong; a race
  test reproduced it in 1 of 10 runs and now guards it. The version a swap writes is always later than the one it
  read (`jobs.next_version`): with `now` alone, two writes in one ~15 ms Windows clock tick got the same stamp and a
  stale writer still matched (it showed once in a full run); a frozen-clock test reproduces that every time.
- **`status()`** for `/health`:
  - `running`
  - `stuck`: alive, but a job has run longer than `SOC_SCHEDULER_STUCK_SECONDS` (1800 s; separate from the lease,
    which is short and renewed)
  - `stale`: no heartbeat for `SOC_SCHEDULER_STALE_SECONDS`, default 180 s - unless the scheduler runs inside this
    server and its heartbeat thread is alive and still trying (`alive_here`): then `running` with
    `heartbeat_write_delayed`. On SQLite a long transaction (a slow LLM call in a demo) blocks the heartbeat write,
    and the console used to show "Scheduler stopped" for a scheduler that was fine; the browser tour caught it.
  - `never`

  The console shows "Scheduler stopped" or "Scheduler stuck (job)".
- **Verified:** 28/28 repetitions of the two-schedulers race test; a real server with real jobs (90/90 concurrent
  requests OK); a second scheduler and a restart re-ran nothing.

### 14.3 Idempotency everywhere

| Operation | Mechanism |
|---|---|
| Reported e-mail | unique `source_ref` / content hash: one case per message |
| Actions | unique idempotency key: the same request returns the existing one |
| Campaigns | one active campaign per CVE |
| Insights | dedupe key: upsert |
| Connector sync | cursors plus natural source ids |
| Jobs | database-decided due time plus lease |

Tested by running every pipeline and job twice on three estates with zero change.

### 14.4 Platform self-check (`core/selfcheck.py`)

Hourly, and on demand at `GET /api/v1/admin/self-check`:
- It recomputes each shared figure (awaiting approval, open cases, open findings, open insights...) through every
  independent code path (dashboard, database count, analyst tool, report builder) and compares them.
- It resolves every stored reference and checks uniqueness invariants.
- It verifies the audit chain.

`confirm()` re-runs a failing check before alerting, so a commit landing between two counts can't raise a false
alarm. It raises or resolves `platform_integrity`, and checks the LLM budget.

### 14.5 Failure handling summary

Per-source timeouts; partial results named; LLM breaker; connector backoff; dead letters; a scheduler that heals
itself; durable kill switch; hostile-input hardening. The full table is in [FAILURE_MODES.md](FAILURE_MODES.md).

---

## 15. Consistency and correctness mechanisms

- **One computation per figure.** Each figure has one function, and every surface (dashboard, lists, badges, brief,
  analyst answer, report, generated document) calls it. The consistency suite compares them all, including values
  read off the rendered screens.
- **True totals.** Summary endpoints (`/api/v1/cases/summary`, `/api/v1/actions/summary`) give counts; lists say
  "showing N of M". Backlogs are never windowed: an approval waiting 90 days is still waiting.
- **Scoped consistently.** The dashboard's action counts use the same domain scope as the action list.
- **UTC everywhere,** explicit offsets in every API timestamp, "All times UTC" in the console.
- **The platform clock** (`core.models.utcnow`):
  - `SOC_CLOCK_OFFSET_SECONDS` shifts it (time-travel tests)
  - `SOC_CLOCK_FREEZE` stops it (runs compared figure-for-figure)
  - both are ignored in production
- **Determinism:** QA sampling by stable hash; story fingerprints; ordered evidence numbering (collection time, then
  row id).

---

## 16. Performance and scale

The platform core was measured before the NAM build (laptop, SQLite, full scope): sync of a 21,675-record messy
estate at about 146 records/s with 29 SQL statements per record flat across sizes; one server process 43 requests/s,
four processes 128-150 requests/s to 40-100 simulated analysts with no error (OPERATIONS.md, *Server and database
under load*). Those properties carry over: the NAM jobs follow the same rules - sync per page with a commit, judging
in committed batches, no write lock across model calls, queries flat with history (the DLP summary is database
aggregates; the noisy-rule list and tool rulings read the 30 days up to the newest alert).

**Not yet measured for NAM:** the `dlp`, `crosstool` and `posture` jobs at NAM's alert volume, the share of alerts
reaching the model and the cost per alert. Phase 1 measures them (`scripts/measure_scale.py`,
`scripts/measure_llm_usage.py`) and the figures go here; none is estimated in advance.

## 17. API design

- **REST under `/api/v1`**, JSON, grouped by domain:
  - `/cases`, `/actions`, `/phishing`, `/incidents`, `/vm`, `/intelligence`, `/reports`, `/admin`, `/audit`,
    `/jobs`, `/connectors`, `/dashboard`, `/entities`, `/resolution`, `/policy`, `/kill-switch`, `/llm`,
    `/ingest/alerts`, `/search`
  - collaboration: `POST /cases/{id}/assign`, `POST /cases/{id}/notes`; notifications:
    `GET /admin/notifications`, `POST /admin/notifications/test`
  - `/health` (unauthenticated: status, audit chain, kill switch, scheduler) and `/metrics` (Prometheus text,
    audit-read permission)
- **Permissions are declared per route** with `Depends(need(Perm.X, "domain"))`. Record-level scope is checked in
  the handler (`_case_in_scope`).
- **Errors:** 400 for invalid input, 401 unauthenticated, 403 not permitted (with a reason), 404 unknown or out of
  scope, 413 too large, 422 schema validation, 429 rate-limited. Never a stack trace.
- **Idempotent writes** (see §14.3). `POST /actions/{id}/approve` with an empty body `{}`.
- **OpenAPI** at `/docs` in dev only.

---

## 18. Frontend

- **A no-build vanilla JavaScript SPA:**
  - `index.html`
  - `app.js`: shell, hash router, sign-in, API wrapper, click delegation, health polling
  - `views.js`: one function per screen, rendered to HTML strings with `esc()`
  - `theme.js`
  - `styles.css`: CSS variables for light and dark themes
- **CSP-compatible by construction:** no inline scripts or handlers. `data-fn` / `data-args` (JSON) are dispatched
  through the `ALLOWED` map, and `data-enter` handles Enter-to-submit.
- **Data:** every screen reads the same API a script would use. Badges and tabs use summary endpoints. `/health` is
  polled, with the user's token, for the kill-switch and scheduler status pills.
- **Auth:** the token (Entra, or a dev token minted on loopback in dev) is kept in `sessionStorage` - this tab only;
  see §26 on token storage.
- **Accessibility:** labelled controls, underlined in-text links, AA contrast. It passes axe-core WCAG 2.1 A/AA on
  every screen in both themes.
- **Responsive:** audited at 1440, 1280, 1024 and 768 px (nothing clipped, overflowing or squeezed; no table needing
  sideways scroll at desktop widths).

---

## 19. Reporting

- **Builder** (`reporting/builder.py`): a report is a **spec** (title, audience, format docx or pptx, sections).
  - Each section pairs a **data source** from a catalogue of 16 computed sources with a writing instruction.
  - There are 7 standard specs; saved specs live in `report_templates`.
  - A report described in words is planned by the LLM (or keyword rules) using catalogue sources only, and shown
    for review first.
  - Narrative per section cites fact ids (F#); uncited or unsupported sentences are dropped.
  - **Charts** (`reporting/charts.py`): a source may return chart data built from its own figures. PowerPoint gets
    a native python-pptx bar chart; Word gets a PNG drawn with Pillow (no plotting library; the same data gives the
    same bytes, so reports stay deterministic).
  - Downloads re-check that the reader's scope covers every domain in the report.
- **Recurring and per-case reports** (`reporting/reports.py`): daily exposure, weekly VM, weekly management deck,
  per-case investigation record. NAM's `.docx` or `.pptx` template can be the base.
- **Compliance pack** (`reporting/compliance.py`): a ZIP of `evidence.json` (controls, computed pass/fail tests,
  figures), `audit_log.jsonl` (full chained export with verification) and `summary.docx`. No secrets and no prompts.
- **Output** is encrypted at rest and audited.

---

## 20. Configuration and secrets

- `config.get_settings()` builds a cached `Settings` from environment variables with the `SOC_` prefix. `.env` is
  not read automatically; `scripts/load_env.ps1` loads it for a session, and `docker compose --env-file` in
  containers.
- **Production posture** comes from `SOC_ENVIRONMENT=prod`:
  - MFA on by default
  - no `/docs`, no dev sign-in
  - a data key required
  - test clocks ignored
- **Connectors:** `config/connectors.yaml` plus approved console changes (§5.5; OPERATIONS.md "Connecting and
  changing tools"). Each process re-reads which console version is in force every `SOC_CONFIG_RELOAD_SECONDS`
  (5), so an approved change applies everywhere without a restart. The supplier and sanctioned-service lists can be
  replaced in the console the same way (`load_suppliers(session=)`, `registry.lists`). **Suppliers:** `config/suppliers.yaml` (or `SOC_SUPPLIER_DOMAINS`).
  **Sanctioned services:** `config/sanctioned_services.yaml`. **Organisation domains:** `SOC_ORG_DOMAINS`.
- **Settings from the environment are strings.** Boolean and JSON connector settings are parsed explicitly
  (`RAPID7_VERIFY_TLS=false` turns verification off; `GENERIC_SIEM_FIELD_MAP` is a JSON object), and the database URL,
  which carries a password, can come from a vault file (`SOC_DATABASE_URL_FILE`); `init-db` prints it with the password
  masked.
- **Corporate CAs:** `SSL_CERT_FILE` (honoured by httpx) covers every outbound TLS connection; `SOC_LLM_CA_BUNDLE`
  covers only the LLM gateway.
- Moving into NAM's environment (hosting, sign-in, each tool, NAM's own LLM):
  [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md).
- The full list of settings is in [OPERATIONS.md](OPERATIONS.md). Every setting in production documentation is also
  in `deploy/docker-compose.yml`.

---

## 22. Testing strategy

### 22.1 Layers

| Layer | Where | What it proves |
|---|---|---|
| Unit and workflow | `soc_platform/tests/test_*.py` | Every workflow, rule, formula and API route behaves as specified |
| Consistency | `test_consistency.py` | Same figure on every surface; re-runs change nothing; LLM on/off identical; every GET route × 7 roles; every write route fuzzed; every reference resolves |
| Generalisation | `test_generalisation.py`, `test_variants.py` | Renamed and seeded variant organisations give correct results; no demo names leak |
| Time travel | `test_time.py` | SLAs, budget roll-over, retention with legal hold, risk decay, all consistent as the clock moves |
| Penetration | `test_pentest.py` | 24 attack tests refused (SECURITY.md), incl. round 2: per-role scope, scoped self-approval, proxy-header spoofing, vulnerability-workflow abuse, cross-domain leaks on shared screens, ReDoS |
| Property-based | `test_properties.py` | Redaction, guardrail, timestamps, bounded text, e-mail parser hold for generated inputs |
| Concurrency | `test_scheduler.py`, `test_audit_concurrency.py`, pentest races | No double runs, no forked chain, exactly-once approvals, one case per e-mail |
| Live (opt-in) | `test_live_llm.py`, live feed tests | The real LLM and public feeds |
| Engine | `domains/phishing/tests/` | The ML engine |
| Browser | `scripts/ui_tour/tour.js` | Every screen in a real browser, 4 roles, 2 themes, 4 widths; screen values = API; accessibility; stored XSS |
| Feature map | `scripts/verify_features.py` | 89 features, each mapped to the tests that prove it → FEATURE_VERIFICATION.md |

### 22.2 PostgreSQL parity

- **`SOC_TEST_POSTGRES=<uri>`** runs the whole suite on PostgreSQL. `conftest.py` maps each SQLite URL to a fresh
  database, with `NullPool`. `pgserver` provides an embedded PostgreSQL 16 for machines without one.
- **SQLite runs are held to PostgreSQL's rules.** A `before_flush` listener rejects over-long strings (except
  `BoundedText`) and 32-bit overflow in Integer columns; a cursor listener rejects NUL in query parameters. So the
  fast suite catches production-only bugs.

### 22.3 Test data

- **The built-in estate** ("Acme") comes from `scripts/build_fixtures.py` and `scripts/build_email_corpus.py`.
- **Variant estates** come from `scripts/build_estate_variant.py --seed N [--scale X]`: renamed people, hosts, IP
  plan, suppliers and volumes, with a structurally identical attack. Their own fixtures, settings, suppliers and
  corpus.
- The suite runs on five estates (`demo`, `seed7`, `seed23`, `handoff`, and `amc`: an Indian asset manager built with
  `--amc --messy`, so the NAM pipelines are proven on the kind of organisation they are for, with real-tenant disorder).

### 22.4 Isolation

- Tests never write into the project folder (temporary raw and report directories).
- The embedded scheduler is off in tests (`SOC_EMBEDDED_SCHEDULER=0`).
- Fixtures register cleanup before setup, so a failed setup cannot leak its environment into later tests.
- Runs compared figure-for-figure freeze the clock.
- **No test may depend on chance or on machine speed.** Generated sample data is byte-identical for the same seed
  (Message-IDs and MIME boundaries derived from the message; a test builds an organisation twice and compares every
  file) - random IDs once made the auto-close QA sample, keyed on content hashes, change between runs. Parallelism is
  proved by counting calls in flight, never by wall-clock time. Waits for a server or thread have generous deadlines
  (up to 120 s) and end as soon as the condition holds. The timing-sensitive files are checked with every CPU core
  saturated.
- A PostgreSQL run whose `SOC_TEST_POSTGRES` is empty or not a PostgreSQL URL stops with an error; it never falls back
  to SQLite silently.

---

## 23. Code quality tooling

- **ruff** (0.16 default rule set) across the whole repository: **0 findings**. The project policy in
  `pyproject.toml`:
  - FastAPI's `Depends`/`Query`/`File`... are declared immutable calls
  - `B008` is scoped to `api/app.py` for the `need()` permission factory
  - `BLE001` (catch-all) is allowed at documented resilience boundaries (phishing engine, tools, agents,
    connectors); elsewhere each catch-all carries an inline reason
  - silent `try/except: pass` is not allowed anywhere
- **bandit:** 0 medium/high in platform code and scripts.
- **pip-audit and npm audit:** no known vulnerabilities (the PyTorch CPU build can't be audited from PyPI).
- **pyright** (basic mode) over the platform core: findings triaged. The real ones were fixed; the rest are library
  typing limits (SQLAlchemy optional returns, connector duck-typing).
- **Hypothesis** example database and coverage output are gitignored.

---

## 24. Deployment and operations

- **Image** (`deploy/Dockerfile`): a multi-stage build on `python:3.11-slim` pinned by digest; every package from a
  hash-locked Linux lock (`requirements/image.lock`, `image-engine.lock`; `--require-hashes`); build dependencies only
  in the builder stage; a non-root `soc` user (uid 1001) owning only `/app/data`; no curl or pip; production defaults
  (`SOC_ENVIRONMENT=prod`, Entra, database blob store); a Python `HEALTHCHECK` on `/health/ready`; Uvicorn with 4
  workers (`SOC_API_WORKERS`). The ML engine's
  libraries come from the `WITH_PHISHING_ENGINE=true` build argument (scikit-learn, XGBoost, LightGBM, LangGraph; no
  PyTorch); compose sets `SOC_PHISHING_ENGINE=auto`, so an image built with them runs the models and one without uses
  the heuristic. `.dockerignore` keeps secrets, environments and local data out of the build context. Verified on
  Docker: build, start from empty volumes, scheduler-driven first pass, demo figures identical to a laptop (with and
  without the engine), restart persistence, report download with charts.
- **Job order on a first start**: `jobs.JOBS` lists vulnerability first, so when everything is due at once the
  exposure picture exists before incidents are scored; the incident job also reassesses open incidents when KEV-listed
  exposure appears on their hosts later. Evidence is idempotent (same case, source, wording, entity and lookup), so a
  reassessment adds only what is new. Found by the Docker test: scheduled from a fresh start, one incident came out
  medium with no actions instead of high with three.
- **The in-platform engine ignores the developer's `.env`** for behaviour that changes verdicts: local QR/barcode
  decoding is pinned on in `OFFLINE_SETTINGS` (it was on in the laptop's `.env` and off in the container, and one
  e-mail scored 0.82 vs 0.92).
- **Compose** (`deploy/docker-compose.yml`, production by default; `docker-compose.demo.yml` switches to dev sign-in
  and fixtures):
  - `db-certs` (one-shot: the database's private CA and server certificate), `postgres` (TLS required on the network,
    SCRAM, the owner / `soc_app` / `soc_engine` roles from `deploy/postgres/init-roles.sh`)
  - `platform-migrate` (one-shot `init-db` as the schema owner, granting `soc_app`)
  - `platform-api` (built-in scheduler off) and `platform-scheduler` (liveness-file health check), both as `soc_app`
    over `sslmode=verify-full`, read-only root, no capabilities, memory limits, rotated logs
  - profiles `tls` (Caddy, TLS 1.2+), `backup` (nightly `pg_dump`, 14 days)
  - optional `--profile engine` services: RabbitMQ, Redis, engine agents, sandbox executor. The executor never
    mounts the Docker socket; `docker-compose.dev.yml` does, for local development only.
  - The API binds to 127.0.0.1 by default; expose it through a TLS reverse proxy.
- **Health:** `/health` answers `{"status": "ok"}` to anyone and, to a signed-in reader, version, audit-chain
  validity (incremental from the self-check's checkpoint), connectors enabled, kill switch and scheduler state. For orchestrators: `/health/live` (the process answers; never touches the database, so a
  database outage cannot trigger a restart storm) and `/health/ready` (the database answers: 503 + Retry-After
  otherwise, which takes the replica out of the load balancer).
- **Metrics:** `/metrics` (Prometheus text): open cases by domain and severity, actions by status, open insights by severity, unresolved entities, seconds since each stream's last successful sync, the kill switch, scheduler heartbeat age, the audit chain's last full verification, failing jobs and break-glass uses. `deploy/kubernetes/monitoring` adds the ServiceMonitor and alert rules.
- **Kubernetes:** images by digest only and signed by the release workflow (admission policy in
  `deploy/kubernetes/policy`); the schema owner's credentials only in the `init-db` init container; default-deny
  network policies with egress to the cluster resolver, HTTPS and the database only, the database pods given what
  replication, the operator and backups need; on Azure, Key Vault secrets mounted as files (nothing in etcd) through
  workload identity; Azure resources as code in `deploy/azure/main.bicep`.
- **Backups:** PostgreSQL backups plus the encrypted file store; keep the data keys in the vault separately.
- **Key rotation:** prepend a new `SOC_DATA_KEY`, run `blobs reencrypt`, then remove the old key.

Operations detail: [OPERATIONS.md](OPERATIONS.md).

---

## 25. Decision log

### 25.1 NAM build decisions

| # | Decision | Alternatives considered | Why |
|---|---|---|---|
| N1 | Switch inherited modules off by scope, not delete them | delete the code | deleting would mean rewriting much of the inherited suite; scope gives one switch with a test for each surface |
| N2 | Decisions read structured facts; insider text fenced | let the model read the message | an insider writes the message; no decision may lower severity on content |
| N0a | Workflows read capabilities, never product names | one constant per product per module (the earlier code) | clients run different products for the same job; a second EDR or DLP product is then used everywhere with no workflow change, and the readiness check says what a deployment lacks |
| N0b | Plain REST tools are connected by a definition file with fixed converters | a scripting hook; a code connector per tool | a definition cannot write, run code, hold a secret or reach another host, so it can be reviewed like configuration; anything beyond it (odd sign-in, asynchronous APIs, actions) stays code |
| N3 | The AI's authority is earned per narrow decision type (shadow → recommend → decide) with targets set by NAM | one global AI on / off switch | agreement differs by channel; promotion needs evidence and a second lead; drift demotes without a person |
| N4 | `decide` refused in code in this version | a setting | it cannot be switched on by configuration before the adversarial DLP-content test set exists |
| N5 | The Dome Score weights are a versioned, two-lead document | constants in code | NAM's CISO agrees them; every change is previewed and audited; a trend names a weights change |
| N6 | Containment always four-eyes, enforced in the engine | trust the policy document | a policy version could otherwise make isolation autonomous (found in round 39) |
| N7 | Exactly-once claims on every approval | check-then-write | two people approving at once both succeeded (round 39) |
| N8 | Configuration export outside the sync runner and the context store | sync it as a stream | it is a document to diff, not events about entities |
| N9 | Compliance mapping as versioned data, never 'compliant' | controls in code | NAM's compliance team validates it; regulatory facts only from the source text |
| N10 | Placeholder connectors in fake mode until vendor docs exist | build from memory of the APIs | a fixture happily answers calls a tenant would refuse (an inherited lesson) |

| N11 | Merge the original platform's later work three-way from the fork point | re-implement each feature by hand; copy files over | the fork point is a commit both trees share, so git merges only what changed on each side: 11 files conflicted out of 120, each resolved by hand; a hand port would miss the small things (labels, accessibility, hardening) |
| N12 | Keep the five-domain posture score; bring the original's baseline governance onto it | the original's eight pillars; both side by side | the CISO view, reports and tests are built on the five domains; two "Dome Scores" on screen would contradict each other (decided by the product owner) |
| N13 | A re-baseline is the weights document's own proposal | a second proposal table | one document, two routes (`/dome-score/rebaseline`, `/posture/weights`): a separate table could have let them disagree |
| N14 | The baseline's weights are 5-40 adding to 100; the document's own check stays 0-100 | one rule for both | the baseline must keep every domain ready for when its tool arrives; documents agreed before the baseline existed keep working |
| N15 | No outside indicator-reputation service (connector removed) | keep it, switched off | the product owner chose the original's stance: indicators are judged by the organisation's own tools; nothing about NAM's estate leaves for an outside service |
| N16 | The executive view's own daily table (`executive_snapshots`) | share `posture_snapshots` | that table is the Dome Score's, keyed by day with another shape; sharing it would have broken the CISO view's trend |

### 25.2 Platform core decisions (inherited)


| # | Decision | Alternatives | Why | Consequence |
|---|---|---|---|---|
| 1 | Deterministic scoring; the LLM only narrates | LLM verdicts | Explainability, auditability, reproducibility; no hallucinated numbers; works with the LLM off | More engineering in code; narrative quality depends on the evidence given |
| 2 | Default autonomy L2 (recommend) for every action; promotion per action type through a reviewed policy | Autonomous by default | Requirement NFR-01; trust is earned with shadow-mode evidence | 0 % automation at go-live, by design |
| 3 | One platform, three domains over a shared context store | Three separate tools | Cross-domain correlation (the attack story) needs one entity graph | A larger single service; clear layering keeps it tractable |
| 4 | Connector SDK with a `Transport` abstraction and a fake mode | Vendor SDKs directly; mocks in tests only | The same parsing code for demo, tests and production; demonstrable before tenant access | Fixtures must be maintained vendor-shaped |
| 5 | Entity resolution prefers split + queue over a guess; identities never auto-merged by fuzzy match | Aggressive merging | Wrong merges are unrecoverable and misroute alerts | An unresolved queue for analysts; 7.8 % split rate on assets |
| 6 | SQLAlchemy with PostgreSQL in production, SQLite in dev | PostgreSQL everywhere | Zero-setup demos and fast tests | Engine differences mitigated by PostgreSQL-rules enforcement and a full PostgreSQL run |
| 7 | `BoundedText` for free text, strict `String` for identifiers | Unbounded `Text` everywhere | Width-limited indexes and predictable storage, without production write failures on vendor text | Free text over the width is cut with "…" |
| 8 | Hash-chained, append-only audit; appends serialised by locking a chain-head row before reading the last hash | A plain audit table; a database sequence only | Tamper evidence and a verifiable export; without serialisation, concurrent appends forked the chain (reproduced on both databases) | Appends queue behind each other (microseconds; fine at SOC volumes) |
| 9 | Fernet/MultiFernet for files | Database-level encryption only | Raw e-mails and payloads are the most sensitive data; rotation without re-encryption | Key management in the vault |
| 10 | Conditional updates for state transitions | Application locks | Exactly-once across replicas without distributed locks | - |
| 11 | Scheduler embedded in the API, coordinated by the database: due-ness from job history, an atomic (compare-and-swap) lease per job, a re-check once the lease is held, the lease released only after the run is recorded, and a heartbeat | Separate mandatory process; Celery/Redis; in-memory "last run" | Nothing to forget; no extra infrastructure; restarts and extra schedulers never re-run a job (two races were found and closed by tests) | The API process also runs jobs (turn off with one setting) |
| 12 | Vanilla JS SPA without a build step | React/Vue | Strict CSP, a minimal supply chain, easy to audit | More manual DOM code; no component library |
| 13 | Evidence ids and citation validation for every model output | Trust the model | Grounding is enforceable in code | Some model statements are dropped (the count is shown) |
| 14 | Numeric-fidelity guardrail | Prompt instructions only | Found real stale figures in model output | Occasional false removal of a legitimate figure, erring on the safe side |
| 15 | Circuit breaker and tiered timeouts for the LLM | Plain timeouts | A hung endpoint must not freeze screens | - |
| 16 | Risk as a saturating sum of decayed weights, with standing signals | ML risk model | Every point arguable; tunable in one place | Weights are expert-set, and validated in shadow mode |
| 17 | Idempotency by natural keys everywhere | Exactly-once messaging | Replays, restarts and double clicks are harmless | Unique constraints to maintain |
| 18 | Domain scope answers 404, not 403 | 403 | Hides the existence of records outside scope | - |
| 19 | `create_all` + automatic column addition and widening, no migration framework yet | Alembic from day one | Additive schema evolution covered automatically during build-out | Non-additive changes will need Alembic (§26) |
| 20 | Tests hold SQLite to PostgreSQL's rules and run the suite on PostgreSQL | Separate PostgreSQL CI only | Production-only bugs surface on every developer run | A small listener in the test harness |
| 21 | Parallel vendor I/O in all three modules (syncs, intel feeds, per-analysis lookups), with bounded thread pools; database work stays on one thread in a fixed order | Sequential calls; async/await rewrite | Latency is dominated by vendor round trips (a phishing analysis went from 12.5 s to 2.9 s); threads suit the synchronous connector code and httpx client | More threads per analysis (bounded); results must be merged deterministically |
| 22 | LLM batches in parallel, with the gateway's database use behind a lock | One call at a time; a separate session per thread | Narratives and report sections are independent; a lock keeps the budget check and call log on one session | Throughput is bounded by `SOC_LLM_CONCURRENCY` and the provider's rate limit |
| 23 | The background job prepares the situation brief | Compute on first view only | Nobody waits for the most-viewed LLM output | Prepared per process (with a separate scheduler service, the API's first view still computes it) |
| 24 | Honour a vendor's `Retry-After`, capped at 120 s | Honour it fully; ignore it | Be a good API citizen without letting one answer stall a job for hours | Very long throttles are retried a few times, then reported |
| 25 | Jobs commit a case before asking the model for its explanation; explanations for a batch run in parallel | Narrate inline, case by case | The explanation changes no decision, so nobody should wait for it; a batch is bounded by concurrency, not count | A case briefly shows the deterministic explanation (marked "being prepared") |
| 26 | Notifications from findings, through configured HTTPS webhooks only, deduplicated per channel and severity | A separate alerting subsystem; e-mail; destinations per rule | One path for detection and operational alerts; no SSRF path; no spam from unchanged findings | Channel set is platform-wide (no per-team routing yet) |
| 27 | Case ownership and append-only notes in the platform | Rely on the ITSM ticket for ownership | Analysts triage in the console; ownership must filter the queue; notes must be audit-grade | Two places a case can be discussed when a ticket exists (the ticket link is on the case) |
| 28 | Global search with escaped `LIKE` over names and every tool identifier, scope-filtered per group | A search engine (OpenSearch); full-text indexes | No extra infrastructure; any identifier from any tool finds the entity; scope rules reused | Substring scans; fine to hundreds of thousands of rows, a search index is the next step beyond |
| 30 | The trained ML engine on by default (when installed), fed with the platform's threat intel and mail-flow history, fused with the heuristic; a models-only alarm needs a reliable model to agree | Heuristic only; engine only as delivered | Measured: with the platform's data the engine stopped calling legitimate mail malicious, and the combination got every labelled message right | +1 s per e-mail in the background, ~10 s model load at start; the sandbox agent does not run without a detonation host |
| 31 | Weekly per-plan follow-up, weekly reports as a job, risk register refreshed after every scan | Daily escalations; reports and register on demand only | The client's stated recurring workload; no daily nagging of platform teams | Reports land in Reports every week whether or not anyone reads them |
| 33 | Content model: a compact TF-IDF + logistic-regression classifier trained on public data, replacing a 2-layer BERT | A larger transformer; the LLM as content analyser | Measured far better (hold-out 99 % vs 68 %; corpus 10/12 vs 7/12) at half the size, explainable by its words, no GPU; the LLM would let model output change verdicts (hard rule 7) and fail with the LLM off | Public legitimate mail is old; retrain on the client's mail when available |
| 34 | Offline engine enforced on its live settings (every lookup switch off, every external credential cleared) | Environment variables only | The engine reads the project's .env itself; with import order against it, image attachments went to an Azure OCR service and URLs / hashes to public lookup services | A test blocks all network access and requires zero connection attempts |
| 32 | Azure role assignments read from Azure Resource Manager inside the Entra connector | A separate connector | One identity picture per person (directory roles and Azure roles); ARM has its own token audience through `RoutingTransport` | Needs the Reader role on the subscriptions |
| 29 | Automatic *nullable* column addition at start-up on both engines | Alembic immediately | New optional fields reach existing databases with no manual step | Required columns, renames and drops still need a scripted migration |
| 35 | Per-role data scope: a principal sees the union of its roles' domains, but each permission counts only where the role granting it applies (`Principal.acting_in`); route guards, case writes and `ActionService` decide with the acting principal | One merged scope per principal; separate accounts per scope | Penetration testing found the merged scope let a phishing lead who was also an all-domain auditor approve incident actions | Cross-domain decisions (policy, evidence export, correlated findings) need an all-domain role; `/me` shows `role_scopes` |
| 36 | Every regex over message content is bounded (no unbounded run before a required character; scans stop at the next tag) and tested on 2.4 MB hostile bodies | An HTML parser for extraction; a timeout around analysis | Quadratic patterns let one reported e-mail hold a worker for hours; bounded patterns keep the verdict logic unchanged | Anchor text beyond 5,000 characters and addresses beyond RFC lengths are not matched |
| 37 | Console single sign-on implemented in the console itself (authorization code + PKCE against Entra ID, no library), configured from a public `GET /api/v1/auth/config` | MSAL.js; sign-in at a reverse proxy (Easy Auth / oauth2-proxy) | Keeps the strict CSP (`script-src 'self'`, only `login.microsoftonline.com` added to `connect-src`) and no third-party script; one app registration serves API and console | No silent token refresh: an expired token means one more click on *Sign in with Microsoft* (Entra keeps the session). Exercised end to end only in a real tenant |
| 38 | An organisation's own LLM gateway is reached through settings, not code: auth header and prefix, fixed extra headers, CA bundle, JSON mode off, beta fallback off | A provider per client | Multi-vendor gateways (Claude, Gemini, OpenAI behind one endpoint) mostly speak the OpenAI chat-completions protocol but differ in these details; everything else (redaction, guardrails, budget, breaker) stays in the gateway | Token-per-call (OAuth) gateways or non-OpenAI protocols still need a small provider class (`docs/DEPLOYMENT_GUIDE.md` 5.7) |
| 39 | Connector formats audited against vendors' public references and reference integrations; fixtures regenerated in the real shapes | Trusting the first implementation | The audit found mismatches that would only have shown in a live tenant: HEC events without message fields and per-engine verdicts, Wiz union fields and resource fields, ServiceNow local-time display timestamps, InsightVM fix text and severity words, MDE alert evidence, Graph beta-only sign-in fields | Each connector still needs its first run against the client's tenant |
| 40 | A conformance suite runs every connector through the API behaviour a tenant has and the demo fixtures do not: its vendor's paging, resume, 429, 401, 403, missing / null fields; fixtures can say "answer this way N times" and carry headers | More hand-written demo data | The demo is one tidy scenario; the suite found resume bugs in nine connectors, crashes on missing fields in fourteen, a swallowed timezone offset and Sentinel incidents without entities | Proves behaviour against documented shapes, not the client's: record-and-sanitise (#43) closes that gap during deployment |
| 41 | Event streams resume from a time watermark (newest change seen, minus a 30-minute overlap; future times ignored); inventories are read in full; a continuation token is never kept between syncs; a stream says when it is complete (`Page.reset`) | Keep the last cursor (the previous behaviour) | Continuation tokens expire or point past the end; offsets into moving windows skip or repeat; logs arrive late | Each sync re-reads up to 30 minutes of events (de-duplicated); inventories cost one full read per sync |
| 42 | Ingest is committed per page with one savepoint per page (record-by-record replay only when a page fails, stopped after 20 identical failures) | One transaction per sync with a savepoint per record | A savepoint per record ran PostgreSQL's lock table out on large streams; an uncommitted checkpoint made every interrupted backfill restart from zero; SQLite blocked other writers for the whole sync | A sync is no longer all-or-nothing: what was stored before a failure stays (it is idempotent, so a retry changes nothing) |
| 43 | Record-and-sanitise: live responses written as fixtures with keyed, stable pseudonyms; secrets never recorded; vendor vocabulary kept; a scan report for review | Ask the client for samples by hand | Tests against the tenant's real shapes without tenant access; the same input always maps to the same pseudonym, so cross-references and replay survive | Sanitising is rule-based: a person's name inside free text is redacted wholesale, and the scan plus a human review gate any recording leaving the client |
| 44 | Umbrella stores only security-categorised DNS by default (`dns_sync`) | Every DNS query as a record | Tens of millions of queries a day per tenant; only security-categorised events feed any analysis, and "did anyone reach this site?" asks Umbrella live | `dns_sync: all` for small tenants; if the category list is unreadable, blocked queries only |
| 45 | Entity-resolution candidates retrieved exactly: name near-misses by an indexed range (plus a separator-free name hint that is collation-proof), IP candidates within the window when the record has a name, nameless-record absorption by one query; all candidate data read in three queries | Prefix scan with LIMIT 50; per-candidate queries | A NAT address shared by the fleet and a shared naming prefix made each new host cost a query per known host (1,846 statements per host at 600 hosts) | Identical matching results on the stress estate; near misses beyond 100 lexicographic neighbours under one prefix are not considered |
| 46 | Several server processes (`SOC_API_WORKERS`), a sized and self-checking connection pool, 503 + `Retry-After` when the database is saturated or locked | One process; default pool | Measured: one process queued every request at 43 requests/s; four served 100 analysts at 150 requests/s with no error | Rate limits and caches are per process; put a gateway limit in front for many replicas |
| 47 | The risk ranking is reused while its inputs are unchanged (data fingerprint + a local write counter; 5-minute backstop for other processes) | Recompute per request; persist scores in a job | Risk is a pure function of the data, so reuse is exact; ranking 22,000 entities took 9.4 s per request | The first request after new data pays the full ranking once per process (4.7 s at 22,000 entities) |
| 48 | Outages degrade, never fail: a down feed keeps its last values (KEV never cleared), the reporting mailbox records the outage on its checkpoint and resumes later, live-reading screens and report sections say "unavailable" | Let the job or request fail | One unreachable tool crashed the vulnerability refresh, the phishing job, shadow IT and every report that contained it; an empty KEV answer would have lowered every KEV priority | A section left out of a report is listed with its reason; the report is still produced |
| 49 | CrowdStrike hosts listed through the scroll query; alerts restart from their watermark before offset 10,000 | Offset paging | Falcon refuses offset + limit past 10,000, so a larger fleet or alert backfill stopped with an error | 10,000 alerts sharing one second would still hit the limit (reported as an error, never silently truncated) |
| 50 | Telemetry events (sign-ins, DNS, mail events, secret accesses, elevations) pruned after `SOC_EVENT_RETENTION_DAYS` (400), except those a case, evidence, insight or override refers to | Keep everything; archive to cold storage | A client tenant writes hundreds of thousands of events a day; risk decays them long before 400 days, and the source tools keep their own history | Investigations older than the window rely on the tool's own records (deep links) |
| 51 | A connector that cannot be used is isolated, not fatal | Fail the domain (as before: `ConfigError` out of `action_registry()`) | One missing secret stopped phishing, incident and vulnerability handling and the approvals screen | The isolated tool's data and actions are missing until fixed - shown as "misconfigured" with the reason |
| 52 | Strict configuration schema; start-up refuses file errors | Ignore unknown keys and names | A misspelled tool was ignored and `enabeld: false` left a tool on - silently | A file with errors stops `serve`; `config check` lists every problem first |
| 53 | Connector configuration and the organisation lists (key suppliers, sanctioned services) editable in the console, layered over the files, governed like the autonomy policy (propose, second-person approval, versioned, audited, hot reload) | File edits and a restart; a separate config service | Admins change tools without a deployment, and every change is reviewed and reversible | Secrets stay in the vault/environment (the console only references them); the file remains the deployment-time base |
| 54 | Rollout stages (Fixtures -> Recording -> Read-only -> Recommend -> Automate) with a passing preflight before any live stage | One fake/live switch | A tool is trusted step by step; `recommend` caps every action at L2 whatever the policy says | Promotion is per tool, one proposal per step |
| 55 | Pause takes effect at once without a second approver | Four-eyes for every change | Switching a misbehaving tool off only reduces what the platform does | Audited with a reason; switching it back on needs approval |
| 56 | Connector development kit (scaffold + one-command conformance) | A written guide only | A new connector starts compliant and cannot pass `check` until paging, faults and missing fields behave | The template is a starting point: endpoints and fields must be adapted to the vendor |
| 57 | AI budgets, per-person limits and per-feature tier / answer cap set by administrators in the console (versioned, audited, no restart) | Environment settings only; one monthly cap | A burst could spend the month in a day; one person could starve scheduled work; answer length was bounded only by the prompt | Limits are checked before a call against what was already used, so the call that crosses a limit still completes |
| 58 | Tier advice computed from the call log (usable rate, statements the guardrail removed, answer length), never by a model | Fixed tiers in code; ask a model to judge quality | The guardrail already measures whether a model keeps to the evidence; the same figure on both tiers is a fair comparison | Advice needs 20 calls in the period; it is a recommendation, the administrator decides |
| 59 | One trace id per request / job / CLI command, stored on access-log rows, audit events, model calls and job runs, printed on every log line; a trace view joins them | A tracing system (OpenTelemetry) from day one | Answers "what did this request or job do, and why" from the platform's own records, with no extra infrastructure; the id is compatible with a proxy's `X-Request-ID` | No spans or timings below the request level; the outbound-call log lines give per-call timing |
| 60 | Every successful write request leaves an audit event: a generic `api.<method>` event, in the same transaction, when the route's own code wrote none | Rely on each route remembering | A pushed-alert route had no audit; a route added later cannot forget | The generic event records who, the route and the ids, not a domain-specific description |
| 61 | The evidence check's removals stored per model call, each with its reason | Counts only | "Why is this explanation thin?" is answered by the call itself | Stored with the prompt and answer, so purged with them after `SOC_LLM_LOG_RETENTION_DAYS` |
| 62 | Malformed vendor records are conformed to the stream's documented shape, learned from the connector's fixtures, before parsing; coercions are reported per sync | Fix each parser by hand; reject the record; a hand-written schema per stream | A wrong-type fuzz crashed 715 ways in 26 of 27 streams; one generic layer fixes every connector, including future ones, and the fixtures already are the documented shape | A field the fixtures never contained is passed through unchecked: record-and-sanitise during deployment keeps the fixtures - and so the shapes - true to the tenant |
| 63 | A reported e-mail the parser cannot read reliably is held as suspicious, never safe | Trust the recovered parse | UTF-16 and NUL bytes are filter-evasion tricks; damaged MIME hides parts from the analysis; "safe" on a partial read is the costly error | A few damaged but benign messages reach an analyst |
| 64 | Settings are validated as a whole before start (`settings_check.py`), with a fix per problem and unknown names reported | Read lazily, fail on first use | A typo surfaced as a traceback at start or a crash mid-request, or was silently ignored | The specification lists every setting; a new setting must be added to it (or `config check` warns that it is unknown) |
| 65 | Model JSON read with `model_list` / `model_choice` / `model_ids`; any malformed item is dropped and counted | Validate with a strict schema and reject the whole answer | One odd field should cost that statement, not the answer; the deterministic fallback covers an answer with nothing usable | Statements are dropped silently from the answer, but each removal is counted and stored on the call |
| 66 | Paging by offset (newest first, id tiebreak) for the case and approval lists | Keyset cursors | Lists are browsed a page at a time by people; offset is simple and correct with a total order | Deep offsets are slower; search and filters remain the way to a specific old case |
| 67 | Irreversible action types are marked destructive (mail purge, password reset, secret rotation, confirm-compromised), so the policy never lets them run autonomously | Leave it to the policy document | The policy rule "destructive -> at most L3" existed but no action carried the flag, so a policy raising everything to L4 would have run them unattended - found while writing the client security review | They can still be promoted to L3 (a person approves); a test raises every action to L4 and checks exactly these four still wait |
| 68 | Microsoft app registrations can authenticate with a certificate (RFC 7523 client assertion, `x5t`, 10-minute lifetime) as well as a secret | Secret only | Security reviews commonly require certificate credentials; no shared secret then leaves the platform | The PEM (key + certificate) is one vault-mounted secret, `<CONNECTOR>_CLIENT_CERTIFICATE_FILE` |
| 69 | Internal indicators are never sent to outside threat-intelligence sources: private / reserved addresses, single-label and private-suffix host names, anything under `SOC_ORG_DOMAINS` | Send everything the case names | An incident's internal IP or a link to the organisation's own site would have been disclosed to VirusTotal, Shodan and others, with no reputation to gain | Such an indicator reads "not checked"; the check sits in `ThreatIntelConnector.enrich`, the one path every lookup takes |
| 70 | Defender for Identity read through Microsoft Graph (alerts_v2 + `IdentityLogonEvents` hunting), people linked by the on-premises SID | A separate Defender for Identity API; join people on account names | One Graph app registration pattern for every Microsoft connector; the SID is what the directory itself maps (`onPremisesSecurityIdentifier`), so the link is a directory fact, not a guess | Logon events are evidence only (no risk factor); the domain controller stays an attribute, so a host known only by name never becomes an asset |
| 71 | A hunting stream continues within a sync from the exact newest time; the overlap applies only between syncs | Reuse the watermark's overlap for every call | With the 30-minute overlap on every call, a busy stream re-read its first rows and stalled | Boundary rows are read twice and ignored (idempotent by ReportId); more rows than a page at one second still stop that sync early |
| 72 | Application consent after a phishing click is a correlation rule that asks for verification | Treat consent as compromise; ignore consent | The handoff's PHISH-02 asks to flag risky consent without inferring compromise; consent alone is routine | Window: from the click to 7 days after; failed consents and consents before the click are ignored |
| 73 | When tools disagree on a case (one closed an alert as a false positive / benign, another still reports it), the conflict is evidence and every action on the case is capped at approval | Pick the more severe tool; let severity drop | The platform never picks a side and must not act unattended on contested evidence (handoff EDGE-01); severity stays as computed | `source_verdict` is normalised per connector from classification / determination / status / tags; `ActionService.request(ceiling=)` takes the stricter of the stage's and the case's ceiling |
| 74 | A scanner's own vulnerability exceptions (Rapid7) are shown on the finding, never applied | Honour the scanner's exception (accepted risk) | Exceptions the platform honours are approved in it with four-eyes and an expiry; a tool-side exception past its expiry must not hide active risk | The finding shows state, expiry and "in force" / "expired"; status, priority and SLA are unchanged |
| 75 | Admin accounts link to their owner only through an approved map (`account_owners`) | Infer the owner from the name (`adm-jane`) | A name is not proof, and shared admin accounts have no single owner (handoff privileged-identity rule) | The admin account stays its own identity; the owner is an extra reference on each event |
| 76 | A fourth test estate built to the data handoff workbook's rules (`--handoff`): `example.invalid`, RFC 5737 addresses, the workbook's scenarios, >= 1,000 events at 80-95 % benign with 1-3 % replays | Rename the presenter demo to the workbook's naming | The demo is the presenter storyline whose figures the guides quote; a separate estate lets every multi-estate test and the scenario tests run on workbook-conformant data | Volume and benign share are measured through the connectors' own parsers (`estate_profile.py`), not counted from the generator |
| 76a | A fifth test estate: an Indian asset manager (`--amc`), messy | a hand-built asset-manager fixture set | the generator keeps the storyline and every tool's shape; the asset-manager vocabulary is a naming profile, and the DLP classifiers the decision table reads stay untouched |
| 77 | Entra directory audits are synced with the alerts; other activity streams stay on demand | Sync every stream on a schedule | Directory changes are few and carry security decisions (role grants, application consent); sign-ins, DNS and domain logons are large and are read per investigation | Defender for Identity logons got a per-person / per-address look-up |
| 78 | Documentation address ranges (RFC 5737 / RFC 3849) count as outside addresses for threat intelligence | Treat them as private, as Python does | They belong to no organisation, so a look-up discloses nothing; synthetic estates use them for attacker addresses | Real private ranges are still withheld |
| 79 | A dependency lock and a CycloneDX SBOM generated from the installed closure, no extra tool | pip-tools / cyclonedx-py as new dependencies | Reproducible builds and a component inventory with nothing new to trust; deterministic output | The lock is resolved on one OS: `check` compares shared packages' versions; the container build uses it as constraints |
| 80 | CI (GitHub Actions) runs the commit gates, both test suites, the SBOM and a Trivy image scan on every push | Gates on the developer's machine only | A gate that only runs locally can be skipped; a build record is evidence for security reviews | The confidential-name pattern is a repository secret, never in the workflow |
| 81 | A `*_FILE` secret that points at a missing or empty file is a configuration error | Fall back to the plain variable silently | A mistyped vault mount left the secret empty with no message | Checked by `config check`, which `serve` runs before starting |
| 82 | No pip in the runtime image; the base image's setuptools upgraded to the locked version | Ship the base image as is; upgrade pip | Trivy found fixable high CVEs in the base image's vendored copies (setuptools' wheel / jaraco.context) and then in pip's own vendored libraries; production installs nothing at run time | Debugging inside a running container cannot `pip install`; build a new image instead |
| 83 | Stored e-mails and reports in PostgreSQL (`SOC_BLOB_STORE=database`) behind one reference string; reads follow the reference | A shared volume (NFS / Azure Files) or object storage (S3 / Blob) | A path saved on one host could not be read on another (a report built by the scheduler, downloaded through the API; an e-mail re-processed elsewhere). In the database the file is committed with its record, covered by the same HA, backups and point-in-time recovery, with nothing else to make redundant | Database size grows with e-mails and reports (retention prunes e-mails); object storage can be added as a third backend behind the same interface |
| 84 | Short job lease (120 s) renewed while the job runs; "stuck" judged separately (1800 s) | A long fixed lease | A long lease bounded recovery from a crashed scheduler at half an hour; a short unrenewed one would let a second scheduler take a live long job | A renewal that cannot be written in time (SQLite holding its write lock) is retried; on PostgreSQL renewals do not block |
| 85 | One savepoint per reported e-mail / incident in the jobs, with up to 3 retries then a hand-over to an analyst | Fail the batch; skip silently | One message that raised an unexpected error failed the whole phishing batch, which was retried, dead-lettered and blocked every other reported e-mail | Savepoints per item are bounded by the batch (tens), not per record of a sync |
| 86 | Separate liveness (`/health/live`, no database) and readiness (`/health/ready`, database) | One `/health` for both | A liveness probe that needs the database restarts every replica during a database outage | `/health` keeps the full status for people and monitoring |
| 87 | Schema creation serialised across processes (PostgreSQL advisory lock; retry on SQLite) and the SQLite WAL switch retried | Rely on one process starting first; an init job only | Every process creates the schema on first use and a deployment starts many at once; eight SQLite connections opening a new file together failed on the WAL switch | The PostgreSQL lock is a safeguard (the race did not reproduce there); Kubernetes also runs `init-db` as an init container |
| 88 | Entra signing keys cached per process for their key id | PyJWT's default five-minute key-set cache | When Microsoft's key endpoint was unreachable for more than five minutes, every analyst already signed in was rejected | A key Microsoft withdraws stays trusted in a running process until restart; tokens still expire on time |
| 89 | A Kubernetes package (Kustomize base + Azure and on-prem overlays) with at least two replicas of everything | Compose only; a Helm chart | Compose is one host by design; plain manifests render and test with `kubectl kustomize` alone and read like the cluster objects they create | Placeholders (`CHANGE-ME`) are the organisation's to fill; validated by `test_deployment_manifests.py` |
| 90 | A value scorecard computed in code from the platform's own timestamps, with baselines, targets and time-study effort entered by a lead | Claim savings in the pitch; estimate effort from elapsed time | The customer's question is "what will we gain, in numbers, and how is it monitored"; elapsed time is not effort, so effort comes from a time study and the platform supplies volumes | Capacity is only as good as the time study; every input is audited with its source |
| 91 | One sync per (connector, stream) at a time, by a database lease renewed per page; the second waits, then continues incrementally | Rely on job leases; catch the duplicate and carry on | Job leases stop the same job twice, not a manual sync or `demo` against a scheduled one; the Docker check showed the duplicate first checkpoint failing one of them | A sync that waits out `SOC_SYNC_LOCK_WAIT_SECONDS` skips and says so; a caller inside its own transaction (tests, a push) takes no lease |
| 92 | One report house style (`reporting/design.py`) for every Word report and deck; recurring reports rebuilt around what the reader must act on | Office defaults per report; a client template only | Reports are the most repetitive work clients want automated; plain default documents were not fit to send. A client template still wins where supplied | Layout only: figures still come from the sources; `test_report_design.py` pins header, footer, page fields, charts, no 'None' / 'n/a' |
| 93 | A tool call runs between two commits (`executing`, then the outcome); a lost outcome becomes `unverified`, never re-run | An outbox table and a separate executor process; keep the call inside the request's transaction | Inside the transaction the call held the audit chain's lock (every audited write waited) and a failed commit lost the record of an executed containment; two commits keep the synchronous answer analysts see, and the actions job covers deferred and stuck actions | `ActionService` is the one service that commits; inside a savepoint execution waits for the caller's commit |
| 94 | Production fails closed: the image defaults to `prod`; dev sign-in isolates every live tool; Entra / live deployments must set their environment | Rely on operators setting `SOC_ENVIRONMENT=prod` | A forgotten variable ran a deployment as `dev`, where `/api/v1/dev/token` mints any role | Local `python -m soc_platform serve` still defaults to dev on loopback |
| 95 | Owner / runtime database roles; append-only trigger; audit heads anchored in the log platform | One application role owning the schema; trust the database | The hash chain alone cannot show tampering by someone who can rewrite the whole table; the runtime role cannot, the trigger refuses it, and shipped heads expose it | `init-db` must run with the owner's credentials before each release's pods |
| 96 | `sslmode=verify-full` (or `verify-ca`) required in production | libpq's default `prefer` | `prefer` accepts an unencrypted or intercepted connection without warning | A managed server needs `sslrootcert=system`; a private CA its file |
| 97 | Image dependencies hash-locked on Linux in the base image (`pip-compile --generate-hashes`), constrained by `platform.lock`; images and CI actions pinned by digest / commit; releases signed | Constraints by version only; tags | A version pin does not stop a changed file; a moved tag runs other code (the scan action's tag had been removed upstream) | `supply_chain.py image-lock` needs Docker; `check` keeps the locks in step |
| 98 | Privileged platform grants need a second administrator and end within 90 days; rollback is a policy-governed action; turning the kill switch off needs a lead | Trust administrators; rollback as an immediate undo | One administrator could create a lead from a second account; one lead could release a host whose isolation needed two | Standing privileged access belongs in Entra PIM |
| 99 | Four-eyes is two people even when an agent recommended the action: two different leads approve, the first approval is recorded and audited | Count the agent as the first pair of eyes (one lead approves) | An agent's recommendation is not a human check; the documents and the client review promise two people, and one compromised lead account could otherwise isolate hosts or reset passwords alone |
| 100 | Block / exception watch lists are context only: a match is shown on the case, the case list and the investigation record, matched when a case is read; no severity, verdict, confidence or action depends on it | Raise severity for block-listed items; suppress or close exception-listed ones; stamp matches as evidence when the case is built | An exception list is what an insider would use to hide; a list silently moving a decision breaks "same evidence, same result". Reading at view time makes a change apply to every case at once without re-running pipelines | Raising priority for block-listed items is a deliberate rule to add and test if the client wants it |
| 101 | Excel uploads (watch lists) and the audit trail's .xlsx export use the platform's own small OOXML reader / writer (DTDs refused, parts size-capped; inline-string cells only) | Add openpyxl | A new dependency means relocking the hash-pinned images; the files needed are simple; refusing DTDs closes XXE and entity expansion at the boundary | A workbook feature the reader does not know (formulas' cached values are read, charts ignored) is simply not read |
| 102 | The organisation's report style is applied through a context variable (`design.STYLE`, set by `style.use_style`) around each render; its files live in the `blobs` table whatever `SOC_BLOB_STORE` is | Module-level settings swapped per report; files on the file store | Reports render concurrently (API threads, the scheduler): a swapped global would mix one report's brand into another's; the scheduler and every API replica must render with the same files | The writing guide reaches the prompt as wording rules below the grounding rules - it cannot change a figure or a citation |
| 103 | Models are chosen per feature by name from the deployment's list; code keeps asking for a size; older tier-based policies are read as their size's default model | Keep small / large in the policy; free-text model names | Administrators think in model names, and a name that is not deployed must be impossible to pick; the size still sets timeouts and answer caps; nothing saved before needs migrating |
| 105 | Cloud-resource ownership is an uploaded, versioned mapping in the database that fills the CMDB's gaps | Ask for a CSV on a mounted volume (the `cmdb_csv` connector); a tag-based rule engine | Wiz resources are rarely in a CMDB; a host file is not shared by replicas and needs a deployment to change; teams already keep this in a spreadsheet; cloud names need resource / subscription / cloud / type matching | Never overrides a CMDB answer; criticality feeds priority like a CMDB's |
| 106 | Every investigation value entering a vendor query is escaped for that query language | Trust values taken from tools | A quote in a real name (`o'brien@`) broke Graph look-ups, and a crafted host or user name could rewrite an OData / FQL filter or a URL path | `odata_str`, `fql_str`, `path_part` in `connectors/tools/_common.py`; KQL already used `kql_str` |
| 107 | Tuning by prompt drafts a rule from a fixed menu (suppress, noise threshold, raise attention, exercise, phishing auto-close, vulnerability priority weights and SLAs, usually-rejected actions). The platform checks the draft (detections it has seen; patterns and numbers written in the request), previews it on past alerts, reports and dispositions, and a second lead with the rule's domain approves it. Guardrails are code: severity, deception, KEV hosts, exercises, QA sample, pause on a threat, clicked / gateway-flagged reports, expiry. Suggestions (noisy detections, the auto-close confidence) are computed from analysts' decisions and proposed, never applied | Let the model adjust scores or weights from the request; one lead applies a change; let the platform re-tune itself | Rule 7: model output never changes a figure or decision, so the model translates and people decide on computed facts. One person suppressing a detection is the insider risk four-eyes exists for. Unreviewed self-tuning is what a security review rejects | A rule only closes low / medium incidents as noise, moves severity, labels exercises or moves the auto-close confidence; anything else needs an autonomy-policy change, which has its own approval |
| 108 | An incident is scored from its alerts' own severity (`alert_severity`, set when it is created), not from its last scored severity | Score from `case.severity` | Re-assessment (new KEV exposure, a reassessed incident, a raise) started from the already boosted figure and climbed each time; found by the tuning tests | Cases created before this fall back to their stored severity |
| 104 | Each connector was checked against the vendor's current documentation before onboarding, and a fixture answers only the request the vendor accepts | Trust fixtures that answered whatever the code sent | Fixtures had accepted calls a tenant refuses (Graph's per-user device lists with app permissions, MDE `findbyip` as query parameters, NVD with one date, RTR output read synchronously) - green tests, broken onboarding | Paths a vendor documents only inside the tenant (Delinea Privilege Manager, Secret Server's audit list) stay settings and are flagged to confirm |
---

## 26. Known limitations and trade-offs

- **Not yet run against NAM's tenants.** Connectors follow documented APIs and are exercised through fixtures.
- **No schema migration framework.** Additive changes (new tables, new optional columns, wider text) are automatic
  on both engines; required columns, renames and drops need Alembic, which should be introduced before the first
  such change in production.
- **Load at NAM's own volume not yet measured.** Measured on generated messy estates up to 21,675 records /
  21,728 entities (cost per record flat as they grow) and with 100 concurrent analysts on one laptop (no error). The
  NAM's volume, network latency to PostgreSQL and vendor API budgets are measured during deployment with the same
  scripts against the target environment. Ingestion is ORM-bound (about 29 statements per record): around 146
  records/s on SQLite and 75 on a local PostgreSQL; a first backfill of a very large tenant takes hours (it is
  committed per page and resumable). Each new incident's enrichment waits on the tools' request budgets (about 1.5 s).
- **SQLite is for demos and development only.** On SQLite, a job that calls the LLM inside its transaction holds the
  write lock for the call's duration, so a user's write can wait up to the 30 s busy timeout. The incident and
  phishing jobs now commit their cases before the model is asked, which shortens this, but the explanation step
  still writes its call log as it goes. PostgreSQL (row locks) is unaffected; use it for anything beyond a laptop
  demo.
- **The console keeps the access token in `sessionStorage`** (this tab only, gone when it closes). A backend-for-
  frontend with an HttpOnly cookie would keep it out of script reach entirely; the strict CSP and escaping are the
  mitigation meanwhile.
- **Infrastructure proved by rendering and compiling, not yet by a real deployment.** The Bicep template compiles
  without warnings, the overlays render and are tested, and the production Compose stack was run end to end; a
  `what-if` in NAM's subscription and the failover drill on the real cluster are go-live steps.
- **Security testing is internal** (automated pentest, fuzzing, XSS probe). An independent third-party test is still
  needed before go-live.
- **Accessibility is automated** (axe-core); a manual screen-reader review has not been done.
- **Latency depends on NAM's APIs.** The measurements in §16.1 assume 400 ms per vendor call; real tenants
  can be slower (large advanced-hunting queries in particular). Enrichment has a 20 s deadline per source, so a slow
  tool delays one case by at most that and is then reported as unavailable.
- **Notifications are platform-wide:** one threshold and one set of channels; no per-team or per-domain routing
  and no quiet hours yet.
- **Search is substring matching**, not ranked full-text; results are ordered by recency (priority for
  vulnerabilities).
- **Other LLM providers:** only Azure AI Foundry is verified live.
- **The detonation host** is not run in the demo; its hardening is unit-tested.
- **The optional ML engine** is an earlier code base: tested and lint-clean, but not reviewed line by line like the
  platform core.
- **No per-person erasure.** Retention and legal hold exist, but a data-subject erasure request (remove one person's
  data everywhere) has no tool. The audit log is append-only and hash-chained, so erasure there needs a design - for
  example pseudonymising the person in place with a recorded, chained event - agreed with NAM's data-protection
  officer.
- **Request rate limits and tool budgets are per process.** The API's per-client limit (20/s, burst 120) is held in
  each server process, so with N workers a client may reach N times it; tool budgets are divided by
  `SOC_CONNECTOR_RATE_SHARE`. A shared limiter (Redis, or the database) would make both exact; the shared limit is
  at the edge (ingress-nginx `limit-rps`, the WAF's rate-limit rule). The break-glass guessing throttle is per process
  too (each replica allows five failures per address per 15 minutes).
- **Backup and restore have not been rehearsed.** The procedure is documented (OPERATIONS.md); a restore drill on the
  target environment, with the audit chain verified afterwards, belongs in the go-live checklist.

---

## 27. Glossary

| Term | Meaning |
|---|---|
| Canonical schema | The tool-independent record format every connector normalises to (`NormalizedRecord`) |
| Context store | The shared entity/event graph built from every tool |
| Entity resolution | Deciding that records from different tools describe the same host or person |
| Evidence ids | E# (case evidence), S#/G#/H#/B#/P#/X# (story), F# (report figures), R# (analyst tool results) |
| Fake mode | A connector reading vendor-shaped fixtures through the same code as live mode |
| Idempotency key | A hash of an action's type, params, targets and case that makes repeated requests return the same request |
| Lease | A time-limited database claim that stops a job running twice at once |
| Standing signal | A risk signal describing a condition still true (open exposure/incident) that does not decay |
| Four-eyes | A second, suitably senior person must approve |
| L0-L4 | Autonomy levels: observe, enrich, recommend, approve, autonomous |
| Blind spot | An ATT&CK stage no enabled tool can observe |
| Shadow mode | System verdicts compared with analyst decisions before any automation |
| Fingerprint | A hash of a story's evidence; the same attack gives the same story and cached deep analysis |
| Legal hold | Raw data of open cases exempt from retention |
| PSI | Population stability index, used to detect verdict-mix drift |
| WAL | SQLite write-ahead logging: readers are not blocked by a writer |
