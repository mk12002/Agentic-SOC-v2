"""Platform API: one service for phishing, incident and vulnerability workflows.

Run:  uvicorn soc_platform.api.app:app --host 0.0.0.0 --port 8080
Auth: Bearer token (Entra ID access token in prod; dev HS256 token from /api/v1/dev/token in dev).
Every state change goes through the policy-gated ActionService and lands in the audit log.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool
from sqlalchemy import func, or_, select
from sqlalchemy.exc import DataError, OperationalError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as SQLATimeoutError
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from soc_platform import __version__
from soc_platform.config import Settings, get_settings
from soc_platform.connectors.base import SyncRunner
from soc_platform.connectors.registry import ConfigError, ConnectorRegistry
from soc_platform.core import scope as _scope
from soc_platform.core.access import AccessService, kill_switch_on, permissions_matrix
from soc_platform.core.actions import ActionService
from soc_platform.core.audit import AuditLog
from soc_platform.core.auth import DOMAINS, AuthError, Perm, Principal, issue_dev_token, principal_from_token
from soc_platform.core.cases import CaseService, agreement_report, detection_quality
from soc_platform.core.connector_config import ConfigRejected, ConfigStore, version_dict
from soc_platform.core.context_store import ContextStore
from soc_platform.core.db import get_database
from soc_platform.core.entity_resolution import EntityResolver
from soc_platform.core.models import (
    AccessLogRecord,
    ActionRequest,
    AuditRecord,
    Case,
    Entity,
    Evidence,
    PolicyVersion,
    UnresolvedItem,
)
from soc_platform.core.observability import TRACE, accept_trace, configure_logging, event
from soc_platform.core.policy import PolicyEngine, PolicyStore
from soc_platform.llm.gateway import LLMGateway

STATIC = Path(__file__).parent / "static"
_PROD = get_settings().environment == "prod"
@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """The server runs the job scheduler itself (SOC_EMBEDDED_SCHEDULER=1, the default), so one process is the whole
    platform. Deployments with a dedicated scheduler service set SOC_EMBEDDED_SCHEDULER=0; running both is also safe."""
    from soc_platform import scheduler as sched
    from soc_platform.domains.phishing.agents.analyzer import engine_enabled, warm_up_engine

    configure_logging()                      # structured, trace-stamped log lines from every worker process
    event("server.start", version=__version__, pid=__import__("os").getpid())
    from soc_platform.settings_check import check_environment

    for pr in check_environment():           # `serve` refuses errors; a server started some other way says so loudly
        event("settings.problem", 40 if pr.level == "error" else 30, setting=pr.name, problem=pr.message, fix=pr.fix)

    threads = int(__import__("os").environ.get("SOC_API_THREADS", "40") or 40)
    __import__("anyio").to_thread.current_default_thread_limiter().total_tokens = max(4, threads)  # request threads
    from soc_platform.core import capabilities

    capabilities.log_problems()              # a missing system library: said at start, then on /health and screens
    if engine_enabled():   # load the trained models in the background; the server answers meanwhile
        __import__("threading").Thread(target=warm_up_engine, name="soc-engine-warmup", daemon=True).start()
    sch = None
    if sched.enabled_embedded():
        sch = sched.Scheduler(mode="embedded")
        sch.start(start_delay=float(__import__("os").environ.get("SOC_SCHEDULER_START_DELAY", "5")))
    try:
        yield
    finally:
        if sch is not None:
            sch.shutdown()
        ACCESS_LOG.flush(timeout=5.0)        # the last requests' access-log rows are written before the process ends
        event("server.stop", pid=__import__("os").getpid(), access_log_dropped=ACCESS_LOG.dropped)


app = FastAPI(title="CyberDome", version=__version__, lifespan=_lifespan,
              docs_url=None if _PROD else "/docs", redoc_url=None, openapi_url=None if _PROD else "/openapi.json")
app.mount("/static", StaticFiles(directory=STATIC), name="static")

MAX_BODY_BYTES = 30 * 1024 * 1024
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data:; connect-src 'self' https://login.microsoftonline.com; "
                               "frame-ancestors 'none'; base-uri 'none'; "
                               "form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}


class _RateLimiter:
    """Per-client token bucket (in-process; put a gateway/WAF limit in front for multi-replica deployments)."""

    def __init__(self, rate: float = 20.0, burst: int = 120) -> None:
        import threading
        import time as _t

        self.rate, self.burst, self._t, self._lock, self._b = rate, burst, _t, threading.Lock(), {}

    def allow(self, key: str) -> bool:
        with self._lock:
            now = self._t.monotonic()
            tokens, last = self._b.get(key, (float(self.burst), now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            ok = tokens >= 1
            self._b[key] = (tokens - 1 if ok else tokens, now)
            if len(self._b) > 50_000:
                # drop only buckets idle long enough to be full again: clearing everything let a flood of new
                # addresses reset the budget of a client that was being limited
                idle = self.burst / max(self.rate, 1e-9)
                self._b = {k: v for k, v in self._b.items() if now - v[1] < idle}
                if len(self._b) > 50_000:
                    self._b.clear()
                    self._b[key] = (tokens - 1 if ok else tokens, now)
            return ok


_limiter = _RateLimiter(float(__import__("os").environ.get("SOC_RATE_LIMIT_RPS", "20")),
                        int(__import__("os").environ.get("SOC_RATE_LIMIT_BURST", "120")))


_TRUSTED_PROXIES = {x.strip() for x in __import__("os").environ.get("SOC_TRUSTED_PROXIES", "").split(",") if x.strip()}
_PROXY_NETS: dict[frozenset[str], tuple[Any, ...]] = {}


def _trusted(addr: str) -> bool:
    """Is ``addr`` a configured proxy? Entries are addresses or CIDR ranges (a gateway subnet such as 10.0.0.0/24):
    comparing strings alone never matched a range, so behind the gateway every analyst shared one rate-limit bucket
    and the logs recorded the gateway instead of the client."""
    import ipaddress

    key = frozenset(_TRUSTED_PROXIES)
    nets = _PROXY_NETS.get(key)
    if nets is None:
        parsed = []
        for entry in key:
            try:
                parsed.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                continue                 # settings_check reports it; an unparsable entry trusts nothing
        nets = _PROXY_NETS[key] = tuple(parsed)
    try:
        ip = ipaddress.ip_address(addr.strip().strip("[]"))
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in nets)


def _client_ip(request: Request) -> str:
    """Peer address; X-Forwarded-For is honoured only when the direct peer is a configured trusted proxy, and then
    the right-most hop that is not itself a trusted proxy is the client. Proxies *append* to the header, so its
    left-most entry is whatever the caller sent: trusting it let anyone pick their address (a fresh rate-limit
    bucket per request, or "127.0.0.1" to reach the loopback-only dev sign-in)."""
    peer = request.client.host if request.client else "unknown"
    if not _trusted(peer):
        return peer
    hops = [h.strip() for h in ",".join(request.headers.getlist("x-forwarded-for")).split(",") if h.strip()]
    for hop in reversed(hops):
        if not _trusted(hop):
            return hop[:64]
    return peer


def _is_https(request: Request) -> bool:
    """TLS usually ends at the reverse proxy: believe its X-Forwarded-Proto, but only from a trusted proxy."""
    if request.url.scheme == "https":
        return True
    peer = request.client.host if request.client else ""
    return _trusted(peer) and (request.headers.get("x-forwarded-proto") or "").split(",")[-1].strip() == "https"


class SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # one trace id per request: on the access-log row, every audit event, model call and log line it causes
        trace = accept_trace(request.headers.get("x-request-id"))
        request.state.trace_id = trace
        token = TRACE.set(trace)
        try:
            response = await self._dispatch(request, call_next)
        finally:
            TRACE.reset(token)
        response.headers["X-Request-ID"] = trace
        return response

    async def _dispatch(self, request: Request, call_next):
        # NUL is never valid in an id, name or filter, and PostgreSQL rejects it in text: refuse it at the edge
        if "\x00" in request.url.path or b"%00" in request.scope.get("query_string", b"").lower():
            return JSONResponse({"detail": "invalid character in request"}, status_code=400)
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_BODY_BYTES:
            return JSONResponse({"detail": "request too large"}, status_code=413)
        client = _client_ip(request)
        if not _limiter.allow(client):
            event("http.rate_limited", 30, path=request.url.path[:200], client_ip=client)
            return JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "5"})
        t0 = __import__("time").perf_counter()
        if _scope.route_in_scope(request.url.path):
            response = await call_next(request)
        else:                       # a module this product scope does not offer (core/scope.py): it does not exist here
            response = JSONResponse({"detail": "not found"}, status_code=404)
        if request.url.path.startswith("/api/") or request.url.path == "/metrics":
            _log_access(request, response.status_code, (__import__("time").perf_counter() - t0) * 1000)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if _is_https(request):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response


app.add_middleware(SecurityMiddleware)


@app.exception_handler(SQLATimeoutError)
async def _pool_exhausted(_request: Request, _exc: Exception) -> JSONResponse:
    """Every database connection is busy: tell the client to retry shortly instead of holding the request."""
    return JSONResponse({"detail": "the platform is busy - retry in a moment"}, status_code=503,
                        headers={"Retry-After": "2"})


@app.exception_handler(OperationalError)
async def _database_busy(_request: Request, exc: Exception) -> JSONResponse:
    """SQLite still locked after its busy timeout, or the database briefly unreachable: a retryable 503, not a 500."""
    import logging

    logging.getLogger(__name__).warning("database unavailable: %s", str(exc).splitlines()[0][:200])
    return JSONResponse({"detail": "the database is busy or unreachable - retry in a moment"}, status_code=503,
                        headers={"Retry-After": "5"})


@app.exception_handler(DataError)
async def _data_error(_request: Request, _exc: Exception) -> JSONResponse:
    """A value the database cannot store (too long, out of range, invalid text) is the caller's error, not a crash."""
    return JSONResponse({"detail": "a value in the request is invalid or too long"}, status_code=400)


class BodyLimitMiddleware:
    """Enforces MAX_BODY_BYTES on the actual byte stream (covers chunked uploads with no Content-Length)."""

    def __init__(self, app_, limit: int) -> None:
        self.app, self.limit = app_, limit

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        seen, too_big = 0, False

        async def limited():
            nonlocal seen, too_big
            msg = await receive()
            if msg.get("type") == "http.request":
                seen += len(msg.get("body") or b"")
                if seen > self.limit:
                    too_big = True
                    raise HTTPException(413, "request too large")
            return msg

        done = False

        async def send_(msg):
            nonlocal done
            if done:
                return
            if too_big and msg.get("type") == "http.response.start":  # parsers may wrap the error as 400
                msg = {**msg, "status": 413, "headers": [(b"content-type", b"application/json")]}
            elif too_big and msg.get("type") == "http.response.body":
                msg, done = {"type": "http.response.body", "body": b'{"detail":"request too large"}', "more_body": False}, True
            await send(msg)

        return await self.app(scope, limited, send_)


app.add_middleware(BodyLimitMiddleware, limit=MAX_BODY_BYTES)


class _AccessLogWriter:
    """Append-only access log without slowing requests: rows are queued and written in batches by one
    background thread (retrying while the request's own transaction still holds the database)."""

    def __init__(self) -> None:
        import queue
        import threading

        self.q: queue.Queue[tuple[Any, dict[str, Any]]] = queue.Queue(maxsize=100_000)
        self.dropped = 0
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def put(self, row: dict[str, Any]) -> None:
        import queue
        import threading

        try:
            # bound to the database of the request that produced it, not whichever is current at flush time
            self.q.put_nowait((get_database(), row))
        except queue.Full:
            self.dropped += 1
            return
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="access-log", daemon=True)
                self._thread.start()

    def _run(self) -> None:
        import queue
        import time as _t

        while True:
            try:
                batch = [self.q.get(timeout=30)]
            except queue.Empty:
                return
            while len(batch) < 500:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            by_db: dict[int, tuple[Any, list[dict[str, Any]]]] = {}
            for db, row in batch:
                by_db.setdefault(id(db), (db, []))[1].append(row)
            for db, rows in by_db.values():
                for attempt in range(20):
                    try:
                        with db.session() as s:
                            s.add_all([AccessLogRecord(**r) for r in rows])
                        break
                    except Exception:  # noqa: BLE001 - database busy/unavailable: back off, never crash
                        _t.sleep(min(2.0, 0.1 * (attempt + 1)))
                else:
                    self.dropped += len(rows)
                    import logging

                    logging.getLogger(__name__).warning("access log: %d row(s) could not be written", len(rows))

    def flush(self, timeout: float = 10.0) -> None:
        import time as _t

        end = _t.monotonic() + timeout
        while not self.q.empty() and _t.monotonic() < end:
            _t.sleep(0.05)
        _t.sleep(0.1)


ACCESS_LOG = _AccessLogWriter()


def _log_access(request: Request, status: int, latency_ms: float) -> None:
    from soc_platform.core.models import utcnow

    row = {"ts": utcnow(), "principal_id": getattr(request.state, "principal_id", None),
           "auth_method": getattr(request.state, "auth_method", None),
           "method": request.method[:8], "path": request.url.path[:512], "status": int(status),
           "client_ip": _client_ip(request), "user_agent": (request.headers.get("user-agent") or "")[:256],
           "latency_ms": round(latency_ms, 1), "trace_id": getattr(request.state, "trace_id", None)}
    ACCESS_LOG.put(row)
    route = getattr(request.scope.get("route"), "path", None)
    event("http.request", 30 if status >= 500 else 20, method=row["method"], path=row["path"][:200], route=route,
          status=row["status"], latency_ms=row["latency_ms"], principal=row["principal_id"], client_ip=row["client_ip"])


# ----------------------------------------------------------------------------- dependencies


class _Registry:
    """The connector registry in force: ``config/connectors.yaml`` plus the approved console version
    (``core/connector_config.py``). The active version is re-read at most every SOC_CONFIG_RELOAD_SECONDS (5), so
    every API process and the scheduler pick an approved change up within seconds, without a restart; the process
    that approves it rebuilds at once (``cache_clear``)."""

    def __init__(self) -> None:
        import threading

        self._lock = threading.Lock()
        self.cache_clear()

    def cache_clear(self) -> None:
        self._reg: ConnectorRegistry | None = None
        self._db: Any = None
        self._version: int | None = None
        self._checked: float | None = None          # None = never checked (monotonic time can be small after boot)

    @staticmethod
    def _active_version(db: Any) -> int | None:
        from soc_platform.core.models import ConnectorConfigVersion

        try:
            with db.session() as s:
                return s.execute(select(func.max(ConnectorConfigVersion.id))
                                 .where(ConnectorConfigVersion.status == "active")).scalar()
        except SQLAlchemyError:
            return None          # no table yet (init-db not run) or the database is busy: the file alone applies

    @staticmethod
    def _build(db: Any) -> ConnectorRegistry:
        try:
            with db.session() as s:
                return ConfigStore(s).registry()
        except SQLAlchemyError:
            import logging

            logging.getLogger(__name__).warning("console configuration unreadable; using the file", exc_info=True)
            return ConnectorRegistry.from_file()

    def __call__(self) -> ConnectorRegistry:
        import os
        import time

        db, now = get_database(), time.monotonic()
        every = float(os.environ.get("SOC_CONFIG_RELOAD_SECONDS", "5") or 5)
        with self._lock:
            if (self._reg is not None and self._db is db and self._checked is not None
                    and now - self._checked < every):
                return self._reg
            version = self._active_version(db)
            self._checked = now
            if self._reg is None or self._db is not db or version != self._version:
                self._reg, self._db, self._version = self._build(db), db, version
            return self._reg


registry = _Registry()


def db_session(request: Request) -> Iterator[Session]:
    """One session per request, committed when the handler returns. Always used with ``scope="function"`` so the
    commit happens *before* the response is sent: with FastAPI's default ("request") the commit ran after the reply,
    so a client could read back stale data - an upload's case was missing from the next list in 28 of 40 tries - or
    be told a write succeeded that then failed to commit.

    Every write request that succeeds leaves at least one audit event: if the handler and its services wrote none, a
    generic ``api.<method>`` event (who, which route, which ids) is appended in the same transaction - so no change
    on the platform, now or in a route added later, goes unaudited."""
    with get_database().session() as s:
        yield s
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not s.info.get("soc_audited"):
            route = getattr(request.scope.get("route"), "path", request.url.path)
            pid = getattr(request.state, "principal_id", None)
            AuditLog(s).append(actor_type=getattr(request.state, "actor_type", None) or "system",
                               actor_id=pid or "anonymous", event_type=f"api.{request.method.lower()}",
                               subject_type="route", subject_id=str(route)[:64],
                               payload={"route": route, "path_params": {k: str(v)[:200] for k, v in request.path_params.items()},
                                        "query": {k: v[:200] for k, v in request.query_params.items()}})


def current_user(request: Request, authorization: str | None = Header(default=None),
                 x_api_key: str | None = Header(default=None), x_break_glass: str | None = Header(default=None),
                 settings: Settings = Depends(get_settings), s: Session = Depends(db_session, scope="function")) -> Principal:
    """Bearer token (Entra / dev), service-account API key, or sealed break-glass credential."""
    from soc_platform.core.access import BREAK_GLASS_PREFIX, KEY_PREFIX

    acc = AccessService(s, settings)
    try:
        if x_break_glass:
            # the sealed secret is exchanged once (POST /api/v1/auth/break-glass), never sent with every request
            raise PermissionError("exchange the break-glass credential at POST /api/v1/auth/break-glass first")
        if x_api_key:
            p = acc.authenticate_api_key(x_api_key.strip())
        elif authorization and authorization.lower().startswith("bearer "):
            raw = authorization.split(" ", 1)[1].strip()
            if raw.startswith(BREAK_GLASS_PREFIX):
                p = acc.break_glass_session(raw)
            elif raw.startswith(KEY_PREFIX):     # a service key as Bearer (Prometheus can send no other header)
                p = acc.authenticate_api_key(raw)
            else:
                p = acc.effective(principal_from_token(raw, settings))
        else:
            raise HTTPException(401, "authentication required (Bearer token or X-API-Key)")
    except (AuthError, PermissionError) as exc:
        s.commit()  # keep the audit trail of failed break-glass attempts
        raise HTTPException(401, str(exc)) from exc
    request.state.principal_id, request.state.auth_method = p.id, p.auth_method
    request.state.actor_type = p.actor_type
    return p


def need(perm: Perm, domain: str | None = None):
    """Route guard. With a domain, the principal is handed on *as it acts in that domain* (only roles whose own
    scope covers it), so the services' own permission checks are domain-correct too."""
    def dep(p: Principal = Depends(current_user)) -> Principal:
        if not p.can(perm):
            raise HTTPException(403, p.why_not(perm))
        if not p.in_domain(domain):
            raise HTTPException(403, "cross-domain data requires all-domain access" if domain == "*"
                                else f"not authorised for {domain} data")
        acting = p.acting_in(domain)
        if not acting.can(perm):
            raise HTTPException(403, f"{perm.value} is not granted for {'all-domain' if domain == '*' else domain} data")
        return acting
    return dep


def _case_in_scope(s: Session, p: Principal, cid: str | None) -> Case | None:
    """Out-of-scope cases are reported as missing (no existence oracle)."""
    if cid is None:
        return None
    case = s.get(Case, cid)
    if case is None or not p.in_domain(case.domain):
        raise HTTPException(404, "unknown case")
    return case


def policy_engine(s: Session) -> PolicyEngine:
    return PolicyEngine(PolicyStore(s).active(), kill_switch=kill_switch_on(s, get_settings()))


def _iso(value: datetime | None) -> str | None:
    """ISO 8601 with an explicit UTC offset (models return aware UTC datetimes)."""
    return value.isoformat() if value else None


def llm(s: Session, p: Principal | None = None) -> LLMGateway | None:
    """The gateway for this request. ``p``: the person asking (analyst questions, deep analysis, reports) - their
    AI usage limits apply; omitted for scheduled and shared work (platform budgets only)."""
    from soc_platform.llm.integration import configured

    st = get_settings()
    return LLMGateway(s, st, actor=p) if configured(s, st) else None


def _with_notice(out: Any, gw: LLMGateway | None) -> Any:
    """Tell the person when their answer was written without the model because of an AI usage limit."""
    if gw is not None and gw.notice and isinstance(out, dict):
        return {**out, "llm_notice": f"Written by the platform without the model: {gw.notice}."}
    return out


def _services(s: Session):
    from soc_platform.domains.incident.service import IncidentService
    from soc_platform.domains.phishing.agents.analyzer import engine_enabled
    from soc_platform.domains.phishing.service import PhishingService
    from soc_platform.domains.vulnerability.service import VulnerabilityService

    reg, pol, gw = registry(), policy_engine(s), llm(s)
    acts = reg.action_registry()
    st = get_settings()
    org = [d.strip() for d in (__import__("os").environ.get("SOC_ORG_DOMAINS", "")).split(",") if d.strip()]
    return {"incident": IncidentService(s, reg, policy=pol, llm=gw, actions=acts),
            "vulnerability": VulnerabilityService(s, reg, policy=pol, llm=gw, actions=acts),
            "phishing": PhishingService(s, reg, policy=pol, llm=gw, actions=acts, org_domains=org,
                                        use_engine=engine_enabled(),
                                        raw_dir=Path(st.raw_payload_dir) / "phishing")}


def _protected_file(s: Session, ref: str):
    """Serve a stored file (file store or database), decrypting it if it is encrypted at rest. A reference that
    resolves to nothing - retention removed it, or a file store another host cannot see - answers 404, not 500."""
    import mimetypes

    from fastapi.responses import Response as RawResponse

    from soc_platform.core.blobstore import BlobMissing, BlobStore, ref_name

    name = ref_name(ref)
    try:
        data = BlobStore(s).get(ref)
    except BlobMissing as exc:
        raise HTTPException(404, "file no longer available") from exc
    return RawResponse(data, media_type=mimetypes.guess_type(name)[0] or "application/octet-stream",
                       headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _err(exc: Exception) -> HTTPException:
    if isinstance(exc, PermissionError):
        return HTTPException(403, str(exc))
    if isinstance(exc, KeyError):
        # the message itself: str() of a KeyError is its repr, quotes included
        return HTTPException(404, str(exc.args[0]) if exc.args else "not found")
    if isinstance(exc, SQLAlchemyError):
        # a database error's text is the statement and its parameters: answered as the global handlers answer it
        # (busy -> 503, a value the database cannot store -> 400), logged with the trace id, never echoed
        import logging

        if isinstance(exc, (OperationalError, SQLATimeoutError)):
            logging.getLogger(__name__).warning("database unavailable: %s", str(exc).splitlines()[0][:200])
            return HTTPException(503, "the database is busy or unreachable - retry in a moment",
                                 headers={"Retry-After": "5"})
        if isinstance(exc, DataError):
            return HTTPException(400, "a value in the request is invalid or too long")
        from sqlalchemy.exc import IntegrityError

        logging.getLogger(__name__).warning("request refused by the database: %s", str(exc).splitlines()[0][:200])
        if isinstance(exc, IntegrityError):
            return HTTPException(409, f"the request conflicts with stored data; trace {TRACE.get() or '-'}")
        return HTTPException(500, f"the request could not be completed; trace {TRACE.get() or '-'}")
    from soc_platform.connectors.base import ConnectorError

    if isinstance(exc, ConnectorError):
        # a tool's error text can carry its response body: logged with the trace id, not echoed to the caller
        import logging

        logging.getLogger(__name__).warning("tool call failed: %s", str(exc)[:500])
        return HTTPException(502, f"the tool returned an error ({type(exc).__name__}); trace {TRACE.get() or '-'}")
    if isinstance(exc, (AttributeError, TypeError, NameError, IndexError, AssertionError)):
        # a bug, not a bad request: log it, and never echo interpreter internals to the caller
        import logging

        logging.getLogger(__name__).exception("request failed")
        return HTTPException(400, "the request could not be completed")
    return HTTPException(400, str(exc))


# ----------------------------------------------------------------------------- system


_CHAIN_CACHE: dict[str, Any] = {"at": None, "ok": None, "since": None, "db": None}   # "at" None = never verified


def _audit_chain_ok(s: Session) -> bool | None:
    """Whether the audit chain verifies, cheaply: from the checkpoint the hourly self-check stores after a full pass
    (a failure there stays reported), only the records added since are re-hashed, at most once a minute per process.
    The full pass on every call grew with the log - which is never pruned - and anyone could trigger it."""
    now = __import__("time").monotonic()
    # the result and the verified head belong to one database: another one (a test's fresh database) starts over -
    # its chain checked against the other's head read as broken, a false tampering alarm
    db = str(s.get_bind().url)
    if _CHAIN_CACHE["db"] != db:
        _CHAIN_CACHE.update(at=None, ok=None, since=None, db=db)
    if _CHAIN_CACHE["at"] is not None and now - _CHAIN_CACHE["at"] < 60:
        return _CHAIN_CACHE["ok"]
    log = AuditLog(s)
    cp = log.checkpoint()
    if cp is not None and cp.get("ok") is False:
        ok = False
    else:
        since = _CHAIN_CACHE["since"]
        if cp is not None and cp.get("ok") and (since is None or cp["seq"] > since[0]):
            since = (int(cp["seq"]), str(cp["hash"]))
        v = log.verify(since=since)
        if not v["ok"] and since is not None and since == _CHAIN_CACHE["since"]:
            # the head this process remembers is gone (the database was restored from a backup): judge the chain
            # from the stored checkpoint, or in full, before calling it broken - real tampering still fails there
            v = log.verify(since=(int(cp["seq"]), str(cp["hash"])) if cp is not None and cp.get("ok") else None)
        ok = bool(v["ok"])
        if ok and v.get("head_seq"):
            _CHAIN_CACHE["since"] = (v["head_seq"], v["head"])
    _CHAIN_CACHE.update(at=now, ok=ok)
    return ok


@app.get("/health")
def health(request: Request, authorization: str | None = Header(default=None),
           x_api_key: str | None = Header(default=None), s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    """Unauthenticated: only "ok" (load balancers, uptime checks). Signed in with read access: the operational status
    the console's banner shows - kill switch, scheduler, audit chain. Version and state are not given to anyone who
    can reach the port."""
    if not (authorization or x_api_key):
        return {"status": "ok"}
    try:
        p = current_user(request, authorization, x_api_key, None, get_settings(), s)
    except HTTPException:
        return {"status": "ok"}
    if not p.can(Perm.READ):
        return {"status": "ok"}
    from soc_platform.core import capabilities

    caps = capabilities.summary()            # a capability that cannot load (a missing system library) degrades
    return {"status": caps["status"], "version": __version__, "audit_chain": _audit_chain_ok(s),
            "connectors_enabled": len(registry().enabled_names()), "kill_switch": kill_switch_on(s, get_settings()),
            "scheduler": _scheduler_heartbeat(s), "capabilities": caps}


@app.get("/health/live", include_in_schema=False)
def health_live() -> dict[str, Any]:
    """Liveness: this process answers. Deliberately touches nothing else - an orchestrator restarts a container whose
    liveness fails, and restarting every replica because the database is briefly away would turn an outage into a
    restart storm."""
    return {"status": "alive"}


@app.get("/health/ready", include_in_schema=False)
def health_ready() -> JSONResponse:
    """Readiness: this replica can serve - its database answers. A load balancer stops sending it traffic while it
    cannot (503 + Retry-After), and sends traffic again as soon as it can; the process keeps running meanwhile."""
    from sqlalchemy import text

    try:
        with get_database().session() as s:
            s.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        event("health.not_ready", 30, reason=type(exc).__name__)
        return JSONResponse({"status": "not_ready", "reason": "database unreachable"}, status_code=503,
                            headers={"Retry-After": "5"})
    return JSONResponse({"status": "ready"})


def _scheduler_heartbeat(s: Session) -> dict[str, Any]:
    """If the scheduler stops, no job runs, so nothing can fail or alert: report its heartbeat here instead."""
    from soc_platform import scheduler as sched

    return sched.status(s)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def ui() -> HTMLResponse:
    return HTMLResponse((STATIC / "index.html").read_text(encoding="utf-8"))


@app.get("/api/v1/auth/config")
def auth_config() -> dict[str, str]:
    """What the console needs to start single sign-on (public values only: tenant, client id, scope)."""
    import os

    from soc_platform.core import scope

    st = get_settings()
    if st.auth_mode != "entra":
        # the dev sign-in form offers only the data scopes of the product scope (no phishing scope in NAM's)
        return {"mode": st.auth_mode, "product_scope": scope.current()}
    audience = st.entra_audience or ""
    # one app registration can be both the API (audience api://<app-id>) and the console's SPA client
    client = os.environ.get("SOC_ENTRA_SPA_CLIENT_ID") or audience.removeprefix("api://")
    return {"mode": "entra", "tenant_id": st.entra_tenant_id or "", "client_id": client,
            "scope": os.environ.get("SOC_ENTRA_SCOPE") or f"{audience}/.default"}


@app.get("/api/v1/dev/token")
def dev_token(request: Request, user: str = "analyst@acme-demo.com", roles: str = "analyst", mfa: bool = True,
              domains: str = "") -> dict[str, str]:
    st = get_settings()
    if st.auth_mode != "dev" or st.environment == "prod" or not st.dev_jwt_secret:
        raise HTTPException(404, "not available")
    remote_ok = __import__("os").environ.get("SOC_DEV_TOKENS_REMOTE", "0") == "1"
    if not remote_ok and _client_ip(request) not in {"127.0.0.1", "::1", "testclient", "localhost"}:
        raise HTTPException(404, "not available")  # dev sign-in never served to other machines by default
    return {"token": issue_dev_token(st.dev_jwt_secret, user, [r.strip() for r in roles.split(",")], mfa=mfa,
                                     domains=[d.strip() for d in domains.split(",") if d.strip()] or None)}


@app.post("/api/v1/auth/break-glass")
def break_glass_session(request: Request, x_break_glass: str | None = Header(default=None),
                        s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    """Exchange the sealed break-glass secret for a 15-minute session token (Bearer). Audited, raised as a critical
    finding, and throttled per client address."""
    acc = AccessService(s, get_settings())
    try:
        p = acc.break_glass(x_break_glass or "", client=_client_ip(request), path=request.url.path)
    except PermissionError as exc:
        s.commit()  # keep the audit trail of the failed attempt
        raise HTTPException(401, str(exc)) from exc
    token, exp = acc.issue_break_glass_session()
    request.state.principal_id, request.state.auth_method, request.state.actor_type = p.id, p.auth_method, "human"
    return {"token": token, "expires_at": exp.isoformat(), "token_type": "Bearer"}


@app.get("/api/v1/me")
def me(p: Principal = Depends(current_user)) -> dict[str, Any]:
    return {"id": p.id, "name": p.name, "roles": sorted(r.value for r in p.roles),
            "permissions": sorted(x.value for x in Perm if p.can(x)), "domains": sorted(p.domains),
            "role_scopes": p.role_scopes(), "mfa": p.mfa, "auth_method": p.auth_method,
            "service_account": p.is_service, "break_glass": p.break_glass, "product": _scope.describe()}


# ----------------------------------------------------------------------------- connectors


@app.get("/api/v1/connectors")
def connectors(_: Principal = Depends(need(Perm.READ))) -> list[dict[str, Any]]:
    return registry().status()


@app.get("/api/v1/capabilities")
def capabilities_matrix(_: Principal = Depends(need(Perm.READ))) -> dict[str, Any]:
    """Plug-and-play readiness: what each switched-on tool provides, and whether every module in scope has the
    capabilities it needs (connectors/capabilities.py)."""
    from soc_platform.connectors.capabilities import matrix

    return matrix(registry())


@app.post("/api/v1/connectors/{name}/sync")
def connector_sync(name: str, stream: str, full: bool = False, p: Principal = Depends(need(Perm.MANAGE_CONNECTORS)),
                   s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    reg = registry()
    if name not in reg.manifests:
        raise HTTPException(404, "unknown connector")
    if name not in reg.enabled_names():
        raise HTTPException(409, "; ".join(reg.problems_of(name)) or f"{name} is switched off")
    try:
        conn = reg.get(name)
    except ConfigError as exc:
        raise HTTPException(409, str(exc)) from exc
    if stream not in conn.streams:
        raise HTTPException(400, f"unknown stream; available: {list(conn.streams)}")
    rep = SyncRunner(s, ContextStore(s)).sync(conn, stream, full_backfill=full)
    AuditLog(s).append(actor_type="human", actor_id=p.id, event_type="connector.sync", subject_type="connector",
                       subject_id=name, payload={"stream": stream, "ingested": rep.ingested, "failed": rep.failed})
    return rep.__dict__ | {"reconciled": rep.reconciled}


@app.post("/api/v1/connectors/{name}/test")
def connector_test(name: str, p: Principal = Depends(need(Perm.MANAGE_CONNECTORS)),
                   s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    """Authenticate against the tool and read one page (NFR-13): proves credentials, scopes and reachability.
    The full check is the preflight (POST /api/v1/config/connectors/{name}/preflight)."""
    try:
        conn = registry().get(name)
    except KeyError:
        raise HTTPException(404, "unknown connector") from None
    except ConfigError as exc:
        return {"connector": name, "ok": False, "error": str(exc)}
    res = conn.health()
    AuditLog(s).append(actor_type="human", actor_id=p.id, event_type="connector.test", subject_type="connector",
                       subject_id=name, payload={"ok": res.get("ok"), "error": res.get("error")})
    return {"connector": name} | res


# ----------------------------------------------------------------------------- connector configuration (console)


def _config_err(exc: Exception) -> HTTPException:
    if isinstance(exc, ConfigRejected):
        return HTTPException(422, exc.detail())          # problems and preflight, so the screen can show what to fix
    return _err(exc)


class ConfigChangeBody(BaseModel):
    changes: dict[str, Any] = Field(default_factory=dict)
    lists: dict[str, Any] | None = None          # suppliers / sanctioned (a list replaces the file's; null restores it)
    note: str = Field(default="", max_length=2000)


class ReasonBody(BaseModel):
    reason: str = Field(default="", max_length=2000)


class ImportBody(BaseModel):
    yaml: str = Field(min_length=1, max_length=500_000)
    note: str = Field(default="", max_length=2000)


@app.get("/api/v1/config/connectors")
def config_view(_: Principal = Depends(need(Perm.READ_AUDIT)), s: Session = Depends(db_session, scope="function")):
    """Every connector: stage, settings (secrets only as 'set / not set' and the variable they come from), problems,
    last preflight; plus the pending changes awaiting approval."""
    return ConfigStore(s).view()


@app.post("/api/v1/config/connectors/{name}/preflight")
def config_preflight(name: str, p: Principal = Depends(need(Perm.MANAGE_CONNECTORS)),
                     s: Session = Depends(db_session, scope="function")):
    try:
        return ConfigStore(s).preflight(name, p)
    except Exception as exc:
        raise _config_err(exc) from exc


@app.post("/api/v1/config/proposals")
def config_propose(body: ConfigChangeBody, p: Principal = Depends(need(Perm.MANAGE_CONNECTORS)),
                   s: Session = Depends(db_session, scope="function")):
    try:
        return version_dict(ConfigStore(s).propose(body.changes, p, body.note, lists=body.lists))
    except ConfigRejected as exc:
        if exc.preflight:
            s.commit()      # nothing was proposed, but the preflight run and its audit entry are kept as evidence
        raise _config_err(exc) from exc
    except Exception as exc:
        raise _config_err(exc) from exc


@app.post("/api/v1/config/proposals/{vid}/approve")
def config_approve(vid: int, p: Principal = Depends(need(Perm.APPROVE_POLICY)),
                   s: Session = Depends(db_session, scope="function")):
    try:
        v = ConfigStore(s).approve(vid, p)
    except Exception as exc:
        raise _config_err(exc) from exc
    s.commit()
    registry.cache_clear()                  # this process uses it at once; the others within SOC_CONFIG_RELOAD_SECONDS
    return version_dict(v)


@app.post("/api/v1/config/proposals/{vid}/reject")
def config_reject(vid: int, body: ReasonBody, p: Principal = Depends(current_user),
                  s: Session = Depends(db_session, scope="function")):
    try:
        return version_dict(ConfigStore(s).reject(vid, p, body.reason))
    except Exception as exc:
        raise _config_err(exc) from exc


@app.post("/api/v1/config/connectors/{name}/pause")
def config_pause(name: str, body: ReasonBody, p: Principal = Depends(current_user),
                 s: Session = Depends(db_session, scope="function")):
    """Switch one tool off at once (audited; switching it back on is a normal, approved change)."""
    try:
        v = ConfigStore(s).pause(name, p, body.reason)
    except Exception as exc:
        raise _config_err(exc) from exc
    s.commit()
    registry.cache_clear()
    return version_dict(v)


@app.post("/api/v1/config/versions/{vid}/restore")
def config_restore(vid: int, body: ReasonBody, p: Principal = Depends(need(Perm.MANAGE_CONNECTORS)),
                   s: Session = Depends(db_session, scope="function")):
    try:
        return version_dict(ConfigStore(s).restore(vid, p, body.reason))
    except Exception as exc:
        raise _config_err(exc) from exc


@app.get("/api/v1/config/history")
def config_history(limit: int = Query(default=50, ge=1, le=500), _: Principal = Depends(need(Perm.READ_AUDIT)),
                   s: Session = Depends(db_session, scope="function")):
    return [version_dict(v) for v in ConfigStore(s).history(limit)]


@app.get("/api/v1/config/export")
def config_export(_: Principal = Depends(need(Perm.READ_AUDIT)), s: Session = Depends(db_session, scope="function")):
    """The configuration in force as one YAML file (secrets only as ${VAR} references) - for review, staging and
    disaster recovery; re-imported with POST /api/v1/config/import."""
    return PlainTextResponse(ConfigStore(s).export_yaml(), media_type="text/yaml",
                             headers={"Content-Disposition": 'attachment; filename="connectors.yaml"'})


@app.post("/api/v1/config/import")
def config_import(body: ImportBody, p: Principal = Depends(need(Perm.MANAGE_CONNECTORS)),
                  s: Session = Depends(db_session, scope="function")):
    try:
        return version_dict(ConfigStore(s).import_yaml(body.yaml, p, body.note))
    except Exception as exc:
        raise _config_err(exc) from exc


# ----------------------------------------------------------------------------- access management (NFR-09)


class GrantBody(BaseModel):
    principal_id: str = Field(min_length=3, max_length=256)
    role: str
    domains: list[str] = Field(default_factory=lambda: ["*"])
    days: int | None = Field(default=None, ge=1, le=366)
    reason: str = Field(min_length=3, max_length=2000)


class ApiKeyBody(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    roles: list[str]
    domains: list[str] = Field(default_factory=lambda: ["*"])
    days: int = Field(default=90, ge=1, le=365)


class RevokeBody(BaseModel):
    principal_id: str = Field(min_length=1, max_length=256)
    reason: str = Field(default="", max_length=2000)


def _access(s: Session) -> AccessService:
    return AccessService(s, get_settings())


@app.get("/api/v1/admin/permissions")
def admin_permissions(_: Principal = Depends(need(Perm.READ_AUDIT))) -> dict[str, Any]:
    return permissions_matrix()


@app.get("/api/v1/admin/roles")
def admin_roles(all: bool = False, _: Principal = Depends(need(Perm.MANAGE_ACCESS)), s: Session = Depends(db_session, scope="function")):
    return _access(s).list_grants(include_inactive=all)


@app.post("/api/v1/admin/roles")
def admin_grant(body: GrantBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)), s: Session = Depends(db_session, scope="function")):
    try:
        g = _access(s).grant(p, body.principal_id, body.role, domains=body.domains, days=body.days, reason=body.reason)
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": g.id, "principal_id": g.principal_id, "role": g.role, "domains": g.domains, "status": g.status}


class GrantDecision(BaseModel):
    note: str = Field(default="", max_length=1000)


@app.post("/api/v1/admin/roles/{gid}/approve")
def admin_grant_approve(gid: str, body: GrantDecision, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                        s: Session = Depends(db_session, scope="function")):
    """Second administrator's approval of a privileged role grant (lead, admin, automation_admin)."""
    try:
        g = _access(s).approve_grant(p, gid, body.note)
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": g.id, "principal_id": g.principal_id, "role": g.role, "status": g.status}


@app.delete("/api/v1/admin/roles/{gid}")
def admin_revoke(gid: str, reason: str = "", p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                 s: Session = Depends(db_session, scope="function")):
    try:
        g = _access(s).revoke_grant(p, gid, reason)
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": g.id, "revoked": True}


@app.get("/api/v1/admin/api-keys")
def admin_keys(_: Principal = Depends(need(Perm.MANAGE_ACCESS)), s: Session = Depends(db_session, scope="function")):
    return _access(s).list_api_keys()


@app.post("/api/v1/admin/api-keys")
def admin_key_create(body: ApiKeyBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)), s: Session = Depends(db_session, scope="function")):
    try:
        key, secret = _access(s).create_api_key(p, body.name, body.roles, domains=body.domains, days=body.days)
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": key.id, "name": key.name, "roles": key.roles, "domains": key.domains,
            "expires_at": key.expires_at.isoformat(), "api_key": secret,
            "note": "Shown once. Store it in the calling system's vault; send it as the X-API-Key header."}


@app.delete("/api/v1/admin/api-keys/{kid}")
def admin_key_revoke(kid: str, p: Principal = Depends(need(Perm.MANAGE_ACCESS)), s: Session = Depends(db_session, scope="function")):
    try:
        _access(s).revoke_api_key(p, kid)
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": kid, "revoked": True}


@app.post("/api/v1/admin/revoke-sessions")
def admin_revoke_sessions(body: RevokeBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                          s: Session = Depends(db_session, scope="function")):
    _access(s).revoke_sessions(p, body.principal_id, body.reason)
    return {"principal_id": body.principal_id, "sessions_revoked": True}


@app.post("/api/v1/auth/logout")
def logout(p: Principal = Depends(current_user), s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    """Revoke the presented token (its jti) server-side."""
    if p.is_service or p.break_glass or not p.token_id:
        raise HTTPException(400, "only bearer tokens with a jti can be revoked this way")
    _access(s).revoke_token(p, p.token_id)
    return {"revoked": True}


@app.get("/api/v1/admin/access-log")
def admin_access_log(principal_id: str | None = None, status_min: int = Query(0, ge=0, le=999), limit: int = Query(200, ge=1, le=2000),
                     _: Principal = Depends(need(Perm.READ_AUDIT, "*")), s: Session = Depends(db_session, scope="function")):
    # request paths name cases and entities of every domain: all-domain readers only
    ACCESS_LOG.flush(2.0)
    q = select(AccessLogRecord).order_by(AccessLogRecord.seq.desc()).limit(limit)
    if principal_id:
        q = q.where(AccessLogRecord.principal_id == principal_id)
    if status_min:
        q = q.where(AccessLogRecord.status >= status_min)
    return [{"ts": r.ts.isoformat(), "principal_id": r.principal_id, "auth": r.auth_method, "method": r.method,
             "path": r.path, "status": r.status, "ip": r.client_ip, "latency_ms": r.latency_ms}
            for r in s.execute(q).scalars()]


@app.post("/api/v1/admin/retention/run")
def admin_retention(dry_run: bool = True, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                    s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    from soc_platform.core.retention import run_retention

    return run_retention(s, get_settings(), actor=p.id, dry_run=dry_run)


@app.get("/api/v1/audit/export")
def audit_export(format: str = Query("jsonl", pattern="^(jsonl|json|csv|xlsx|docx)$"),
                 since_seq: int = Query(0, ge=0, le=2**31 - 1), start: str | None = Query(None, max_length=40),
                 end: str | None = Query(None, max_length=40), event_type: str | None = Query(None, max_length=64),
                 actor_id: str | None = Query(None, max_length=256), subject_id: str | None = Query(None, max_length=64),
                 p: Principal = Depends(need(Perm.EXPORT_EVIDENCE, "*")), s: Session = Depends(db_session, scope="function")):
    """The hash-chained audit log for archiving, a SIEM or a reviewer (NFR-04): JSON Lines (default), JSON, CSV, Excel
    or a Word report, optionally narrowed to a time window (``start`` / ``end``, dates or times in UTC), an event type
    (``case.*`` = a prefix), an actor or a subject. The whole chain is needed to verify it, so this requires
    all-domain scope. Every export is itself audited."""
    from fastapi.responses import Response

    from soc_platform.core.audit_export import export

    filters = {"since_seq": since_seq, "start": start, "end": end, "event_type": event_type, "actor_id": actor_id,
               "subject_id": subject_id}
    try:
        body, media, name = export(s, format, by=p.id, filters=filters)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    AuditLog(s).append(actor_type="human" if not p.is_service else "system", actor_id=p.id, event_type="audit.export",
                       subject_type="audit", subject_id="audit_log",
                       payload={"format": format, **{k: v for k, v in filters.items() if v not in (None, "", 0)}})
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/api/v1/audit/info")
def audit_info(_: Principal = Depends(need(Perm.READ_AUDIT)), s: Session = Depends(db_session, scope="function")):
    """Facts about the audit log: size, span, last full verification, what it records, how long it and the other
    data are kept, how it is protected, who may read and export it, and the export formats."""
    from soc_platform.core.audit_export import info

    return info(s, get_settings())


# ----------------------------------------------------------------------------- watch lists


class WatchlistUpload(BaseModel):
    content_b64: str = Field(min_length=4, max_length=7_000_000)     # the file, base64 (.xlsx, .csv or .txt; 5 MB)
    filename: str = Field(default="", max_length=200)
    mode: str = Field(default="add", pattern="^(add|replace)$")
    note: str = Field(default="", max_length=500)
    dry_run: bool = False


@app.get("/api/v1/watchlists")
def watchlists(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """The block list and the exception list, every active entry with who added it, when and why."""
    from soc_platform.core.watchlists import WatchlistService

    return WatchlistService(s).view()


@app.post("/api/v1/watchlists/{name}/upload")
def watchlist_upload(name: str, body: WatchlistUpload, p: Principal = Depends(need(Perm.MANAGE_WATCHLISTS)),
                     s: Session = Depends(db_session, scope="function")):
    """Upload an Excel workbook or CSV to a list: ``add`` its entries, or ``replace`` the list with it. ``dry_run``
    shows what would change and every rejected value, changing nothing."""
    import base64
    import binascii

    from soc_platform.core.watchlists import WatchlistService

    try:
        data = base64.b64decode(body.content_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(400, "the file content is not valid base64") from exc
    try:
        return WatchlistService(s).upload(name, data, p, filename=body.filename, mode=body.mode, note=body.note,
                                          dry_run=body.dry_run)
    except Exception as exc:
        raise _err(exc) from exc


@app.delete("/api/v1/watchlists/entries/{eid}")
def watchlist_remove(eid: str, reason: str = Query("", max_length=500), p: Principal = Depends(need(Perm.MANAGE_WATCHLISTS)),
                     s: Session = Depends(db_session, scope="function")):
    from soc_platform.core.watchlists import WatchlistService, entry_dict

    try:
        return {**entry_dict(WatchlistService(s).remove(eid, p, reason)), "removed": True}
    except Exception as exc:
        raise _err(exc) from exc


# ----------------------------------------------------------------------------- detection tuning


class TuneDraftBody(BaseModel):
    request: str = Field(min_length=3, max_length=1500)


class TuneRuleBody(BaseModel):
    kind: str = Field(max_length=32)
    params: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=1000)
    request_text: str = Field(default="", max_length=2000)
    drafted_by: str = Field(default="form", max_length=16)


class TuneDecisionBody(BaseModel):
    note: str = Field(default="", max_length=1000)


def _tuning_preview(s: Session, p: Principal, kind: str, params: dict[str, Any]) -> dict[str, Any]:
    from soc_platform.core.tuning import KINDS, may_tune, preview

    if kind not in KINDS:
        raise HTTPException(422, f"unknown rule kind '{kind}' ({', '.join(KINDS)})")
    if not may_tune(p, kind, params):
        raise HTTPException(403, "tune_detections is not granted for this rule's domain")
    sv = _services(s)
    try:
        return preview(s, sv["incident"].store, kind, params,
                       kev_cves=sv["incident"].kev_cves() if kind == "suppress_detection" else set(),
                       phishing_history=sv["phishing"].autoclose_history() if kind == "phishing_autoclose" else None,
                       vuln_preview=sv["vulnerability"].priority_preview if kind == "vuln_priority" else None)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/v1/tuning")
def tuning(p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Tuning: the rules of the domains in the reader's scope (proposed, in force, past), the settings in force,
    suggestions computed from analysts' decisions, the kinds this person may propose, and what a rule may name."""
    from soc_platform.core import tuning as T

    st = T.TuningStore(s)
    inc, ph, vm = p.in_domain("incident"), p.in_domain("phishing"), p.in_domain("vulnerability")
    autoclose_suggestion = None
    if ph:
        autoclose_suggestion = T.autoclose_suggestion(_services(s)["phishing"].autoclose_history(),
                                                      st.autoclose()["min_confidence_percent"])
    return {"rules": [st.as_dict(r) for r in st.rules() if p.in_domain(T.rule_domain(r.kind, r.params))],
            "may_propose": [k for k in T.KINDS if T.may_tune(p, k)], "kind_labels": T.KIND_LABELS,
            "threshold": st.threshold(), "defaults": T.DEFAULT_THRESHOLD, "threshold_bounds": T.THRESHOLD_BOUNDS,
            "autoclose": st.autoclose() if ph else None, "autoclose_defaults": T.DEFAULT_AUTOCLOSE,
            "autoclose_bounds": T.AUTOCLOSE_BOUNDS, "autoclose_suggestion": autoclose_suggestion,
            "suggestions": T.suggestions(s) if inc else [],
            "action_suggestions": [x for x in T.action_suggestions(s) if p.in_domain(x["domain"])],
            "action_types": T.known_action_types(s),
            "action_domains": [d for d in T.DOMAINS if T.may_tune(p, "action_demote", {"domain": d})],
            "vuln": st.vuln_priority() if vm else None, "vuln_defaults": T.DEFAULT_VULN, "vuln_bounds": T.VULN_BOUNDS,
            "detections": [{"title": k, "alerts": v} for k, v in list(T.known_detections(s).items())[:500]] if inc else [],
            "tools": T.known_tools(s) if inc else [], "severities": list(T.SUPPRESSIBLE),
            "expires_max": T.EXPIRES_MAX, "expires_default": T.EXPIRES_DEFAULT,
            "exercise_max": T.EXERCISE_MAX, "exercise_default": T.EXERCISE_DEFAULT,
            "preview_days": T.PREVIEW_DAYS, "qa_rate": T.QA_RATE}


@app.post("/api/v1/tuning/draft")
def tuning_draft(body: TuneDraftBody, p: Principal = Depends(need(Perm.TUNE_DETECTIONS)),
                 s: Session = Depends(db_session, scope="function")):
    """A request in words -> a draft rule to check. Nothing is stored or changed."""
    from soc_platform.core.tuning import draft

    gw = llm(s, p)
    out = draft(s, body.request, gw, incident=p.in_domain("incident"))
    AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="tuning.drafted", subject_type="tuning_rule",
                       subject_id="draft", payload={"kind": out["kind"], "drafted_by": out["drafted_by"]})
    return _with_notice(out, gw)


@app.post("/api/v1/tuning/preview")
def tuning_preview(body: TuneRuleBody, p: Principal = Depends(need(Perm.TUNE_DETECTIONS)),
                   s: Session = Depends(db_session, scope="function")):
    """What the rule would have done over the last 90 days. Nothing is stored or changed."""
    return _tuning_preview(s, p, body.kind, body.params)


@app.post("/api/v1/tuning")
def tuning_propose(body: TuneRuleBody, p: Principal = Depends(need(Perm.TUNE_DETECTIONS)),
                   s: Session = Depends(db_session, scope="function")):
    """Propose a rule: its preview is computed now and kept with it for the approving lead."""
    from soc_platform.core.tuning import TuningStore

    pv = _tuning_preview(s, p, body.kind, body.params)
    st = TuningStore(s)
    try:
        row = st.propose(body.kind, body.params, p, reason=body.reason, request_text=body.request_text,
                         drafted_by=body.drafted_by, preview=pv)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return st.as_dict(row)


@app.post("/api/v1/tuning/{rid}/{verb}")
def tuning_decide(rid: int, verb: str, body: TuneDecisionBody, p: Principal = Depends(need(Perm.TUNE_DETECTIONS)),
                  s: Session = Depends(db_session, scope="function")):
    """approve (a second lead), reject, or revoke (roll an active rule back at once)."""
    from soc_platform.core.tuning import TuningStore

    st = TuningStore(s)
    fn = {"approve": st.approve, "reject": st.reject, "revoke": st.revoke}.get(verb)
    if not 1 <= rid <= 2_147_483_647:             # an id the 32-bit column cannot hold names no rule
        raise HTTPException(404, "unknown tuning rule")
    if fn is None:
        raise HTTPException(404, "unknown tuning decision (approve, reject, revoke)")
    try:
        row = fn(rid, p, body.note)
    except KeyError as exc:
        raise HTTPException(404, "unknown tuning rule") from exc
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    if row.kind == "vuln_priority" and verb in ("approve", "revoke"):
        s.flush()
        _services(s)["vulnerability"].prioritise()           # the new weights and SLA days apply at once
    return st.as_dict(row)


# ----------------------------------------------------------------------------- ownership mapping


class OwnershipUpload(BaseModel):
    content_b64: str = Field(min_length=4, max_length=7_000_000)     # the file, base64 (.xlsx or .csv; 5 MB)
    filename: str = Field(default="", max_length=200)
    note: str = Field(default="", max_length=500)
    dry_run: bool = False


def _ownership_coverage(s: Session, rows: list[dict[str, Any]]) -> dict[str, Any]:
    """What a mapping would give an owner: open misconfigurations and findings that have no team today."""
    from soc_platform.core.ownership import match
    from soc_platform.domains.vulnerability.misconfig import OPEN
    from soc_platform.domains.vulnerability.models import CloudMisconfiguration, ConsolidatedFinding

    mis = s.execute(select(CloudMisconfiguration).where(CloudMisconfiguration.status.in_(OPEN),
                                                        CloudMisconfiguration.platform_team.is_(None))).scalars().all()
    got_mis = [m.resource_name for m in mis if match(rows, {"resource_name": m.resource_name, "subscription": m.subscription,
                                                            "cloud": m.cloud, "resource_type": m.resource_type})]
    fins = s.execute(select(ConsolidatedFinding).where(ConsolidatedFinding.platform_team.is_(None),
                                                       ConsolidatedFinding.status.in_(("open", "reopened")))).scalars().all()
    got_fin = [f.asset_name for f in fins if match(rows, {"hostname": f.asset_name})]
    return {"misconfigurations_without_owner": len(mis), "misconfigurations_covered": len(got_mis),
            "findings_without_owner": len(fins), "findings_covered": len(got_fin),
            "still_without_owner": sorted({m.resource_name for m in mis} - set(got_mis)
                                          | ({f.asset_name for f in fins} - set(got_fin)))[:50]}


def _apply_ownership(s: Session) -> dict[str, Any]:
    """Re-run ownership on open misconfigurations and findings, so an upload takes effect at once."""
    out: dict[str, Any] = {}
    for name, fn in (("misconfigurations", lambda: _misconfig(s).enrich_ownership()),
                     ("findings", lambda: _services(s)["vulnerability"].enrich_ownership())):
        try:
            out[name] = fn()
        except Exception as exc:  # noqa: BLE001 - the mapping is saved; the next refresh applies it
            import logging

            logging.getLogger(__name__).warning("ownership not re-applied to %s: %s", name, type(exc).__name__)
            out[name] = {"error": "not applied now - the next refresh applies it"}
    return out


@app.get("/api/v1/ownership")
def ownership(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """The uploaded ownership mapping in force (resource / host / subscription -> owning team), with its history."""
    from soc_platform.core.ownership import OwnershipStore

    return OwnershipStore(s).view()


@app.post("/api/v1/ownership/upload")
def ownership_upload(body: OwnershipUpload, p: Principal = Depends(need(Perm.MANAGE_OWNERSHIP)),
                     s: Session = Depends(db_session, scope="function")):
    """Replace the ownership mapping with an Excel workbook or CSV. ``dry_run`` shows what it holds, every unusable
    row and how many unowned misconfigurations and findings it would cover, changing nothing."""
    import base64
    import binascii

    from soc_platform.core.ownership import OwnershipStore

    try:
        data = base64.b64decode(body.content_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(400, "the file content is not valid base64") from exc
    try:
        out = OwnershipStore(s).upload(data, p, filename=body.filename, note=body.note, dry_run=body.dry_run,
                                       coverage=lambda rows: _ownership_coverage(s, rows))
    except Exception as exc:
        raise _err(exc) from exc
    if not body.dry_run:
        out["applied"] = _apply_ownership(s)
    return out


@app.post("/api/v1/ownership/clear")
def ownership_clear(body: ReasonBody, p: Principal = Depends(need(Perm.MANAGE_OWNERSHIP)),
                    s: Session = Depends(db_session, scope="function")):
    from soc_platform.core.ownership import OwnershipStore

    try:
        v = OwnershipStore(s).clear(p, body.reason[:500])
    except Exception as exc:
        raise _err(exc) from exc
    return {"version": v.id, "cleared": True}


@app.get("/api/v1/ownership/export")
def ownership_export(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.core.ownership import OwnershipStore

    return PlainTextResponse("﻿" + OwnershipStore(s).export_csv(), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="ownership_mapping.csv"'})


@app.get("/api/v1/watchlists/{name}/export")
def watchlist_export(name: str, _: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.core.watchlists import WatchlistService

    try:
        body = WatchlistService(s).export_csv(name)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    return PlainTextResponse("﻿" + body, media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}_list.csv"'})


class PushedAlerts(BaseModel):
    alerts: list[dict[str, Any]] = Field(max_length=5000)


@app.post("/api/v1/ingest/alerts")
def ingest_alerts(body: PushedAlerts, p: Principal = Depends(need(Perm.INVESTIGATE, "incident")),
                  s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    """Push endpoint for any SIEM/SOAR (IM-T02 webhook ingestion; duplicates suppressed on replay). One malformed
    alert is refused with its reason and the rest land: the batch is accepted, so the sender does not resend it
    forever."""
    reg = registry()
    if "generic_siem" not in reg.enabled_names():
        raise HTTPException(409, "the generic SIEM connector is switched off or misconfigured: "
                                 + ("; ".join(reg.problems_of("generic_siem")) or "switch it on in Integrations"))
    rep = SyncRunner(s, ContextStore(s)).ingest_records(reg.get("generic_siem"), "pushed", body.alerts)
    if rep.failed:
        event("ingest.rejected", 30, connector="generic_siem", rejected=rep.failed, accepted=rep.ingested,
              first_reason=rep.errors[0] if rep.errors else None)
    return {"ingested": rep.ingested, "rejected": rep.failed, "reasons": sorted(set(rep.errors))[:20]}


LIST_LIMIT = 500   # one page of the case and action lists (?offset= reads the next)


# ----------------------------------------------------------------------------- policy & kill switch


@app.get("/api/v1/policy")
def get_policy(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    ps = PolicyStore(s)
    return {"active_version": ps.active_version(), "document": ps.active(),
            "proposals": [{"id": v.id, "proposed_by": v.proposed_by, "status": v.status, "note": v.note}
                          for v in s.execute(select(PolicyVersion).where(PolicyVersion.status == "proposed")).scalars()]}


class PolicyProposal(BaseModel):
    document: dict[str, Any]
    note: str = Field(default="", max_length=2000)


@app.post("/api/v1/policy/proposals")
def propose_policy(body: PolicyProposal, p: Principal = Depends(current_user), s: Session = Depends(db_session, scope="function")):
    try:
        v = PolicyStore(s).propose(body.document, p.acting_in("*"), body.note)   # policy governs every domain
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": v.id, "status": v.status}


@app.post("/api/v1/policy/proposals/{vid}/approve")
def approve_policy(vid: int, p: Principal = Depends(current_user), s: Session = Depends(db_session, scope="function")):
    try:
        v = PolicyStore(s).approve(vid, p.acting_in("*"))
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": v.id, "status": v.status}


@app.post("/api/v1/kill-switch")
def kill_switch(on: bool, p: Principal = Depends(need(Perm.KILL_SWITCH)), s: Session = Depends(db_session, scope="function")):
    """Durable (DB-backed) so every API replica and the scheduler stop together, and it survives restarts. Anyone
    with the permission may stop automation at once; starting it again re-enables autonomous actions, so it takes
    someone who may approve the autonomy policy (a lead), not an administrator alone."""
    if not on and not p.can(Perm.APPROVE_POLICY):
        raise HTTPException(403, "turning the kill switch off needs a lead (approve_policy)")
    AccessService(s, get_settings()).set_flag(p, "kill_switch", bool(on), perm=Perm.KILL_SWITCH)
    AuditLog(s).append(actor_type="human", actor_id=p.id, event_type="policy.kill_switch", subject_type="policy",
                       subject_id="kill_switch", payload={"on": on})
    return {"kill_switch": kill_switch_on(s, get_settings())}


# ----------------------------------------------------------------------------- actions / approvals


@app.get("/api/v1/actions/catalog")
def action_catalog(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    pol = policy_engine(s)
    # the level shown is the one that applies: the policy's, lowered by a tool's rollout stage (recommend -> L2)
    return [{**a, "level": min(int(pol.view(a["action_type"]).level), 4 if a["max_level"] is None else a["max_level"])}
            for a in registry().action_registry().catalog()]


@app.get("/api/v1/actions")
def list_actions(status: str | None = None, case_id: str | None = None, domain: str | None = None, mine: bool = False,
                 offset: int = Query(0, ge=0, le=10_000_000), p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    if case_id:
        from soc_platform.core.cases import actions_for_case

        _case_in_scope(s, p, case_id)
        rows = [a for a in actions_for_case(s, case_id) if not status or a.status in status.split(",")]
        return [_action(a) for a in rows if "*" in p.domains or a.domain in p.domains]
    # newest first, ties broken by id so pages never overlap or skip (equal times within one clock tick)
    q = select(ActionRequest).order_by(ActionRequest.created_at.desc(), ActionRequest.id).offset(offset).limit(LIST_LIMIT)
    if status:
        q = q.where(ActionRequest.status.in_(status.split(",")))
    if domain:
        q = q.where(ActionRequest.domain == domain)
    if mine:                                                     # actions on the cases the caller has taken
        q = q.where(ActionRequest.case_id.in_(_my_cases(p)))
    if "*" not in p.domains:
        q = q.where(ActionRequest.domain.in_(sorted(p.domains)))  # "platform" actions are cross-domain
    rows = list(s.execute(q).scalars())
    # one query each for the cases and campaigns behind the page, so every row can say what it is about
    ids = sorted({a.case_id for a in rows if a.case_id})
    cases = {c.id: c for c in s.execute(select(Case).where(Case.id.in_(ids))).scalars()} if ids else {}
    camps = _campaigns(s, [i for i in ids if i not in cases])
    return [{**_action(a), **_origin(p, cases.get(a.case_id), camps.get(a.case_id))} for a in rows]


def _campaigns(s: Session, ids: list[str]) -> dict[str, Any]:
    from soc_platform.domains.vulnerability.models import RemediationCampaign

    return {c.id: c for c in s.execute(select(RemediationCampaign).where(RemediationCampaign.id.in_(ids))).scalars()} if ids else {}


def _origin(p: Principal, case: Case | None, campaign: Any) -> dict[str, Any]:
    """What an action was raised on: its case (when the caller may see it) or, for a remediation ticket, its campaign."""
    return {"case": {"id": case.id, "title": case.title, "severity": case.severity, "verdict": case.verdict,
                     "status": case.status, "domain": case.domain, "assignee": case.assignee}
            if case is not None and p.in_domain(case.domain) else None,
            "campaign": {"id": campaign.id, "title": campaign.title, "cve": campaign.cve, "status": campaign.status}
            if campaign is not None else None}


def _action_in_scope(s: Session, p: Principal, ar: ActionRequest | None) -> Case | None:
    """An action is visible when its domain is, and its case too when it has one. A remediation ticket carries its
    campaign's id in case_id - there is no case behind it, so the domain alone decides (it once answered 404)."""
    if ar is None or not p.in_domain(ar.domain if ar.domain in DOMAINS else "*"):
        raise HTTPException(404, "unknown action")
    case = s.get(Case, ar.case_id) if ar.case_id else None
    if case is not None and not p.in_domain(case.domain):
        raise HTTPException(404, "unknown action")
    return case


@app.get("/api/v1/actions/{aid}/context")
def action_context(aid: str, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Everything a reviewer needs to decide on one action from the approvals list: what it was raised on, the evidence
    it cites (numbered as on the case), what the tool will be asked to do, and its impact - all read from records."""
    from soc_platform.core.enrichment import evidence_for_llm

    ar = s.get(ActionRequest, aid)
    case = _action_in_scope(s, p, ar)
    cited: list[dict[str, Any]] = []
    if case is not None and ar.evidence_ids:
        rows = list(s.execute(select(Evidence).where(Evidence.case_id == case.id)).scalars())
        seen = {e.id: e.observed_at for e in rows}
        by_ref = {x["id"]: x for x in evidence_for_llm(rows)}
        cited = [{"ref": r, "source": x["source"], "summary": x["claim"], "dimension": x["dimension"],
                  "type": "inference" if x["is_inference"] else "fact",
                  "observed_at": seen[x["evidence_row"]].isoformat() if seen.get(x["evidence_row"]) else None}
                 for r in ar.evidence_ids if (x := by_ref.get(r))]
    spec = next((c for c in registry().action_registry().catalog() if c["action_type"] == ar.action_type), {})
    res = ar.result or {}
    return {"action": _action(ar), **_origin(p, case, _campaigns(s, [ar.case_id]).get(ar.case_id) if ar.case_id and case is None else None),
            "evidence": cited, "tool": spec.get("tool"), "description": spec.get("description"),
            "destructive": bool(spec.get("destructive")),
            "reversible": res["reversible"] if res.get("reversible") is not None else bool(spec.get("reversible")),
            "reverse_type": spec.get("reverse_type"), "expected_impact": res.get("expected_impact"),
            "blast_radius": res.get("blast_radius"), "precondition_failures": ar.precondition_failures or []}


@app.get("/api/v1/actions/summary")
def actions_summary(status: str | None = None, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """True totals behind the action list (badge and tab counts), scoped like the list."""
    from sqlalchemy import func

    q = select(ActionRequest.domain, func.count()).group_by(ActionRequest.domain)
    if status:
        q = q.where(ActionRequest.status.in_(status.split(",")))
    if "*" not in p.domains:
        q = q.where(ActionRequest.domain.in_(sorted(p.domains)))
    by = {d: n for d, n in s.execute(q).all()}
    qt = select(ActionRequest.action_type, func.count()).group_by(ActionRequest.action_type)
    if status:
        qt = qt.where(ActionRequest.status.in_(status.split(",")))
    if "*" not in p.domains:
        qt = qt.where(ActionRequest.domain.in_(sorted(p.domains)))
    by_type = dict(sorted(((t, n) for t, n in s.execute(qt).all()), key=lambda x: (-x[1], x[0])))
    qm = select(func.count()).select_from(ActionRequest).where(ActionRequest.case_id.in_(_my_cases(p)))
    if status:
        qm = qm.where(ActionRequest.status.in_(status.split(",")))
    if "*" not in p.domains:
        qm = qm.where(ActionRequest.domain.in_(sorted(p.domains)))
    return {"total": sum(by.values()), "by_domain": by, "by_type": by_type, "mine": s.execute(qm).scalar() or 0,
            "list_limit": 500}


def _my_cases(p: Principal) -> Any:
    """The cases the caller has taken (owners are stored in lower case)."""
    return select(Case.id).where(func.lower(Case.assignee) == p.id.lower())


def _action(a: ActionRequest) -> dict[str, Any]:
    return {"id": a.id, "action_type": a.action_type, "status": a.status, "level": a.autonomy_level, "case_id": a.case_id,
            "domain": a.domain, "targets": a.targets, "params": a.params, "rationale": a.rationale,
            "evidence_ids": a.evidence_ids, "policy_reasons": a.policy_reasons, "requested_by": a.requested_by,
            "approver": a.approver, "result": a.result, "created_at": a.created_at.isoformat(),
            "executed_at": a.executed_at.isoformat() if a.executed_at else None}


class ActionBody(BaseModel):
    # free text is bounded everywhere: it is stored on the record and in the audit log, and the only other limit
    # is the 30 MB request body
    action_type: str = Field(min_length=1, max_length=128)
    targets: list[dict[str, Any]] = Field(default_factory=list, max_length=1000)
    params: dict[str, Any] = Field(default_factory=dict)
    case_id: str | None = Field(default=None, max_length=64)
    rationale: str = Field(default="", max_length=4000)


class Decision(BaseModel):
    note: str = Field(default="", max_length=2000)


def _action_service(s: Session) -> ActionService:
    return ActionService(s, registry().action_registry(), policy_engine(s))


@app.post("/api/v1/actions")
def request_action(body: ActionBody, p: Principal = Depends(current_user), s: Session = Depends(db_session, scope="function")):
    case = _case_in_scope(s, p, body.case_id)
    if body.case_id is None and "*" not in p.domains:
        raise HTTPException(403, "actions outside a case require all-domain access")
    # The action belongs to its case's domain (it was recorded as "platform", so it fell outside every scoped
    # approver's queue while its requester could still self-approve it); a case-less action is platform-wide.
    domain = case.domain if case is not None else "platform"
    try:
        return _action(_action_service(s).request(body.action_type, params=body.params, targets=body.targets,
                                                  requested_by=p.acting_in(domain), case_id=body.case_id,
                                                  domain=domain, rationale=body.rationale))
    except Exception as exc:
        raise _err(exc) from exc


@app.post("/api/v1/actions/{aid}/{verb}")
def decide_action(aid: str, verb: str, body: Decision, p: Principal = Depends(current_user),
                  s: Session = Depends(db_session, scope="function")):
    svc = _action_service(s)
    ar = s.get(ActionRequest, aid)
    if ar is not None:
        _action_in_scope(s, p, ar)
    try:
        fn = {"approve": svc.approve, "reject": svc.reject, "rollback": svc.rollback}[verb]
        return _action(fn(aid, p, note=body.note))
    except KeyError as exc:
        raise _err(exc) from exc
    except Exception as exc:
        raise _err(exc) from exc


# ----------------------------------------------------------------------------- audit


@app.get("/api/v1/audit")
def audit(subject_id: str | None = None, actor_id: str | None = None, event_type: str | None = None,
          limit: int = Query(200, ge=1, le=100_000), p: Principal = Depends(need(Perm.READ_AUDIT)),
          s: Session = Depends(db_session, scope="function")):
    log = AuditLog(s)
    if "*" in p.domains:
        rows = log.query(subject_id=subject_id, actor_id=actor_id, event_type=event_type, limit=limit)
    else:  # domain-scoped readers see records about their own domains (and their own actions) only
        rows = [r for r in log.query(subject_id=subject_id, actor_id=actor_id, event_type=event_type, limit=100_000)
                if r.actor_id == p.id or _audit_domain(s, r.subject_type, r.subject_id) in p.domains][:limit]
    return [{**rec, "ts_utc": row.ts.isoformat()} for rec, row in zip(AuditLog.export(rows), rows)]


def _llm_call_row(c: Any, *, full: bool = False) -> dict[str, Any]:
    out = {"id": c.id, "ts": c.ts.isoformat(), "workflow": c.workflow, "tier": c.tier,
           "requested_model": c.requested_model, "status": c.status,
           "actor": c.actor, "provider": c.provider, "model": c.model, "prompt_tokens": c.prompt_tokens,
           "completion_tokens": c.completion_tokens, "latency_ms": c.latency_ms, "claims_kept": c.claims_kept,
           "claims_dropped": c.claims_dropped, "max_tokens": c.max_tokens, "trace_id": c.trace_id}
    if full:
        out |= {"prompt": c.prompt_redacted, "response": c.response, "guardrail": c.guardrail}
    return out


@app.get("/api/v1/admin/trace/{trace_id}")
def trace_view(trace_id: str, _: Principal = Depends(need(Perm.READ_AUDIT, "*")),
               s: Session = Depends(db_session, scope="function")):
    """Everything one request or job run did: the request, every audit event, every model call (with its prompt,
    answer and what the evidence check removed) and the job run."""
    from soc_platform.core.models import JobRun, LLMCall

    ACCESS_LOG.flush(2.0)                       # rows are written in the background: include this trace's
    reqs = s.execute(select(AccessLogRecord).where(AccessLogRecord.trace_id == trace_id)
                     .order_by(AccessLogRecord.seq)).scalars().all()
    events = s.execute(select(AuditRecord).where(AuditRecord.trace_id == trace_id).order_by(AuditRecord.seq)).scalars().all()
    calls = s.execute(select(LLMCall).where(LLMCall.trace_id == trace_id).order_by(LLMCall.ts)).scalars().all()
    run = s.execute(select(JobRun).where(JobRun.trace_id == trace_id)).scalars().first()
    if not (reqs or events or calls or run):
        raise HTTPException(404, "no record carries this trace id (or it has been pruned by retention)")
    return {"trace_id": trace_id,
            "requests": [{"ts": r.ts.isoformat(), "principal": r.principal_id, "method": r.method, "path": r.path,
                          "status": r.status, "latency_ms": r.latency_ms, "client_ip": r.client_ip} for r in reqs],
            "audit": [{**rec, "ts_utc": row.ts.isoformat()} for rec, row in zip(AuditLog.export(events), events)],
            "llm_calls": [_llm_call_row(c, full=True) for c in calls],
            "job_run": {"id": run.id, "job": run.job, "status": run.status, "trigger": run.trigger,
                        "started_at": run.started_at.isoformat(), "attempts": run.attempts, "error": run.error,
                        "summary": run.summary} if run else None}


@app.get("/api/v1/admin/llm/calls")
def llm_calls(workflow: str | None = None, status: str | None = None, actor: str | None = None,
              limit: int = Query(50, ge=1, le=500), _: Principal = Depends(need(Perm.READ_AUDIT, "*")),
              s: Session = Depends(db_session, scope="function")):
    """Recent model calls, newest first, with tier, status, tokens, timing and the evidence check's outcome."""
    from soc_platform.core.models import LLMCall

    q = select(LLMCall).order_by(LLMCall.ts.desc()).limit(limit)
    if workflow:
        q = q.where(LLMCall.workflow.like(workflow.replace("*", "%")))
    if status:
        q = q.where(LLMCall.status == status)
    if actor:
        q = q.where(LLMCall.actor == actor)
    return [_llm_call_row(c) for c in s.execute(q).scalars()]


@app.get("/api/v1/admin/llm/calls/{call_id}")
def llm_call_detail(call_id: str, _: Principal = Depends(need(Perm.READ_AUDIT, "*")),
                    s: Session = Depends(db_session, scope="function")):
    """One model call in full: the prompt as sent (identities pseudonymised), the answer, the statements the evidence
    check removed and why, and the trace that led to it."""
    from soc_platform.core.models import LLMCall

    c = s.get(LLMCall, call_id)
    if c is None:
        raise HTTPException(404, "unknown model call")
    return _llm_call_row(c, full=True)


_VM_SUBJECTS = {"finding", "campaign", "misconfiguration", "plan", "action_plan", "risk_entry", "vm"}


def _audit_domain(s: Session, subject_type: str, subject_id: str) -> str | None:
    """Domain an audit record is about (None = platform-wide, visible to all-domain readers only)."""
    if subject_type == "case":
        c = s.get(Case, subject_id)
        return c.domain if c else None
    if subject_type == "action":
        a = s.get(ActionRequest, subject_id)
        return a.domain if a and a.domain in DOMAINS else None
    if subject_type == "submission":
        return "phishing"
    return "vulnerability" if subject_type in _VM_SUBJECTS else None


@app.get("/api/v1/admin/capabilities")
def platform_capabilities(_: Principal = Depends(need(Perm.READ)), refresh: bool = False) -> dict[str, Any]:
    """What this server can do: QR decoding, fuzzy hashing, the phishing ML engine, YARA rules - each ok, off by a
    setting, not installed, or broken (installed but cannot load), with the error, its impact and the fix."""
    from soc_platform.core import capabilities

    items = capabilities.report(refresh=refresh)
    return {"host": __import__("socket").gethostname(), "status": "degraded" if capabilities.broken(items) else "ok",
            "capabilities": items}


@app.get("/api/v1/admin/self-check")
def self_check(_: Principal = Depends(need(Perm.READ_AUDIT, "*")), s: Session = Depends(db_session, scope="function")):
    """The platform proves its own figures agree across every surface and its records are intact (see core.selfcheck)."""
    from soc_platform.core.selfcheck import run_self_check

    out = run_self_check(s)
    out.pop("_audit_verification", None)
    return out


@app.get("/api/v1/admin/notifications")
def notifications(_: Principal = Depends(need(Perm.READ_AUDIT, "*")), s: Session = Depends(db_session, scope="function")):
    """Configured notification channels (kind and host only - never the webhook URL, which holds a secret) and the
    most recent deliveries."""
    from soc_platform.core import notify

    floor = next(k for k, v in notify.SEVERITY_RANK.items() if v == notify.min_severity())
    return {"channels": [c.label for c in notify.channels()], "min_severity": floor,
            "max_attempts": notify.MAX_ATTEMPTS, "recent": notify.recent(s)}


@app.post("/api/v1/admin/notifications/test")
def notifications_test(p: Principal = Depends(need(Perm.MANAGE_CONNECTORS, "*")), s: Session = Depends(db_session, scope="function")):
    """Send a test message to every configured channel now (Integrations -> Notifications -> Send test message)."""
    from soc_platform.core import notify

    if not notify.channels():
        raise HTTPException(400, "no notification channels configured (SOC_NOTIFY_WEBHOOKS)")
    results = notify.send_test(by=p.id)
    AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="notify.test", subject_type="notifications",
                       subject_id="channels", payload={"results": results})
    return {"results": results}


@app.get("/api/v1/audit/verify")
def audit_verify(_: Principal = Depends(need(Perm.READ_AUDIT)), s: Session = Depends(db_session, scope="function")):
    return AuditLog(s).verify()


# ----------------------------------------------------------------------------- entities & resolution


@app.get("/api/v1/entities/find")
def find_entity(kind: str, key: str, value: str, _: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    st = ContextStore(s)
    e = st.find(kind, key, value)
    if e is None:
        raise HTTPException(404, "not found")
    return _entity(st, e)


@app.get("/api/v1/entities/{eid}")
def get_entity(eid: str, _: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    e = s.get(Entity, eid)
    if e is None:
        raise HTTPException(404, "not found")
    return _entity(ContextStore(s), e)


def _entity(st: ContextStore, e: Entity) -> dict[str, Any]:
    return {"id": e.id, "kind": e.kind, "name": e.display_name, "attributes": e.attributes, "keys": st.keys_of(e.id),
            "related": [{"rel": r.rel_type, "id": o.id, "kind": o.kind, "name": o.display_name}
                        for r, o in st.neighbors(e.id)][:200],
            "timeline": st.timeline([e.id])}


@app.get("/api/v1/resolution/unresolved")
def unresolved(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    return [{"id": u.id, "kind": u.kind, "reason": u.reason, "candidates": u.candidates, "source_record": u.source_record_id}
            for u in s.execute(select(UnresolvedItem).where(UnresolvedItem.status == "open")).scalars()]


class Override(BaseModel):
    entity_id: str | None = Field(default=None, max_length=64)
    reason: str = Field(default="", max_length=2000)


@app.post("/api/v1/resolution/{uid}/override")
def resolution_override(uid: str, body: Override, p: Principal = Depends(need(Perm.RESOLVE_ENTITIES, "*")), s: Session = Depends(db_session, scope="function")):
    try:
        rec = EntityResolver(s).override(uid, body.entity_id, p, body.reason)
    except Exception as exc:
        raise _err(exc) from exc
    return {"source_record": rec.id, "entity_id": rec.entity_id}


@app.get("/api/v1/resolution/match-rate")
def match_rate(kind: str = "asset", _: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    return EntityResolver(s).match_rate(kind)


# ----------------------------------------------------------------------------- cases (shared)


def _assignee_filter(q: Any, assignee: str | None, p: Principal) -> Any:
    """``me`` -> the caller's cases, ``unassigned`` -> cases without an owner, an address -> that person's cases."""
    if not assignee:
        return q
    if assignee == "me":
        return q.where(Case.assignee == p.id.lower())
    if assignee == "unassigned":
        return q.where(Case.assignee.is_(None))
    return q.where(Case.assignee == assignee.strip().lower())


@app.get("/api/v1/cases")
def list_cases(domain: str | None = None, status: str | None = None, assignee: str | None = Query(None, max_length=256),
               offset: int = Query(0, ge=0, le=10_000_000),
               p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    q = select(Case).order_by(Case.created_at.desc(), Case.id).offset(offset).limit(LIST_LIMIT)
    if domain:
        q = q.where(Case.domain == domain)
    if "*" not in p.domains:
        q = q.where(Case.domain.in_(sorted(p.domains)))
    if status:
        q = q.where(Case.status.in_(status.split(",")))
    q = _assignee_filter(q, assignee, p)
    from soc_platform.core.watchlists import WatchlistService

    cases = list(s.execute(q).scalars())
    listed = WatchlistService(s).case_matches([c.id for c in cases], get_settings().org_domains)
    return [{"id": c.id, "domain": c.domain, "title": c.title, "status": c.status, "severity": c.severity,
             "verdict": c.verdict, "confidence": c.confidence, "assignee": c.assignee, "created_at": _iso(c.created_at),
             "watchlists": sorted({m["list"] for m in listed.get(c.id, [])})}
            for c in cases]


@app.get("/api/v1/cases/summary")
def cases_summary(status: str | None = None, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """True totals behind the case list (the list itself returns the 500 most recent)."""
    from sqlalchemy import func

    q = select(Case.domain, func.count()).group_by(Case.domain)
    if "*" not in p.domains:
        q = q.where(Case.domain.in_(sorted(p.domains)))
    if status:
        q = q.where(Case.status.in_(status.split(",")))
    by = {d: n for d, n in s.execute(q).all()}

    def count(assignee: str) -> int:
        cq = select(func.count()).select_from(Case)
        if "*" not in p.domains:
            cq = cq.where(Case.domain.in_(sorted(p.domains)))
        if status:
            cq = cq.where(Case.status.in_(status.split(",")))
        return s.execute(_assignee_filter(cq, assignee, p)).scalar()

    return {"total": sum(by.values()), "by_domain": by, "mine": count("me"), "unassigned": count("unassigned"),
            "list_limit": LIST_LIMIT}


@app.get("/api/v1/search")
def search(q: str = Query(..., min_length=2, max_length=200), limit: int = Query(10, ge=1, le=50),
           p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")) -> dict[str, Any]:
    """One search box over cases, people / hosts / indicators (any identifier from any tool), correlated findings and
    vulnerabilities - each group limited to what the caller may see. Matching is case-insensitive substring; the
    user's text is escaped, so it is always a literal (``%`` and ``_`` match themselves)."""
    from soc_platform.core.models import EntityKey
    from soc_platform.domains.vulnerability.models import ConsolidatedFinding
    from soc_platform.intelligence.models import Insight

    term = q.strip()
    like = "%" + term.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"

    def has(col: Any) -> Any:
        return func.lower(col).like(like, escape="\\")

    all_domains = "*" in p.domains
    cq = select(Case).where(or_(has(Case.title), Case.id == term.lower())).order_by(Case.created_at.desc()).limit(limit)
    if not all_domains:
        cq = cq.where(Case.domain.in_(sorted(p.domains)))
    out: dict[str, Any] = {"q": term, "cases": [
        {"id": c.id, "domain": c.domain, "title": c.title, "severity": c.severity, "status": c.status,
         "assignee": c.assignee} for c in s.execute(cq).scalars()]}
    if all_domains:   # people, hosts and correlated findings span every domain
        ids = select(EntityKey.entity_id).where(has(EntityKey.key_value))
        eq = (select(Entity).where(Entity.kind.in_(("asset", "identity", "indicator")),
                                   or_(has(Entity.display_name), Entity.id.in_(ids)))
              .order_by(Entity.last_seen.desc()).limit(limit))
        out["entities"] = [{"id": e.id, "kind": e.kind, "name": e.display_name} for e in s.execute(eq).scalars()]
        iq = select(Insight).where(has(Insight.title)).order_by(Insight.last_seen.desc()).limit(limit)
        out["insights"] = [{"id": i.id, "title": i.title, "severity": i.severity, "status": i.status}
                           for i in s.execute(iq).scalars()]
    if all_domains or p.in_domain("vulnerability"):
        fq = (select(ConsolidatedFinding).where(or_(has(ConsolidatedFinding.cve), has(ConsolidatedFinding.asset_name)))
              .order_by(ConsolidatedFinding.priority_score.desc()).limit(limit))
        out["findings"] = [{"id": f.id, "cve": f.cve, "asset": f.asset_name, "priority": f.priority_band,
                            "status": f.status} for f in s.execute(fq).scalars()]
    AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="search", subject_type="search",
                       subject_id="search", payload={"chars": len(term)})
    return out


class AssignBody(BaseModel):
    assignee: str | None = Field(default=None, max_length=256)


class NoteBody(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


@app.post("/api/v1/cases/{cid}/assign")
def case_assign(cid: str, body: AssignBody, p: Principal = Depends(need(Perm.INVESTIGATE)), s: Session = Depends(db_session, scope="function")):
    """Take a case, give it to someone (lead), or clear the owner (lead, or the current owner)."""
    case = _case_in_scope(s, p, cid)
    try:
        case = CaseService(s).assign(cid, body.assignee, by=p.acting_in(case.domain))
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"id": case.id, "assignee": case.assignee}


@app.post("/api/v1/cases/{cid}/notes")
def case_note(cid: str, body: NoteBody, p: Principal = Depends(need(Perm.INVESTIGATE)), s: Session = Depends(db_session, scope="function")):
    """Append an analyst note (notes are never edited or deleted; a correction is a new note)."""
    case = _case_in_scope(s, p, cid)
    try:
        note = CaseService(s).add_note(cid, body.text, by=p.acting_in(case.domain))
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"id": note.id, "author": note.author, "text": note.text, "at": note.created_at.isoformat()}


@app.get("/api/v1/cases/{cid}")
def get_case(cid: str, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    _case_in_scope(s, p, cid)
    try:
        view = CaseService(s).view(cid)
    except KeyError as exc:
        raise _err(exc) from exc
    view["intelligence"] = _case_intelligence(s, view) if "*" in p.domains else {}
    return view


def _refresh_intel(s: Session) -> list[Any]:
    """Correlate, commit, then write the narratives: no write lock is held while the model writes."""
    svc = _intel(s)
    insights = svc.refresh(narrate=False)
    s.commit()
    svc.narrate_committing(insights)
    return insights


def _case_intelligence(s: Session, view: dict[str, Any]) -> dict[str, Any]:
    from soc_platform.intelligence.models import Insight
    from soc_platform.intelligence.risk import RiskEngine

    ids = {e["id"] for e in view["entities"]}
    insights = [i for i in s.execute(select(Insight).where(Insight.status != "dismissed")).scalars()
                if ids & set(i.entity_ids)]
    risk = RiskEngine(s)
    people = {e["id"] for e in view["entities"] if e["kind"] in {"asset", "identity"}}      # one row each, whatever their roles
    profiles = [p for eid in sorted(people) if (p := risk.profile(eid))]
    return {"insights": [{"id": i.id, "rule": i.rule, "title": i.title, "severity": i.severity,
                          "narrative": i.narrative, "next_steps": i.next_steps} for i in
                         sorted(insights, key=lambda x: -x.score)],
            "entity_risk": [{"entity_id": p.entity_id, "name": p.name, "score": p.score, "band": p.band,
                             "dimensions": p.dimensions} for p in sorted(profiles, key=lambda p: -p.score)]}


class DispositionBody(BaseModel):
    verdict: str = Field(min_length=1, max_length=64)        # one of cases.ANALYST_VERDICTS (the service checks)
    reasoning: str = Field(default="", max_length=10_000)
    close: bool = True


@app.post("/api/v1/cases/{cid}/disposition")
def case_disposition(cid: str, body: DispositionBody, p: Principal = Depends(current_user), s: Session = Depends(db_session, scope="function")):
    case = _case_in_scope(s, p, cid)
    p = p.acting_in(case.domain)
    try:
        if case.domain == "phishing":
            return _services(s)["phishing"].confirm(cid, p, verdict=body.verdict, reasoning=body.reasoning)
        d = CaseService(s).decide(cid, p, verdict=body.verdict, reasoning=body.reasoning, close=body.close)
        return {"disposition": d.analyst_verdict}
    except Exception as exc:
        raise _err(exc) from exc


@app.get("/api/v1/cases/{cid}/report")
def case_report(cid: str, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    _case_in_scope(s, p, cid)
    from soc_platform.reporting.reports import ReportService

    run = ReportService(s, get_settings().report_output_dir, llm=llm(s, p)).investigation_report(CaseService(s).view(cid), by=p.id)
    return _protected_file(s, run.path)


class BundleBody(BaseModel):
    action_ids: list[str] = Field(min_length=1, max_length=50)
    note: str = Field(default="", max_length=2000)


@app.get("/api/v1/cases/{cid}/story")
def case_story(cid: str, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Attack Story: cross-tool attack chain, gaps, benign explanations, blast radius, response plan."""
    from soc_platform.intelligence.story import story_for_case

    _case_in_scope(s, p, cid)
    story = story_for_case(s, cid, registry())
    if "*" not in p.domains:  # related cases from other domains are summarised, not exposed
        story["generated_from"] = [c for c in story["generated_from"] if p.in_domain((s.get(Case, c) or Case()).domain)]
    story["deep_analysis"] = ((s.get(Case, cid).assessment or {}).get("deep_analysis"))
    return story


@app.post("/api/v1/cases/{cid}/story/approve")
def story_approve(cid: str, body: BundleBody, p: Principal = Depends(need(Perm.APPROVE_ACTION)), s: Session = Depends(db_session, scope="function")):
    """Approve several response-plan actions at once. Each goes through the normal policy / four-eyes checks (and
    is judged in its own domain by ActionService)."""
    from soc_platform.intelligence.story import story_for_case

    _case_in_scope(s, p, cid)
    rows = {a["id"]: a for ph in story_for_case(s, cid, registry())["response_plan"] for a in ph["actions"] if a["approvable"]}
    svc, out = _action_service(s), []
    expanded = [x for aid in body.action_ids for x in [aid, *rows.get(aid, {}).get("duplicate_ids", [])]]
    allowed = set(rows) | {d for r in rows.values() for d in r.get("duplicate_ids", [])}
    for aid in dict.fromkeys(expanded):
        if aid not in allowed:
            out.append({"id": aid, "ok": False, "error": "not a pending action of this story"})
            continue
        ar = s.get(ActionRequest, aid)
        if not p.in_domain(ar.domain if ar.domain in DOMAINS else "*"):
            out.append({"id": aid, "ok": False, "error": "outside your data scope"})
            continue
        s.commit()           # each approval stands alone: one that fails discards only its own changes
        try:
            r = svc.approve(aid, p, note=body.note or "approved from attack story")
            out.append({"id": aid, "ok": True, "status": r.status,
                        "awaiting_second_approval": bool((r.result or {}).get("awaiting_second_approval"))
                        and r.status == "pending_approval"})
        except Exception as exc:  # noqa: BLE001 - reported per action
            s.rollback()
            out.append({"id": aid, "ok": False, "error": str(exc)[:200]})
    AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="story.bundle_approve", subject_type="case",
                       subject_id=cid, payload={"requested": len(body.action_ids), "approved": sum(1 for x in out if x["ok"])})
    return {"results": out, "approved": sum(1 for x in out if x["ok"])}


class DeepBody(BaseModel):
    force: bool = False


@app.post("/api/v1/cases/{cid}/deep-analysis")
def deep_analysis(cid: str, body: DeepBody | None = None, p: Principal = Depends(need(Perm.INVESTIGATE)),
                  s: Session = Depends(db_session, scope="function")):
    """Evidence-bound LLM review of the attack story (requires an approved LLM endpoint)."""
    from soc_platform.intelligence.deep_analysis import run_deep_analysis
    from soc_platform.intelligence.story import story_for_case

    case = _case_in_scope(s, p, cid)
    if not p.acting_in(case.domain).can(Perm.INVESTIGATE):
        raise HTTPException(403, f"investigate is not granted for {case.domain} data")
    story = story_for_case(s, cid, registry())
    s.commit()                                   # nothing written so far stays locked while the model works
    gw = llm(s, p)
    return _with_notice(run_deep_analysis(s, story, gw, actor=p.id, force=bool(body and body.force),
                                          org_domains=get_settings().org_domains), gw)


@app.get("/api/v1/llm/status")
def llm_status(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.llm.integration import IntegrationStore, configured

    st = get_settings()
    on = configured(s, st)
    return {"configured": on, "provider": IntegrationStore(s, st).status()["provider"],
            "model_pinned": st.llm_model_version, "redaction": st.llm_redact_pii,
            "budget": LLMGateway(s, st).budget_status() if on else None,
            "latency": LLMGateway(s, st).latency_status() if on else None}


@app.get("/api/v1/metrics/shadow")
def shadow(domain: str, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    if not p.in_domain(domain):
        raise HTTPException(403, f"not authorised for {domain} data")
    return {"agreement": agreement_report(s, domain), "detection_quality": detection_quality(s, domain, min_count=2)}


@app.get("/api/v1/metrics/drift")
def drift(recent_days: int = Query(7, ge=1, le=90), baseline_days: int = Query(28, ge=7, le=365),
          p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Verdict-quality drift per domain (R14, NFR-13), limited to the caller's domains."""
    from soc_platform.intelligence.drift import drift_report

    out = drift_report(s, recent_days=recent_days, baseline_days=baseline_days)
    out["domains"] = {d: v for d, v in out.get("domains", {}).items() if p.in_domain(d)}
    return out


class LlmPolicyBody(BaseModel):
    policy: dict[str, Any]
    note: str = Field(default="", max_length=2000)


@app.get("/api/v1/admin/llm/policy")
def llm_policy_get(_: Principal = Depends(need(Perm.READ_AUDIT)), s: Session = Depends(db_session, scope="function")):
    """The AI usage policy in force (budgets, per-user limits, per-feature model), the models that can be chosen,
    its defaults and its history."""
    from soc_platform.llm.usage_policy import KNOWN_WORKFLOWS, ROLES, TIERS, UsagePolicyStore

    st = UsagePolicyStore(s, get_settings())
    pol = st.active()
    return {"policy": pol, "defaults": st.base(), "history": st.history(),
            "workflows": {k: {"default_tier": v[0], "triggered_by": v[1], "description": v[2]}
                          for k, v in KNOWN_WORKFLOWS.items()}, "roles": list(ROLES), "tiers": list(TIERS),
            "models": pol["models"], "default_models": pol["default_models"]}


class LlmModelsCheckBody(BaseModel):
    # the models to check (the screen sends the ones features use: a provider's list can hold hundreds); none = all
    models: list[Annotated[str, Field(max_length=64)]] = Field(default_factory=list, max_length=50)


@app.post("/api/v1/admin/llm/models/check")
def llm_models_check(body: LlmModelsCheckBody | None = None, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                     s: Session = Depends(db_session, scope="function")):
    """Send one tiny request to each listed model: which ones the endpoint really serves (a model that is not
    deployed would make every call of a feature fall back to the platform's own text)."""
    from soc_platform.llm.usage_policy import UsagePolicyStore

    listed = UsagePolicyStore(s, get_settings()).active()["models"]
    if body and body.models:
        wanted = set(body.models)
        listed = [m for m in listed if m["name"] in wanted]
    s.commit()                                     # no write lock held while the endpoint answers
    gw = llm(s, p)
    results = (gw.probe(listed) if gw is not None else
               [{"model": m["name"], "ok": False, "detail": "no model provider is configured (AI integration)"}
                for m in listed])
    AuditLog(s).append(actor_type="human", actor_id=p.id, event_type="llm.models_checked", subject_type="llm_policy",
                       subject_id="models", payload={"results": [{k: r.get(k) for k in ("model", "ok")} for r in results]})
    return {"results": results}


@app.post("/api/v1/admin/llm/policy")
def llm_policy_set(body: LlmPolicyBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                   s: Session = Depends(db_session, scope="function")):
    """Set budgets, per-user / per-role limits and per-feature model choice (administrators; audited; in force for
    the next model call, no restart)."""
    from soc_platform.llm.usage_policy import UsagePolicyStore

    try:
        row = UsagePolicyStore(s, get_settings()).save(body.policy, p, body.note)
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": row.id, "policy": UsagePolicyStore(s, get_settings()).active()}


@app.get("/api/v1/admin/llm/usage")
def llm_usage(days: int = Query(30, ge=1, le=366), _: Principal = Depends(need(Perm.READ_AUDIT)),
              s: Session = Depends(db_session, scope="function")):
    """Measured use per feature and per person, cost, answer quality and speed, with a tier recommendation per
    feature computed from those figures."""
    from soc_platform.llm.usage_policy import UsagePolicyStore, usage_report

    return usage_report(s, UsagePolicyStore(s, get_settings()).active(), days=days)


@app.get("/api/v1/llm/budget")
def llm_budget(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    return LLMGateway(s, get_settings()).budget_status()


# ----------------------------------------------------------------------------- AI integration (provider, models)


class LlmIntegrationBody(BaseModel):
    provider: str = Field(max_length=32)
    endpoint: str | None = Field(default=None, max_length=512)
    # write-only: a value replaces the stored credential, null clears it, a missing name leaves it as it is
    secrets: dict[str, str | None] = Field(default_factory=dict, max_length=4)
    expires_at: datetime | None = None
    note: str = Field(default="", max_length=2000)


class LlmModelBody(BaseModel):
    name: str = Field(max_length=128)


class LlmLineBody(BaseModel):
    line: str = Field(max_length=128)
    model: str | None = Field(default=None, max_length=128)


@app.get("/api/v1/admin/llm/integration")
def llm_integration_get(_: Principal = Depends(need(Perm.READ_AUDIT)), s: Session = Depends(db_session, scope="function")):
    """The provider in force and whether each of its credentials is set - never a credential's value."""
    import importlib.util
    import os

    from soc_platform.llm.integration import PROVIDERS, SECRET_LABELS, IntegrationStore

    st = get_settings()
    store = IntegrationStore(s, st)
    mod = os.environ.get("SOC_LLM_GATEWAY_SDK", "").strip()
    try:
        sdk_found = bool(mod) and importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        sdk_found = False
    return {**store.status(), "history": store.history(),
            "providers": {k: {"label": v["label"], "endpoint": v["endpoint"],
                              "default_endpoint": v.get("default_endpoint"),
                              "secrets": [{"name": n, "label": SECRET_LABELS.get(n, n)} for n in v["secrets"]]}
                          for k, v in PROVIDERS.items()},
            "approved_endpoints": list(st.llm_approved_endpoints),
            "gateway_sdk": {"configured": bool(mod), "installed": sdk_found}}


@app.put("/api/v1/admin/llm/integration")
def llm_integration_set(body: LlmIntegrationBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                        s: Session = Depends(db_session, scope="function")):
    """Choose the model provider and enter its credentials (administrators; audited without the values; in force
    for the next model call)."""
    from soc_platform.llm.catalogue import refresh
    from soc_platform.llm.integration import IntegrationStore

    try:
        IntegrationStore(s, get_settings()).save(provider=body.provider, endpoint=body.endpoint, secrets=body.secrets,
                                                 expires_at=body.expires_at, by=p, note=body.note)
    except Exception as exc:
        raise _err(exc) from exc
    s.commit()                     # saved whatever the provider answers next; no write lock held while it answers
    # read the new provider's models at once: until then features would ask it for the built-in default names
    try:
        listed = refresh(s, get_settings(), gateway=llm(s, p)).get("listed")
    except Exception as exc:  # noqa: BLE001 - the choice is saved; Test connection names what is wrong
        import logging

        logging.getLogger(__name__).warning("model list not read after the provider changed: %s", type(exc).__name__)
        listed = None
    return {**IntegrationStore(s, get_settings()).status(), "models_listed": listed}


@app.post("/api/v1/admin/llm/integration/test")
def llm_integration_test(p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                         s: Session = Depends(db_session, scope="function")):
    """Every step the provider must pass (SDK, credentials, model list, a checked answer, token counts)."""
    from soc_platform.llm.integration import connection_check

    s.commit()                                     # no write lock held while the provider answers
    out = connection_check(s, get_settings(), p)
    AuditLog(s).append(actor_type="human", actor_id=p.id, event_type="llm.integration_tested",
                       subject_type="llm_integration", subject_id="test",
                       payload={"ok": out["ok"], "steps": [{k: x[k] for k in ("step", "ok")} for x in out["steps"]]})
    return out


@app.get("/api/v1/admin/llm/catalogue")
def llm_catalogue_get(_: Principal = Depends(need(Perm.READ_AUDIT)), s: Session = Depends(db_session, scope="function")):
    """The models the provider offers, each model line in use (chosen, in use, newer versions) and every change."""
    from soc_platform.llm.catalogue import view

    return view(s, get_settings())


@app.post("/api/v1/admin/llm/catalogue/refresh")
def llm_catalogue_refresh(p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                          s: Session = Depends(db_session, scope="function")):
    """Read the provider's model list now and move each followed line to its newest checked version."""
    from soc_platform.llm.catalogue import refresh, view

    s.commit()
    out = refresh(s, get_settings(), gateway=llm(s, p))
    AuditLog(s).append(actor_type="human", actor_id=p.id, event_type="llm.catalogue_refreshed",
                       subject_type="llm_catalogue", subject_id="refresh",
                       payload={k: out.get(k) for k in ("listed", "adopted", "awaiting_approval", "failed_checks")})
    return {"result": out, "catalogue": view(s, get_settings())}


@app.post("/api/v1/admin/llm/catalogue/models")
def llm_catalogue_add(body: LlmModelBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                      s: Session = Depends(db_session, scope="function")):
    """Add a model name the provider offers (for providers that publish no list)."""
    from soc_platform.llm.catalogue import add_model, view

    try:
        add_model(s, get_settings(), body.name, p)
    except Exception as exc:
        raise _err(exc) from exc
    return view(s, get_settings())


@app.post("/api/v1/admin/llm/lines/approve")
def llm_line_approve(body: LlmLineBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                     s: Session = Depends(db_session, scope="function")):
    """Move a model line to a newer generation: checked first, refused with the reason when the check fails."""
    from soc_platform.llm.catalogue import approve, view

    if not body.model:
        raise HTTPException(400, "name the model to move to")
    s.commit()
    try:
        approve(s, get_settings(), body.line, body.model, p, gateway=llm(s, p))
    except Exception as exc:
        raise _err(exc) from exc
    return view(s, get_settings())


@app.post("/api/v1/admin/llm/lines/rollback")
def llm_line_rollback(body: LlmLineBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                      s: Session = Depends(db_session, scope="function")):
    """Return a model line to the version before its last change; the rolled-back version is never adopted again."""
    from soc_platform.llm.catalogue import rollback, view

    try:
        rollback(s, get_settings(), body.line, p)
    except Exception as exc:
        raise _err(exc) from exc
    return view(s, get_settings())


@app.post("/api/v1/admin/llm/models/unblock")
def llm_model_unblock(body: LlmModelBody, p: Principal = Depends(need(Perm.MANAGE_ACCESS)),
                      s: Session = Depends(db_session, scope="function")):
    """Let a rolled-back model version be adopted again."""
    from soc_platform.llm.catalogue import unblock, view

    try:
        unblock(s, get_settings(), body.name, p)
    except Exception as exc:
        raise _err(exc) from exc
    return view(s, get_settings())


# ----------------------------------------------------------------------------- phishing


@app.post("/api/v1/phishing/ingest")
def phishing_ingest(process: bool = True, p: Principal = Depends(need(Perm.INVESTIGATE, "phishing")), s: Session = Depends(db_session, scope="function")):
    svc = _services(s)["phishing"]
    subs = svc.ingest_reported()
    ids = [svc.process(sub.id, narrate=False)["case"]["id"] for sub in subs if process and sub.status == "new"]
    s.commit()                                   # cases saved first: no write lock is held while the model writes
    svc.narrate_pending(ids)                     # the model explanations for the whole batch, in parallel
    out = [svc.cases.view(cid)["case"] for cid in ids]
    if out:
        _refresh_intel(s)
    return {"submissions": [x.id for x in subs], "processed": out}


@app.post("/api/v1/phishing/submit")
def phishing_submit(file: UploadFile = File(...), process: bool = True,
                    p: Principal = Depends(need(Perm.INVESTIGATE, "phishing")), s: Session = Depends(db_session, scope="function")):
    """A plain ``def``: parsing, look-ups, the ML engine and the model run in the request thread pool. As ``async def``
    they ran on the event loop and froze every other request of the process (its liveness probe too) meanwhile.
    The reporter is the person uploading: a caller-chosen name would let anyone attribute a report to someone else."""
    raw = file.file.read(25 * 1024 * 1024 + 1)
    if len(raw) > 25 * 1024 * 1024:
        raise HTTPException(413, "message too large")
    if not raw.strip():
        raise HTTPException(400, "empty message")
    svc = _services(s)["phishing"]
    sub = svc.submit_raw(raw, source="upload", reporter=p.name)
    if not (process and sub.status == "new"):
        return {"submission": sub.id, "status": sub.status}
    cid = svc.process(sub.id, narrate=False)["case"]["id"]
    s.commit()                                   # the case is saved before the model writes: no lock held meanwhile
    svc.narrate_pending([cid], backlog=False)
    return svc.cases.view(cid)


@app.get("/api/v1/phishing/suppliers")
def phishing_suppliers(days: int = Query(90, ge=1, le=730), _: Principal = Depends(need(Perm.READ, "phishing")),
                       s: Session = Depends(db_session, scope="function")):
    """Third-party / vendor email risk (U18)."""
    from soc_platform.domains.phishing.supplier import SupplierMonitor

    return SupplierMonitor(s).assess(days=days)


@app.get("/api/v1/phishing/metrics")
def phishing_metrics(_: Principal = Depends(need(Perm.READ, "phishing")), s: Session = Depends(db_session, scope="function")):
    return _services(s)["phishing"].metrics()


# ----------------------------------------------------------------------------- incident


@app.post("/api/v1/incidents/run")
def incidents_run(investigate: bool = True, p: Principal = Depends(need(Perm.INVESTIGATE, "incident")), s: Session = Depends(db_session, scope="function")):
    svc = _services(s)["incident"]
    ing = svc.ingest()
    cases = svc.cluster()
    ids = [svc.investigate(c.id, narrate=False)["case"]["id"] for c in cases if investigate and c.status != "closed"]
    s.commit()                                   # cases saved first: no write lock is held while the model writes
    svc.narrate_pending(ids)                     # the model explanations for the whole batch, in parallel
    done = [svc.cases.view(cid)["case"] for cid in ids]
    _refresh_intel(s)
    return {"ingested": ing.synced, "errors": ing.errors, "new_incidents": len(cases), "investigated": done}


@app.post("/api/v1/incidents/{cid}/investigate")
def incident_investigate(cid: str, p: Principal = Depends(need(Perm.INVESTIGATE, "incident")), s: Session = Depends(db_session, scope="function")):
    case = s.get(Case, cid)
    if case is None or case.domain != "incident":
        raise HTTPException(404, "unknown incident")
    if (case.attributes or {}).get("crosstool"):        # its assessment is the cross-tool rules', not this pipeline's
        raise HTTPException(409, "a cross-tool case is reassessed by the cross-tool rules (POST /api/v1/crosstool/run)")
    return _services(s)["incident"].investigate(cid)


@app.get("/api/v1/incidents/handover")
def incident_handover(hours: int = Query(12, ge=1, le=24 * 90), _: Principal = Depends(need(Perm.READ, "incident")), s: Session = Depends(db_session, scope="function")):
    return _services(s)["incident"].handover(hours=hours)


# ----------------------------------------------------------------------------- vulnerability


@app.post("/api/v1/vm/refresh")
def vm_refresh(p: Principal = Depends(need(Perm.INVESTIGATE, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    out = _services(s)["vulnerability"].refresh()
    out["misconfigurations"] = _misconfig(s).refresh()
    _refresh_intel(s)
    return out


def _misconfig(s: Session):
    from soc_platform.domains.vulnerability.misconfig import MisconfigurationService

    return MisconfigurationService(s, registry(), policy=policy_engine(s))


@app.get("/api/v1/vm/metrics")
def vm_metrics(_: Principal = Depends(need(Perm.READ, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    return _services(s)["vulnerability"].metrics()


@app.get("/api/v1/vm/findings")
def vm_findings(priority: str | None = None, status: str = "open,reopened", _: Principal = Depends(need(Perm.READ, "vulnerability")),
                s: Session = Depends(db_session, scope="function")):
    from soc_platform.domains.vulnerability.models import ConsolidatedFinding

    q = select(ConsolidatedFinding).where(ConsolidatedFinding.status.in_(status.split(","))) \
        .order_by(ConsolidatedFinding.priority_score.desc())
    if priority:
        q = q.where(ConsolidatedFinding.priority_band.in_(priority.split(",")))
    return [{"id": f.id, "cve": f.cve, "asset": f.asset_name, "asset_id": f.asset_id, "priority": f.priority_band, "score": f.priority_score,
             "factors": f.priority_factors, "status": f.status, "team": f.platform_team, "owner": f.owner,
             "sla_due": f.sla_due.isoformat() if f.sla_due else None, "sources": f.sources,
             "internet_exposed": f.internet_exposed, "campaign_id": f.campaign_id} for f in s.execute(q).scalars()]


@app.get("/api/v1/vm/findings/{fid}")
def vm_finding(fid: str, _: Principal = Depends(need(Perm.READ, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    """One finding in full: the CVE (NVD / EPSS / KEV), how its priority was computed, what each scanner reports,
    ownership, the fix, the same CVE on other assets, its campaign, exceptions and fix validations."""
    from soc_platform.core.text import readable
    from soc_platform.domains.vulnerability.models import (
        ConsolidatedFinding,
        RemediationCampaign,
        ValidationResult,
        VulnException,
        VulnIntel,
    )

    f = s.get(ConsolidatedFinding, fid)
    if f is None:
        raise HTTPException(404, "unknown finding")
    intel = s.get(VulnIntel, f.cve)
    camp = s.get(RemediationCampaign, f.campaign_id) if f.campaign_id else None
    iso = lambda d: d.isoformat() if d else None
    others = s.execute(select(ConsolidatedFinding).where(ConsolidatedFinding.cve == f.cve, ConsolidatedFinding.id != f.id)
                       .order_by(ConsolidatedFinding.priority_score.desc(), ConsolidatedFinding.id)).scalars()
    return {"id": f.id, "cve": f.cve, "title": f.title, "product": f.product, "status": f.status,
            "asset": f.asset_name, "asset_id": f.asset_id, "internet_exposed": f.internet_exposed,
            "environment": f.environment, "criticality": f.criticality, "location": f.location,
            "owner": f.owner, "team": f.platform_team, "sla_due": iso(f.sla_due), "first_seen": iso(f.first_seen),
            "last_seen": iso(f.last_seen), "closed_at": iso(f.closed_at), "reopened_count": f.reopened_count,
            "priority": f.priority_band, "score": f.priority_score, "factors": f.priority_factors,
            "remediation": readable(f.remediation) if f.remediation else None,
            "sources": {t: {k: v for k, v in (d or {}).items() if k in {"status", "last_seen", "deep_link", "cvss", "product",
                                                                        "tool_exception"}} for t, d in sorted((f.sources or {}).items())},
            "intel": None if intel is None else {
                "description": intel.description, "cvss": intel.cvss, "severity": intel.severity, "epss": intel.epss,
                "epss_percentile": intel.epss_percentile, "kev": intel.kev, "kev_date_added": intel.kev_date_added,
                "kev_due": intel.kev_due, "ransomware_use": intel.ransomware_use, "exploit_refs": intel.exploit_refs[:10],
                "fetched_at": iso(intel.fetched_at)},
            "campaign": None if camp is None else {"id": camp.id, "title": camp.title, "status": camp.status,
                                                   "target_date": iso(camp.target_date)},
            "other_assets": [{"id": o.id, "asset": o.asset_name, "priority": o.priority_band, "status": o.status,
                              "team": o.platform_team} for o in others],
            "exceptions": [{"status": e.status, "justification": e.justification, "requested_by": e.requested_by,
                            "approver": e.approver, "expires_at": iso(e.expires_at)}
                           for e in s.execute(select(VulnException).where(VulnException.finding_id == f.id)
                                              .order_by(VulnException.created_at.desc())).scalars()],
            "validations": [{"result": v.result, "false_closure": v.false_closure, "checked_at": iso(v.checked_at)}
                            for v in s.execute(select(ValidationResult).where(ValidationResult.finding_id == f.id)
                                               .order_by(ValidationResult.checked_at.desc()).limit(20)).scalars()]}


@app.get("/api/v1/vm/affected/{cve}")
def vm_affected(cve: str, _: Principal = Depends(need(Perm.READ, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    return _services(s)["vulnerability"].affected_devices(cve.upper())


class CampaignBody(BaseModel):
    cve: str = Field(min_length=1, max_length=32)
    notify_via: str = Field(default="email", max_length=32)
    team_contacts: dict[str, str] = Field(default_factory=dict)


@app.post("/api/v1/vm/campaigns")
def vm_campaign(body: CampaignBody, p: Principal = Depends(need(Perm.READ, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    try:
        c = _services(s)["vulnerability"].create_campaign(body.cve.upper(), p, notify_via=body.notify_via,
                                                          team_contacts=body.team_contacts)
    except Exception as exc:
        raise _err(exc) from exc
    return {"campaign_id": c.id, "status": c.status}


class AckBody(BaseModel):
    committed_date: datetime
    owner: str | None = Field(default=None, max_length=256)
    dependencies: str = Field(default="", max_length=4000)
    response: str = Field(default="", max_length=4000)


@app.post("/api/v1/vm/plans/{pid}/acknowledge")
def vm_ack(pid: str, body: AckBody, p: Principal = Depends(need(Perm.INVESTIGATE, "vulnerability")),
           s: Session = Depends(db_session, scope="function")):
    from soc_platform.domains.vulnerability.models import ActionPlan

    if s.get(ActionPlan, pid) is None:
        raise HTTPException(404, "unknown plan")
    plan = _services(s)["vulnerability"].acknowledge(pid, p, committed_date=body.committed_date, owner=body.owner,
                                                     dependencies=body.dependencies, response=body.response)
    return {"plan_id": plan.id, "status": plan.status}


@app.post("/api/v1/vm/follow-up")
def vm_follow(p: Principal = Depends(need(Perm.INVESTIGATE, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    return _services(s)["vulnerability"].follow_up()


@app.post("/api/v1/vm/campaigns/{cid}/validate")
def vm_validate(cid: str, p: Principal = Depends(need(Perm.INVESTIGATE, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.domains.vulnerability.models import RemediationCampaign

    if s.get(RemediationCampaign, cid) is None:
        raise HTTPException(404, "unknown campaign")
    return _services(s)["vulnerability"].validate_campaign(cid)


class ExceptionBody(BaseModel):
    finding_id: str = Field(max_length=64)
    justification: str = Field(min_length=3, max_length=4000)
    compensating_control: str = Field(default="", max_length=4000)
    days: int = Field(default=90, ge=1, le=365)   # a risk acceptance always expires, and within a year


@app.post("/api/v1/vm/exceptions")
def vm_exception(body: ExceptionBody, p: Principal = Depends(need(Perm.REQUEST_ACTION, "vulnerability")),
                 s: Session = Depends(db_session, scope="function")):
    from soc_platform.domains.vulnerability.models import ConsolidatedFinding

    if s.get(ConsolidatedFinding, body.finding_id) is None:
        raise HTTPException(404, "unknown finding")
    ex = _services(s)["vulnerability"].request_exception(body.finding_id, p, justification=body.justification,
                                                         compensating_control=body.compensating_control, days=body.days)
    return {"exception_id": ex.id, "status": ex.status}


@app.post("/api/v1/vm/exceptions/{eid}/decision")
def vm_exception_decision(eid: str, approve: bool, p: Principal = Depends(need(Perm.READ, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    try:
        ex = _services(s)["vulnerability"].decide_exception(eid, p, approve=approve)
    except Exception as exc:
        raise _err(exc) from exc
    return {"exception_id": ex.id, "status": ex.status}


@app.post("/api/v1/vm/risk-register/propose")
def vm_rr(p: Principal = Depends(need(Perm.INVESTIGATE, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    return [{"id": e.id, "cve": e.cve, "rating": e.rating, "risk_statement": e.risk_statement, "status": e.status}
            for e in _services(s)["vulnerability"].propose_risk_register()]


@app.post("/api/v1/vm/risk-register/{eid}/decision")
def vm_rr_decide(eid: str, approve: bool, p: Principal = Depends(need(Perm.READ, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    try:
        e = _services(s)["vulnerability"].decide_risk_entry(eid, p, approve=approve)
    except Exception as exc:
        raise _err(exc) from exc
    return {"id": e.id, "status": e.status}


class QueryBody(BaseModel):
    question: str = Field(min_length=1, max_length=2000)


@app.post("/api/v1/vm/query")
def vm_query(body: QueryBody, _: Principal = Depends(need(Perm.READ, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    return _services(s)["vulnerability"].query(body.question)


@app.get("/api/v1/vm/new-kev")
def vm_new_kev(since: str = Query(..., description="YYYY-MM-DD"), _: Principal = Depends(need(Perm.READ, "vulnerability")),
               s: Session = Depends(db_session, scope="function")):
    return _services(s)["vulnerability"].new_cve_assessment(since=since)


@app.get("/api/v1/vm/coverage")
def vm_coverage(_: Principal = Depends(need(Perm.READ, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    return _services(s)["vulnerability"].coverage()


@app.get("/api/v1/jobs")
def job_history(job: str | None = None, limit: int = Query(100, ge=1, le=1000), _: Principal = Depends(need(Perm.READ)),
                s: Session = Depends(db_session, scope="function")):
    """Scheduled job runs, retries and dead letters (VM-T11)."""
    from soc_platform import jobs

    return {"jobs": {n: {"interval_env": e, "default_seconds": d} for n, (e, d) in jobs.JOBS.items() if n in jobs.active()},
            "runs": jobs.history(s, job=job, limit=limit)}


@app.post("/api/v1/jobs/{name}/run")
def job_replay(name: str, p: Principal = Depends(need(Perm.MANAGE_CONNECTORS)), s: Session = Depends(db_session, scope="function")):
    """Replay / run a job now. Jobs are idempotent, so a replay never duplicates work or actions."""
    from soc_platform import jobs

    if name not in jobs.active():
        raise HTTPException(404, "unknown job")
    AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="job.replay", subject_type="job",
                       subject_id=name, payload={})
    s.commit()
    run = jobs.run_job(name, trigger=f"manual:{p.id}")
    if run is None:
        raise HTTPException(409, "job is running on another replica")
    return {"job": name, "status": run.status, "attempts": run.attempts,
            "error": (run.error or "").splitlines()[0] if run.error else None,
            "summary": run.summary, "trace_id": run.trace_id}


@app.post("/api/v1/vm/tickets/sync")
def vm_ticket_sync(_: Principal = Depends(need(Perm.INVESTIGATE, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    """Pull ticket state from ITSM; resolved tickets trigger closure validation (VM-T10, VM-F10)."""
    return _services(s)["vulnerability"].sync_tickets()


@app.get("/api/v1/vm/misconfigurations")
def vm_misconfigs(status: str | None = None, _: Principal = Depends(need(Perm.READ, "vulnerability")),
                  s: Session = Depends(db_session, scope="function")):
    svc = _misconfig(s)
    return {"metrics": svc.metrics(), "items": svc.list(status)}


@app.post("/api/v1/vm/misconfigurations/route")
def vm_misconfig_route(p: Principal = Depends(need(Perm.REQUEST_ACTION, "vulnerability")), s: Session = Depends(db_session, scope="function")):
    try:
        return _misconfig(s).route(p)
    except Exception as exc:
        raise _err(exc) from exc


@app.post("/api/v1/vm/misconfigurations/{mid}/{verb}")
def vm_misconfig_verb(mid: str, verb: str, note: str = "", p: Principal = Depends(need(Perm.INVESTIGATE, "vulnerability")),
                      s: Session = Depends(db_session, scope="function")):
    svc = _misconfig(s)
    try:
        if verb == "fixed":
            m = svc.mark_fixed(mid, p, note)
            return {"id": m.id, "status": m.status}
        if verb == "validate":
            return svc.validate(mid)
    except Exception as exc:
        raise _err(exc) from exc
    raise HTTPException(404, "unknown operation")


# ----------------------------------------------------------------------------- reports


REPORT_DOMAIN = {"daily_exposure": "vulnerability", "weekly_vm": "vulnerability", "weekly_mgmt": "*",
                 "compliance": "*"}


def _report_allowed(p: Principal, kind: str) -> bool:
    dom = REPORT_DOMAIN.get(kind, "*")
    if kind == "compliance" and not p.acting_in("*").can(Perm.EXPORT_EVIDENCE):
        return False
    return "*" in p.domains if dom == "*" else p.in_domain(dom)


class PlanBody(BaseModel):
    request: str = Field(min_length=3, max_length=1500)


class BuildBody(BaseModel):
    template_id: str | None = None
    spec: dict[str, Any] | None = None
    case_id: str | None = None


class SaveTemplateBody(BaseModel):
    spec: dict[str, Any]


def _custom_report_allowed(p: Principal, metrics: dict[str, Any]) -> bool:
    """A generated report may be read only by someone whose data scope covers what it was built from: every
    domain it contains, and the builder's own scope (scope-dependent sections such as the overview)."""
    if "*" in p.domains:
        return True
    needed = set(metrics.get("domains") or []) | set(metrics.get("scope") or ["*"])
    return "*" not in needed and needed <= set(p.domains)


# ----------------------------------------------------------------------------- report style


class StyleBody(BaseModel):
    organisation: str | None = Field(default=None, max_length=200)
    primary: str | None = Field(default=None, max_length=20)
    accent: str | None = Field(default=None, max_length=20)
    font: str | None = Field(default=None, max_length=80)
    classification: str | None = Field(default=None, max_length=200)
    footer: str | None = Field(default=None, max_length=400)
    guide: str | None = Field(default=None, max_length=20_000)
    note: str = Field(default="", max_length=2000)


class StyleUpload(BaseModel):
    content_b64: str = Field(min_length=4, max_length=21_000_000)    # the file, base64 (15 MB)
    filename: str = Field(min_length=1, max_length=200)
    note: str = Field(default="", max_length=2000)


class StyleSlot(BaseModel):
    slot: str = Field(max_length=20)
    note: str = Field(default="", max_length=2000)


class StyleNote(BaseModel):
    note: str = Field(default="", max_length=2000)


@app.get("/api/v1/reports/style")
def report_style(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """The report style in force (brand, logo, templates, writing guide - files described, never returned) and its
    history."""
    from soc_platform.reporting.style import ReportStyleStore

    out = ReportStyleStore(s).view()
    for meta in (out["style"].get("files") or {}).values():
        meta.pop("ref", None)                       # where a file is stored is not the reader's business
    return out


@app.post("/api/v1/reports/style")
def report_style_set(body: StyleBody, p: Principal = Depends(need(Perm.MANAGE_REPORT_STYLE)),
                     s: Session = Depends(db_session, scope="function")):
    """Set the brand: organisation name, colours, font, classification line, footer, writing guide (lead, admin)."""
    from soc_platform.reporting.style import ReportStyleStore

    try:
        row = ReportStyleStore(s).set_brand(body.model_dump(exclude={"note"}), p, body.note)
    except Exception as exc:
        raise _err(exc) from exc
    return {"version": row.id}


@app.post("/api/v1/reports/style/upload")
def report_style_upload(body: StyleUpload, p: Principal = Depends(need(Perm.MANAGE_REPORT_STYLE)),
                        s: Session = Depends(db_session, scope="function")):
    """Upload a Word or PowerPoint template, a logo, a writing guide (skill), brand settings, or a .zip style pack
    holding any of them. Every file is validated; nothing is applied unless all of it is usable."""
    import base64
    import binascii

    from soc_platform.reporting.style import ReportStyleStore

    try:
        data = base64.b64decode(body.content_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(400, "the file content is not valid base64") from exc
    try:
        return ReportStyleStore(s).upload(body.filename, data, p, body.note)
    except Exception as exc:
        raise _err(exc) from exc


@app.post("/api/v1/reports/style/remove")
def report_style_remove(body: StyleSlot, p: Principal = Depends(need(Perm.MANAGE_REPORT_STYLE)),
                        s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.style import ReportStyleStore

    try:
        return {"version": ReportStyleStore(s).remove(body.slot, p, body.note).id}
    except Exception as exc:
        raise _err(exc) from exc


@app.post("/api/v1/reports/style/reset")
def report_style_reset(body: StyleNote, p: Principal = Depends(need(Perm.MANAGE_REPORT_STYLE)),
                       s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.style import ReportStyleStore

    try:
        return {"version": ReportStyleStore(s).reset(p, body.note).id}
    except Exception as exc:
        raise _err(exc) from exc


@app.get("/api/v1/reports/style/preview")
def report_style_preview(format: str = Query("docx", pattern="^(docx|pptx)$"), _: Principal = Depends(need(Perm.READ)),
                         s: Session = Depends(db_session, scope="function")):
    """A short sample Word report or deck in the style in force (sample figures; nothing stored)."""
    from fastapi.responses import Response

    from soc_platform.reporting.style import preview

    media = ("application/vnd.openxmlformats-officedocument.presentationml.presentation" if format == "pptx" else
             "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    return Response(preview(s, format), media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="report_style_preview.{format}"'})


@app.get("/api/v1/reports/templates")
def report_templates(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Standard and saved report specifications, plus the data-source catalogue they may use."""
    from soc_platform.reporting.builder import catalogue, list_templates

    return {"templates": list_templates(s), "sources": catalogue()}


@app.post("/api/v1/reports/plan")
def report_plan(body: PlanBody, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Turn a report described in words into a spec (catalogue sources only) for review before generating."""
    from soc_platform.reporting.builder import plan_report

    gw = llm(s, p)
    spec = _with_notice(plan_report(body.request, gw), gw)
    AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="report.planned", subject_type="report",
                       subject_id="plan", payload={"planner": spec["planner"], "sections": [x["source"] for x in spec["sections"]]})
    return spec


@app.post("/api/v1/reports/templates")
def save_report_template(body: SaveTemplateBody, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.builder import validate_spec
    from soc_platform.reporting.models import ReportTemplate

    try:
        spec = validate_spec(body.spec)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    t = ReportTemplate(title=spec["title"], spec=spec, created_by=p.id)
    s.add(t)
    s.flush()
    AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="report.template_saved", subject_type="report_template",
                       subject_id=t.id, payload={"title": t.title, "sections": [x["source"] for x in spec["sections"]]})
    return {"id": t.id, **spec}


@app.post("/api/v1/reports/build")
def build_custom_report(body: BuildBody, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Generate a standard, saved or ad-hoc report: figures computed in code, narrative grounded on them."""
    from soc_platform.reporting.builder import build_report, get_template, validate_spec

    if body.template_id:
        spec = get_template(s, body.template_id)
        if spec is None:
            raise HTTPException(404, "unknown report template")
    elif body.spec:
        spec = body.spec
    else:
        raise HTTPException(422, "template_id or spec is required")
    try:
        spec = {**validate_spec(spec), "id": spec.get("id"), "planner": spec.get("planner")}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if spec["needs_case"]:
        if not body.case_id:
            raise HTTPException(422, "this report is about one case: case_id is required")
        _case_in_scope(s, p, body.case_id)
    denied = frozenset() if p.acting_in("*").can(Perm.EXPORT_EVIDENCE) else frozenset({"compliance"})
    gw = llm(s, p)
    r = build_report(s, registry(), spec, get_settings().report_output_dir, llm=gw, by=p.id,
                     domains=frozenset(p.domains), case_id=body.case_id, denied_sources=denied)
    return _with_notice(r, gw)


@app.post("/api/v1/reports/{kind}")
def make_report(kind: str, period_days: int = Query(90, ge=1, le=730), p: Principal = Depends(need(Perm.READ)),
                s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.reports import ReportService

    if kind not in REPORT_DOMAIN:
        raise HTTPException(404, f"unknown report {kind}")
    if not _report_allowed(p, kind):
        raise HTTPException(403, "not authorised for this report")
    if kind == "compliance":
        from soc_platform.domains.vulnerability.models import ReportRun
        from soc_platform.reporting.compliance import build_pack

        path, ev = build_pack(s, get_settings(), get_settings().report_output_dir, period_days=period_days)
        run = ReportRun(kind="compliance", path=str(path), metrics=ev["summary"], generated_by=p.id)
        s.add(run)
        s.flush()
        AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="report.compliance_pack",
                           subject_type="report", subject_id=run.id, payload=ev["summary"])
        return {"id": run.id, "kind": run.kind, "path": run.path, "summary": ev["summary"]}
    sv = _services(s)
    rs = ReportService(s, get_settings().report_output_dir, llm=llm(s))
    fn = {"daily_exposure": lambda: rs.daily_exposure(sv["vulnerability"], by=p.id),
          "weekly_vm": lambda: rs.weekly_vm(sv["vulnerability"], by=p.id),
          "weekly_mgmt": lambda: rs.weekly_management_deck(sv["vulnerability"], sv["incident"], sv["phishing"], by=p.id)}
    if kind not in fn:
        raise HTTPException(404, f"unknown report {kind}")
    run = fn[kind]()
    return {"id": run.id, "kind": run.kind, "path": run.path}


@app.get("/api/v1/reports/{rid}/download")
def download_report(rid: str, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.domains.vulnerability.models import ReportRun

    run = s.get(ReportRun, rid)
    if run is None:
        raise HTTPException(404, "unknown report")
    if run.kind == "investigation":
        _case_in_scope(s, p, (run.metrics or {}).get("case_id"))
    elif run.kind.startswith("custom:"):
        if (run.metrics or {}).get("case_id"):
            _case_in_scope(s, p, run.metrics["case_id"])
        if not _custom_report_allowed(p, run.metrics or {}):
            raise HTTPException(404, "unknown report")
    elif not _report_allowed(p, run.kind):
        raise HTTPException(404, "unknown report")
    from soc_platform.core.blobstore import is_db_ref

    root = Path(get_settings().report_output_dir).resolve()
    if is_db_ref(run.path) and not run.path.startswith("db:reports/"):
        raise HTTPException(404, "unknown report")
    if not is_db_ref(run.path) and root not in Path(run.path).resolve().parents:
        raise HTTPException(404, "unknown report")
    return _protected_file(s, run.path)


# ----------------------------------------------------------------------------- dashboards


@app.get("/api/v1/dashboard/overview")
def dash_overview(days: int = Query(14, ge=1, le=90), p: Principal = Depends(need(Perm.READ)),
                  s: Session = Depends(db_session, scope="function")):
    from soc_platform.api.dashboards import overview

    return overview(s, p.domains, days=days)


@app.get("/api/v1/dashboard/urgent")
def dash_urgent(limit: int = Query(3, ge=0, le=50), p: Principal = Depends(need(Perm.READ)),
                s: Session = Depends(db_session, scope="function")):
    """Needs immediate attention (top of the Overview and the executive view): recent critical cases, and high ones with
    an urgency signal, that nobody has taken - with why each one is urgent now (api/urgent.py; rules, never the model)."""
    from soc_platform.api.urgent import urgent

    return urgent(s, p.domains, limit=limit)


@app.get("/api/v1/dashboard/connectors")
def dash_connectors(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.api.dashboards import connector_freshness

    return connector_freshness(s, registry())


@app.get("/api/v1/dashboard/attack-coverage")
def dash_attack(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.attack_coverage import coverage

    return coverage(s, registry().enabled_names())


# ----------------------------------------------------------------------------- Dome Score (posture)
class DomeWeightsBody(BaseModel):
    weights: dict[str, int] = Field(max_length=32)
    note: str = Field(default="", max_length=2000)


class DomePreviewBody(BaseModel):
    weights: dict[str, int] = Field(max_length=32)


@app.get("/api/v1/dome-score")
def dome_score_get(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    """The organisation's posture (0-100): eight pillars computed from the records, combined by the weights in force.
    Spans every domain, so it needs all-domain access."""
    from soc_platform.intelligence.dome_score import dome_score

    return dome_score(s, registry())


@app.post("/api/v1/dome-score/preview")
def dome_score_preview(body: DomePreviewBody, _: Principal = Depends(need(Perm.READ, "*")),
                       s: Session = Depends(db_session, scope="function")):
    """What the score would be with other weights. Nothing is saved."""
    from soc_platform.intelligence.dome_score import dome_score

    try:
        return dome_score(s, registry(), body.weights)
    except Exception as exc:
        raise _err(exc) from exc


@app.put("/api/v1/dome-score/weights")
def dome_score_set(body: DomeWeightsBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                   s: Session = Depends(db_session, scope="function")):
    """Fix the weights by hand (a lead): the first baseline in manual mode. Once fixed they are locked (409) - a
    re-baseline changes them."""
    from soc_platform.intelligence.dome_baseline import BaselineStore, facts
    from soc_platform.intelligence.dome_score import dome_score

    try:
        BaselineStore(s).fix_initial(p, mode="manual", weights=body.weights, profile={}, note=body.note,
                                     f=facts(s, registry()))
    except Exception as exc:
        raise _dome_err(exc) from exc
    return dome_score(s, registry())


# --- the baseline: rules calculate, the AI analyses and challenges, people decide (intelligence/dome_baseline.py)
class DomeProfileBody(BaseModel):
    description: str = Field(default="", max_length=2000)


class DomeSuggestBody(BaseModel):
    profile: dict[str, Any] = Field(default_factory=dict, max_length=16)


class DomeWeighedBody(BaseModel):
    mode: str = Field(max_length=16)
    weights: dict[str, int] = Field(max_length=32)
    profile: dict[str, Any] = Field(default_factory=dict, max_length=16)


class DomeAskBody(DomeWeighedBody):
    question: str = Field(min_length=1, max_length=1000)


class DomeFixBody(DomeWeighedBody):
    note: str = Field(default="", max_length=2000)
    review_id: str | None = Field(default=None, max_length=32)


class DomeDecideBody(BaseModel):
    note: str = Field(default="", max_length=2000)


def _dome_err(exc: Exception) -> HTTPException:
    from soc_platform.intelligence.dome_baseline import BaselineConflict

    return HTTPException(409, str(exc)) if isinstance(exc, BaselineConflict) else _err(exc)


def _dome_inputs(s: Session, body: DomeWeighedBody) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Checked profile, the facts and the formula's suggestion for these weights (ValueError when invalid)."""
    from soc_platform.intelligence.dome_baseline import MODES, clean_profile, facts, suggest, validate

    if body.mode not in MODES:
        raise ValueError(f"mode: one of {', '.join(MODES)}")
    problems = validate(body.weights)
    if problems:
        raise ValueError("; ".join(problems))
    prof = clean_profile(body.profile)
    f = facts(s, registry())
    return prof, f, suggest(f, prof)


@app.get("/api/v1/dome-score/baseline")
def dome_baseline_get(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    """The baseline in force (or none yet), every version, the re-baseline waiting for a decision and the setup
    questions."""
    from soc_platform.intelligence.dome_baseline import MAX_WEIGHT, MIN_WEIGHT, MODES, PROFILE, TOTAL, BaselineStore

    st = BaselineStore(s)
    return {"baseline": st.current(), "versions": st.versions(), "proposal": st.open_proposal(),
            "proposals": st.proposals(), "modes": list(MODES),
            "limits": {"min": MIN_WEIGHT, "max": MAX_WEIGHT, "total": TOTAL},
            "questions": {k: {"question": q, "choices": list(c), "multi": m} for k, (q, c, m) in PROFILE.items()}}


@app.post("/api/v1/dome-score/profile/draft")
def dome_profile_draft(body: DomeProfileBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                       s: Session = Depends(db_session, scope="function")):
    """Setup answers drafted for the lead to confirm (by the model from the lead's words, else from the estate).
    Nothing is saved and nothing counts until the lead confirms the answers."""
    from soc_platform.intelligence.dome_baseline import draft_profile, facts

    f = facts(s, registry())
    s.commit()                                     # no write lock held while the model writes
    gw = llm(s, p)
    return _with_notice(draft_profile(gw, body.description, f), gw)


@app.post("/api/v1/dome-score/suggest")
def dome_suggest(body: DomeSuggestBody, _: Principal = Depends(need(Perm.READ, "*")),
                 s: Session = Depends(db_session, scope="function")):
    """The formula's weights for the confirmed setup answers, with every reason and the facts it read. Saves nothing;
    no model."""
    from soc_platform.intelligence.dome_baseline import clean_profile, facts, suggest

    try:
        prof = clean_profile(body.profile)
    except Exception as exc:
        raise _err(exc) from exc
    f = facts(s, registry())
    return {**suggest(f, prof), "facts": f["evidence"], "profile": prof}


@app.post("/api/v1/dome-score/review")
def dome_review(body: DomeWeighedBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                s: Session = Depends(db_session, scope="function")):
    """The analysis of a set of weights: the AI's review (cited, no figure of its own, never a value) and the code's
    own checks. Changes no weight."""
    from soc_platform.intelligence.dome_baseline import BaselineStore, review

    try:
        _, f, sug = _dome_inputs(s, body)
    except Exception as exc:
        raise _err(exc) from exc
    s.commit()                                     # no write lock held while the model writes
    gw = llm(s, p)
    out = review(gw, body.weights, f, sug, body.mode)
    out["id"] = BaselineStore(s).record_analysis("review", p, out, weights=body.weights)
    return _with_notice(out, gw)


@app.post("/api/v1/dome-score/ask")
def dome_ask(body: DomeAskBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
             s: Session = Depends(db_session, scope="function")):
    """A lead's question about the weights, answered only from the evidence."""
    from soc_platform.intelligence.dome_baseline import BaselineStore, answer

    try:
        _, f, sug = _dome_inputs(s, body)
    except Exception as exc:
        raise _err(exc) from exc
    s.commit()                                     # no write lock held while the model writes
    gw = llm(s, p)
    out = answer(gw, body.question, body.weights, f, sug, body.mode)
    out["id"] = BaselineStore(s).record_analysis("qa", p, out, weights=body.weights, question=body.question)
    return _with_notice(out, gw)


@app.post("/api/v1/dome-score/baseline")
def dome_baseline_fix(body: DomeFixBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                      s: Session = Depends(db_session, scope="function")):
    """Fix the first baseline (one lead): the weights are then locked. Autonomous mode records the formula's
    suggestion (recomputed here, never taken from the request) and every change the lead made to it."""
    from soc_platform.intelligence.dome_baseline import BaselineStore, facts
    from soc_platform.intelligence.dome_score import dome_score

    try:
        base = BaselineStore(s).fix_initial(p, mode=body.mode, weights=body.weights, profile=body.profile,
                                            note=body.note, f=facts(s, registry()), analysis_id=body.review_id)
    except Exception as exc:
        raise _dome_err(exc) from exc
    return {"baseline": base, "score": dome_score(s, registry())}


@app.post("/api/v1/dome-score/rebaseline")
def dome_rebaseline_propose(body: DomeFixBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                            s: Session = Depends(db_session, scope="function")):
    """Propose a re-baseline (a reason is required); a different lead decides. Comes with the impact analysis."""
    from soc_platform.intelligence.dome_baseline import BaselineConflict, BaselineStore, impact

    st = BaselineStore(s)
    gw = None
    try:
        prof, f, _ = _dome_inputs(s, body)
        cur = st.current()
        if cur is None:
            raise BaselineConflict("the weights are not fixed yet - fix the first baseline instead")
        if st.open_proposal() is not None:
            raise BaselineConflict("a re-baseline is already waiting for a decision")
        if not body.note.strip():
            raise ValueError("a re-baseline needs a reason")
        if cur["weights"] == body.weights:
            raise ValueError("these are the weights already in force")
        s.commit()                                 # no write lock held while the model writes
        gw = llm(s, p)
        imp = impact(gw, s, cur["weights"], body.weights, f)
        out = st.propose(p, mode=body.mode, weights=body.weights, profile=prof, note=body.note, f=f, impact=imp)
    except Exception as exc:
        raise _dome_err(exc) from exc
    return _with_notice(out, gw)


@app.post("/api/v1/dome-score/rebaseline/{pid}/approve")
def dome_rebaseline_approve(pid: str, body: DomeDecideBody | None = None,
                            p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                            s: Session = Depends(db_session, scope="function")):
    """A second lead approves: a new baseline version is in force; past scores stay archived as reported."""
    from soc_platform.intelligence.dome_baseline import BaselineStore

    try:
        return BaselineStore(s).decide(p, pid, approve=True, note=body.note if body else "")
    except Exception as exc:
        raise _dome_err(exc) from exc


@app.post("/api/v1/dome-score/rebaseline/{pid}/reject")
def dome_rebaseline_reject(pid: str, body: DomeDecideBody | None = None,
                           p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                           s: Session = Depends(db_session, scope="function")):
    """Any lead, the proposer included, may reject (withdraw) a re-baseline."""
    from soc_platform.intelligence.dome_baseline import BaselineStore

    try:
        return BaselineStore(s).decide(p, pid, approve=False, note=body.note if body else "")
    except Exception as exc:
        raise _dome_err(exc) from exc


@app.get("/api/v1/executive")
def executive_get(days: int = Query(30), tz_offset_minutes: int = Query(0),
                  _: Principal = Depends(need(Perm.VIEW_EXECUTIVE, "*")), s: Session = Depends(db_session, scope="function")):
    """The executive view: posture, headline figures against the period before, the agenda by due date (in the
    viewer's day: ``tz_offset_minutes`` east of UTC) and every section - all computed from the records. The CISO's screen only (``view_executive``)."""
    from soc_platform.api.executive import view

    try:
        return view(s, registry(), _services(s)["vulnerability"], days=days, tz_offset_minutes=tz_offset_minutes)
    except Exception as exc:
        raise _err(exc) from exc


@app.post("/api/v1/executive/brief")
def executive_brief(days: int = Query(30), tz_offset_minutes: int = Query(0),
                    p: Principal = Depends(need(Perm.VIEW_EXECUTIVE, "*")), s: Session = Depends(db_session, scope="function")):
    """A short written brief over the executive view's figures. The model only narrates figures it is handed and
    cites them; without a model (or over a limit) the platform writes it from the same figures."""
    from soc_platform.api.executive import deterministic_brief, evidence, view

    try:
        v = view(s, registry(), _services(s)["vulnerability"], days=days, tz_offset_minutes=tz_offset_minutes)
    except Exception as exc:
        raise _err(exc) from exc
    ev = evidence(v)
    s.commit()                                     # no write lock held while the model writes
    gw = llm(s, p)
    question = (f"Write a brief for the CISO on the last {days} days: overall posture, what improved or worsened "
                "against the previous period, and what needs a decision first. Use only the figures given.")
    out = gw.grounded("executive.brief", question, ev) if gw is not None else None
    if out is None or out.get("source") != "llm":      # no model, over a limit, or nothing survived the evidence check
        out = deterministic_brief(v, ev)
    return _with_notice({**out, "evidence": ev, "period_days": days}, gw)


@app.get("/api/v1/dome-score/history")
def dome_score_history(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.dome_baseline import history
    from soc_platform.intelligence.dome_score import DEFAULT_WEIGHTS, WeightStore

    # versions: every change of weights; trend: the score recalculated under today's weights; archive: as reported
    return {"versions": WeightStore(s).history(), "default_weights": dict(DEFAULT_WEIGHTS), **history(s)}


@app.get("/api/v1/dashboard/shadow-it")
def dash_shadow_it(since: str = Query("-7days", pattern=r"^-\d{1,3}(days|hours)$"),
                   _: Principal = Depends(need(Perm.READ, "incident"))):
    from soc_platform.intelligence.shadow_it import shadow_it_report

    return shadow_it_report(registry(), since=since)


@app.get("/api/v1/entities/{eid}/360")
def entity360(eid: str, p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.api.dashboards import entity_360

    out = entity_360(s, eid)
    if out is None:
        raise HTTPException(404, "not found")
    if "*" not in p.domains:
        out["cases"] = [c for c in out["cases"] if p.in_domain(c["domain"])]
        out["insights"] = []   # correlated findings are cross-domain
        out["risk"] = None     # fused risk mixes every domain
        out["timeline"], out["related"], out["per_tool"], out["activity_by_tool"] = [], {}, {}, {}
        if not p.in_domain("vulnerability"):
            out["vulnerabilities"] = []
    return out


@app.get("/metrics", include_in_schema=False)
def metrics(_: Principal = Depends(need(Perm.READ_AUDIT, "*")), s: Session = Depends(db_session, scope="function")):
    """Prometheus scrape endpoint; authenticate with an auditor service-account key (X-API-Key)."""
    from fastapi.responses import PlainTextResponse

    from soc_platform.api.dashboards import prometheus

    return PlainTextResponse(prometheus(s, registry()), media_type="text/plain; version=0.0.4")


# ----------------------------------------------------------------------------- intelligence layer


def _intel(s: Session, gw: LLMGateway | None = None):
    from soc_platform.intelligence.analyst import IntelligenceService

    return IntelligenceService(s, gw if gw is not None else llm(s), vm=_services(s)["vulnerability"])


def _insight(i) -> dict[str, Any]:
    return {"id": i.id, "rule": i.rule, "title": i.title, "severity": i.severity, "score": i.score, "status": i.status,
            "domains": i.domains, "entity_ids": i.entity_ids, "evidence": i.evidence, "next_steps": i.next_steps,
            "narrative": i.narrative, "narrative_source": i.narrative_source, "requirements": i.requirement_refs,
            "first_seen": i.first_seen.isoformat(), "last_seen": i.last_seen.isoformat()}


@app.get("/api/v1/intelligence/insights")
def intel_insights(severity: str | None = None, status: str = "new,acknowledged", _: Principal = Depends(need(Perm.READ, "*")),
                   s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.models import Insight

    q = select(Insight).where(Insight.status.in_(status.split(","))).order_by(Insight.score.desc())
    if severity:
        q = q.where(Insight.severity.in_(severity.split(",")))
    return [_insight(i) for i in s.execute(q).scalars()]


@app.post("/api/v1/intelligence/refresh")
def intel_refresh(p: Principal = Depends(need(Perm.INVESTIGATE, "*")), s: Session = Depends(db_session, scope="function")):
    return {"insights": len(_refresh_intel(s))}


@app.post("/api/v1/intelligence/insights/{iid}/{verb}")
def intel_decide(iid: str, verb: str, p: Principal = Depends(need(Perm.INVESTIGATE, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.models import Insight

    status = {"acknowledge": "acknowledged", "dismiss": "dismissed", "resolve": "resolved"}.get(verb)
    i = s.get(Insight, iid)
    if status is None or i is None:
        raise HTTPException(404, "unknown insight or verb")
    i.status, i.decided_by = status, p.id
    AuditLog(s).append(actor_type="human", actor_id=p.id, event_type=f"insight.{status}", subject_type="insight",
                       subject_id=iid, payload={"rule": i.rule, "title": i.title})
    return _insight(i)


@app.get("/api/v1/intelligence/risk/top")
def intel_top(kind: str | None = None, limit: int = Query(10, ge=1, le=500), _: Principal = Depends(need(Perm.READ, "*")),
              s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.risk import RiskEngine

    return [p.as_dict() for p in RiskEngine(s).top(kind, limit)]


@app.get("/api/v1/intelligence/entities/{eid}/risk")
def intel_entity_risk(eid: str, _: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.risk import RiskEngine

    p = RiskEngine(s).profile(eid)
    if p is None:
        raise HTTPException(404, "not a user/host entity")
    return p.as_dict()


class AskBody(BaseModel):
    question: str = Field(min_length=3, max_length=2000)


@app.post("/api/v1/intelligence/ask")
def intel_ask(body: AskBody, p: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    gw = llm(s, p)
    out = _with_notice(_intel(s, gw).analyst.ask(body.question), gw)
    AuditLog(s).append(actor_type="human", actor_id=p.id, event_type="intelligence.ask", subject_type="question",
                       subject_id="ask", payload={"question": body.question, "planner": out["planner"],
                                                  "tool_calls": out["tool_calls"]})
    return out


@app.get("/api/v1/intelligence/brief")
def intel_brief(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    return _intel(s).analyst.brief()


# ----------------------------------------------------------------------------- value scorecard


class ValueInputBody(BaseModel):
    kpi: str = Field(min_length=1, max_length=64)
    kind: str = Field(pattern=r"^(baseline|target|measured)$")
    value: float
    note: str = Field(default="", max_length=500)


@app.get("/api/v1/value/scorecard")
def value_scorecard(days: int = Query(30, ge=1, le=365), p: Principal = Depends(need(Perm.READ)),
                    s: Session = Depends(db_session, scope="function")):
    """The benefits measured against the organisation's baseline. A domain-scoped person sees their domain's KPIs;
    the cross-domain ones (capacity, agreement) and the entered inputs need all-domain scope."""
    from soc_platform.reporting.value import scorecard

    return scorecard(s, days=days, domains=p.domains)


@app.put("/api/v1/value/inputs")
def value_input(body: ValueInputBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                s: Session = Depends(db_session, scope="function")):
    """A lead records a baseline, a target or a time-study measurement (human only, step-up MFA, audited)."""
    from soc_platform.reporting.value import ValueInputError, set_input

    try:
        return set_input(s, body.kpi, body.kind, body.value, note=body.note, by=p.id)
    except ValueInputError as exc:
        raise HTTPException(400, str(exc)) from exc


# ----------------------------------------------------------------------------- data protection, coverage, posture


def _dlp(s: Session, gw: LLMGateway | None = None):
    from soc_platform.domains.dlp.service import DlpService
    from soc_platform.domains.phishing.supplier import load_suppliers
    from soc_platform.intelligence.shadow_it import load_sanctioned

    reg = registry()
    partners = {d for sup in load_suppliers(session=s) for d in sup.domains}
    sanctioned = load_sanctioned(override=(getattr(reg, "lists", None) or {}).get("sanctioned"))
    return DlpService(s, reg, llm=gw if gw is not None else llm(s), org_domains=list(get_settings().org_domains),
                      partner_domains=partners, sanctioned=sanctioned)


class DlpDecisionBody(BaseModel):
    outcome: str = Field(pattern=r"^(close_benign|escalate)$")
    reason: str = Field(default="", max_length=2000)


class DecisionTargetBody(BaseModel):
    agreement_percent: int = Field(ge=0, le=1000)
    min_sample: int = Field(ge=0, le=10_000_000)


class DecisionStageBody(BaseModel):
    stage: str = Field(min_length=1, max_length=16)
    reason: str = Field(default="", max_length=1000)


def _decision_error(exc: Exception) -> HTTPException:
    """A refused ruling, or a refused change of a decision type's stage or target, answers 400 with the reason."""
    return HTTPException(400, str(exc)) if isinstance(exc, ValueError) else _err(exc)


@app.get("/api/v1/dlp/summary")
def dlp_summary(_: Principal = Depends(need(Perm.READ, "dlp")), s: Session = Depends(db_session, scope="function")):
    svc = _dlp(s)
    return {**svc.summary(), "decision_types": svc.decisions.evaluate()}


@app.get("/api/v1/dlp/alerts")
def dlp_alerts(status: str | None = Query(None, pattern=r"^(open|escalated|closed)$"),
               limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0, le=10_000_000),
               _: Principal = Depends(need(Perm.READ, "dlp")), s: Session = Depends(db_session, scope="function")):
    return _dlp(s).alerts(status=status, limit=limit, offset=offset)


@app.get("/api/v1/dlp/alerts/{alert_id}")
def dlp_alert(alert_id: str, _: Principal = Depends(need(Perm.READ, "dlp")),
              s: Session = Depends(db_session, scope="function")):
    try:
        return _dlp(s).get(alert_id)
    except KeyError as exc:
        raise _err(exc) from exc


@app.post("/api/v1/dlp/alerts/{alert_id}/decision")
def dlp_decide(alert_id: str, body: DlpDecisionBody, p: Principal = Depends(need(Perm.INVESTIGATE, "dlp")),
               s: Session = Depends(db_session, scope="function")):
    """An analyst's ruling on one DLP alert: close as benign or escalate (which opens or joins a case)."""
    svc = _dlp(s)
    try:
        alert = svc.decide(alert_id, p, outcome=body.outcome, reason=body.reason)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    return svc.get(alert.id)


@app.post("/api/v1/dlp/run")
def dlp_run(p: Principal = Depends(need(Perm.INVESTIGATE, "dlp")), s: Session = Depends(db_session, scope="function")):
    """Read the DLP incidents and their context now, judge the new ones, then let the model decide them. Holds the
    ``dlp`` job's lease meanwhile: the scheduled run and this one never judge the same alerts at once."""
    from soc_platform import jobs

    with jobs.held("dlp") as mine:
        if not mine:
            raise HTTPException(409, "the DLP run is in progress (scheduled or started by someone else); try again shortly")
        svc = _dlp(s)
        ing = svc.ingest()
        out = svc.process_committing()           # alerts and cases saved first: no write lock while the model answers
        investigated = svc.investigate_committing(svc.investigate_pending())
        decided = svc.ai_decide_committing(svc.ai_pending())
    return {"ingested": ing["synced"], "errors": ing["errors"], **out, "investigated": investigated, "ai_decided": decided}


@app.post("/api/v1/dlp/alerts/{alert_id}/investigate")
def dlp_investigate(alert_id: str, p: Principal = Depends(need(Perm.INVESTIGATE, "dlp")),
                    s: Session = Depends(db_session, scope="function")):
    """Investigate one alert again now: the model (with the person's AI limits) picks read-only look-ups from the
    fixed menu, then the AI's decision is asked again on the new findings. Without the model, the platform's plan."""
    from soc_platform.domains.dlp.models import DlpAlert

    gw = llm(s, p)
    svc = _dlp(s, gw)
    if s.get(DlpAlert, alert_id) is None:
        raise HTTPException(404, "unknown DLP alert")
    svc.investigate_committing([alert_id])
    svc.ai_decide_committing([alert_id])
    return _with_notice(svc.get(alert_id), gw)


@app.get("/api/v1/decisions")
def decisions_list(_: Principal = Depends(need(Perm.READ, "dlp")), s: Session = Depends(db_session, scope="function")):
    """Every decision type: its stage, the AI's measured agreement with analysts, the target, what blocks promotion."""
    from soc_platform.core.decisions import AVAILABLE_STAGES, STAGES, DecisionStore

    store = DecisionStore(s)
    return {"stages": list(STAGES), "available_stages": list(AVAILABLE_STAGES), "types": store.evaluate(),
            "history": store.history()}


@app.put("/api/v1/decisions/{decision_type}/target")
def decisions_target(decision_type: str, body: DecisionTargetBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "dlp")),
                     s: Session = Depends(db_session, scope="function")):
    """The SOC lead sets the agreement the AI must reach, and over how many decided items, before it can move up."""
    from soc_platform.core.decisions import DecisionStore

    try:
        return DecisionStore(s).set_target(decision_type, body.agreement_percent, body.min_sample, p)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc


@app.post("/api/v1/decisions/{decision_type}/stage")
def decisions_stage(decision_type: str, body: DecisionStageBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "dlp")),
                    s: Session = Depends(db_session, scope="function")):
    """Propose moving a decision type up (a second lead approves) or move it down at once."""
    from soc_platform.core.decisions import DecisionStore

    try:
        row = DecisionStore(s).propose(decision_type, body.stage, p, reason=body.reason)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    return {"id": row.id, "decision_type": row.decision_type, "stage": row.stage, "status": row.status}


@app.post("/api/v1/decisions/proposals/{proposal_id}/{verb}")
def decisions_proposal(proposal_id: int, verb: str, body: ReasonBody | None = None,
                       p: Principal = Depends(need(Perm.APPROVE_POLICY, "dlp")),
                       s: Session = Depends(db_session, scope="function")):
    from soc_platform.core.decisions import DecisionStore

    if verb not in ("approve", "reject"):
        raise HTTPException(404, "not found")
    if not -2**31 < proposal_id < 2**31:
        raise HTTPException(404, "unknown proposal")
    store = DecisionStore(s)
    try:
        row = store.approve(proposal_id, p) if verb == "approve" else store.reject(
            proposal_id, p, reason=(body.reason if body else "") or "")
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    return {"id": row.id, "decision_type": row.decision_type, "stage": row.stage, "status": row.status}


def _health_tools() -> list[str]:
    from soc_platform.intelligence.ciso import health_tools

    return health_tools(registry().enabled_names())


@app.get("/api/v1/dashboard/control-coverage")
def dash_control_coverage(p: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Every device missing a control, ranked. The ranking's DLP figure is shown only within DLP data scope."""
    from soc_platform.intelligence.control_coverage import coverage

    out = coverage(s)
    if not p.in_domain("dlp"):
        for d in out["devices_short"]:
            d["personal_data_alerts"] = None
    return out


@app.get("/api/v1/dashboard/tool-health")
def dash_tool_health(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.tool_health import tool_health

    return tool_health(s, _health_tools())


@app.get("/api/v1/dashboard/posture")
def dash_posture(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.posture import posture, trend

    return {**posture(s), "trend": trend(s)}


@app.get("/api/v1/dashboard/ciso")
def dash_ciso(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    """One screen for the CISO (intelligence/ciso.py): the Dome Score with why it moved and what would raise it most,
    coverage, tool health, the DLP week, the AI ladder, changes, cases, governance. Every figure is the one its own
    screen shows (the same functions)."""
    from soc_platform.intelligence.ciso import ciso, explain

    doc = ciso(s, registry(), health_tools=_health_tools(), settings=get_settings(),
               model_on=get_settings().llm_provider != "none")
    return {**doc, "brief": explain(doc, None)}          # by rule; the model writes only when asked (POST .../explain)


@app.post("/api/v1/dashboard/ciso/explain")
def dash_ciso_explain(p: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    """The Dome Score in plain words: the model writes from the computed evidence (P1, P2 ...) and cites it; without
    the model the evidence is written out by rule. No figure comes from the model."""
    from soc_platform.intelligence.ciso import ciso, explain

    doc = ciso(s, registry(), health_tools=_health_tools(), settings=get_settings(),
               model_on=get_settings().llm_provider != "none")
    s.commit()                      # nothing held while the model writes
    gw = llm(s, p)
    return _with_notice(explain(doc, gw), gw)


# ----------------------------------------------------------------------------- configuration snapshots


class ChangeBody(BaseModel):
    reference: str = Field(default="", max_length=120)
    note: str = Field(default="", max_length=1000)


def _config(s: Session):
    from soc_platform.intelligence.config_snapshots import ConfigSnapshots

    return ConfigSnapshots(s, registry())


@app.get("/api/v1/config-snapshots")
def config_overview(_: Principal = Depends(need(Perm.READ)), s: Session = Depends(db_session, scope="function")):
    """Which tools export their configuration, each one's newest snapshot, changes in progress, recent changes."""
    return _config(s).overview()


@app.get("/api/v1/config-snapshots/{snapshot_id}")
def config_snapshot(snapshot_id: int, _: Principal = Depends(need(Perm.READ)),
                    s: Session = Depends(db_session, scope="function")):
    if not -2**31 < snapshot_id < 2**31:
        raise HTTPException(404, "unknown snapshot")
    try:
        return _config(s).get(snapshot_id)
    except KeyError as exc:
        raise _err(exc) from exc


@app.post("/api/v1/config-snapshots/{tool}/{step}")
def config_record(tool: str, step: str, body: ChangeBody | None = None,
                  p: Principal = Depends(need(Perm.MANAGE_CONNECTORS)), s: Session = Depends(db_session, scope="function")):
    """``take`` a snapshot now, or record a change: ``before-change`` (with its reference), then ``after-change``
    (the difference and the posture score before and after)."""
    from soc_platform.connectors.base import ConnectorError

    svc, body = _config(s), body or ChangeBody()
    try:
        if step == "take":
            from soc_platform.intelligence.config_snapshots import _may_record

            _may_record(p)
            return svc.view(svc.take(tool, reason="manual", by=p.id, note=body.note), with_items=False)
        if step == "before-change":
            return svc.view(svc.before_change(tool, p, reference=body.reference, note=body.note), with_items=False)
        if step == "after-change":
            return svc.after_change(tool, p, note=body.note)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    except ConnectorError as exc:
        raise HTTPException(503, f"{tool} could not be read: {str(exc)[:200]}") from exc
    raise HTTPException(404, "not found")


# ----------------------------------------------------------------------------- DLP rule-change proposals


class RuleChangeBody(BaseModel):
    rule: str = Field(min_length=1, max_length=256)
    kind: str = Field(pattern=r"^(exclude_destination|raise_threshold|exclude_ocr|use_edm|use_fingerprint)$")
    params: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=2000)
    drafted_by: str = Field(default="lead", pattern=r"^(lead|suggestion)$")


class RuleChangeStepBody(BaseModel):
    note: str = Field(default="", max_length=2000)
    reference: str = Field(default="", max_length=120)


@app.get("/api/v1/dlp/tuning")
def dlp_tuning(_: Principal = Depends(need(Perm.READ, "dlp")), s: Session = Depends(db_session, scope="function")):
    """Suggested rule changes (from analysts' rulings), and every proposal with its preview and verification."""
    from soc_platform.domains.dlp.tuning import DlpTuning

    return DlpTuning(s).overview()


@app.post("/api/v1/dlp/tuning/preview")
def dlp_tuning_preview(body: RuleChangeBody, _: Principal = Depends(need(Perm.READ, "dlp")),
                       s: Session = Depends(db_session, scope="function")):
    """What the change would have done to the rule's alerts in the last 90 days. Stores nothing."""
    from soc_platform.domains.dlp.tuning import preview

    try:
        return preview(s, body.rule, body.kind, body.params)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/v1/dlp/tuning")
def dlp_tuning_propose(body: RuleChangeBody, p: Principal = Depends(need(Perm.TUNE_DETECTIONS, "dlp")),
                       s: Session = Depends(db_session, scope="function")):
    from soc_platform.domains.dlp.tuning import DlpTuning

    svc = DlpTuning(s)
    try:
        row = svc.propose(p, rule=body.rule, kind=body.kind, params=body.params, reason=body.reason,
                          drafted_by=body.drafted_by)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    return svc.view(row)


@app.post("/api/v1/dlp/tuning/{proposal_id}/{verb}")
def dlp_tuning_step(proposal_id: int, verb: str, body: RuleChangeStepBody | None = None,
                    p: Principal = Depends(need(Perm.READ, "dlp")), s: Session = Depends(db_session, scope="function")):
    """``approve`` / ``reject`` (a second lead; rejecting your own proposal withdraws it), or ``applied``: an engineer
    records that the change was made in the DLP tool, with its reference."""
    from soc_platform.domains.dlp.tuning import DlpTuning

    if verb not in ("approve", "reject", "applied") or not -2**31 < proposal_id < 2**31:
        raise HTTPException(404, "not found")
    body, svc = body or RuleChangeStepBody(), DlpTuning(s)
    try:
        if verb == "approve":
            row = svc.approve(proposal_id, p.acting_in("dlp"), body.note)
        elif verb == "reject":
            row = svc.reject(proposal_id, p.acting_in("dlp"), body.note)
        else:
            row = svc.mark_applied(proposal_id, p, body.reference)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    return svc.view(row)


# ----------------------------------------------------------------------------- cross-tool cases (M8)


@app.get("/api/v1/crosstool")
def crosstool_overview(_: Principal = Depends(need(Perm.READ, "incident")), s: Session = Depends(db_session, scope="function")):
    """Cases where two or more tools agree about one person, with the rules that joined them."""
    from soc_platform.intelligence.crosstool import CrossToolService

    return CrossToolService(s, registry()).overview()


@app.post("/api/v1/crosstool/run")
def crosstool_run(_: Principal = Depends(need(Perm.INVESTIGATE, "incident")), s: Session = Depends(db_session, scope="function")):
    """Apply the cross-tool rules now, under the ``crosstool`` job's lease (one run at a time: never two cases for one
    person)."""
    from soc_platform import jobs
    from soc_platform.intelligence.crosstool import CrossToolService

    with jobs.held("crosstool") as mine:
        if not mine:
            raise HTTPException(409, "the cross-tool run is in progress; try again shortly")
        out = CrossToolService(s, registry()).run()
        s.commit()                               # saved while the lease is held
    return out


# ----------------------------------------------------------------------------- Dome Score weights


class WeightsBody(BaseModel):
    document: dict[str, Any]
    reason: str = Field(default="", max_length=2000)


class WeightsStepBody(BaseModel):
    note: str = Field(default="", max_length=2000)


@app.get("/api/v1/posture/weights")
def weights_overview(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.posture_weights import WeightsStore

    return WeightsStore(s).overview()


@app.post("/api/v1/posture/weights/preview")
def weights_preview(body: WeightsBody, _: Principal = Depends(need(Perm.READ, "*")),
                    s: Session = Depends(db_session, scope="function")):
    """The score now under the current and the proposed weights. Stores nothing."""
    from soc_platform.intelligence.posture_weights import WeightsStore

    try:
        return WeightsStore(s).preview(body.document)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/v1/posture/weights")
def weights_propose(body: WeightsBody, p: Principal = Depends(need(Perm.READ, "*")),
                    s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.posture_weights import WeightsStore

    st = WeightsStore(s)
    try:
        return st.view(st.propose(p.acting_in("*"), body.document, body.reason))
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc


@app.post("/api/v1/posture/weights/{wid}/{verb}")
def weights_step(wid: int, verb: str, body: WeightsStepBody | None = None, p: Principal = Depends(need(Perm.READ, "*")),
                 s: Session = Depends(db_session, scope="function")):
    from soc_platform.intelligence.posture_weights import WeightsStore

    if verb not in ("approve", "reject") or not -2**31 < wid < 2**31:
        raise HTTPException(404, "not found")
    st, body = WeightsStore(s), body or WeightsStepBody()
    try:
        row = st.approve(wid, p.acting_in("*"), body.note) if verb == "approve" else st.reject(wid, p.acting_in("*"), body.note)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    return st.view(row)


# ----------------------------------------------------------------------------- pilot scorecard (M13)


class PilotFigureBody(BaseModel):
    kpi: str = Field(min_length=1, max_length=64)
    kind: str = Field(pattern=r"^(baseline|target)$")
    value: float
    note: str = Field(default="", max_length=500)


class OutageBody(BaseModel):
    tool: str = Field(min_length=1, max_length=64)
    found_by: str = Field(pattern=r"^(users|platform)$")
    found_at: datetime | None = None
    summary: str = Field(default="", max_length=500)


@app.get("/api/v1/pilot")
def pilot_scorecard(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.pilot import scorecard

    return scorecard(s)


@app.post("/api/v1/pilot/figures")
def pilot_figure(body: PilotFigureBody, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                 s: Session = Depends(db_session, scope="function")):
    """A baseline or a target, set by a lead (no target is preset)."""
    from soc_platform.reporting.pilot import set_figure

    try:
        return set_figure(s, body.kpi, body.kind, body.value, note=body.note, by=p.id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/v1/pilot/baseline/{kpi}")
def pilot_baseline(kpi: str, p: Principal = Depends(need(Perm.APPROVE_POLICY, "*")),
                   s: Session = Depends(db_session, scope="function")):
    """Take the KPI's current measured value as its baseline (the pilot's week-2 measurement)."""
    from soc_platform.reporting.pilot import KPIS, capture_baseline

    if kpi not in KPIS:
        raise HTTPException(404, "unknown pilot KPI")
    try:
        return capture_baseline(s, kpi, by=p.id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get("/api/v1/pilot/outages")
def pilot_outages(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.pilot import outages

    return {"items": outages(s)}


@app.post("/api/v1/pilot/outages")
def pilot_log_outage(body: OutageBody, p: Principal = Depends(need(Perm.INVESTIGATE, "*")),
                     s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.pilot import log_outage

    try:
        row = log_outage(s, tool=body.tool, found_by=body.found_by, found_at=body.found_at, summary=body.summary, by=p.id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"id": row.id}


# ----------------------------------------------------------------------------- Dome Comply (M12)


class CatalogueBody(BaseModel):
    document: dict[str, Any]
    reason: str = Field(default="", max_length=2000)


class DecideBody(BaseModel):
    reportable: StrictBool                       # a regulatory decision: "yes" or 1 is not read as true
    reason: str = Field(default="", max_length=2000)


class ReportedBody(BaseModel):
    clock: str = Field(min_length=1, max_length=64)
    reference: str = Field(default="", max_length=120)


@app.get("/api/v1/comply")
def comply_overview(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    """Every control of the catalogue in force with its evidence, and the personal-data incidents' assessments."""
    from soc_platform.reporting.breach import BreachAssessments
    from soc_platform.reporting.regimes import evaluate

    BreachAssessments(s).sync()
    return {"evidence": evaluate(s, registry(), get_settings()), "assessments": BreachAssessments(s).list()}


@app.post("/api/v1/comply/pack")
def comply_pack(p: Principal = Depends(need(Perm.EXPORT_EVIDENCE, "*")), s: Session = Depends(db_session, scope="function")):
    """The audit pack (zip): controls and evidence, assessments, catalogue, the full audit trail."""
    from soc_platform.domains.vulnerability.models import ReportRun
    from soc_platform.reporting.breach import BreachAssessments
    from soc_platform.reporting.regimes import pack

    BreachAssessments(s).sync()
    ref, ev = pack(s, registry(), get_settings(), get_settings().report_output_dir)
    run = ReportRun(kind="compliance", path=str(ref), metrics=ev["summary"], generated_by=p.id)
    s.add(run)
    s.flush()
    AuditLog(s).append(actor_type=p.actor_type, actor_id=p.id, event_type="compliance.audit_pack",
                       subject_type="report", subject_id=run.id, payload=ev["summary"])
    return {"id": run.id, "summary": ev["summary"]}


@app.get("/api/v1/comply/catalogue")
def comply_catalogue(_: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.regimes import CatalogueStore

    st = CatalogueStore(s)
    doc, src = st.active()
    pend = st.pending()
    return {"active": doc, "source": src,
            "pending": None if pend is None else {"id": pend.id, "proposed_by": pend.proposed_by, "reason": pend.reason,
                                                  "controls": len(pend.document.get("controls", []))}}


@app.post("/api/v1/comply/catalogue")
def comply_catalogue_propose(body: CatalogueBody, p: Principal = Depends(need(Perm.READ, "*")),
                             s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.regimes import CatalogueStore

    try:
        row = CatalogueStore(s).propose(p.acting_in("*"), body.document, body.reason)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    return {"id": row.id, "status": row.status}


@app.post("/api/v1/comply/catalogue/{cid}/{verb}")
def comply_catalogue_step(cid: int, verb: str, body: WeightsStepBody | None = None,
                          p: Principal = Depends(need(Perm.READ, "*")), s: Session = Depends(db_session, scope="function")):
    from soc_platform.reporting.regimes import CatalogueStore

    if verb not in ("approve", "reject") or not -2**31 < cid < 2**31:
        raise HTTPException(404, "not found")
    try:
        row = CatalogueStore(s).decide(cid, p.acting_in("*"), approve=verb == "approve", note=(body or WeightsStepBody()).note)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
    return {"id": row.id, "status": row.status}


def _assessment_in_scope(s: Session, p: Principal, aid: int):
    from soc_platform.reporting.breach import BreachAssessment

    row = s.get(BreachAssessment, aid) if -2**31 < aid < 2**31 else None
    if row is None:
        raise HTTPException(404, "unknown assessment")
    _case_in_scope(s, p, row.case_id)
    return row


@app.post("/api/v1/comply/assessments/{aid}/decide")
def comply_decide(aid: int, body: DecideBody, p: Principal = Depends(need(Perm.READ, "dlp")),
                  s: Session = Depends(db_session, scope="function")):
    """A person decides whether a personal-data incident is reportable; the deadlines start now."""
    from soc_platform.reporting.breach import BreachAssessments

    _assessment_in_scope(s, p, aid)
    svc = BreachAssessments(s)
    try:
        return svc.view(svc.decide(aid, p, reportable=body.reportable, reason=body.reason))
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc


@app.post("/api/v1/comply/assessments/{aid}/draft")
def comply_draft(aid: int, p: Principal = Depends(need(Perm.READ, "dlp")), s: Session = Depends(db_session, scope="function")):
    """The report drafted from the case's structured facts: by the model when allowed (every sentence cited), else by
    rule. A person reviews and sends it; the platform sends nothing."""
    from soc_platform.reporting.breach import BreachAssessments

    _assessment_in_scope(s, p, aid)
    s.commit()                      # nothing held while the model writes
    gw = llm(s, p)
    svc = BreachAssessments(s)
    try:
        return _with_notice(svc.view(svc.draft(aid, p, gw)), gw)
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc


@app.post("/api/v1/comply/assessments/{aid}/report")
def comply_reported(aid: int, body: ReportedBody, p: Principal = Depends(need(Perm.READ, "dlp")),
                    s: Session = Depends(db_session, scope="function")):
    """A person records that a report was submitted, with its reference."""
    from soc_platform.reporting.breach import BreachAssessments

    _assessment_in_scope(s, p, aid)
    svc = BreachAssessments(s)
    try:
        return svc.view(svc.record_report(aid, p, clock=body.clock, reference=body.reference))
    except (KeyError, PermissionError, ValueError) as exc:
        raise _decision_error(exc) from exc
