"""Durable job orchestration (VM-T11, NFR-05, NFR-13).

* every run is recorded (``JobRun``): start, end, attempts, outcome, error, summary
* transient failures are retried with exponential backoff inside a run
* a job that fails ``DEAD_LETTER_AFTER`` runs in a row is marked ``dead_letter`` and raises an insight;
  it keeps being attempted on schedule so it recovers on its own once the cause is fixed
* a database lease guarantees that two scheduler replicas never run the same job concurrently
* any job can be replayed on demand (API / CLI); every job is idempotent (cursors, dedupe keys,
  idempotency keys on actions), so a replay never duplicates work or actions
"""

from __future__ import annotations

import os
import socket
import time
import traceback
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Self

from sqlalchemy import select
from sqlalchemy.orm import Session

from soc_platform.core.models import JobRun, SystemFlag, utcnow

# name -> (interval env var, default seconds). Order matters when several are due at once (first start): exposure data
# (vulnerability) is collected before incidents and phishing are scored, so a fresh deployment does not score an
# incident without knowing its host is exposed.
JOBS: dict[str, tuple[str, int]] = {
    "inventory": ("SOC_JOB_INVENTORY_SECONDS", 3600),
    "vulnerability": ("SOC_JOB_VM_SECONDS", 6 * 3600),
    "incident": ("SOC_JOB_INCIDENT_SECONDS", 300),
    "phishing": ("SOC_JOB_PHISHING_SECONDS", 120),
    "dlp": ("SOC_JOB_DLP_SECONDS", 300),
    "crosstool": ("SOC_JOB_CROSSTOOL_SECONDS", 300),
    "posture": ("SOC_JOB_POSTURE_SECONDS", 3600),
    "config_snapshot": ("SOC_JOB_CONFIG_SNAPSHOT_SECONDS", 24 * 3600),
    "follow_up": ("SOC_JOB_FOLLOWUP_SECONDS", 24 * 3600),
    "daily_report": ("SOC_JOB_DAILY_REPORT_SECONDS", 24 * 3600),
    "weekly_reports": ("SOC_JOB_WEEKLY_REPORTS_SECONDS", 7 * 24 * 3600),
    "intelligence": ("SOC_JOB_INTELLIGENCE_SECONDS", 600),
    "retention": ("SOC_JOB_RETENTION_SECONDS", 24 * 3600),
    "self_check": ("SOC_JOB_SELF_CHECK_SECONDS", 3600),
    "notify": ("SOC_JOB_NOTIFY_SECONDS", 60),
    "actions": ("SOC_JOB_ACTIONS_SECONDS", 60),
    # the provider's models: a newer version of a chosen model is checked, then used (llm/catalogue.py)
    "llm_catalogue": ("SOC_JOB_LLM_CATALOGUE_SECONDS", 6 * 3600),
    # the day's headline figures for the executive view's trends (api/executive.py); idempotent per day
    "posture_snapshot": ("SOC_JOB_POSTURE_SNAPSHOT_SECONDS", 6 * 3600),
}
ACTION_STUCK_SECONDS = 900   # an action "executing" this long lost its process: marked unverified (SOC_ACTION_STUCK_SECONDS)
RETRIES = 3
DEAD_LETTER_AFTER = 3
LEASE_SECONDS = 120         # default lease (SOC_JOB_LEASE_SECONDS): renewed while the job runs, so it bounds only how
#                             long a crashed scheduler's job waits before another scheduler takes it over
STUCK_SECONDS = 1800        # a job running this long is reported "stuck" on /health (SOC_SCHEDULER_STUCK_SECONDS)


def lease_seconds() -> int:
    return max(30, int(os.environ.get("SOC_JOB_LEASE_SECONDS", LEASE_SECONDS) or LEASE_SECONDS))


def stuck_seconds() -> int:
    return max(60, int(os.environ.get("SOC_SCHEDULER_STUCK_SECONDS", STUCK_SECONDS) or STUCK_SECONDS))
HOLDER = f"{socket.gethostname()}:{os.getpid()}"


def _aware(dt: datetime | None) -> datetime | None:
    return dt.replace(tzinfo=UTC) if dt is not None and dt.tzinfo is None else dt


def _body(name: str, s: Session) -> dict[str, Any]:
    from soc_platform.api.app import _intel, _misconfig, _services
    from soc_platform.config import get_settings

    sv = _services(s)
    if name == "incident":
        ing = sv["incident"].ingest()
        cases = sv["incident"].cluster()
        todo = [c.id for c in cases if c.status != "closed"] + _retry_ids(s, "incident")
        done, failed = [], []
        for cid in dict.fromkeys(todo):
            # one case that fails (an unexpected error, not a tool outage - those degrade) must not hold up the rest:
            # its own savepoint, marked for a retry on the next runs, the others carry on
            if _isolated(s, "incident", cid, lambda c=cid: sv["incident"].investigate(c, narrate=False)):
                done.append(cid)
            else:
                failed.append(cid)
        reassessed = sv["incident"].reassess_open(exclude=set(done) | set(failed), narrate=False)   # new exposure
        s.commit()          # the cases are visible and actionable now; the written explanations follow
        _run_pending_actions(s)   # autonomous actions approved inside the per-case savepoints
        narrated = sv["incident"].narrate_pending(done + reassessed)
        return {"synced": ing.synced, "new_incidents": len(cases), "investigated": len(done), "failed": len(failed),
                "reassessed": len(reassessed), "narrated": narrated}
    if name == "phishing":
        sv["phishing"].ingest_reported()
        # every submission still waiting - this run's and any a stopped run left behind - plus failed ones due a retry
        from soc_platform.domains.phishing.models import Submission

        waiting = list(s.execute(select(Submission.id).where(Submission.status == "new")
                                 .order_by(Submission.received_at).limit(500)).scalars())
        case_ids, failed = [], []
        for sid in dict.fromkeys(waiting + _retry_ids(s, "phishing")):
            out: dict[str, Any] = {}
            if _isolated(s, "phishing", sid, lambda x=sid, o=out: o.update(sv["phishing"].process(x, narrate=False))):
                case_ids.append(out["case"]["id"])
            else:
                failed.append(sid)          # one unreadable or unexpected message never holds up the others
        s.commit()          # verdicts, evidence and recommendations are visible now; the explanations follow
        _run_pending_actions(s)
        narrated = sv["phishing"].narrate_pending(case_ids)
        return {"processed": len(case_ids), "failed": len(failed), "narrated": narrated}
    if name == "inventory":            # first on a fresh start: hosts named by later events resolve onto these records
        from soc_platform.api.app import _dlp

        out = _dlp(s).sync_inventory()
        return {"synced": sum(out["synced"].values()), "sync_errors": len(out["errors"])}
    if name == "dlp":
        from soc_platform.api.app import _dlp

        svc = _dlp(s)
        ing = svc.ingest()               # context (directory, sign-in risk, agents, encryption) and the incidents
        out = svc.process_committing()   # alerts and cases are visible now; the model's work follows, no lock held
        investigated = svc.investigate_committing(svc.investigate_pending())
        decided = svc.ai_decide_committing(svc.ai_pending())
        demoted = svc.decisions.check_drift()
        from soc_platform.reporting.breach import BreachAssessments

        assessments = BreachAssessments(s).sync()          # every personal-data case gets its reportability decision
        return {"synced": sum(ing["synced"].values()), "sync_errors": len(ing["errors"]), **out,
                "investigated": investigated, "ai_decided": decided,
                "demoted": [d["decision_type"] for d in demoted], "assessments_opened": assessments}
    if name == "crosstool":              # one person, several tools agreeing: one case; actions recommended, not run
        from soc_platform.intelligence.crosstool import CrossToolService

        x = CrossToolService(s, sv["incident"].registry)
        out = x.run()
        s.commit()
        _run_pending_actions(s)          # an action the policy lets run alone (none by default: L2 recommends)
        from soc_platform.api.app import llm

        return {**out, "narrated": x.narrate(llm(s))}   # the written account follows, no write lock held
    if name == "posture":
        from soc_platform.connectors.base import SyncRunner
        from soc_platform.core.context_store import ContextStore
        from soc_platform.intelligence.posture import snapshot
        from soc_platform.intelligence.tool_health import tool_health

        reg = sv["incident"].registry
        items = [(reg.get(n), "health") for n in sorted(reg.enabled_names()) if "health" in reg.get(n).streams]
        synced = sum(r.ingested for r in SyncRunner(s, ContextStore(s)).sync_many(items)) if items else 0
        snap = snapshot(s)
        return {"health_records": synced, "findings": tool_health(s)["counts"], "score": snap["score"]}
    if name == "config_snapshot":        # each tool's configuration, where it can export it; changes found and classified
        from soc_platform.intelligence.config_snapshots import ConfigSnapshots

        return ConfigSnapshots(s, sv["incident"].registry).snapshot_all()
    if name == "vulnerability":
        out = sv["vulnerability"].refresh()
        mis = _misconfig(s).refresh()
        register = sv["vulnerability"].refresh_risk_register()   # critical CVEs proposed; existing entries kept current
        return {"consolidated": out["consolidation"]["consolidated"],
                "misconfigurations": mis["consolidation"]["consolidated"],
                "risk_register": {k: len(v) for k, v in register.items()}}
    if name == "follow_up":
        sync = sv["vulnerability"].sync_tickets()
        fu = sv["vulnerability"].follow_up()
        exp = sv["vulnerability"].expire_exceptions()
        return {"tickets": sync, "escalations": len(fu["escalations"]), "status_checks": len(fu["status_checks"]),
                "expired_exceptions": len(exp)}
    if name == "intelligence":
        svc = _intel(s)
        insights = svc.refresh(narrate=False)
        s.commit()          # the findings are visible now; their narratives follow, with no write lock held meanwhile
        svc.narrate_committing(insights)
        n = len(insights)
        try:   # prepare the situation brief now, so the first person to open Intelligence does not wait for it
            svc.analyst.brief()
            warmed = True
        except Exception:
            import logging

            logging.getLogger(__name__).warning("situation brief could not be prepared", exc_info=True)
            warmed = False
        return {"insights": n, "brief_ready": warmed}
    if name == "daily_report":
        from soc_platform.reporting.reports import ReportService

        run = ReportService(s, get_settings().report_output_dir).daily_exposure(sv["vulnerability"])
        return {"report": run.id}
    if name == "weekly_reports":            # the weekly VM report and the weekly management deck
        from soc_platform.api.app import llm, registry
        from soc_platform.core import scope
        from soc_platform.reporting.reports import ReportService

        if not scope.is_full():             # CyberDome: the CISO's weekly brief, from the Dome Score's own figures
            from soc_platform.reporting.builder import STANDARD, build_report

            s.commit()                      # nothing held while the model writes the narrative
            rep = build_report(s, registry(), {"id": "cyberdome_ciso_weekly", **STANDARD["cyberdome_ciso_weekly"]},
                               get_settings().report_output_dir, llm=llm(s), by="agent:reports")
            return {"ciso_weekly": rep["id"], "writer": rep["writer"]}

        rs = ReportService(s, get_settings().report_output_dir, llm=llm(s))
        vm_run = rs.weekly_vm(sv["vulnerability"])
        deck = rs.weekly_management_deck(sv["vulnerability"], sv["incident"], sv["phishing"])
        return {"weekly_vm": vm_run.id, "weekly_mgmt": deck.id}
    if name == "retention":
        from soc_platform.core.retention import run_retention

        return run_retention(s, get_settings())
    if name == "self_check":
        from soc_platform.core.audit import AuditLog
        from soc_platform.core.selfcheck import confirm, llm_budget_alert, raise_or_resolve, run_self_check

        checked = run_self_check(s)
        verified = checked.pop("_audit_verification")
        AuditLog(s).save_checkpoint(verified)             # /health verifies only what is newer
        if verified.get("ok"):
            # the chain's head leaves the database every hour, into the log pipeline (SIEM / Log Analytics, kept
            # write-once there): someone able to rewrite the whole table and recompute every hash still cannot
            # match the heads already shipped. `python -m soc_platform audit verify --anchor SEQ:HASH` checks one.
            from soc_platform.core.observability import event

            event("audit.anchor", seq=verified.get("head_seq"), head=verified.get("head"))
        result = confirm(s, checked)                      # alert only on checks that fail twice (no false alarms)
        raise_or_resolve(s, result)
        from soc_platform.core import capabilities

        capabilities.raise_or_resolve(s)                  # a capability this host cannot load: a notified finding
        budget = llm_budget_alert(s, get_settings())
        return {"passed": result["passed"], "total": result["total"],
                "failing": [c["check"] for c in result["checks"] if not c["ok"]], "llm_budget": budget}
    if name == "notify":
        from soc_platform.core.notify import deliver

        return deliver(s)
    if name == "actions":
        from soc_platform.api.app import _action_service

        svc = _action_service(s)
        stuck = svc.reconcile_stuck(float(os.environ.get("SOC_ACTION_STUCK_SECONDS", ACTION_STUCK_SECONDS)
                                          or ACTION_STUCK_SECONDS))
        s.commit()
        ran = svc.execute_pending()
        return {"executed": sum(r.status == "executed" for r in ran), "failed": sum(r.status == "failed" for r in ran),
                "held": sum(r.status in ("pending_approval", "blocked") for r in ran), "unverified": len(stuck)}
    if name == "posture_snapshot":
        from soc_platform.api.app import registry
        from soc_platform.api.executive import snapshot

        return snapshot(s, registry(), sv["vulnerability"])
    if name == "llm_catalogue":
        from soc_platform.llm.catalogue import refresh

        s.commit()                       # no write lock held while the provider lists models and answers the checks
        return refresh(s, get_settings())
    raise KeyError(f"unknown job {name}")


def _run_pending_actions(s: Session) -> None:
    """Execute the actions a job approved inside its per-item savepoints, now that they are committed."""
    if not s.info.get("soc_pending_actions"):
        return
    from soc_platform.api.app import _action_service

    _action_service(s).execute_pending(list(s.info.get("soc_pending_actions", [])))


def _holder() -> str:
    """Lease owner: this process *and* thread, so a scheduler thread and a manual replay in the same server are
    told apart like two machines would be."""
    import threading

    return f"{HOLDER}:{threading.get_ident()}"


def next_version(seen: datetime | None) -> datetime:
    """The ``updated_at`` a compare-and-swap writes: now, but always later than the version it read. The Windows clock
    moves in ~15 ms steps, so two writes in one tick got the same stamp and a writer holding a stale copy still matched
    (ABA): a heartbeat put back an old "running job", and a lease could in principle be taken twice."""
    now = utcnow()
    return now if seen is None or now > _aware(seen) else _aware(seen) + timedelta(microseconds=1)


ITEM_ATTEMPTS = 3          # a reported e-mail or incident that fails is retried on this many runs, then left to an analyst


def _isolated(s: Session, domain: str, item_id: str, work: Callable[[], Any]) -> bool:
    """Run one item's work in its own savepoint. On failure the item's changes roll back, the failure is recorded
    on it (attempt count, error), audited and logged, and False is returned so the batch carries on."""
    from soc_platform.core.audit import AuditLog
    from soc_platform.core.observability import event

    try:
        with s.begin_nested():
            work()
        _clear_failure(s, domain, item_id)
        return True
    except Exception as exc:  # noqa: BLE001 - recorded on the item, audited, retried on later runs
        error = f"{type(exc).__name__}: {exc}"[:500]
        attempts = _record_failure(s, domain, item_id, error)
        event("job.item_failed", 40, domain=domain, item=item_id, attempts=attempts, error=error)
        AuditLog(s).append(actor_type="agent", actor_id=f"agent:{domain}", event_type=f"{domain}.processing_failed",
                           subject_type="submission" if domain == "phishing" else "case", subject_id=item_id,
                           payload={"attempts": attempts, "error": error, "final": attempts >= ITEM_ATTEMPTS})
        return False


def _record_failure(s: Session, domain: str, item_id: str, error: str) -> int:
    from soc_platform.core.models import Case

    if domain == "phishing":
        from soc_platform.domains.phishing.models import Submission

        row = s.get(Submission, item_id)
        info = dict(row.analysis or {}) if row is not None else {}
    else:
        row = s.get(Case, item_id)
        info = dict(row.assessment or {}) if row is not None else {}
    if row is None:
        return ITEM_ATTEMPTS
    failure = dict(info.get("processing_failure") or {})
    failure.update(attempts=int(failure.get("attempts", 0)) + 1, error=error, at=utcnow().isoformat())
    info["processing_failure"] = failure
    if domain == "phishing":
        row.analysis, row.status = info, "failed"
    else:
        row.assessment = info
    s.flush()
    return failure["attempts"]


def _clear_failure(s: Session, domain: str, item_id: str) -> None:
    """A retry that succeeded: the item is no longer due another (phishing moves out of "failed" by itself)."""
    if domain != "incident":
        return
    from soc_platform.core.models import Case

    case = s.get(Case, item_id)
    if case is not None and (case.assessment or {}).get("processing_failure"):
        case.assessment = {k: v for k, v in case.assessment.items() if k != "processing_failure"}
        s.flush()


def _retry_ids(s: Session, domain: str) -> list[str]:
    """Items whose last attempt failed and that have attempts left."""
    from soc_platform.core.models import Case

    if domain == "phishing":
        from soc_platform.domains.phishing.models import Submission

        rows = s.execute(select(Submission).where(Submission.status == "failed")).scalars()
        return [r.id for r in rows if int(((r.analysis or {}).get("processing_failure") or {}).get("attempts", 0))
                < ITEM_ATTEMPTS]
    rows = s.execute(select(Case).where(Case.domain == "incident", Case.status != "closed")).scalars()
    return [c.id for c in rows if (f := (c.assessment or {}).get("processing_failure"))
            and int(f.get("attempts", 0)) < ITEM_ATTEMPTS]


def _lease(db: Any, name: str, *, release: bool = False) -> bool:
    """Take (or release) a job's lease. Atomic across schedulers: the row is changed with a compare-and-swap on its
    ``updated_at``, and the first-ever lease is an insert that only one scheduler can win - the loser of either race
    simply does not get the lease (it never raises)."""
    from sqlalchemy import update
    from sqlalchemy.exc import IntegrityError

    key = f"job_lease:{name}"
    me = _holder()
    now = utcnow()
    mine = {"holder": me, "until": (now + timedelta(seconds=lease_seconds())).isoformat()}
    try:
        with db.session() as s:
            f = s.get(SystemFlag, key)
            if f is None:
                if release:
                    return True
                s.add(SystemFlag(name=key, value=mine, updated_by="scheduler", updated_at=now))
                return True                                   # the commit fails if another scheduler inserted first
            v, seen = f.value or {}, f.updated_at
            if release:
                if v.get("holder") != me:
                    return True
                value = {"holder": None, "until": now.isoformat()}
            else:
                until = datetime.fromisoformat(v["until"]) if v.get("until") else now
                if v.get("holder") not in (None, me) and _aware(until) > now:
                    return False
                value = mine
            s.expunge(f)
            changed = s.execute(update(SystemFlag).where(SystemFlag.name == key, SystemFlag.updated_at == seen)
                                .values(value=value, updated_by="scheduler", updated_at=next_version(seen))).rowcount
            return release or changed == 1                    # 0 rows: someone else changed it first
    except IntegrityError:
        return False


def _renew(db: Any, name: str, holder: str) -> bool:
    """Extend a lease this run still holds (compare-and-swap, like taking it). False when it was lost - another
    scheduler took it after a renewal could not be written in time - so the caller can say so."""
    from sqlalchemy import update

    key = f"job_lease:{name}"
    with db.session() as s:
        f = s.get(SystemFlag, key)
        if f is None or (f.value or {}).get("holder") != holder:
            return False
        seen = f.updated_at
        s.expunge(f)
        until = (utcnow() + timedelta(seconds=lease_seconds())).isoformat()
        return s.execute(update(SystemFlag).where(SystemFlag.name == key, SystemFlag.updated_at == seen)
                         .values(value={"holder": holder, "until": until}, updated_by="scheduler",
                                 updated_at=next_version(seen))).rowcount == 1


class _LeaseKeeper:
    """Renews a job's lease every third of its length while the job body runs, in its own thread and connection.
    A short lease then recovers a crashed scheduler's job quickly, yet a long job is never taken over while alive."""

    def __init__(self, db: Any, name: str, holder: str, trace: str) -> None:
        import threading

        self.db, self.name, self.holder, self.trace = db, name, holder, trace
        self.stop = threading.Event()
        self.lost = False
        self.gave_up = False                 # stopped renewing: the job ran past SOC_SCHEDULER_STUCK_SECONDS
        self.renewals = 0
        self.thread = threading.Thread(target=self._loop, name=f"soc-lease-{name}", daemon=True)

    def __enter__(self) -> Self:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop.set()
        self.thread.join(timeout=10)

    def _loop(self) -> None:
        from soc_platform.core.observability import event, traced

        started = time.monotonic()
        with traced(self.trace):
            while not self.stop.wait(lease_seconds() / 3):
                if time.monotonic() - started > stuck_seconds():
                    # a job this long is stuck (a tool that never answers): let the lease lapse so another scheduler
                    # can retry it, as before leases were renewed; /health reports it as stuck meanwhile
                    self.gave_up = True
                    event("job.lease_released_stuck", 40, job=self.name)
                    return
                try:
                    if _renew(self.db, self.name, self.holder):
                        self.renewals += 1
                        continue
                    self.lost = True
                    event("job.lease_lost", 40, job=self.name)
                    return
                except Exception as exc:  # noqa: BLE001 - a missed renewal is retried next tick; logged, never raised
                    event("job.lease_renew_failed", 30, job=self.name, error=f"{type(exc).__name__}: {exc}"[:300])


@contextmanager
def held(name: str, *, db: Any = None) -> Iterator[bool]:
    """Hold job ``name``'s lease (renewed) while a person runs the same work by hand (``POST /dlp/run``,
    ``/crosstool/run``): the scheduled job and the click then never run at once and both open a case for one person.
    Yields False, holding nothing, when the job (or another click) is running."""
    from soc_platform.core.db import get_database
    from soc_platform.core.observability import TRACE

    db = db or get_database()
    if not _lease(db, name):
        yield False
        return
    try:
        with _LeaseKeeper(db, name, _holder(), TRACE.get() or f"manual-{name}"):
            yield True
    finally:
        _lease(db, name, release=True)


def run_job(name: str, *, db: Any = None, trigger: str = "schedule", sleep: Callable[[float], None] = time.sleep,
            body: Callable[[str, Session], dict[str, Any]] | None = None,
            still_due: Callable[[], bool] | None = None) -> JobRun | None:
    """Run one job with lease, retries, run record and dead-lettering. Returns None if another scheduler holds it
    or - checked again once the lease is held - has just run it (``still_due``)."""
    from soc_platform.core.db import get_database

    db = db or get_database()
    if not _lease(db, name):
        return None
    if still_due is not None and not still_due():
        _lease(db, name, release=True)                       # someone else ran it between our check and the lease
        return None
    from soc_platform.core.observability import event, new_trace, traced

    with traced(new_trace(f"job-{name}")) as trace, _LeaseKeeper(db, name, _holder(), trace):
        return _run_traced(name, db, trigger, sleep, body, trace, event)


def _run_traced(name: str, db: Any, trigger: str, sleep: Callable[[float], None],
                body: Callable[[str, Session], dict[str, Any]] | None, trace: str, event: Callable[..., None]) -> JobRun:
    """The run itself, under its trace id: every audit event, model call and log line it causes carries it."""
    fn = body or _body
    started = utcnow()
    event("job.start", job=name, trigger=trigger)
    err, summary, attempts = None, {}, 0
    try:
        for attempts in range(1, RETRIES + 1):
            try:
                with db.session() as s:
                    summary = fn(name, s) or {}
                err = None
                break
            except Exception as exc:  # noqa: BLE001 - recorded, retried, dead-lettered
                err = f"{type(exc).__name__}: {exc}"[:1000] + "\n" + traceback.format_exc(limit=3)[-1500:]
                if attempts < RETRIES:
                    sleep(min(60.0, 2.0 ** attempts))
        # record the run *before* releasing the lease: otherwise another scheduler could take the lease in between,
        # find no record of this run and run the job a second time
        with db.session() as s:
            recent = list(s.execute(select(JobRun).where(JobRun.job == name).order_by(JobRun.ordinal.desc())
                                    .limit(DEAD_LETTER_AFTER - 1)).scalars())
            failures_in_row = 0 if err is None else 1 + sum(1 for _ in _takewhile_failed(recent))
            status = "ok" if err is None else ("dead_letter" if failures_in_row >= DEAD_LETTER_AFTER else "error")
            run = JobRun(job=name, trigger=trigger, ordinal=_next_ordinal(s), started_at=started, finished_at=utcnow(),
                         attempts=attempts, status=status, error=err, summary=_jsonable(summary),
                         consecutive_failures=failures_in_row, trace_id=trace)
            s.add(run)
            s.flush()
            if status == "dead_letter":
                _alert(s, name, err or "", failures_in_row)
            s.expunge(run)
    finally:
        _lease(db, name, release=True)
    event("job.end", 20 if run.status == "ok" else 40, job=name, status=run.status, attempts=attempts,
          duration_s=round((run.finished_at - started).total_seconds(), 2) if run.finished_at else None,
          error=(err or "")[:300] or None)
    return run


def _next_ordinal(s: Session) -> int:
    """Wall-clock nanoseconds, forced strictly above the last recorded run (clock ties / skew safe)."""
    from sqlalchemy import func

    last = s.execute(select(func.max(JobRun.ordinal))).scalar() or 0
    return max(time.time_ns(), last + 1)


def _takewhile_failed(runs: list[JobRun]):
    for r in runs:
        if r.status == "ok":
            return
        yield r


def _jsonable(v: Any) -> Any:
    import json

    return json.loads(json.dumps(v, default=str))


def _alert(s: Session, name: str, err: str, n: int) -> None:
    from soc_platform.intelligence.correlation import _key
    from soc_platform.intelligence.models import Insight

    key = _key("job", name)
    cur = s.execute(select(Insight).where(Insight.dedupe_key == key)).scalars().first()
    if cur is not None:
        cur.last_seen, cur.status = utcnow(), "new"
        return
    s.add(Insight(rule="job_dead_letter", dedupe_key=key, severity="high", score=65.0,
                  title=f"Scheduled job '{name}' failed {n} runs in a row", entity_ids=[], domains=[],
                  evidence=[{"ref": name, "signal": "job_failure", "source": "scheduler", "summary": err.split(chr(10))[0]}],
                  next_steps=["Check the job run history (GET /api/v1/jobs) and connector health",
                              "Fix the cause, then replay the job (POST /api/v1/jobs/{name}/run)"],
                  requirement_refs=["VM-T11", "NFR-13"]))


def active() -> list[str]:
    """The jobs of this product scope, in run order (core/scope.py)."""
    from soc_platform.core import scope

    return [n for n in JOBS if scope.job_in_scope(n)]


def due(now: float, last: dict[str, float]) -> list[str]:
    return [n for n, (env, default) in JOBS.items() if n in active() and now - last.get(n, 0) >= int(os.environ.get(env, default))]


def history(s: Session, *, job: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    q = select(JobRun).order_by(JobRun.ordinal.desc()).limit(limit)
    if job:
        q = q.where(JobRun.job == job)
    return [{"id": r.id, "job": r.job, "trigger": r.trigger, "status": r.status, "attempts": r.attempts,
             "started_at": r.started_at.isoformat(), "finished_at": r.finished_at.isoformat() if r.finished_at else None,
             "duration_s": round((_aware(r.finished_at) - _aware(r.started_at)).total_seconds(), 2) if r.finished_at else None,
             "error": (r.error or "").split("\n")[0] or None, "summary": r.summary,
             "consecutive_failures": r.consecutive_failures, "trace_id": r.trace_id} for r in s.execute(q).scalars()]
