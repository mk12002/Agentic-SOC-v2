"""Command line entry point:  python -m soc_platform <command>

  init-db     create tables in SOC_DATABASE_URL
  demo        run all three workflows end to end on fixture connectors and write reports
  reset-demo  wipe the demo database and generated files, then init-db + demo  (--yes skips the question)
  serve       start the API + console (uvicorn)
  scheduler   run recurring jobs as a separate service (serve already runs them unless SOC_EMBEDDED_SCHEDULER=0)
  token       mint a dev token:  python -m soc_platform token alice@acme-demo.com analyst,lead
  fixtures    regenerate connector fixtures and the labelled email corpus
  config      check | export [--out F] | diff FILE | import FILE --by EMAIL [--note TEXT]
              check the connector configuration (file + approved console changes) and every secret it needs; export
              it as one file; compare a file with it; propose a file as a change (approved in the console)
  preflight   [NAME ... | --all] [--by EMAIL]   run every check a tool must pass before it goes live
  capabilities [--check] [--json] [--config FILE]
              what each switched-on tool provides and whether every module has what it needs (plug-and-play
              readiness); --check exits 1 when a module in scope lacks a required capability
  connector   new NAME --category CAT [--tool "Vendor Product"] [--vendor V]  |  check NAME
              scaffold a new connector that already follows the platform's rules, then prove it conforms
  audit       verify [--anchor SEQ:HASH ...]   recompute the audit hash chain; check heads shipped to the log pipeline
  blobs       check [--sample N]  |  migrate [--delete-files]  |  reencrypt
              stored e-mails and reports: check every reference resolves; move file-store blobs into the database
              (before switching to SOC_BLOB_STORE=database for several hosts); seal legacy plaintext and
              re-encrypt everything under the newest SOC_DATA_KEY (then retire old keys)
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _db():
    from soc_platform.core.db import get_database

    return get_database()


def _schema_db():
    from soc_platform.config import get_settings
    from soc_platform.core.db import Database

    return Database(get_settings().database_url)


def cmd_init_db() -> None:
    """Create / extend the schema. Production runs this with the migration role (schema owner); with
    SOC_DB_RUNTIME_ROLE set it then grants that role what the running platform needs - and no more."""
    from sqlalchemy.engine import make_url

    from soc_platform.config import get_settings

    db = _schema_db()                                # always creates, whatever SOC_SCHEMA_MANAGE says
    db.create_all()
    role = os.environ.get("SOC_DB_RUNTIME_ROLE", "").strip()
    if role:
        db.grant_runtime(role)
        print(f"granted runtime role {role}: read/write on tables, append-only on audit_log, no schema changes")
    db.engine.dispose()
    print("database ready:", make_url(get_settings().database_url).render_as_string(hide_password=True))


SAMPLE_ORG = "acme-demo.com"
BUILTIN_CORPUS = Path(__file__).resolve().parents[1] / "artifacts" / "phishing" / "corpus"
SAMPLE_UPLOADS = ("supplier_bank_change.eml", "supplier_lookalike_payment.eml", "bec_ceo_fraud.eml", "quishing_qr.eml",
                  "legit_vendor_invoice.eml", "marketing_spam.eml")


def cmd_demo() -> None:
    from soc_platform.config import get_settings
    from soc_platform.connectors.registry import ConnectorRegistry
    from soc_platform.core.audit import AuditLog
    from soc_platform.core.auth import Principal, Role
    from soc_platform.domains.incident.service import IncidentService
    from soc_platform.domains.phishing.service import PhishingService
    from soc_platform.domains.vulnerability.service import VulnerabilityService
    from soc_platform.reporting.reports import ReportService

    st = get_settings()
    reg = ConnectorRegistry.all_fake()
    out = Path(st.report_output_dir)
    org = st.org_domains or [SAMPLE_ORG]                     # the built-in sample organisation unless configured
    analyst = Principal(f"demo.analyst@{org[0]}", "Demo Analyst", frozenset({Role.ANALYST}))
    with _db().session() as s:
        from soc_platform.llm.gateway import LLMGateway
        from soc_platform.llm.integration import configured

        # with an approved model configured the demo cases get its written explanation, as the scheduled jobs give
        # theirs: verdicts, scores and actions are computed first and are identical either way
        gw = LLMGateway(s, st) if configured(s, st) else None
        # the device and people baseline first, as the scheduler's first job does: hosts later events name resolve onto it
        from soc_platform.domains.dlp.service import DlpService

        inv = DlpService(s, reg).sync_inventory()
        print(f"[INVENTORY] {sum(inv['synced'].values())} device / person record(s) from the baseline and control tools")
        from soc_platform.core import scope

        vm = im = ph = None
        if scope.is_full():         # the inherited modules: vulnerability management, incidents, phishing, cloud posture
            vm = VulnerabilityService(s, reg)
            r = vm.refresh()
            print(f"[VM] {r['consolidation']['raw_findings']} raw findings -> {r['consolidation']['consolidated']} consolidated; "
                  f"priority {r['priority_bands']}; asset match rate {r['asset_match_rate']['match_rate']}")
            camp = vm.create_campaign("CVE-2021-44228", analyst, notify_via="ticket")
            print(f"[VM] campaign {camp.id} created for CVE-2021-44228 (notifications await approval)")
            im = IncidentService(s, reg, llm=gw)
            im.ingest()
            cases = im.cluster()
            incident_ids = []
            for c in cases:
                if c.status != "closed":
                    v = im.investigate(c.id, narrate=False)
                    incident_ids.append(c.id)
                    print(f"[IM] {v['case']['severity']:>8} {v['case']['title'][:70]} - {len(v['actions'])} recommended action(s)")
            from soc_platform.domains.phishing.agents.analyzer import engine_enabled

            engine = engine_enabled()                            # the trained models, when installed (SOC_PHISHING_ENGINE)
            print(f"[PH] analysis: {'ML engine + heuristic' if engine else 'heuristic only'}")
            ph = PhishingService(s, reg, llm=gw, org_domains=org, raw_dir=Path(st.raw_payload_dir) / "phishing", use_engine=engine)
            phishing_ids = []
            for sub in ph.ingest_reported():
                v = ph.process(sub.id, narrate=False)
                phishing_ids.append(v["case"]["id"])
                a = v["assessment"]
                print(f"[PH] {v['case']['verdict']} '{v['case']['title'][:50]}': {len(a['campaign']['recipients'])} recipients, "
                      f"clicked {a['user_impact']['clicked']}, compromised {a['user_impact']['identity_compromise']}")
            # the sample messages a presenter uploads in the console (supplier fraud, CEO fraud, QR phishing, benign, spam)
            corpus = Path(os.environ.get("SOC_SAMPLE_CORPUS_DIR") or BUILTIN_CORPUS)   # a variant estate brings its own
            for f in SAMPLE_UPLOADS:
                path = corpus / f
                if path.exists():
                    v = ph.process(ph.submit_raw(path.read_bytes(), source="upload", reporter=analyst.id).id, narrate=False)
                    phishing_ids.append(v["case"]["id"])
                    print(f"[PH] {v['case']['verdict']:>10} '{v['case']['title'][:60]}' (uploaded sample)")
            if gw is not None:
                s.commit()          # never hold the database while the model writes (the jobs do the same)
                n_im, n_ph = im.narrate_pending(incident_ids), ph.narrate_pending(phishing_ids)
                print(f"[LLM] written explanations: {n_im} incident case(s), {n_ph} phishing case(s) "
                      "(clear spam / safe reports keep the cited summary)")
            else:
                print("[LLM] no model configured: cases carry the deterministic, cited explanation")
            from soc_platform.domains.vulnerability.misconfig import MisconfigurationService

            mis = MisconfigurationService(s, reg)
            mis.refresh()
            mis.route(analyst)
        # data protection: the DLP incidents judged with the sign-in risk and the device controls the other tools report
        from soc_platform.connectors.base import SyncRunner
        from soc_platform.core.context_store import ContextStore
        from soc_platform.domains.dlp.service import DlpService
        from soc_platform.domains.phishing.supplier import load_suppliers
        from soc_platform.intelligence.control_coverage import coverage
        from soc_platform.intelligence.posture import snapshot
        from soc_platform.intelligence.shadow_it import load_sanctioned
        from soc_platform.intelligence.tool_health import tool_health

        dlp = DlpService(s, reg, llm=gw, org_domains=org, sanctioned=load_sanctioned(),
                         partner_domains={d for sup in load_suppliers(session=s) for d in sup.domains})
        dlp.ingest()
        judged = dlp.process_committing()
        dsum = dlp.summary()
        print(f"[DLP] {judged['new_alerts']} alert(s) judged: " + ", ".join(f"{k.replace('_', ' ')} {n}" for k, n in
              dsum["by_computed"].items()) + f"; {judged['escalated']} escalated into {dsum['open_cases']} case(s); "
              f"{dsum['awaiting_a_person']} await a person")
        n_inv = dlp.investigate_committing(dlp.investigate_pending())
        print(f"[DLP] {n_inv} alert(s) investigated with read-only look-ups "
              f"({'chosen by the model' if gw is not None else 'the platform standard checks, no model'})")
        if gw is not None:
            print(f"[LLM] the model's own decision stored for {dlp.ai_decide_committing(dlp.ai_pending())} DLP alert(s) "
                  "(shadow: compared with analysts, nothing acted on)")
        from soc_platform.intelligence.crosstool import CrossToolService
        from soc_platform.reporting.breach import BreachAssessments

        s.commit()
        x = CrossToolService(s, reg).run()
        if gw is not None:
            s.commit()                  # never hold the database while the model writes
            CrossToolService(s, reg).narrate(gw)
        for c in CrossToolService(s, reg).overview()["cases"]:
            print(f"[CROSS] {c['severity']:>8} {c['title']} - rules {', '.join(r['id'] for r in c['rules'])}")
        if not x["opened"] + x["updated"] + x["unchanged"]:
            print("[CROSS] no person has signals from two or more tools")
        BreachAssessments(s).sync()
        print(f"[COMPLY] {len(BreachAssessments(s).list())} personal-data incident(s) await a person's reportability decision")
        from soc_platform.domains.dlp.tuning import suggestions
        from soc_platform.intelligence.config_snapshots import ConfigSnapshots

        for sug in suggestions(s):
            print(f"[TUNE] suggested: {sug['change']} - {sug['preview']['hidden_closed_benign']} closed as benign, "
                  f"{sug['preview']['hidden_escalated']} escalated among the {sug['preview']['hidden']} it would hide")
        snaps = ConfigSnapshots(s, reg).snapshot_all(by="agent:demo")
        print(f"[CONFIG] configuration snapshot of {len(snaps['taken'])} tool(s) that export it: {', '.join(snaps['taken'])}")
        health = [(reg.get(n), "health") for n in sorted(reg.enabled_names()) if "health" in reg.get(n).streams]
        SyncRunner(s, ContextStore(s)).sync_many(health)
        cov, th, snap = coverage(s, limit=0), tool_health(s), snapshot(s)
        if cov["available"]:
            print(f"[COVERAGE] {cov['fully_covered']} of {cov['baseline']['devices']} devices have every expected control "
                  f"({cov['coverage_percent']}%); {cov['devices_short_count']} short")
        print(f"[HEALTH] {th['counts']['critical']} critical and {th['counts']['warning']} warning finding(s) on the tools themselves")
        print(f"[POSTURE] score {snap['score']} (weights: {snap['weights_status']})")
        from soc_platform.intelligence.analyst import IntelligenceService

        intel = IntelligenceService(s, vm=vm) if vm is not None else IntelligenceService(s)
        insights = intel.refresh()
        for ins in sorted(insights, key=lambda i: -i.score)[:6]:
            print(f"[INTEL] {ins.severity:>8} {ins.title}")
        if gw is not None:          # written now, so the first scheduler pass after `serve` has no model work to do
            s.commit()
            (IntelligenceService(s, gw, vm=vm) if vm is not None else IntelligenceService(s, gw)).narrate_committing(insights)
            print(f"[LLM] written narratives: {sum(i.narrative_source == 'llm' for i in insights)} correlated finding(s)")
        if scope.is_full():
            ans = intel.analyst.ask("Is jane.doe@acme-demo.com compromised?")
            print(f"[ASK] {ans['answer']}  (tools: {', '.join(c['tool'] for c in ans['tool_calls'])})")
            rs = ReportService(s, out)
            for run in (rs.daily_exposure(vm), rs.weekly_vm(vm), rs.weekly_management_deck(vm, im, ph)):
                print(f"[REPORT] {run.kind}: {run.path}")
        else:                       # the CISO's own reports, built from the same figures as the Dome Score screen
            from soc_platform.reporting.builder import STANDARD, build_report

            s.commit()
            for tid in ("cyberdome_ciso_weekly", "cyberdome_board_monthly"):
                rep = build_report(s, reg, {"id": tid, **STANDARD[tid]}, out, llm=gw, by="agent:demo")
                print(f"[REPORT] {rep['title']} ({rep['format']}, {len(rep['sections'])} sections, {rep['writer']})")
        verified = AuditLog(s).verify()
        AuditLog(s).save_checkpoint(verified)          # as the hourly self-check does: the CISO view shows the chain checked
        print("[AUDIT]", verified)


def _inside(path: Path, *roots: Path) -> bool:
    p = path.resolve()
    return any(p == r.resolve() or r.resolve() in p.parents for r in roots)


def _server_running(host: str, port: int) -> bool:
    import socket

    with socket.socket() as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def cmd_reset_demo(*args: str) -> None:
    """Start the demo again from nothing, in one command: the database is emptied, raw payloads and generated reports
    are removed, then init-db and demo run. For demo and development databases only - never production."""
    import shutil

    from sqlalchemy.engine import make_url

    from soc_platform.config import get_settings

    st = get_settings()
    if st.environment == "prod":
        sys.exit("reset-demo refuses to run with SOC_ENVIRONMENT=prod")
    host, port = os.environ.get("SOC_HOST", "127.0.0.1"), int(os.environ.get("SOC_PORT", "8080"))
    if _server_running("127.0.0.1" if host in {"0.0.0.0", "::"} else host, port):  # nosec B104 - comparing, not binding
        sys.exit(f"the server is running on port {port}: stop it first (Ctrl+C in its window), then run reset-demo again")
    url = make_url(st.database_url)
    print(f"This deletes everything in {url.render_as_string(hide_password=True)}"
          f" and the files in {st.raw_payload_dir} and {st.report_output_dir}.")
    if "--yes" not in args and input("Type RESET to continue: ").strip() != "RESET":
        sys.exit("cancelled - nothing was changed")

    from soc_platform.core.db import Base

    db = _db()                                                # the engine actually in use decides how to empty it
    real = db.engine.url
    if real.get_backend_name() == "sqlite" and real.database and real.database != ":memory:":
        db.engine.dispose()
        db_file = Path(real.database)
        for f in (db_file, Path(f"{db_file}-wal"), Path(f"{db_file}-shm")):
            try:
                f.unlink(missing_ok=True)
            except PermissionError:
                sys.exit(f"{f} is in use - stop the server or any other process using it, then run reset-demo again")
    else:
        Base.metadata.drop_all(db.engine)                     # every table is registered by get_database()
        db.engine.dispose()
    for folder in (Path(st.raw_payload_dir), Path(st.report_output_dir)):
        if not folder.exists():
            continue
        if _inside(folder, Path.cwd(), ROOT):
            shutil.rmtree(folder)
        else:
            print(f"note: {folder} is outside this folder, so it was left alone - clear it yourself if needed")

    from soc_platform.core import db as dbm

    dbm._default = None                                       # a fresh engine on the fresh database
    cmd_init_db()
    cmd_demo()
    print("reset complete - start the server with: python -m soc_platform serve")


def _refuse_bad_config() -> None:
    """Typos, unknown tools or keys and broken YAML in config/connectors.yaml stop a start (they would otherwise be
    silently ignored). A live tool whose secret is missing does not: it is isolated and shown, the rest start."""
    from soc_platform.connectors.config_schema import errors
    from soc_platform.core.connector_config import startup_problems
    from soc_platform.settings_check import check_environment

    settings = check_environment()
    for pr in settings:
        print(pr, file=sys.stderr)
    if any(p.level == "error" for p in settings):
        sys.exit("settings have errors (listed above). Fix them and start again; "
                 "`python -m soc_platform config check` lists every problem with how to fix it.")
    problems = startup_problems()
    for pr in problems:
        print(pr, file=sys.stderr)
    if errors(problems):
        sys.exit("the connector configuration has errors (listed above). Fix them and start again; "
                 "`python -m soc_platform config check` lists every problem with how to fix it.")


def cmd_serve() -> None:
    """One process serves requests on one CPU core: under many analysts at once, requests queue behind each other
    (measured: 40 analysts on one process waited ~0.3 s even for /health). SOC_API_WORKERS starts several processes
    on the same port; jobs stay safe with any number of them (each takes a database lease before running)."""
    import uvicorn

    _refuse_bad_config()
    print(_sign_in_status(), flush=True)

    workers = max(1, int(os.environ.get("SOC_API_WORKERS", "1") or 1))
    uvicorn.run("soc_platform.api.app:app", host=os.environ.get("SOC_HOST", "127.0.0.1"),
                port=int(os.environ.get("SOC_PORT", "8080")), workers=workers,
                proxy_headers=False,   # X-Forwarded-For is handled by the app (SOC_TRUSTED_PROXIES, right-most hop)
                server_header=False,   # no "server: uvicorn" on every answer: the stack is not the caller's business
                # on SIGTERM (a deploy, `docker stop`) requests in flight get this long to finish, then the server stops
                # - inside the orchestrator's own grace period, so the scheduler and access log shut down cleanly
                timeout_graceful_shutdown=max(1, int(os.environ.get("SOC_SHUTDOWN_GRACE_SECONDS", "20") or 20)))


def _sign_in_status() -> str:
    """One start-up line saying how people sign in - and, when development sign-in is off, why (a server started
    without .env loaded answers the console's sign-in with 'disabled on this server' and nothing else)."""
    from soc_platform.config import get_settings

    st = get_settings()
    if st.auth_mode != "dev":
        return f"sign-in: {st.auth_mode} (Entra ID single sign-on)"
    no_secret = ("SOC_DEV_JWT_SECRET is not set - was .env loaded? (scripts\\serve_with_env.cmd or "
                 ". .\\scripts\\load_env.ps1)")
    why = [w for w, bad in ((no_secret, not st.dev_jwt_secret), ("SOC_ENVIRONMENT=prod", st.environment == "prod")) if bad]
    return ("sign-in: development sign-in OFF - " + "; ".join(why)) if why else \
        f"sign-in: development sign-in on (local browser only), Python {sys.version.split()[0]} at {sys.executable}"


def cmd_token(user: str = "analyst@acme-demo.com", roles: str = "analyst") -> None:
    from soc_platform.config import get_settings
    from soc_platform.core.auth import issue_dev_token

    st = get_settings()
    if not st.dev_jwt_secret:
        sys.exit("set SOC_DEV_JWT_SECRET first")
    print(issue_dev_token(st.dev_jwt_secret, user, roles.split(",")))


def cmd_fixtures() -> None:
    subprocess.run([sys.executable, str(ROOT / "scripts" / "build_fixtures.py")], check=True)
    subprocess.run([sys.executable, str(ROOT / "scripts" / "build_email_corpus.py")], check=True)


def cmd_scheduler(once: bool = False) -> None:
    """Run the scheduler as its own service (the server also runs one unless SOC_EMBEDDED_SCHEDULER=0). Both are
    safe together: the database decides what is due and a lease stops any job running twice at once."""
    from soc_platform import scheduler

    _refuse_bad_config()
    scheduler.run_forever(once=once)


def _store_session():
    """A database session for the configuration store, or None when the database is not reachable (the file alone
    is then what applies)."""
    from sqlalchemy.exc import SQLAlchemyError

    try:
        # get_database() creates the schema, or with SOC_SCHEMA_MANAGE=0 (a runtime role without DDL rights) only
        # checks it: a second create_all() here failed as that role and the check silently ignored the console's
        # configuration versions
        return _db().session()
    except SQLAlchemyError as exc:
        print(f"note: database not reachable ({type(exc).__name__}); using config/connectors.yaml alone", file=sys.stderr)
        return None


def _cli_principal(by: str | None):
    from soc_platform.core.auth import Principal, Role

    who = by or f"cli:{os.environ.get('USERNAME') or os.environ.get('USER') or 'operator'}"
    return Principal(who, who, frozenset({Role.AUTOMATION_ADMIN}))


def cmd_config(*args: str) -> None:
    import argparse

    ap = argparse.ArgumentParser(prog="python -m soc_platform config")
    ap.add_argument("action", choices=("check", "export", "diff", "import"))
    ap.add_argument("file", nargs="?")
    ap.add_argument("--out")
    ap.add_argument("--by", help="who proposes an import (it is approved by someone else in the console)")
    ap.add_argument("--note", default="")
    ap.add_argument("--no-env", action="store_true", help="check: do not require secrets (a build machine)")
    a = ap.parse_args(list(args))
    from soc_platform.connectors.config_schema import check_document, errors, load_file, load_yaml
    from soc_platform.core.connector_config import (
        ConfigRejected,
        ConfigStore,
        default_mode,
        describe_changes,
        manifests,
    )

    if a.action == "check":
        from soc_platform.settings_check import check_environment

        env_problems = check_environment()
        for pr in env_problems:
            print(pr)
        print(f"{sum(p.level == 'error' for p in env_problems)} error(s), "
              f"{sum(p.level == 'warning' for p in env_problems)} warning(s) in the settings (environment)")
        from soc_platform.core import capabilities

        bad = capabilities.broken()                  # installed but cannot load: the platform runs without it
        for c in bad:
            print(f"WARNING capability {c['name']}: {c['detail']} - impact: {c['impact']} - fix: {c['fix']}")
        print(f"{len(bad)} platform capability problem(s) on this host")
    ctx = _store_session()
    if a.action == "check":
        doc, problems = load_file(a.file)
        version = None
        if ctx is not None and not a.file:
            with ctx as s:
                store = ConfigStore(s)
                doc, version = store.effective(), store.active_version()
        problems += check_document(doc, manifests(), default_mode=default_mode(), check_env=not a.no_env)
        for pr in problems:
            print(pr)
        n_err = len(errors(problems))
        print(f"{n_err} error(s), {len(problems) - n_err} warning(s) in the configuration"
              + (f" (file + console version {version})" if version else ""))
        sys.exit(1 if n_err or any(p.level == "error" for p in env_problems) else 0)
    if ctx is None:
        sys.exit("export, diff and import need the database (SOC_DATABASE_URL)")
    with ctx as s:
        store = ConfigStore(s)
        if a.action == "export":
            text = store.export_yaml()
            if a.out:
                Path(a.out).write_text(text, encoding="utf-8")
                print(f"written to {a.out}")
            else:
                print(text)
            return
        if not a.file:
            sys.exit(f"config {a.action} needs a FILE")
        text = Path(a.file).read_text(encoding="utf-8")
        if a.action == "diff":
            doc, problems = load_yaml(text)
            for pr in problems:
                print(pr)
            changes = describe_changes(store.effective(), doc or {})
            for c in changes:
                print(f"{c['connector']}.{c['field']}: {c['from']!r} -> {c['to']!r}")
            print(f"{len(changes)} difference(s) from the configuration in force")
            return
        if not a.by:
            sys.exit("config import needs --by EMAIL (the proposer; someone else approves it in the console)")
        try:
            v = store.import_yaml(text, _cli_principal(a.by), a.note)
        except ConfigRejected as exc:
            for pr in exc.problems:
                print(pr)
            sys.exit(str(exc))
        s.commit()
        print(f"proposed as configuration version {v.id} ({len(v.changes)} change(s)); approve it in Integrations")


def cmd_preflight(*args: str) -> None:
    import argparse

    ap = argparse.ArgumentParser(prog="python -m soc_platform preflight")
    ap.add_argument("names", nargs="*")
    ap.add_argument("--all", action="store_true", help="every switched-on connector")
    ap.add_argument("--by")
    a = ap.parse_args(list(args))
    from soc_platform.connectors.preflight import run_preflight
    from soc_platform.connectors.registry import ConnectorRegistry
    from soc_platform.core.connector_config import ConfigStore

    ctx = _store_session()
    s = ctx.__enter__() if ctx is not None else None
    try:
        store = ConfigStore(s) if s is not None else None
        reg = store.registry() if store else ConnectorRegistry.from_file()
        names = reg.configured_names() if a.all or not a.names else a.names
        unknown = [n for n in names if n not in reg.manifests]
        if unknown:
            sys.exit(f"unknown connector(s): {', '.join(unknown)}")
        failed = 0
        for n in names:
            res = store.preflight(n, _cli_principal(a.by), registry=reg) if store else run_preflight(reg, n)
            failed += not res["ok"]
            print(f"\n{res['tool']} ({n}) - stage {res['stage_label']} - {res['verdict'].upper()}")
            for c in res["checks"]:
                print(f"  [{c['status']:>7}] {c['check']}: {c['detail']}" + (f"\n            fix: {c['fix']}" if c.get("fix") else ""))
                for st in c.get("streams", []):
                    line = f"            {st['stream']}: {st['status']}"
                    if st.get("records") is not None:
                        line += f", {st['records']} record(s), {st.get('latency_ms')} ms"
                    if st.get("volume"):
                        line += f", {st['volume']}"
                    print(line + "".join(f"\n              - {x}" for x in st.get("notes", [])))
        if s is not None:
            s.commit()
        print(f"\n{len(names) - failed} of {len(names)} ready")
        sys.exit(1 if failed else 0)
    finally:
        if ctx is not None:
            ctx.__exit__(None, None, None)


def cmd_capabilities(*args: str) -> None:
    """What each switched-on tool provides, and whether every module in scope has what it needs (plug-and-play
    readiness: connectors/capabilities.py). ``--check`` exits 1 when a module lacks a required capability."""
    import argparse
    import json

    ap = argparse.ArgumentParser(prog="python -m soc_platform capabilities")
    ap.add_argument("--check", action="store_true", help="exit 1 when a module in scope lacks a required capability")
    ap.add_argument("--json", action="store_true", help="the whole matrix as JSON")
    ap.add_argument("--config", help="a connector configuration file instead of the configuration in force")
    a = ap.parse_args(list(args))
    from soc_platform.connectors.capabilities import matrix
    from soc_platform.connectors.registry import ConnectorRegistry
    from soc_platform.core.connector_config import ConfigStore

    if a.config:
        out = matrix(ConnectorRegistry.from_file(a.config))
    else:
        ctx = _store_session()
        s = ctx.__enter__() if ctx is not None else None
        try:
            out = matrix(ConfigStore(s).registry() if s is not None else ConnectorRegistry.from_file())
        finally:
            if ctx is not None:
                ctx.__exit__(None, None, None)
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        print("Tools switched on and what they provide:")
        for c in out["connectors"]:
            print(f"  {c['label']} ({c['tool']}, stage {c['stage']}): {', '.join(c['provides']) or 'nothing declared'}")
        print("\nModules:")
        for m in out["modules"]:
            state = "ready" if m["ready"] else "NOT READY - no tool provides " + "; ".join(
                " or ".join(g) for g in m["missing_required"])
            print(f"  {m['label']} ({m['module']}): {state}")
            if m["reduced_without"]:
                print(f"      works without: {', '.join(m['reduced_without'])}")
        print("\nAll modules ready" if out["ready"] else "\nSome modules are not ready")
    if a.check and not out["ready"]:
        sys.exit(1)


def cmd_connector(*args: str) -> None:
    import argparse

    ap = argparse.ArgumentParser(prog="python -m soc_platform connector")
    ap.add_argument("action", choices=("new", "check", "validate"))
    ap.add_argument("name", help="connector name (new, check) or a definition file (validate)")
    ap.add_argument("--category")
    ap.add_argument("--tool", default="")
    ap.add_argument("--vendor", default="")
    a = ap.parse_args(list(args))
    from soc_platform.connectors import devkit

    if a.action == "validate":
        # a declared connector (connectors/declarative.py): check the definition, then read its fixtures in fake mode
        from soc_platform.connectors.declarative import DeclarativeConnector, DefinitionError, read_file

        try:
            d = read_file(Path(a.name))
        except (DefinitionError, OSError, ValueError) as exc:
            sys.exit(f"definition refused: {exc}")
        print(f"{d.connector}: {d.tool} ({d.category}) - provides " + ", ".join(
            f"{s.capability} on {s.stream}" for s in d.streams.values()))
        if d.fixtures is None:
            print("no fixtures: fake mode will return nothing (add a fixture file to try it before going live)")
            return
        from soc_platform.connectors.declarative import manifest

        m = manifest(d)
        conn = DeclarativeConnector(d, dict(m.fake_settings), m.fixture_transport())
        bad = 0
        for st in conn.streams:
            try:
                n, cursor = 0, None
                for _ in range(50):
                    page = conn.fetch_page(st, cursor)
                    n += sum(len(conn.normalize(st, r)) for r in page.records)
                    if not page.has_more:
                        break
                    cursor = page.next_cursor
                print(f"  {st}: {n} record(s) from the fixtures")
            except Exception as exc:  # noqa: BLE001 - a CLI check reports every stream's failure, then exits 1
                bad += 1
                print(f"  {st}: FAILED - {type(exc).__name__}: {exc}")
        sys.exit(1 if bad else 0)
    if a.action == "new":
        if not a.category:
            sys.exit(f"--category is required: {', '.join(devkit.CATEGORIES)}")
        try:
            files = devkit.scaffold(a.name, a.category, a.tool, a.vendor)
        except ValueError as exc:
            sys.exit(str(exc))
        print("written:\n  " + "\n  ".join(str(f) for f in files))
        print(f"next: adapt the endpoint paths and fields to the vendor's API, then run "
              f"`python -m soc_platform connector check {a.name}`")
        return
    sys.exit(devkit.check(a.name))


def cmd_audit(*args: str) -> None:
    """Verify the audit log's hash chain, and that it still contains heads shipped earlier (audit.anchor log lines):
    `audit verify [--anchor SEQ:HASH ...]`. Exit 1 on any mismatch."""
    import argparse
    import json

    from sqlalchemy import select

    from soc_platform.core.audit import AuditLog
    from soc_platform.core.models import AuditRecord

    ap = argparse.ArgumentParser(prog="python -m soc_platform audit")
    sub = ap.add_subparsers(dest="action", required=True)
    v = sub.add_parser("verify", help="recompute the chain; compare with anchored heads")
    v.add_argument("--anchor", action="append", default=[], help="SEQ:HASH from an audit.anchor log line")
    a = ap.parse_args(list(args))
    with _db().session() as s:
        out = AuditLog(s).verify()
        anchors = []
        for raw in a.anchor:
            seq, _, want = raw.partition(":")
            got = s.execute(select(AuditRecord.hash).where(AuditRecord.seq == int(seq))).scalar()
            anchors.append({"seq": int(seq), "ok": got == want.strip().lower(), "found": got is not None})
        out["anchors"] = anchors
    print(json.dumps(out, indent=1))
    if not out["ok"] or not all(x["ok"] for x in anchors):
        sys.exit(1)


def cmd_blobs(*args: str) -> None:
    import argparse
    import json

    from soc_platform.core.audit import AuditLog
    from soc_platform.core.blobstore import check_references, migrate_to_database, reencrypt

    ap = argparse.ArgumentParser(prog="python -m soc_platform blobs")
    sub = ap.add_subparsers(dest="action", required=True)
    c = sub.add_parser("check", help="every stored e-mail and report reference resolves from this host")
    c.add_argument("--sample", type=int, default=None)
    m = sub.add_parser("migrate", help="move file-store blobs into the database (idempotent)")
    m.add_argument("--delete-files", action="store_true", help="remove each file once its row is committed")
    sub.add_parser("reencrypt", help="seal legacy plaintext and re-encrypt every blob under the newest data key")
    a = ap.parse_args(list(args))
    db = _db()                       # schema created or (runtime role) checked by get_database()
    with db.session() as s:
        if a.action == "check":
            out = check_references(s, sample=a.sample)
            print(json.dumps({**out, "unreadable": out["unreadable"][:50]}, indent=1))
            if out["unreadable"]:
                sys.exit(1)
            return
        if a.action == "reencrypt":
            out = reencrypt(s)
            AuditLog(s).append(actor_type="human", actor_id=_cli_principal(None).id, event_type="blobs.reencrypted",
                               subject_type="blobs", subject_id="all",
                               payload={"database": out["database"], "file": out["file"], "unreadable": len(out["unreadable"])})
            print(json.dumps({**out, "unreadable": out["unreadable"][:50]}, indent=1))
            if out["unreadable"]:
                sys.exit(1)
            return
        out = migrate_to_database(s)
        AuditLog(s).append(actor_type="human", actor_id=_cli_principal(None).id, event_type="blobs.migrated",
                           subject_type="blobs", subject_id="all",
                           payload={"moved": out["moved"], "already": out["already"], "missing": len(out["missing"])})
    if a.delete_files:          # only now that the rows and the repointed records are committed
        out["deleted_files"] = 0
        for f in out["files"]:
            if Path(f).is_file():
                Path(f).unlink()
                out["deleted_files"] += 1
    out.pop("files", None)
    print(json.dumps({**out, "missing": out["missing"][:50]}, indent=1))
    if out["missing"]:
        sys.exit(1)


def main(argv: list[str]) -> None:
    if not argv:
        print(__doc__)
        return
    cmd, args = argv[0].replace("-", "_"), argv[1:]
    fn = globals().get(f"cmd_{cmd}")
    if fn is None:
        sys.exit(f"unknown command {argv[0]}\n{__doc__}")
    from soc_platform.core.observability import configure_logging, event, new_trace, traced

    configure_logging()
    with traced(new_trace(f"cli-{cmd}")):
        # values are not logged (an argument can hold a name or a note); the command's own audit events carry details
        event("cli.command", command=argv[0], args=[a if a.startswith("-") else "<value>" for a in args][:20],
              os_user=os.environ.get("USERNAME") or os.environ.get("USER") or "operator")
        fn(*args) if cmd != "scheduler" else fn(once="--once" in args)


if __name__ == "__main__":
    main(sys.argv[1:])
