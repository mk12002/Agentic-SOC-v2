"""AI report builder: preconfigured standard reports and reports described in plain language (U01, VM-F13, U15).

A report is a **spec**: title, audience, format (docx | pptx) and sections. Each section pairs a **data source**
(computed in code from the platform's records - the only place numbers come from) with a **writing instruction**.

* Standard reports ship as specs (``STANDARD``) and can be extended with saved specs (``ReportTemplate``).
* A custom report is described in words ("a one-page board brief on phishing and supplier risk this month"); the
  planner (LLM when configured, keyword rules otherwise) turns the request into a spec using **only** catalogue
  sources, and the user can review the plan before generating.
* Narrative per section is written by the governed LLM from that section's facts: every sentence must cite a fact
  id (F#) or it is dropped; internal identities are pseudonymised; without an LLM a deterministic writer is used.
  Figures, tables and charts never come from the model.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pptx.util import Inches
from sqlalchemy import select
from sqlalchemy.orm import Session

from soc_platform.connectors.base import ConnectorError
from soc_platform.core.models import Case, utcnow
from soc_platform.llm.gateway import BudgetExceeded, LLMGateway, model_choice, model_list
from soc_platform.reporting import charts
from soc_platform.reporting.style import guide_instruction

Facts = list[tuple[str, Any]]


# ---------------------------------------------------------------------------------------------- data sources
class Ctx:
    def __init__(self, session: Session, registry: Any, *, days: int = 30, case_id: str | None = None,
                 domains: frozenset[str] = frozenset({"*"})) -> None:
        self.s, self.reg, self.days, self.case_id, self.domains = session, registry, days, case_id, domains

    def vm(self):
        from soc_platform.domains.vulnerability.service import VulnerabilityService

        return VulnerabilityService(self.s, self.reg)


def _n(n, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def src_overview(c: Ctx) -> dict:
    from soc_platform.api.dashboards import overview

    o = overview(c.s, c.domains, days=min(c.days, 90))              # counts limited to the reader's data scope
    cs, a = o["cases"], o["actions"]
    facts: Facts = [("Open cases", cs["open"]), ("Open cases by domain", ", ".join(f"{k} {v}" for k, v in cs["open_by_domain"].items()) or "none"),
                    ("Open cases by severity", ", ".join(f"{k} {v}" for k, v in cs["open_by_severity"].items()) or "none"),
                    ("Actions awaiting approval", a["pending_approval"]), ("Actions in window", a["in_window"]),
                    ("Automation rate", f"{a['automation_rate_pct']}%"), ("Median hours to close", cs["median_hours_to_close"]),
                    ("Open correlated insights", o["insights"]["open"])]
    trend = [d for d in o["trend"] if any(d[k] for k in ("phishing", "incident", "vulnerability"))]
    chart = ({"title": "Cases opened per day", "categories": [str(d["date"]) for d in trend],
              "series": [{"name": k.capitalize(), "values": [d[k] for d in trend]} for k in ("phishing", "incident", "vulnerability")]}
             if len(trend) > 1 else charts.from_counts("Open cases by severity", cs["open_by_severity"], name="Open cases",
                                                       order=charts.SEVERITY_ORDER))
    return {"facts": facts, "chart": chart, "table": {"header": ["Date", "Phishing", "Incident", "Vulnerability"],
                                      "rows": [[d["date"], d["phishing"], d["incident"], d["vulnerability"]] for d in trend]},
            "det": lambda f: (f"There are {f['Open cases']} open cases ({f['Open cases by domain']}); {f['Actions awaiting approval']} actions await "
                              f"approval and the automation rate is {f['Automation rate']}. {f['Open correlated insights']} correlated findings are open.")}


def src_vm(c: Ctx) -> dict:
    m = c.vm().metrics()
    facts: Facts = [("Open findings", m["open"]), ("KEV-listed open findings", m["kev_open"]),
                    ("Internet-exposed open findings", m["internet_exposed_open"]), ("Findings past SLA", m["sla_breached"]),
                    ("Mean time to remediate (days)", m.get("mttr_days")), ("Asset match rate", _pct(m.get("asset_match_rate"))),
                    ("Priority mix", ", ".join(f"{k} {v}" for k, v in sorted(m["by_priority"].items())))]
    rows = [[t, v.get("open", 0), v.get("sla_breached", 0)] for t, v in sorted(m.get("per_team", {}).items())]
    chart = ({"title": "Open findings and SLA breaches by team", "categories": [r[0] for r in rows],
              "series": [{"name": "Open", "values": [r[1] for r in rows]}, {"name": "Past SLA", "values": [r[2] for r in rows]}]}
             if rows else charts.from_counts("Open findings by priority", m["by_priority"], name="Open findings"))
    return {"facts": facts, "chart": chart, "table": {"header": ["Team", "Open", "Past SLA"], "rows": rows}, "domain": "vulnerability",
            "det": lambda f: (f"{f['Open findings']} vulnerability findings are open ({f['Priority mix']}); {f['KEV-listed open findings']} are "
                              f"known-exploited (CISA KEV), {f['Internet-exposed open findings']} sit on internet-exposed assets and "
                              f"{_n(f['Findings past SLA'], 'is', 'are')} past SLA.")}


def src_vm_top(c: Ctx) -> dict:
    from soc_platform.domains.vulnerability.models import ConsolidatedFinding

    fs = sorted(c.s.execute(select(ConsolidatedFinding).where(ConsolidatedFinding.status.in_(("open", "reopened")))).scalars(),
                key=lambda f: -f.priority_score)[:10]
    facts: Facts = [(f"{f.cve} on {f.asset_name}", f"{f.priority_band}, owner {f.platform_team or 'unknown'}, SLA {f.sla_due.date() if f.sla_due else 'n/a'}"
                     + (", internet-exposed" if f.internet_exposed else "")) for f in fs]
    return {"facts": facts or [("Open findings", 0)], "domain": "vulnerability",
            "table": {"header": ["Priority", "CVE", "Asset", "Owner", "SLA due"],
                      "rows": [[f.priority_band, f.cve, f.asset_name, f.platform_team or "unknown", f.sla_due.date() if f.sla_due else ""] for f in fs]},
            "det": lambda f: "Top priorities: " + "; ".join(f"{k} ({v})" for k, v in list(f.items())[:4]) + "."}


def src_misconfig(c: Ctx) -> dict:
    from soc_platform.domains.vulnerability.misconfig import MisconfigurationService

    svc = MisconfigurationService(c.s, c.reg)
    m, items = svc.metrics(), svc.list()
    facts: Facts = [("Open cloud misconfigurations", m["open"]), ("Past SLA", m["overdue"]), ("False closures detected", m["false_closures"]),
                    ("By severity", ", ".join(f"{k} {v}" for k, v in m["by_severity"].items()) or "none")]
    return {"facts": facts, "domain": "vulnerability",
            "chart": charts.from_counts("Open cloud misconfigurations by severity", m["by_severity"], name="Open",
                                        order=charts.SEVERITY_ORDER),
            "table": {"header": ["Severity", "Rule", "Resource", "Owner", "Status"],
                      "rows": [[x["severity"], x["rule"], x["resource"], x["platform_team"] or "unknown", x["status"]] for x in items[:10]]},
            "det": lambda f: (f"{f['Open cloud misconfigurations']} cloud misconfigurations are open ({f['By severity']}); {f['Past SLA']} past SLA "
                              f"and {f['False closures detected']} claimed fixes were not confirmed by Wiz.")}


def src_phishing(c: Ctx) -> dict:
    from soc_platform.domains.phishing.service import PhishingService

    p = PhishingService(c.s, c.reg).metrics()
    ttc = p["time_to_containment_minutes"]
    facts: Facts = [("Emails reported by users (all verdicts, not all phishing)", p["reported"]),
                    ("Verdicts of the reported emails", ", ".join(f"{k} {v}" for k, v in p["verdict_mix"].items()) or "none"),
                    ("Reports auto-closed as clearly benign", p["auto_closed"]),
                    ("Auto-closed reports sampled for QA review", p["sampled_for_qa"]),
                    ("Distinct phishing campaigns (malicious or suspicious reports only)", p["campaigns"]),
                    ("Users who clicked in more than one campaign", len(p["repeat_clickers"])),
                    ("Median minutes from report to containment", ttc["median"] if ttc["median"] is not None
                     else "not measured yet (no containment action executed)")]
    return {"facts": facts, "domain": "phishing",
            "chart": charts.from_counts("Verdicts of user-reported emails", p["verdict_mix"], name="Reports",
                                        order=("malicious", "suspicious", "spam", "safe")),
            "table": {"header": ["User", "Clicks"], "rows": sorted(([u, n] for u, n in p["clickers"].items()), key=lambda r: -r[1])[:10]},
            "det": lambda f: (f"Users reported {_n(f['Emails reported by users (all verdicts, not all phishing)'], 'email')} "
                              f"({f['Verdicts of the reported emails']}); {_n(f['Distinct phishing campaigns (malicious or suspicious reports only)'], 'phishing campaign')} "
                              f"identified and {_n(f['Users who clicked in more than one campaign'], 'user')} clicked in more than one campaign.")}


def src_suppliers(c: Ctx) -> dict:
    from soc_platform.domains.phishing.supplier import SupplierMonitor

    r = SupplierMonitor(c.s).assess(days=c.days)
    facts: Facts = [(f"Supplier {n}", f"{v['status']} ({len(v['findings'])} finding(s))") for n, v in r["suppliers"].items()]
    return {"facts": facts or [("Suppliers configured", 0)], "domain": "phishing",
            "table": {"header": ["Supplier", "Finding", "Severity", "Detail"],
                      "rows": [[f["supplier"], f["type"].replace("supplier_", ""), f["severity"], f["detail"][:90]] for f in r["findings"][:10]]},
            "det": lambda f: "Supplier email risk: " + "; ".join(f"{k.replace('Supplier ', '')} {v}" for k, v in f.items()) + "."}


def src_incidents(c: Ctx) -> dict:
    from soc_platform.domains.incident.service import IncidentService

    h = IncidentService(c.s, c.reg).handover(hours=24 * c.days)
    open_cases = [x for x in c.s.execute(select(Case).where(Case.domain == "incident", Case.status != "closed")).scalars()]
    facts: Facts = [("Open incidents", h["open_total"]), ("By severity", ", ".join(f"{k} {v}" for k, v in h["open_by_severity"].items()) or "none"),
                    ("Awaiting approval", len(h["awaiting_approval"])), ("Closed in period", h["closed_this_shift"])]
    return {"facts": facts, "domain": "incident",
            "chart": charts.from_counts("Open incidents by severity", h["open_by_severity"], name="Open incidents",
                                        order=charts.SEVERITY_ORDER),
            "table": {"header": ["Severity", "Incident", "Status"], "rows": [[x.severity, x.title, x.status] for x in open_cases[:10]]},
            "det": lambda f: (f"{f['Open incidents']} incidents are open ({f['By severity']}); {f['Awaiting approval']} have actions awaiting "
                              f"approval and {f['Closed in period']} were closed in the period.")}


def src_stories(c: Ctx) -> dict:
    from soc_platform.intelligence.story import story_for_case

    crit = [x for x in c.s.execute(select(Case).where(Case.severity.in_(("critical", "high")), Case.status != "closed")).scalars()]
    seen, facts, rows = set(), [], []
    for case in sorted(crit, key=lambda x: x.severity != "critical"):
        st = story_for_case(c.s, case.id, c.reg)
        if st["fingerprint"] in seen or not st["steps"]:
            continue
        seen.add(st["fingerprint"])
        facts.append((f"Attack story: {case.title}", st["summary"]))
        rows.append([st["assessment"]["label"], case.title, len(st["steps"]), ", ".join(st["tools"][:5])])
        if len(facts) >= 4:
            break
    return {"facts": facts or [("Attack stories", "no critical or high attack activity")], "domain": "*",
            "table": {"header": ["Assessment", "Case", "Steps", "Tools"], "rows": rows},
            "det": lambda f: " ".join(str(v) for v in f.values())}


def src_story_case(c: Ctx) -> dict:
    from soc_platform.intelligence.story import story_for_case

    if not c.case_id:
        return {"facts": [("Case", "no case selected")], "table": {"header": [], "rows": []}, "det": lambda f: "No case selected."}
    st = story_for_case(c.s, c.case_id, c.reg)
    facts: Facts = [("Assessment", f"{st['assessment']['label']} ({st['assessment']['confidence']}): {st['assessment']['reason']}"),
                    ("Summary", st["summary"])]
    facts += [(f"Step {s['n']} {s['stage_name']}", f"{s['start'] or 'time n/a'} {s['title']} ({s['outcome']}; {', '.join(s['tools'])})") for s in st["steps"]]
    facts += [(f"Explanation tested: {h['hypothesis']}", f"{h['status']} - {h['reasoning']}") for h in st["hypotheses"]]
    facts += [(f"Gap: {g['stage_name']}", g["text"]) for g in st["gaps"]]
    return {"facts": facts, "domain": None,
            "table": {"header": ["When", "Stage", "What happened", "Outcome", "Tools"],
                      "rows": [[(s["start"] or "")[:16].replace("T", " "), s["stage_name"], s["title"][:80], s["outcome"], ", ".join(s["tools"])] for s in st["steps"]]},
            "det": lambda f: f["Summary"]}


def src_insights(c: Ctx) -> dict:
    from soc_platform.intelligence.models import Insight

    allins = list(c.s.execute(select(Insight).where(Insight.status.in_(("new", "acknowledged"))).order_by(Insight.score.desc())).scalars())
    ins = allins[:8]
    facts: Facts = [("Open correlated findings", len(allins))] + [(i.title, f"{i.severity} ({i.rule})") for i in ins]
    return {"facts": facts, "domain": "*",
            "table": {"header": ["Severity", "Finding", "Rule"], "rows": [[i.severity, i.title, i.rule] for i in ins]},
            "det": lambda f: (f"{len(allins)} correlated findings are open; the most serious: " + "; ".join(list(f)[1:4]) + ".") if ins else "No correlated findings are open."}


def src_risk(c: Ctx) -> dict:
    from soc_platform.intelligence.risk import RiskEngine

    top = RiskEngine(c.s).top(None, 8)
    facts: Facts = [(p.name, f"risk {p.score:.0f}/100 ({p.band}) across {', '.join(p.dimensions)}") for p in top]
    chart = ({"title": "Highest-risk users and hosts (risk score 0-100)", "categories": [p.name for p in top],
              "series": [{"name": "Risk", "values": [round(p.score) for p in top]}]} if top else None)
    return {"facts": facts or [("Risky entities", 0)], "domain": "*", "chart": chart,
            "table": {"header": ["User / host", "Risk", "Band", "Dimensions"], "rows": [[p.name, round(p.score), p.band, ", ".join(p.dimensions)] for p in top]},
            "det": lambda f: "Highest-risk users and hosts: " + "; ".join(f"{k} ({v.split(' across')[0]})" for k, v in list(f.items())[:4]) + "."}


def src_dome_score(c: Ctx) -> dict:
    from soc_platform.intelligence.dome_score import dome_score

    d = dome_score(c.s, c.reg)
    shown = [p for p in d["pillars"] if p["score"] is not None]
    facts: Facts = [("Dome Score", "no data yet" if d["score"] is None else f"{d['score']}/100 ({d['band']})")]
    facts += [(p["name"], f"{p['score']}/100 - {p['detail']}") for p in shown]
    chart = ({"title": "Dome Score pillars (0-100, higher is better)", "categories": [p["name"] for p in shown],
              "series": [{"name": "Score", "values": [p["score"] for p in shown]}]} if shown else None)
    weakest = sorted(shown, key=lambda p: (p["score"], p["key"]))[:2]
    return {"facts": facts, "domain": "*", "chart": chart,
            "table": {"header": ["Pillar", "Score", "Weight", "Points", "Measured"],
                      "rows": [[p["name"], p["score"], p["weight"], p["contribution"] if p["counted"] else "not counted",
                                p["detail"]] for p in shown]},
            "det": lambda f: (f"The Dome Score is {f['Dome Score']}"
                              + (". Weakest pillars: " + "; ".join(f"{p['name']} {p['score']}/100 ({p['detail']})"
                                                                    for p in weakest) if weakest else "") + ".")}


def src_coverage(c: Ctx) -> dict:
    from soc_platform.intelligence.attack_coverage import coverage

    cov = coverage(c.s, c.reg.enabled_names())
    s = cov["summary"]
    facts: Facts = [("Weighted ATT&CK coverage", f"{s['weighted_coverage_pct']}%"), ("Techniques covered", f"{s['covered']} of {s['techniques']}"),
                    ("Priority blind spots", s["priority_blind_spots"]), ("Single-source priority techniques", s["single_source_priority"]),
                    ("Techniques observed firing", s["firing"])]
    return {"facts": facts, "domain": None,
            "table": {"header": ["Blind spot", "Technique"], "rows": [[b["technique"], b["name"]] for b in cov["priority_blind_spots"]]
                      or [[x["technique"], f"only {', '.join(x['only'])}"] for x in cov["single_source_priority"]]},
            "det": lambda f: (f"Detection coverage is {f['Weighted ATT&CK coverage']} ({f['Techniques covered']} techniques) with "
                              f"{f['Priority blind spots']} priority blind spots and {f['Single-source priority techniques']} techniques relying on one tool.")}


def src_shadow(c: Ctx) -> dict:
    from soc_platform.intelligence.shadow_it import shadow_it_report

    r = shadow_it_report(c.reg, since=f"-{min(c.days, 30)}days")
    if not r.get("available"):
        return {"facts": [("Shadow IT", r.get("reason"))], "table": {"header": [], "rows": []}, "det": lambda f: f["Shadow IT"], "domain": "incident"}
    s = r["summary"]
    facts: Facts = [("Unsanctioned services", s["unsanctioned_services"]), ("High-risk services", s["high_risk_services"]),
                    ("Users on unsanctioned services", s["users_on_unsanctioned_services"]), ("Risky destinations reached", s["risky_destinations_reached"])]
    return {"facts": facts, "domain": "incident",
            "table": {"header": ["Service", "Risk", "Users", "Requests"], "rows": [[x["service"], x["risk"], x["users"], x["requests"]] for x in r["unsanctioned_services"][:10]]},
            "det": lambda f: (f"{f['Unsanctioned services']} unsanctioned services are in use by {f['Users on unsanctioned services']} users "
                              f"({f['High-risk services']} high-risk); {f['Risky destinations reached']} risky destinations were reached.")}


def src_compliance(c: Ctx) -> dict:
    from soc_platform.config import get_settings
    from soc_platform.reporting.compliance import build_evidence

    ev = build_evidence(c.s, get_settings(), period_days=c.days)
    facts: Facts = [("Control tests passed", f"{ev['summary']['passed']} of {ev['summary']['tests']}")]
    facts += [(t["test"], f"{t['result']} - {t['detail']}") for ctl in ev["controls"] for t in ctl["tests"] if t["result"] == "fail"]
    return {"facts": facts, "domain": "*",
            "table": {"header": ["Control", "Test", "Result"], "rows": [[ctl["control"][:40], t["test"], t["result"]] for ctl in ev["controls"] for t in ctl["tests"]]},
            "det": lambda f: f"{f['Control tests passed']} control tests passed." + (" Failures: " + "; ".join(k for k in list(f)[1:]) + "." if len(f) > 1 else "")}


def src_drift(c: Ctx) -> dict:
    from soc_platform.intelligence.drift import drift_report

    d = drift_report(c.s)

    def quality(v: dict[str, Any]) -> str:
        if v["status"] == "insufficient_data":       # no measure yet: say so, a figure here would be an empty one
            return "not enough analyst decisions yet"
        parts = [str(v["status"]).replace("_", " ")]
        if v["agreement"]["recent"] is not None:
            parts.append(f"agreement {v['agreement']['recent']}")
        if v["psi_verdicts"] is not None:
            parts.append(f"PSI {v['psi_verdicts']}")
        return "; ".join(parts)

    facts: Facts = [(f"{k.title()} verdict quality", quality(v)) for k, v in d["domains"].items()]
    return {"facts": facts, "domain": "*", "table": {"header": [], "rows": []},
            "det": lambda f: "Verdict quality against analyst decisions: " + "; ".join(f"{k}: {v.split(';')[0]}" for k, v in f.items()) + "."}


def src_connectors(c: Ctx) -> dict:
    from soc_platform.connectors.health import connector_freshness

    cs = connector_freshness(c.s, c.reg)
    bad = [x for x in cs if x["enabled"] and x["state"] in {"error", "stale", "misconfigured"}]
    facts: Facts = [("Enabled connectors", sum(1 for x in cs if x["enabled"])), ("Connectors needing attention", len(bad))]
    facts += [(x["tool"], x["state"]) for x in bad]
    return {"facts": facts, "domain": None, "table": {"header": ["Tool", "State"], "rows": [[x["tool"], x["state"]] for x in cs if x["enabled"]]},
            "det": lambda f: f"{f['Enabled connectors']} connectors are enabled; {f['Connectors needing attention']} need attention."}


def src_value(c: Ctx) -> dict:
    """The value scorecard (reporting/value.py): each benefit KPI against its baseline and target."""
    from soc_platform.reporting.value import scorecard

    sc = scorecard(c.s, days=c.days, domains=c.domains)
    fmt = lambda v, u: "-" if v is None else (f"{v:g} %" if u == "%" else f"{v:g} {u}")
    rows = [[k["label"], fmt(k["baseline"], k["unit"]), fmt(k["current"], k["unit"]), fmt(k["target"], k["unit"]),
             k["status"].replace("_", " ")] for k in sc["kpis"]]
    st = sc["statuses"]
    facts: Facts = [("KPIs on target", st["met"]), ("KPIs improving", st["improving"]),
                    ("KPIs not improved", st["not_improved"]), ("KPIs awaiting a baseline", st["no_baseline"]),
                    ("KPIs without data yet", st["no_data"]), ("Period (days)", sc["period_days"])]
    return {"facts": facts, "table": {"header": ["KPI", "Baseline", "Now", "Target", "Status"], "rows": rows}, "domain": "*",
            "det": lambda f: (f"Over the last {f['Period (days)']} days, {_n(f['KPIs on target'], 'KPI is', 'KPIs are')} on target "
                              f"and {f['KPIs improving']} improving; {f['KPIs not improved']} not improved, "
                              f"{f['KPIs awaiting a baseline']} awaiting a baseline and {f['KPIs without data yet']} without data yet.")}


# ---------------------------------------------------------------------------------------------- CyberDome (NAM build)
# The CISO's own sections: the same document as the Dome Score screen (intelligence/ciso.py), read once per report.
def _ciso(c: Ctx) -> dict:
    if getattr(c, "_ciso_doc", None) is None:
        from soc_platform.config import get_settings
        from soc_platform.intelligence.ciso import ciso, health_tools

        st = get_settings()
        names = set(c.reg.enabled_names()) if c.reg is not None else set()
        c._ciso_doc = ciso(c.s, c.reg, health_tools=health_tools(names), settings=st,
                           model_on=st.llm_provider != "none")
    return c._ciso_doc


def src_posture(c: Ctx) -> dict:
    p = _ciso(c)["posture"]
    mv = p.get("movement")
    facts: Facts = [("Dome Score", "not measured" if p["score"] is None else p["score"]), ("Band", p["band"] or "not measured"),
                    ("Formula", f"{p['formula_version']} ({p['weights_status']})"),
                    ("Change", "no earlier day stored" if not mv else f"{mv['change']:+g} since {mv['since']}"),
                    ("Domains measured", f"{len(p['measured_domains'])} of {len(p['domains'])}")]
    facts += [(f"Raise: {lv['action']}", f"up to +{lv['gain']:g} points") for lv in p["levers"][:3]]
    scores = {d["label"]: d["score"] for d in p["domains"] if d["measured"]}
    return {"facts": facts, "domain": "*",
            "chart": charts.from_counts("Dome Score by domain", scores, name="Score") if scores else None,
            "table": {"header": ["Domain", "Weight", "Score", "Note"],
                      "rows": [[d["label"], d["weight"], "-" if d["score"] is None else d["score"], d["reason"] or ""]
                               for d in p["domains"]]},
            "det": lambda f: (f"The Dome Score is {f['Dome Score']} ({f['Band']}, formula {f['Formula']}); change: {f['Change']}. "
                              f"{f['Domains measured']} domains are measured.")}


def src_control_coverage(c: Ctx) -> dict:
    cov = _ciso(c)["coverage"]
    if not cov.get("available"):
        return {"facts": [("Control coverage", cov.get("reason") or "not available")], "domain": None,
                "table": {"header": ["Device", "Short of"], "rows": []},
                "det": lambda f: f"Control coverage: {f['Control coverage']}"}
    facts: Facts = [("Devices in the baseline", cov["baseline"]["devices"]), ("Fully covered", f"{cov['coverage_percent']}%"),
                    ("Devices short of a control", cov["devices_short_count"])]
    facts += [(f"{x['label']} coverage", "-" if x["covered_percent"] is None else f"{x['covered_percent']}%") for x in cov["controls"]]
    return {"facts": facts, "domain": None,
            "chart": charts.from_counts("Coverage per control (%)", {x["label"]: x["covered_percent"] or 0 for x in cov["controls"]}, name="%"),
            "table": {"header": ["Device", "Short of"], "rows": [[r["name"], ", ".join(m["label"] for m in r["missing"])] for r in cov["devices_short"]]},
            "det": lambda f: (f"{f['Fully covered']} of the {f['Devices in the baseline']} devices in the baseline carry every expected "
                              f"control; {f['Devices short of a control']} are short of at least one.")}


def src_tool_health(c: Ctx) -> dict:
    h = _ciso(c)["tool_health"]
    facts: Facts = [("Tools watched", len(h["tools"])), ("Critical findings", h["counts"]["critical"]),
                    ("Warning findings", h["counts"]["warning"])]
    facts += [(f["title"], f["severity"]) for f in h["findings"][:4]]
    return {"facts": facts, "domain": None,
            "table": {"header": ["Tool", "Status", "Headline"], "rows": [[t["tool"], t["status"].replace("_", " "), t["headline"]] for t in h["tools"]]},
            "det": lambda f: (f"{f['Tools watched']} tools are watched: {f['Critical findings']} critical and "
                              f"{f['Warning findings']} warning findings on the tools themselves.")}


def src_data_protection(c: Ctx) -> dict:
    d = _ciso(c)["dlp"]
    w = d["week"]
    facts: Facts = [("DLP alerts", d["alerts"]), ("Awaiting a person", d["awaiting_a_person"]),
                    ("With personal data", d["personal_data_alerts"]), ("Open DLP cases", d["open_cases"])]
    if w.get("available"):
        facts += [(f"Alerts in the last {w['days']} days", w["alerts"]), ("The week before", w["previous"]),
                  ("Needing a person this week", "-" if w["needs_a_person_percent"] is None else f"{w['needs_a_person_percent']}%")]
    facts += [(f"Rule to tune: {r['rule']}", f"{r['benign_percent']}% closed as benign") for r in d["noisy_rules"][:3]]
    return {"facts": facts, "domain": "dlp",
            "chart": charts.from_counts("DLP alerts by computed outcome", d["by_computed"], name="Alerts"),
            "table": {"header": ["Person", "Escalated", "Personal data", "Risky sign-in", "Privileged"],
                      "rows": [[p["name"], p["escalated"], p["personal_data"], "yes" if p["risky_sign_in"] else "no",
                                "yes" if p["privileged"] else "no"] for p in d["people"]]},
            "det": lambda f: (f"{f['DLP alerts']} DLP alerts are on record; {f['Awaiting a person']} await a person, "
                              f"{f['With personal data']} involve personal data and {f['Open DLP cases']} cases are open.")}


def src_ai_autonomy(c: Ctx) -> dict:
    doc = _ciso(c)
    types, g = doc["autonomy"]["decision_types"], doc["governance"]
    facts: Facts = [("Model", g["model"]), ("Decision types", len(types)),
                    ("At recommend stage", sum(t["stage"] == "recommend" for t in types)),
                    ("Model calls in 30 days", g["model_calls_30d"]),
                    ("Uncited statements removed in 30 days", g["model_statements_removed_30d"]), ("Rule", doc["autonomy"]["rule"])]
    return {"facts": facts, "domain": "*",
            "table": {"header": ["Decision type", "Stage", "AI decisions", "AI agreement", "Target"],
                      "rows": [[t["label"], t["stage"], t["ai_decisions"],
                                "-" if t.get("agreement_percent") is None else f"{t['agreement_percent']}%",
                                f"{t['target']['agreement_percent']}% over {t['target']['min_sample']}" if t["target"] else "not set"]
                               for t in types]},
            "det": lambda f: (f"The model is {f['Model']}. {f['At recommend stage']} of {f['Decision types']} decision types are at the "
                              f"recommend stage. {f['Rule']}")}


def src_changes(c: Ctx) -> dict:
    ch = _ciso(c)["changes"]
    facts: Facts = [("Tools exporting their configuration", len(ch["exporting_tools"])),
                    ("Unplanned changes in 7 days", ch["unplanned_7d"]), ("Changes in progress", len(ch["in_progress"]))]
    return {"facts": facts, "domain": None,
            "table": {"header": ["Tool", "When", "Items changed", "Recorded change"],
                      "rows": [[x["tool"], x["at"][:16].replace("T", " "), x["diff"]["count"], "yes" if x["planned"] else "no"]
                               for x in ch["recent"]]},
            "det": lambda f: (f"{f['Tools exporting their configuration']} tools export their configuration; "
                              f"{f['Unplanned changes in 7 days']} unplanned changes in the last 7 days.")}


def src_governance(c: Ctx) -> dict:
    g = _ciso(c)["governance"]
    a = g["audit"]
    facts: Facts = [("Audit events", a["events"]),
                    ("Audit chain", "not verified yet" if a["verified"] is None else "intact" if a["verified"] else "BROKEN"),
                    ("Verified up to event", a["verified_up_to"] or "-"), ("Approvals waiting", g["approvals_waiting"]),
                    ("Automated actions", "halted (kill switch)" if g["kill_switch"] else "allowed by the policy"),
                    ("Autonomy policy version", g["autonomy_policy_version"] or "default")]
    return {"facts": facts, "domain": "*", "table": {"header": ["Control", "State"], "rows": [[k, str(v)] for k, v in facts]},
            "det": lambda f: (f"The audit trail holds {f['Audit events']} events; chain {f['Audit chain']}. "
                              f"{f['Approvals waiting']} approvals are waiting; automated actions: {f['Automated actions']}.")}


SOURCES: dict[str, tuple[str, str, Callable[[Ctx], dict]]] = {
    "posture": ("Dome Score", "the posture score, its domains, why it moved and what raises it", src_posture),
    "control_coverage": ("Control coverage", "devices with every expected control, and those short", src_control_coverage),
    "tool_health": ("Tool health", "agents, certificates, sync jobs of the security tools", src_tool_health),
    "data_protection": ("Data protection", "DLP alerts, personal data, cases, people, rules to tune", src_data_protection),
    "ai_autonomy": ("AI decisions", "decision types, stages, agreement, the model's use", src_ai_autonomy),
    "config_changes": ("Configuration changes", "recorded and unplanned changes to the tools", src_changes),
    "governance": ("Governance", "audit chain, approvals, kill switch, autonomy policy", src_governance),
    "overview": ("SOC overview", "cases, approvals, automation rate, trend", src_overview),
    "dome_score": ("Dome Score", "posture score 0-100 by pillar, with the weights in force", src_dome_score),
    "vulnerability_posture": ("Vulnerability posture", "open findings, KEV, exposure, SLA, per team", src_vm),
    "top_vulnerabilities": ("Top vulnerabilities", "highest-priority findings with owners", src_vm_top),
    "cloud_misconfigurations": ("Cloud misconfigurations", "Wiz issues, SLA, false closures", src_misconfig),
    "phishing": ("Reported phishing", "volume, verdicts, campaigns, clickers, containment", src_phishing),
    "supplier_risk": ("Supplier email risk", "vendor compromise, impersonation, payment diversion", src_suppliers),
    "incidents": ("Incidents", "open incidents by severity, approvals, closures", src_incidents),
    "attack_stories": ("Attack stories", "reconstructed chains for critical/high cases", src_stories),
    "case_story": ("Incident narrative", "attack story of one case (post-incident report)", src_story_case),
    "correlated_findings": ("Correlated findings", "cross-domain insights", src_insights),
    "risk": ("Highest-risk users and hosts", "explainable fused risk", src_risk),
    "detection_coverage": ("Detection coverage", "ATT&CK coverage and blind spots", src_coverage),
    "shadow_it": ("Shadow IT", "unsanctioned services and risky destinations", src_shadow),
    "compliance": ("Control evidence", "compliance control tests", src_compliance),
    "verdict_quality": ("Verdict quality", "agreement with analysts, drift", src_drift),
    "integrations": ("Integration health", "connector freshness", src_connectors),
    "value": ("Value scorecard", "benefit KPIs against baseline and target", src_value),
}

STANDARD: dict[str, dict[str, Any]] = {
    "cyberdome_board_monthly": {"title": "CyberDome monthly report to the board", "audience": "board", "format": "pptx", "days": 30,
                                "description": "The Dome Score, data protection, control coverage and assurance, in business terms.",
                                "sections": [{"source": "posture", "instruction": "Headline the posture score, what moved it and what the board should know."},
                                             {"source": "data_protection", "instruction": "Explain data-leak exposure, personal data and how it is handled, without jargon."},
                                             {"source": "control_coverage", "instruction": "Say whether every device is protected and what is being fixed."},
                                             {"source": "ai_autonomy", "instruction": "Explain what the AI decides, what people decide, and how it is checked."},
                                             {"source": "governance", "instruction": "State assurance: audit trail, approvals, controls on automation."},
                                             {"source": "value", "instruction": "Report the benefits against baseline and target, plainly, including any not met."}]},
    "cyberdome_ciso_weekly": {"title": "CyberDome weekly CISO brief", "audience": "CISO", "format": "docx", "days": 7,
                              "description": "What moved the Dome Score this week, what to fix first, what needs a decision.",
                              "sections": [{"source": "posture", "instruction": "Lead with the score, why it moved and the three things that raise it most."},
                                           {"source": "data_protection", "instruction": "Summarise the DLP week and who needs attention first."},
                                           {"source": "control_coverage", "instruction": "Name the devices to fix first."},
                                           {"source": "tool_health", "instruction": "Call out any tool that is failing or about to."},
                                           {"source": "config_changes", "instruction": "Flag unplanned changes to the tools."},
                                           {"source": "ai_autonomy", "instruction": "State the AI's agreement with analysts and any stage change to decide."},
                                           {"source": "governance", "instruction": "Note approvals waiting and the audit chain's state."}]},
    "board_monthly": {"title": "Monthly security report to the board", "audience": "board", "format": "pptx", "days": 30,
                      "description": "Business-level risk, incidents, exposure and control health for directors.",
                      "sections": [{"source": "overview", "instruction": "Headline the overall security posture in business terms."},
                                   {"source": "dome_score", "instruction": "State the Dome Score and which pillars hold it down."},
                                   {"source": "attack_stories", "instruction": "Explain the most serious attacks and their business impact without jargon."},
                                   {"source": "vulnerability_posture", "instruction": "Summarise exposure and whether remediation is on track."},
                                   {"source": "phishing", "instruction": "Describe the phishing threat and user behaviour."},
                                   {"source": "supplier_risk", "instruction": "Flag any third-party risk the board should know about."},
                                   {"source": "compliance", "instruction": "State control assurance in one or two sentences."},
                                   {"source": "value", "instruction": "Report the benefits against baseline and target, plainly, including any not met."}]},
    "ciso_weekly": {"title": "CISO weekly brief", "audience": "CISO", "format": "docx", "days": 7,
                    "description": "What happened this week, what needs a decision, where we are exposed.",
                    "sections": [{"source": "overview", "instruction": "Lead with what changed and what needs a decision."},
                                 {"source": "correlated_findings", "instruction": "Prioritise the correlated findings."},
                                 {"source": "attack_stories", "instruction": "Summarise each attack story in two sentences."},
                                 {"source": "risk", "instruction": "Name who and what needs attention first and why."},
                                 {"source": "detection_coverage", "instruction": "Call out blind spots worth investing in."},
                                 {"source": "integrations", "instruction": "Note any data-source problems affecting confidence."},
                                 {"source": "value", "instruction": "State which benefit KPIs moved this week and any off track."}]},
    "vm_weekly": {"title": "Weekly vulnerability management report", "audience": "platform teams and IT leadership", "format": "docx", "days": 7,
                  "description": "Exposure, priorities, owners, SLA and cloud misconfigurations.",
                  "sections": [{"source": "vulnerability_posture", "instruction": "Summarise exposure and SLA performance."},
                               {"source": "top_vulnerabilities", "instruction": "Explain why the top items are prioritised and who owns them."},
                               {"source": "cloud_misconfigurations", "instruction": "Summarise cloud posture and false closures."}]},
    "phishing_monthly": {"title": "Monthly phishing and awareness report", "audience": "security awareness and HR", "format": "docx", "days": 30,
                         "description": "Reported mail, campaigns, repeat clickers and supplier risk.",
                         "sections": [{"source": "phishing", "instruction": "Describe the month's phishing activity and response speed."},
                                      {"source": "supplier_risk", "instruction": "Summarise supplier impersonation and payment-fraud attempts."},
                                      {"source": "risk", "instruction": "Identify users who need targeted awareness, without blame."}]},
    "incident_postmortem": {"title": "Post-incident report", "audience": "incident review board", "format": "docx", "days": 30, "needs_case": True,
                            "description": "Timeline, root cause, what worked, gaps and actions for one incident.",
                            "sections": [{"source": "case_story", "instruction": "Write the incident narrative: what happened, how it was detected, impact, what was tested and ruled out, gaps, and follow-up actions."}]},
    "compliance_quarterly": {"title": "Quarterly control assurance report", "audience": "audit and risk committee", "format": "docx", "days": 90,
                             "description": "Control tests, verdict quality and integration health.",
                             "sections": [{"source": "compliance", "instruction": "Report control test results and any failures with remediation."},
                                          {"source": "verdict_quality", "instruction": "Explain how AI verdict quality is monitored and its current state."},
                                          {"source": "integrations", "instruction": "State data-source health."}]},
    "soc_daily": {"title": "SOC daily situation report", "audience": "SOC team", "format": "docx", "days": 1,
                  "description": "Queue, approvals, top findings and shadow IT for the shift.",
                  "sections": [{"source": "incidents", "instruction": "Summarise the queue and what needs approval."},
                               {"source": "correlated_findings", "instruction": "List what to look at first."},
                               {"source": "shadow_it", "instruction": "Note any risky destinations reached."}]},
}

# topic keywords (regex) -> sources; audience keywords only add defaults when the request names no topic
KEYWORDS: list[tuple[str, list[str]]] = [
    (r"vuln|patch|cve|exposure", ["vulnerability_posture", "top_vulnerabilities"]), (r"cloud|wiz|misconfig", ["cloud_misconfigurations"]),
    (r"phish|e-?mail|click", ["phishing"]), (r"supplier|vendor|third[- ]party|payment fraud", ["supplier_risk"]),
    (r"incident|breach|intrusion", ["incidents", "attack_stories"]), (r"attack|story|compromise", ["attack_stories"]),
    (r"risky|highest[- ]risk|user risk|insider", ["risk"]), (r"coverage|att&?ck|mitre|blind ?spot|detection", ["detection_coverage"]),
    (r"shadow|saas|unsanctioned", ["shadow_it"]), (r"complian|audit|control|iso|soc ?2|nist", ["compliance"]),
    (r"quality|drift|accuracy", ["verdict_quality"]), (r"connector|integration|data source", ["integrations"]),
    (r"insight|correlat|cross[- ]domain", ["correlated_findings"]), (r"overview|posture|summary|headline", ["overview"]),
]
# the NAM scope reads its own sections first (the inherited planner above is unchanged in the full scope)
NAM_KEYWORDS: list[tuple[str, list[str]]] = [
    (r"dome|posture|score|summary|headline|overview", ["posture"]), (r"dlp|data protection|leak|personal data|pan|aadhaar", ["data_protection"]),
    (r"coverage|agent|encryption|device", ["control_coverage"]), (r"health|certificate|sync", ["tool_health"]),
    (r"\bai\b|autonom|agreement|model", ["ai_autonomy"]), (r"change|drift|config", ["config_changes"]),
    (r"governance|audit|approval|assurance", ["governance"]),
]
AUDIENCE_DEFAULTS: list[tuple[str, list[str]]] = [
    (r"board|director|exec", ["overview", "attack_stories", "vulnerability_posture", "compliance"]),
    (r"ciso|leadership", ["overview", "correlated_findings", "risk"]), (r"soc|analyst|shift", ["incidents", "correlated_findings"]),
]
NAM_AUDIENCE_DEFAULTS: list[tuple[str, list[str]]] = [
    (r"board|director|exec", ["posture", "data_protection", "control_coverage", "governance"]),
    (r"ciso|leadership", ["posture", "data_protection", "control_coverage", "tool_health"]),
    (r"soc|analyst|shift", ["data_protection", "tool_health", "incidents"]),
]


def sources() -> dict[str, tuple[str, str, Callable[[Ctx], dict]]]:
    """The catalogue of this product scope (core/scope.py): sources of modules it does not offer are left out."""
    from soc_platform.core import scope

    return {k: v for k, v in SOURCES.items() if scope.source_in_scope(k)}


def _offered(spec: dict[str, Any]) -> bool:
    return all(s["source"] in sources() for s in spec["sections"])


def list_templates(session: Session) -> list[dict[str, Any]]:
    from soc_platform.reporting.models import ReportTemplate

    out = [{"id": k, "standard": True, **v} for k, v in STANDARD.items() if _offered(v)]
    for t in session.execute(select(ReportTemplate).order_by(ReportTemplate.created_at.desc())).scalars():
        out.append({**t.spec, "id": t.id, "title": t.title, "standard": False, "created_by": t.created_by})
    return out


def get_template(session: Session, tid: str) -> dict[str, Any] | None:
    from soc_platform.reporting.models import ReportTemplate

    if tid in STANDARD:
        return {"id": tid, **STANDARD[tid]} if _offered(STANDARD[tid]) else None
    t = session.get(ReportTemplate, tid)
    return {**t.spec, "id": t.id, "title": t.title} if t else None


def validate_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Normalise a user- or LLM-provided spec: catalogue sources only, bounded sizes."""
    secs = [{"source": x["source"], "title": str(x.get("title") or SOURCES[x["source"]][0])[:120],
             "instruction": str(x.get("instruction") or "")[:500]}
            for x in (spec.get("sections") or []) if isinstance(x, dict) and x.get("source") in sources()][:10]
    if not secs:
        raise ValueError("a report needs at least one section from the catalogue")
    days = spec.get("days")
    return {"title": str(spec.get("title") or "Custom report")[:160], "audience": str(spec.get("audience") or "security leadership")[:80],
            "format": spec.get("format") if spec.get("format") in {"docx", "pptx"} else "docx",
            "days": max(1, min(int(days), 365)) if isinstance(days, int) or str(days).isdigit() else 30,
            "description": str(spec.get("description") or spec.get("request") or "")[:300], "sections": secs,
            "needs_case": any(x["source"] == "case_story" for x in secs)}


def catalogue() -> list[dict[str, str]]:
    return [{"id": k, "title": v[0], "description": v[1]} for k, v in sources().items()]


# ---------------------------------------------------------------------------------------------- planning
PLAN_SYSTEM = ("You design security reports. Choose sections ONLY from the catalogue by id. Keep the number of sections "
               "proportional to the request (one-page = 2-3 sections). Respond with JSON only.")


def _plan_days(v: Any, default: int) -> int:
    """The period a planned report covers: a whole number of days within what a report supports (1-730)."""
    if isinstance(v, bool):
        return default
    try:
        n = int(v) if isinstance(v, int) or (isinstance(v, str) and v.strip().isascii() and v.strip().isdigit()) else None
    except ValueError:
        n = None
    return min(730, max(1, n)) if n else default


def plan_report(request: str, llm: LLMGateway | None) -> dict[str, Any]:
    """Turn a plain-language request into a spec using catalogue sources only."""
    req = request.strip()[:1500]
    days = 7 if re.search(r"\b(week|weekly|7 days)\b", req, re.IGNORECASE) else 1 if re.search(r"\b(today|daily|24 ?h)\b", req, re.IGNORECASE) else \
        90 if re.search(r"\b(quarter|quarterly|90 days)\b", req, re.IGNORECASE) else 30
    fmt = "pptx" if re.search(r"\b(deck|slides|presentation|pptx|powerpoint)\b", req, re.IGNORECASE) else "docx"
    if llm is not None:
        cat = "\n".join(f"- {k}: {v[0]} ({v[1]})" for k, v in sources().items() if k != "case_story")
        try:
            data = llm.complete_json("report.plan", PLAN_SYSTEM,
                                     f"CATALOGUE:\n{cat}\n\nREQUEST: {req}\n\nReturn JSON: "
                                     '{"title": "...", "audience": "...", "format": "docx|pptx", "days": 30, '
                                     '"sections": [{"source": "<catalogue id>", "title": "...", "instruction": "..."}]}', tier="small")
        except BudgetExceeded:
            data = None
        if data:
            secs = [{"source": s.get("source"), "title": str(s.get("title") or SOURCES[s["source"]][0])[:120],
                     "instruction": str(s.get("instruction") or "")[:500]}
                    for s in model_list(data.get("sections")) if isinstance(s, dict)
                    and model_choice(s.get("source"), sources(), None) not in (None, "case_story")]
            if secs:
                text = lambda k, d: data[k] if isinstance(data.get(k), str) and data[k].strip() else d
                return {"title": text("title", req[:80])[:160], "audience": text("audience", "security leadership")[:80],
                        "format": model_choice(data.get("format"), {"docx", "pptx"}, fmt),
                        "days": _plan_days(data.get("days"), days),
                        "sections": secs[:8], "planner": "llm", "request": req}
    from soc_platform.core import scope

    low = req.lower()
    full = scope.is_full()
    offered = sources()
    chosen: list[str] = []
    for rx, srcs in (KEYWORDS if full else NAM_KEYWORDS + KEYWORDS):
        if re.search(rx, low):
            chosen += [x for x in srcs if x not in chosen and x in offered]
    head = "overview" if full else "posture"
    if not chosen:
        chosen = next((srcs for rx, srcs in (AUDIENCE_DEFAULTS if full else NAM_AUDIENCE_DEFAULTS) if re.search(rx, low)),
                      ["overview", "correlated_findings", "risk"] if full else ["posture", "data_protection", "control_coverage"])
    elif re.search(r"board|director|exec", low) and head not in chosen:
        chosen = [head] + chosen                                         # boards always get the headline first
    if re.search(r"one[- ]page|brief|short|summary|quick", low):
        chosen = chosen[:3]
    audience = next((a for a in ("board", "CISO", "auditor", "SOC team", "IT") if a.lower() in req.lower()), "security leadership")
    return {"title": req[:1].upper() + req[1:80], "audience": audience, "format": fmt, "days": days, "planner": "rules", "request": req,
            "sections": [{"source": s, "title": SOURCES[s][0], "instruction": f"Summarise {SOURCES[s][1]} for the {audience}."} for s in chosen[:8]]}


# ---------------------------------------------------------------------------------------------- writing
WRITE_RULES = ("Write the section for the stated audience in clear prose (2-5 sentences). Use ONLY the facts provided; "
               "cite fact ids (F#) for every sentence; do not invent numbers.")


def _narrate(llm: LLMGateway | None, spec: dict, section: dict, data: dict, guide: str = "") -> dict[str, Any]:
    facts = [(k, "not available" if v is None else v) for k, v in data["facts"]]
    data["facts"] = facts
    evidence = [{"id": f"F{i}", "claim": f"{k}: {v}", "source": section["source"]} for i, (k, v) in enumerate(facts, 1)]
    fdict = {k: v for k, v in facts}
    if llm is not None:
        q = (f"Report '{spec['title']}' for {spec['audience']}. Section '{section.get('title') or SOURCES[section['source']][0]}'. "
             f"Instruction: {section.get('instruction') or 'summarise'}. {WRITE_RULES}{guide_instruction(guide)}")
        g = llm.grounded(f"report.section.{section['source']}", q, evidence, tier="large")
        if g.get("source") == "llm" and g.get("claims"):
            return {"text": " ".join(f"{c['text']} [{', '.join(c['evidence_ids'])}]" for c in g["claims"]), "source": "llm",
                    "evidence": evidence}
    try:
        text = data["det"](fdict)
    except (KeyError, TypeError, IndexError):
        text = "; ".join(f"{k}: {v}" for k, v in facts[:5]) + "."
    return {"text": text, "source": "deterministic", "evidence": evidence}


# ---------------------------------------------------------------------------------------------- rendering
def _short_facts(facts: list, limit: int = 4) -> list[tuple[str, Any, str]]:
    """The facts that read well as tiles: short values (numbers, small counts), in the source's order."""
    out = []
    for k, v in facts:
        s = str(v)
        if len(s) <= 10 and len(k) <= 40:
            out.append((k, v, "neutral"))
        if len(out) == limit:
            break
    return out


def _docx(path: Path, spec: dict, sections: list[dict], meta: dict) -> None:
    from soc_platform.reporting import design as D

    d = D.new_document(spec["title"])
    D.cover(d, spec["title"], f"For the {spec['audience']}  ·  last {spec['days']} day(s)",
            f"Generated {meta['at']} UTC  ·  narrative: {meta['writer']}  ·  every figure computed from the platform's records")
    for s in sections:
        D.section(d, s["title"])
        D.tiles(d, _short_facts(s["data"]["facts"]))
        D.paragraph(d, s["narrative"]["text"])
        if charts.valid(s["data"].get("chart")):
            D.picture(d, charts.to_png(s["data"]["chart"]), width_cm=15.5)
        tbl = s["data"]["table"]
        if tbl["header"] and tbl["rows"]:
            D.table(d, [str(h) for h in tbl["header"]], tbl["rows"], max_rows=25)
        rest = [(k, v) for k, v in s["data"]["facts"] if (k, v, "neutral") not in _short_facts(s["data"]["facts"])]
        if rest:
            D.table(d, ["Figure", "Value"], [[k, v] for k, v in rest], widths_cm=[7.5, 9.9])
    D.section(d, "Evidence", "Each narrative sentence cites these computed facts (section, fact number).")
    D.table(d, ["Ref", "Fact"], [[f"{s['source']} {e['id']}", e["claim"]] for s in sections for e in s["narrative"]["evidence"]],
            widths_cm=[4.2, 13.2])
    D.note(d, f"Figures are computed from the platform's records; narrative: {meta['writer']}.")
    d.save(path)


def _pptx(path: Path, spec: dict, sections: list[dict], meta: dict) -> None:

    from soc_platform.reporting import design as D

    prs = D.new_deck()
    D.title_slide(prs, spec["title"], f"For the {spec['audience']}  ·  last {spec['days']} day(s)",
                  f"Generated {meta['at']} UTC  ·  every figure computed from the platform's records  ·  {D.classification()}")
    n = 1
    for s in sections:
        n += 1
        sl = D.content_slide(prs, s["title"], spec["title"], n)
        chart = s["data"].get("chart") if charts.valid(s["data"].get("chart")) else None
        tbl = s["data"]["table"]
        left_w = Inches(5.6) if (chart or (tbl["header"] and tbl["rows"])) else Inches(12.1)
        tiles = _short_facts(s["data"]["facts"], limit=4)
        y = Inches(1.5)
        if tiles:
            D.deck_tiles(sl, tiles, Inches(0.6), y, left_w, per_row=2, h=Inches(1.15))
            y += Inches(1.35) * ((len(tiles) + 1) // 2)
        D.deck_note(sl, s["narrative"]["text"][:700], Inches(0.6), y + Inches(0.1), left_w, Inches(6.8) - y, size=13)
        if chart:
            D.deck_chart(sl, chart, Inches(6.5), Inches(1.45), Inches(6.3), Inches(5.4))
        elif tbl["header"] and tbl["rows"]:
            D.deck_table(sl, [str(h) for h in tbl["header"]], tbl["rows"][:10], Inches(6.5), Inches(1.5), Inches(6.3), font=10)
    n += 1
    end = D.content_slide(prs, "About this report", spec["title"], n)
    D.deck_note(end, (f"Every figure is computed from CyberDome's records. Narrative: {meta['writer']}; each "
                      "statement cites the figures it rests on. Generated by CyberDome."),
                Inches(0.6), Inches(1.6), Inches(12), Inches(2.0), size=16)
    prs.save(path)


# ---------------------------------------------------------------------------------------------- build
def build_report(session: Session, registry: Any, spec: dict, out_dir: str | Path, *, llm: LLMGateway | None, by: str,
                 domains: frozenset[str] = frozenset({"*"}), case_id: str | None = None,
                 denied_sources: frozenset[str] = frozenset()) -> dict[str, Any]:
    from soc_platform.core.audit import AuditLog
    from soc_platform.core.blobstore import BlobStore
    from soc_platform.domains.vulnerability.models import ReportRun

    ctx = Ctx(session, registry, days=int(spec.get("days") or 30), case_id=case_id, domains=domains)
    built, skipped, used = [], [], set()
    for sec in spec["sections"]:
        if sec["source"] not in sources():
            skipped.append({"source": sec["source"], "reason": "unknown source"})
            continue
        if sec["source"] in denied_sources:
            skipped.append({"source": sec["source"], "reason": "your role cannot include this data"})
            continue
        try:
            data = SOURCES[sec["source"]][2](ctx)
        except ConnectorError as exc:
            # a section reading a tool live (shadow IT asks Umbrella) is left out when the tool is unreachable; the
            # report itself is still produced and says what is missing
            skipped.append({"source": sec["source"], "reason": f"source unavailable: {str(exc)[:160]}"})
            continue
        dom = data.get("domain")
        if dom == "*" and "*" not in domains or dom not in (None, "*") and not ("*" in domains or dom in domains):
            skipped.append({"source": sec["source"], "reason": "outside your data scope"})
            continue
        if dom:
            used.add(dom)
        built.append({"source": sec["source"], "title": sec.get("title") or SOURCES[sec["source"]][0], "data": data,
                      "_section": sec})
    # figures were computed above, in order and on this session; only the narrative is written in parallel
    from concurrent.futures import ThreadPoolExecutor

    from soc_platform.llm.gateway import llm_concurrency
    from soc_platform.reporting.style import ReportStyleStore, use_style

    guide = ReportStyleStore(session).active().get("guide") or ""     # read here: the pool's threads have no session
    with ThreadPoolExecutor(max_workers=llm_concurrency() if llm is not None else 1) as pool:
        narratives = list(pool.map(lambda b: _narrate(llm, spec, b["_section"], b["data"], guide), built))
    for b, narrative in zip(built, narratives, strict=True):
        b["narrative"] = narrative
        del b["_section"]
    writers = {s["narrative"]["source"] for s in built}
    meta = {"at": f"{utcnow():%Y-%m-%d %H:%M}",
            # the provider's name is configuration, not something a report reader needs
            "writer": "the approved AI model, grounded on computed facts" if "llm" in writers else "deterministic templates"}
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "_", spec["title"].lower()).strip("_")[:40] or "report"
    path = out / f"{slug}_{utcnow():%Y%m%d_%H%M%S}.{spec.get('format', 'docx')}"
    with use_style(session):
        (_pptx if spec.get("format") == "pptx" else _docx)(path, spec, built, meta)
    ref = BlobStore(session).store_generated(path, f"reports/{path.name}")
    run = ReportRun(kind=f"custom:{spec.get('id') or slug}", path=ref,
                    metrics={"sections": len(built), "writer": meta["writer"], "skipped": skipped, "domains": sorted(used), "scope": sorted(domains),
                             "case_id": case_id, "title": spec["title"]}, generated_by=by)
    session.add(run)
    session.flush()
    AuditLog(session).append(actor_type="human" if not by.startswith("agent:") else "agent", actor_id=by, event_type="report.built",
                             subject_type="report", subject_id=run.id,
                             payload={"title": spec["title"], "sections": [s["source"] for s in built], "writer": meta["writer"],
                                      "planner": spec.get("planner"), "skipped": skipped})
    return {"id": run.id, "title": spec["title"], "format": spec.get("format", "docx"), "writer": meta["writer"], "skipped": skipped,
            "sections": [{"source": s["source"], "title": s["title"], "narrative": s["narrative"]["text"], "writer": s["narrative"]["source"],
                          "facts": [[k, str(v)] for k, v in s["data"]["facts"][:12]]} for s in built]}
