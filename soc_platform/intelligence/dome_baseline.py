"""Dome Score baseline: the domain weights are fixed once, at the start, so the score stays comparable over time.

The Dome Score of this build is ``posture.py``'s five domains (identity, privileged access, endpoint, data protection,
web) plus whole-score penalties; its weights and penalties are a governed document (``posture_weights.py``). This module
is the governance around that document - rules calculate, the AI analyses and challenges, people decide:

* **Manual** mode: a lead sets the five weights with sliders.
* **Autonomous** mode: the platform suggests them from a published formula over what it knows about the organisation
  (which domains a connected tool measures, the gaps in EDR / DLP / encryption coverage, risky sign-ins, the mix of
  cases, and setup answers a lead confirmed). The AI may draft the setup answers from the lead's own description; they
  count only once the lead confirms them, and only the fixed choices are kept.
* In both modes the AI reviews the weights against the evidence - why they are reasonable, and the tensions it sees -
  and answers the lead's questions. It never writes a weight: its tensions are words, every statement must cite the
  evidence, and a statement with a figure the evidence does not hold (or that proposes a value) is dropped. Code checks
  flag their own tensions too. With no model the platform writes the same analysis from the figures.
* **One lead fixes the first baseline**; the weights are then locked. A **re-baseline** is the weights document's own
  propose -> second-lead-approve flow (``posture_weights.WeightsStore``): a reason, one lead proposes (with an impact
  analysis), a *different* lead approves. Every approval is recorded here as a new baseline version (append-only).

Past scores are never rewritten. The daily snapshot (``posture.snapshot``) keeps the score as reported, each domain's
score, the penalty counts and the baseline in force; the trend shows the history recalculated under the document in
force (pure arithmetic over the stored figures), and the archive shows it as reported at the time.
"""

from __future__ import annotations

import copy
import re
from collections import Counter
from datetime import timedelta
from typing import Any

from sqlalchemy import JSON, Integer, String, select, update
from sqlalchemy.orm import Mapped, Session, mapped_column

from soc_platform.core.db import Base, BoundedText, UTCDateTime
from soc_platform.core.models import Case, new_id, utcnow
from soc_platform.intelligence.dome_score import DEFAULT_WEIGHTS, PILLARS

MIN_WEIGHT, MAX_WEIGHT, TOTAL = 5, 40, 100
FORMULA_VERSION = 1
MODES = ("manual", "autonomous")
CASE_WINDOW_DAYS = 90
MIN_CASES_FOR_MIX = 10          # fewer cases than this say nothing about where incidents happen
MAX_CONCERNS = 3
NAMES = {k: v[0] for k, v in PILLARS.items()}

# The setup questions: key -> (question, choices, several allowed)
PROFILE: dict[str, tuple[str, tuple[str, ...], bool]] = {
    "industry": ("Industry", ("finance", "healthcare", "retail", "manufacturing", "technology", "public_sector",
                              "energy", "logistics", "other"), False),
    "hosting": ("Where most systems run", ("mostly_cloud", "hybrid", "mostly_on_premises"), False),
    "concerns": (f"Main concerns (up to {MAX_CONCERNS})",
                 ("fraud", "ransomware", "data_theft", "account_takeover", "availability"), True),
    "regulated_data": ("Holds regulated personal or payment data", ("yes", "no"), False),
    "size": ("Number of staff", ("under_500", "500_to_5000", "over_5000"), False),
}
# Fixed points an answer adds to a domain before the weights are scaled to 100 (published; never from the model)
PROFILE_POINTS: dict[tuple[str, str], dict[str, int]] = {
    ("industry", "finance"): {"data_protection": 3, "identity": 3},
    ("industry", "healthcare"): {"data_protection": 3, "endpoint": 2},
    ("industry", "retail"): {"web": 2, "identity": 1, "data_protection": 1},
    ("industry", "manufacturing"): {"endpoint": 3, "privileged_access": 1},
    ("industry", "technology"): {"web": 3, "privileged_access": 2},
    ("industry", "public_sector"): {"identity": 2, "privileged_access": 2},
    ("industry", "energy"): {"endpoint": 2, "privileged_access": 2},
    ("industry", "logistics"): {"endpoint": 2, "identity": 1},
    ("hosting", "mostly_cloud"): {"web": 4, "identity": 2},
    ("hosting", "hybrid"): {"web": 2, "identity": 1},
    ("hosting", "mostly_on_premises"): {"endpoint": 3, "web": -2},
    ("concerns", "fraud"): {"identity": 3, "data_protection": 2},
    ("concerns", "ransomware"): {"endpoint": 4, "privileged_access": 2},
    ("concerns", "data_theft"): {"data_protection": 5, "identity": 1},
    ("concerns", "account_takeover"): {"identity": 4, "privileged_access": 2},
    ("concerns", "availability"): {"web": 3, "endpoint": 1},
    ("regulated_data", "yes"): {"data_protection": 4},
    ("size", "500_to_5000"): {"privileged_access": 1},
    ("size", "over_5000"): {"privileged_access": 2, "identity": 1},
}
# The capabilities whose tools feed each domain (named in the evidence; never product names)
FEEDS: dict[str, tuple[str, ...]] = {"identity": ("identity.risk_events", "identity.signins"),
                                     "privileged_access": ("pam.checkouts", "pam.elevations"),
                                     "endpoint": ("edr.inventory", "edr.alerts"),
                                     "data_protection": ("dlp.incidents", "dlp.agents", "encryption.inventory"),
                                     "web": ()}
# A statement proposing a value ("raise it to 20", "set Web at 15") is the model choosing a figure: dropped
_PROPOSES_VALUE = re.compile(r"\b(set|raise|lower|increase|decrease|reduce|cut|make|change|move|bump)\b[^.]{0,60}?"
                             r"\b(to|at|by)\s+\d", re.IGNORECASE)


class BaselineConflict(ValueError):
    """The request contradicts the baseline's state (already fixed, not fixed yet, a proposal already open)."""


class DomeBaseline(Base):
    """One fixed weights document; the newest version is in force. Never updated or deleted."""

    __tablename__ = "dome_score_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version: Mapped[int] = mapped_column(Integer, unique=True)
    kind: Mapped[str] = mapped_column(String(16))                     # initial | rebaseline
    mode: Mapped[str] = mapped_column(String(16))                     # manual | autonomous
    weights: Mapped[dict[str, Any]] = mapped_column(JSON)
    penalties: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    weights_version: Mapped[int | None] = mapped_column(Integer, nullable=True)   # the posture_weights row in force
    suggested: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    inputs: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)     # profile, facts, formula, reasons
    analysis: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    note: Mapped[str] = mapped_column(BoundedText(2000), default="")
    proposed_by: Mapped[str] = mapped_column(String(256))
    approved_by: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[Any] = mapped_column(UTCDateTime(), default=utcnow)


class DomeAnalysis(Base):
    """What the analysis said (review, answer, impact, profile draft), kept so a baseline records what the lead read."""

    __tablename__ = "dome_score_analyses"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(16))                     # review | qa | impact | profile
    weights: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    question: Mapped[str] = mapped_column(BoundedText(2000), default="")
    output: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_by: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[Any] = mapped_column(UTCDateTime(), default=utcnow)


# ----------------------------------------------------------------------------------------------- validation
def validate(weights: Any) -> list[str]:
    """A baseline's weights: a whole number for every domain, each MIN-MAX, together exactly TOTAL."""
    if not isinstance(weights, dict):
        return ["weights must be an object: domain -> whole number"]
    out = [f"{k}: unknown domain ({', '.join(PILLARS)})" for k in weights if k not in PILLARS]
    out += [f"{k}: missing - every domain needs a weight" for k in PILLARS if k not in weights]
    for k, v in weights.items():
        if k in PILLARS and (isinstance(v, bool) or not isinstance(v, int) or not MIN_WEIGHT <= v <= MAX_WEIGHT):
            out.append(f"{k}: a whole number from {MIN_WEIGHT} to {MAX_WEIGHT}")
    if not out and sum(weights.values()) != TOTAL:
        out.append(f"the weights add up to {sum(weights.values())}; together they must be exactly {TOTAL}")
    return out


def clean_profile(profile: Any) -> dict[str, Any]:
    """The confirmed setup answers, checked against the fixed choices (ValueError names every problem)."""
    if profile in (None, {}):
        return {}
    if not isinstance(profile, dict):
        raise TypeError("profile must be an object: question -> answer")
    out: dict[str, Any] = {}
    problems = []
    for k, v in profile.items():
        if k not in PROFILE:
            problems.append(f"{k}: unknown question ({', '.join(PROFILE)})")
            continue
        _, choices, multi = PROFILE[k]
        if v in (None, "", []):
            continue
        if multi:
            vals = v if isinstance(v, list) else None
            if vals is None or any(not isinstance(x, str) or x not in choices for x in vals):
                problems.append(f"{k}: a list of {', '.join(choices)}")
            elif len(set(vals)) > MAX_CONCERNS:
                problems.append(f"{k}: at most {MAX_CONCERNS}")
            else:
                out[k] = sorted(set(vals), key=choices.index)
        elif not isinstance(v, str) or v not in choices:
            problems.append(f"{k}: one of {', '.join(choices)}")
        else:
            out[k] = v
    if problems:
        raise ValueError("; ".join(problems))
    return out


def _is_lead(by: Any) -> None:
    from soc_platform.core.auth import Perm

    # how the headline figure is weighted is a person's decision: never a service key or an agent
    if by is None or by.is_service or by.is_agent or not by.can(Perm.APPROVE_POLICY) or not by.in_domain("*"):
        raise PermissionError("a lead (approve_policy) with all-domain scope fixes the Dome Score weights")


# ----------------------------------------------------------------------------------------------- the facts
def _connected(registry: Any) -> dict[str, list[str]]:
    from soc_platform.connectors import capabilities as caps

    enabled = set(registry.enabled_names()) if registry is not None else set()
    return {k: sorted({n for n in caps.tools_for(*c) if n in enabled}) if c else [] for k, c in FEEDS.items()}


def facts(s: Session, registry: Any) -> dict[str, Any]:
    """What the formula reads, each with an evidence id the analysis cites. Computed in code from the records."""
    from soc_platform.intelligence.posture import posture

    doc = posture(s)
    dom = {d["id"]: d for d in doc["domains"]}
    tools = _connected(registry)

    def factor(d: str, starts: str) -> Any:
        return next((f["value"] for f in dom[d]["factors"] if f["label"].startswith(starts)), None)

    def frac(v: Any) -> tuple[int, int] | None:      # "12 of 40" -> (12, 40)
        m = re.match(r"^(\d+) of (\d+)$", str(v or ""))
        return (int(m.group(1)), int(m.group(2))) if m else None

    devices = factor("endpoint", "Devices that should carry") or 0
    edr_short = factor("endpoint", "Devices without") or 0
    dp = [frac(f["value"]) for f in dom["data_protection"]["factors"] if f["label"].endswith("devices covered")]
    dp = [x for x in dp if x]
    dp_short, dp_total = sum(t - c for c, t in dp), sum(t for _, t in dp)
    people = factor("identity", "People in the directory") or 0
    risky = factor("identity", "People with a high-risk") or 0
    # the case window ends at the newest case, not the wall clock: replayed or quiet periods keep their data
    newest = s.execute(select(Case.created_at).where(Case.domain.in_(("dlp", "incident")))
                       .order_by(Case.created_at.desc()).limit(1)).scalars().first()
    mix: Counter[str] = Counter()
    if newest is not None:
        mix = Counter(s.execute(select(Case.domain).where(Case.domain.in_(("dlp", "incident")),
                                                          Case.created_at >= newest - timedelta(days=CASE_WINDOW_DAYS)))
                      .scalars())
    f = {"tools": tools, "measured": {k: bool(dom[k]["measured"]) for k in PILLARS},
         "devices": int(devices), "edr_short": int(edr_short), "dp_short": dp_short, "dp_total": dp_total,
         "people": int(people), "risky_people": int(risky),
         "cases_dlp": mix.get("dlp", 0), "cases_incident": mix.get("incident", 0)}
    f["evidence"] = _evidence(f)
    return f


def _evidence(f: dict[str, Any]) -> list[dict[str, Any]]:
    """The facts as numbered evidence: what the analysis may cite and the only figures it may state."""
    ev = []
    for k in PILLARS:
        t, m = f["tools"][k], f["measured"][k]
        claim = (f"{NAMES[k]} is measured" + (f" from {', '.join(t)}" if t else "") if m else
                 f"{NAMES[k]} is not measured: no connected tool feeds it yet")
        ev.append({"id": f"T-{k}", "source": "connected tools", "claim": claim})
    ev.append({"id": "X1", "source": "estate", "claim": f"{f['devices']} devices should carry the EDR agent and "
               f"{f['people']} people are in the directory"})
    ev.append({"id": "X2", "source": "control coverage", "claim":
               f"{f['edr_short']} of {f['devices']} devices have no reporting EDR agent"})
    ev.append({"id": "X3", "source": "control coverage", "claim":
               f"{f['dp_short']} of {f['dp_total']} DLP-agent and disk-encryption device checks fall short"})
    ev.append({"id": "X4", "source": "identity", "claim":
               f"{f['risky_people']} of {f['people']} people had a high-risk sign-in in the last 7 days of data"})
    total = f["cases_dlp"] + f["cases_incident"]
    ev.append({"id": "X5", "source": "cases", "claim":
               f"{f['cases_dlp']} data-protection and {f['cases_incident']} incident cases in the {CASE_WINDOW_DAYS} "
               f"days up to the newest case ({total} in all)"})
    return ev


# ----------------------------------------------------------------------------------------------- the formula
def _allocate(raw: dict[str, float]) -> dict[str, int]:
    """Scale raw points to whole weights, each MIN-MAX, together exactly TOTAL (deterministic)."""
    fixed: dict[str, float] = {}
    t: dict[str, float] = {}
    while True:
        free = [k for k in PILLARS if k not in fixed]
        if not free:
            t = {}
            break
        left = TOTAL - sum(fixed.values())
        mass = sum(raw[k] for k in free)
        t = {k: (raw[k] * left / mass if mass > 0 else left / len(free)) for k in free}
        low = [k for k in free if t[k] < MIN_WEIGHT]
        high = [k for k in free if t[k] > MAX_WEIGHT]
        if not low and not high:
            break
        for k in low:
            fixed[k] = MIN_WEIGHT
        if not low:                          # cap the over-weighted only once nothing falls below the floor
            for k in high:
                fixed[k] = MAX_WEIGHT
    exact = {k: min(MAX_WEIGHT, max(MIN_WEIGHT, v)) for k, v in {**fixed, **t}.items()}
    out = {k: int(exact[k]) for k in PILLARS}
    # whole numbers: hand out what rounding down left over by the largest remainder (ties in domain order), and
    # take back any excess from the smallest - always within MIN-MAX and to exactly TOTAL
    order = sorted(PILLARS, key=lambda k: (-(exact[k] - out[k]), list(PILLARS).index(k)))
    while sum(out.values()) < TOTAL:
        k = next(x for x in order if out[x] < MAX_WEIGHT)
        out[k] += 1
        order = order[order.index(k) + 1:] + order[:order.index(k) + 1]
    while sum(out.values()) > TOTAL:
        k = next(x for x in reversed(order) if out[x] > MIN_WEIGHT)
        out[k] -= 1
        order = [k] + [x for x in order if x != k]
    return out


def suggest(f: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    """The suggested weights and, per domain, the reasons with their points and evidence. Same inputs, same weights."""
    raw = {k: float(DEFAULT_WEIGHTS[k]) for k in PILLARS}
    why: dict[str, list[dict[str, Any]]] = {k: [{"text": "the platform's default weight, the starting point",
                                                  "points": DEFAULT_WEIGHTS[k], "evidence_ids": []}] for k in PILLARS}
    notes: list[str] = []

    def add(k: str, pts: int, text: str, ids: list[str]) -> None:
        if pts:
            raw[k] += pts
            why[k].append({"text": text, "points": pts, "evidence_ids": ids})

    if f["devices"]:
        add("endpoint", round(10 * f["edr_short"] / f["devices"]),
            f"{f['edr_short']} of {f['devices']} devices have no reporting EDR agent", ["X2"])
    if f["dp_total"]:
        add("data_protection", round(10 * f["dp_short"] / f["dp_total"]),
            f"{f['dp_short']} of {f['dp_total']} DLP-agent and encryption checks fall short", ["X3"])
    if f["people"]:
        add("identity", round(10 * f["risky_people"] / f["people"]),
            f"{f['risky_people']} of {f['people']} people had a high-risk sign-in", ["X4"])
    total = f["cases_dlp"] + f["cases_incident"]
    if total >= MIN_CASES_FOR_MIX:
        dlp, inc = f["cases_dlp"] / total, f["cases_incident"] / total
        add("data_protection", round(8 * dlp), f"{f['cases_dlp']} of {total} recent cases were data protection", ["X5"])
        add("endpoint", round(4 * inc), f"{f['cases_incident']} of {total} recent cases were incidents", ["X5"])
        add("identity", round(4 * inc), f"{f['cases_incident']} of {total} recent cases were incidents, which often "
            "start with an account", ["X5"])
    else:
        notes.append(f"Only {total} cases so far (fewer than {MIN_CASES_FOR_MIX}): where incidents happen is left out "
                     "of the suggestion.")
    for key, answer in profile.items():
        for a in (answer if isinstance(answer, list) else [answer]):
            for k, pts in PROFILE_POINTS.get((key, a), {}).items():
                add(k, pts, f"setup answer: {PROFILE[key][0].lower()} - {a.replace('_', ' ')}", [])
    for k in PILLARS:
        if not f["measured"][k]:      # no data for this domain: the minimum, whatever else applies
            raw[k] = 0.0
            why[k] = [{"text": f"no connected tool measures {NAMES[k]}: kept at the minimum", "points": 0,
                       "evidence_ids": [f"T-{k}"]}]
    raw = {k: max(0.0, v) for k, v in raw.items()}
    weights = _allocate(raw)
    return {"weights": weights, "reasons": why, "raw_points": {k: round(v, 2) for k, v in raw.items()},
            "notes": notes, "formula_version": FORMULA_VERSION,
            "limits": {"min": MIN_WEIGHT, "max": MAX_WEIGHT, "total": TOTAL}}


# ------------------------------------------------------------------------------------------- the code's checks
def rule_tensions(weights: dict[str, int], f: dict[str, Any]) -> list[dict[str, Any]]:
    """Tensions the code itself sees between the weights and the facts (always shown, model or not)."""
    out = []
    for k in PILLARS:
        m = f["measured"][k]
        if m and weights.get(k, 0) <= MIN_WEIGHT:
            out.append({"pillar": k, "text": f"{NAMES[k]} is at the minimum although it is measured.",
                        "evidence_ids": [f"T-{k}"], "by": "rule"})
        if not m and weights.get(k, 0) > MIN_WEIGHT:
            out.append({"pillar": k, "text": f"{NAMES[k]} is above the minimum but nothing measures it: it has no data, "
                        "so the other domains share its weight until a tool is connected.",
                        "evidence_ids": [f"T-{k}"], "by": "rule"})
    total = f["cases_dlp"] + f["cases_incident"]
    if total >= MIN_CASES_FOR_MIX and f["cases_dlp"] * 10 >= 4 * total and weights.get("data_protection", 0) <= 15:
        out.append({"pillar": "data_protection", "text": "Data-protection cases are a large share of recent cases while "
                    "Data protection carries a small weight.", "evidence_ids": ["X5"], "by": "rule"})
    if f["devices"] and f["edr_short"] * 10 >= f["devices"] and weights.get("endpoint", 0) <= 15:
        out.append({"pillar": "endpoint", "text": "A tenth or more of the devices lack a reporting EDR agent while "
                    "Endpoint carries a small weight.", "evidence_ids": ["X2"], "by": "rule"})
    return out


# ------------------------------------------------------------------------------------------------ the analysis
def _weight_evidence(weights: dict[str, int], suggestion: dict[str, Any] | None, mode: str) -> list[dict[str, Any]]:
    ev = []
    for k in PILLARS:
        claim = f"{NAMES[k]} weight under review: {weights[k]} of {TOTAL}"
        if suggestion:
            sw = suggestion["weights"][k]
            reasons = "; ".join(r["text"] for r in suggestion["reasons"][k])
            claim += (f" (the formula suggested {sw}: {reasons})" if sw != weights[k] or mode == "manual"
                      else f" (as the formula suggested: {reasons})")
        ev.append({"id": f"W-{k}", "source": "weights", "claim": claim})
    return ev


def _clean_tensions(raw: Any, ev: list[dict[str, Any]], question: str) -> list[dict[str, Any]]:
    """The model's tensions, kept only when they name a domain, cite evidence, state no figure the cited evidence
    lacks, and propose no value."""
    from soc_platform.llm.gateway import model_choice, model_ids, model_list, unsupported_numbers

    by_id = {e["id"]: e["claim"] for e in ev}
    out = []
    for t in model_list(raw)[:12]:
        if not isinstance(t, dict) or not isinstance(t.get("text"), str) or not t["text"].strip():
            continue
        text = t["text"].strip()[:600]
        ids = model_ids(t, set(by_id))
        pillar = model_choice(t.get("pillar"), PILLARS, None)
        if not ids or pillar is None or _PROPOSES_VALUE.search(text):
            continue
        if unsupported_numbers(text, question + " " + " ".join(by_id[i] for i in ids)):
            continue
        out.append({"pillar": pillar, "text": text, "evidence_ids": ids, "by": "ai"})
    return out


def _without_proposals(out: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """The model's summary and claims minus any sentence or claim that proposes a value for a weight."""
    claims = [c for c in out.get("claims") or [] if not _PROPOSES_VALUE.search(c.get("text", ""))]
    summary = " ".join(x for x in re.split(r"(?<=[.!?])\s+", out.get("summary") or "")
                       if x and not _PROPOSES_VALUE.search(x))
    return summary, claims


def deterministic_review(weights: dict[str, int], f: dict[str, Any], suggestion: dict[str, Any] | None,
                         mode: str) -> dict[str, Any]:
    """The platform's own analysis, from the figures: what the weights emphasise and why."""
    top = sorted(PILLARS, key=lambda k: (-weights[k], list(PILLARS).index(k)))[:3]
    summary = ("The weights put most emphasis on " + ", ".join(f"{NAMES[k]} ({weights[k]})" for k in top[:-1])
               + f" and {NAMES[top[-1]]} ({weights[top[-1]]}).")
    if suggestion and mode == "manual":
        moved = [k for k in PILLARS if weights[k] != suggestion["weights"][k]]
        summary += (f" {len(moved)} of {len(PILLARS)} differ from what the formula suggests." if moved else
                    " They match what the formula suggests.")
    claims = []
    for k in top:
        if suggestion:
            for r in [r for r in suggestion["reasons"][k] if r["evidence_ids"]][:2]:
                claims.append({"text": f"{NAMES[k]}: {r['text']}.", "kind": "fact", "evidence_ids": r["evidence_ids"]})
    if not claims:
        claims = [{"text": f"{NAMES[k]}: {'measured' if f['measured'][k] else 'not measured yet'}.", "kind": "fact",
                   "evidence_ids": [f"T-{k}"]} for k in top]
    return {"summary": summary, "claims": claims, "source": "deterministic"}


def review(gw: Any, weights: dict[str, int], f: dict[str, Any], suggestion: dict[str, Any] | None,
           mode: str) -> dict[str, Any]:
    """The AI's review of a set of weights (and the code's own checks). Changes nothing; returns words."""
    ev = f["evidence"] + _weight_evidence(weights, suggestion, mode)
    question = ("Review these Dome Score domain weights for this organisation. Explain why they are reasonable given "
                "the evidence, and name any tension between a weight and the evidence (a domain that may count too "
                "little or too much). Never propose a value for a weight: describe the tension in words and let the "
                "lead decide. Use only the evidence given.")
    out = None
    if gw is not None:
        out = gw.grounded("dome.weights_review", question, ev, extra_schema=(
            ', "tensions": [{"pillar": "' + "|".join(PILLARS) + '", "text": "...", "evidence_ids": ["X1"]}]'))
    if out is not None and out.get("source") == "llm":
        summary, claims = _without_proposals(out)
        res = {"summary": summary or deterministic_review(weights, f, suggestion, mode)["summary"],
               "claims": claims, "source": "llm", "tensions": _clean_tensions(out.get("tensions"), ev, question)}
    else:
        res = {**deterministic_review(weights, f, suggestion, mode), "tensions": []}
    res["tensions"] = rule_tensions(weights, f) + res["tensions"]
    res["evidence"] = ev
    return res


def answer(gw: Any, question: str, weights: dict[str, int], f: dict[str, Any],
           suggestion: dict[str, Any] | None, mode: str) -> dict[str, Any]:
    """A lead's question about the weights, answered only from the evidence."""
    ev = f["evidence"] + _weight_evidence(weights, suggestion, mode)
    q = (f"A security lead asks about the Dome Score domain weights: {question}\nAnswer from the evidence only. Never "
         "propose a value for a weight.")
    out = gw.grounded("dome.weights_qa", q, ev) if gw is not None else None
    if out is not None and out.get("source") == "llm":
        summary, claims = _without_proposals(out)
        return {"summary": summary, "claims": claims, "source": "llm", "evidence": ev}
    asked = [k for k in PILLARS if NAMES[k].lower().split()[0] in question.lower() or k in question.lower()]
    claims = []
    for k in asked or sorted(PILLARS, key=lambda k: -weights[k])[:2]:
        reasons = (suggestion or {}).get("reasons", {}).get(k) or []
        text = f"{NAMES[k]} is weighted {weights[k]} of {TOTAL}"
        text += (": " + "; ".join(r["text"] for r in reasons) + ".") if reasons else "."
        claims.append({"text": text, "kind": "fact", "evidence_ids": [f"W-{k}"]})
    return {"summary": "Answered by the platform from the formula's reasons.", "claims": claims,
            "source": "deterministic", "evidence": ev}


def draft_profile(gw: Any, description: str, f: dict[str, Any]) -> dict[str, Any]:
    """Setup answers drafted for the lead to confirm: by the model from the lead's description, else by the platform
    from the estate (staff numbers). Only the fixed choices survive; nothing counts until confirmed."""
    from soc_platform.llm.gateway import BudgetExceeded, model_choice, model_list

    answers: dict[str, Any] = {}
    reasons: dict[str, str] = {}
    source = "platform"
    if gw is not None and description.strip():
        listing = "\n".join(f"- {k}: {q}; choose {f'up to {MAX_CONCERNS} of' if multi else 'one of'} "
                            f"{', '.join(c)}" for k, (q, c, multi) in PROFILE.items())
        facts_text = "\n".join(e["claim"] for e in f["evidence"])
        try:
            data = gw.complete_json(
                "dome.profile_draft", "You fill in a short setup form for a security platform from what a security "
                "lead wrote about their organisation and the estate facts. Choose only from the choices listed; leave "
                "a question out when the text does not say.",
                f"QUESTIONS:\n{listing}\n\nESTATE FACTS:\n{facts_text}\n\nTHE LEAD WROTE:\n{description[:2000]}\n\n"
                'Return JSON: {"answers": {"industry": "...", "hosting": "...", "concerns": ["..."], '
                '"regulated_data": "...", "size": "..."}, "reasons": {"industry": "<one line>"}}', tier="small")
        except BudgetExceeded:
            data = None
        if isinstance(data, dict) and isinstance(data.get("answers"), dict):
            source = "llm"
            got, why = data["answers"], data.get("reasons") if isinstance(data.get("reasons"), dict) else {}
            for k, (_, choices, multi) in PROFILE.items():
                if multi:
                    vals = [x for x in model_list(got.get(k)) if isinstance(x, str) and x in choices]
                    if vals:
                        answers[k] = sorted(set(vals), key=choices.index)[:MAX_CONCERNS]
                else:
                    v = model_choice(got.get(k), choices, None)
                    if v is not None:
                        answers[k] = v
                if k in answers and isinstance(why.get(k), str):
                    reasons[k] = why[k].strip()[:300]
    if "size" not in answers and f["people"]:
        n = f["people"]
        answers["size"] = "under_500" if n < 500 else "500_to_5000" if n <= 5000 else "over_5000"
        reasons["size"] = f"{n} people in the directory"
    return {"answers": answers, "reasons": reasons, "source": source,
            "note": "A draft: check every answer - only the answers you confirm count."}


# ------------------------------------------------------------------------------------- history and the archive
def slim(doc: dict[str, Any], baseline_version: int | None = None) -> dict[str, Any]:
    """What a daily snapshot keeps of a posture document: enough to recalculate the score under other weights."""
    pens = {p["label"]: p["value"] for p in doc.get("penalties") or []}
    return {"formula_version": doc.get("formula_version"), "weights_version": doc.get("weights_version"),
            "weights": dict(doc.get("weights") or {}), "penalty_settings": copy.deepcopy(doc.get("penalty_settings")),
            "domains": {d["id"]: d["score"] for d in doc.get("domains") or []},
            "penalty_counts": {"critical_case": pens.get("Open critical cases", 0),
                               "critical_health": pens.get("Critical tool-health findings", 0)},
            "coverage_percent": doc.get("coverage_percent"), "baseline": baseline_version}


def restate(document: dict[str, Any] | None, config: dict[str, Any]) -> float | None:
    """A stored day's score under another weights document: arithmetic over its stored domain scores and penalty
    counts (None for days stored before those were kept). Data-protection penalties are inside that domain's score."""
    if not isinstance(document, dict) or not isinstance(document.get("domains"), dict) \
            or not isinstance(document.get("penalty_counts"), dict):
        return None
    W, P = config["weights"], config["penalties"]
    measured = {d: v for d, v in document["domains"].items() if v is not None and W.get(d, 0) > 0}
    if not measured:
        return None
    weighted = sum(W[d] * v for d, v in measured.items()) / sum(W[d] for d in measured)
    pen = sum(min(P[k]["cap"], P[k]["points"] * int(document["penalty_counts"].get(k) or 0))
              for k in ("critical_case", "critical_health"))
    return round(max(0.0, min(100.0, weighted - pen)))


def history(s: Session) -> dict[str, Any]:
    """The trend under the document in force (comparable), and the archive as reported at the time (never changed)."""
    from soc_platform.intelligence.models import PostureSnapshot
    from soc_platform.intelligence.posture_weights import WeightsStore

    current = WeightsStore(s).active()[0]
    trend, archive = [], []
    for r in s.execute(select(PostureSnapshot).order_by(PostureSnapshot.day)).scalars():
        doc = r.document or {}
        restated = restate(doc, current)
        trend.append({"day": r.day, "score": restated, "restated": restated is not None})
        archive.append({"day": r.day, "score": r.score, "baseline": doc.get("baseline"),
                        "weights_version": doc.get("weights_version"), "weights": doc.get("weights")})
    rebaselines = [{"version": b.version, "kind": b.kind, "day": b.created_at.date().isoformat(),
                    "approved_by": b.approved_by}
                   for b in s.execute(select(DomeBaseline).order_by(DomeBaseline.version)).scalars()]
    missing = sum(1 for t in trend if not t["restated"])
    return {"trend": trend, "archive": archive, "rebaselines": rebaselines, "weights": dict(current["weights"]),
            "note": (f"{missing} day(s) recorded before domain scores and penalty counts were kept: shown in the "
                     "archive as reported, not recalculated in the trend." if missing else None)}


# ------------------------------------------------------------------------------------------------- the store
def _public(b: DomeBaseline | None) -> dict[str, Any] | None:
    if b is None:
        return None
    return {"version": b.version, "kind": b.kind, "mode": b.mode, "weights": dict(b.weights),
            "penalties": b.penalties, "weights_version": b.weights_version, "suggested": b.suggested,
            "inputs": b.inputs, "analysis": b.analysis, "note": b.note, "proposed_by": b.proposed_by,
            "approved_by": b.approved_by, "created_at": b.created_at.isoformat()}


def _proposal(r: Any) -> dict[str, Any] | None:
    """A re-baseline proposal: a ``posture_weights`` row seen through the baseline (its ``preview`` keeps the inputs)."""
    if r is None:
        return None
    from soc_platform.intelligence.posture_weights import clean

    base = (r.preview or {}).get("baseline") or {}
    status = {"active": "approved", "superseded": "approved"}.get(r.status, r.status)
    return {"id": str(r.id), "status": status, "mode": base.get("mode", "manual"),
            "weights": clean(r.document)["weights"], "document": r.document, "suggested": base.get("suggested"),
            "inputs": base.get("inputs") or {}, "analysis": base.get("impact"), "note": r.reason,
            "proposed_by": r.proposed_by, "decided_by": r.decided_by, "decision_note": r.note,
            "created_at": r.proposed_at.isoformat(), "decided_at": r.decided_at.isoformat() if r.decided_at else None}


class BaselineStore:
    def __init__(self, session: Session) -> None:
        self.s = session

    def current_row(self) -> DomeBaseline | None:
        return self.s.execute(select(DomeBaseline).order_by(DomeBaseline.version.desc()).limit(1)).scalars().first()

    def current(self) -> dict[str, Any] | None:
        return _public(self.current_row())

    def versions(self) -> list[dict[str, Any]]:
        return [_public(b) for b in self.s.execute(select(DomeBaseline).order_by(DomeBaseline.version.desc()))
                .scalars()]

    def open_proposal(self) -> dict[str, Any] | None:
        from soc_platform.intelligence.posture_weights import WeightsStore

        return _proposal(WeightsStore(self.s).pending())

    def proposals(self, limit: int = 20) -> list[dict[str, Any]]:
        from soc_platform.intelligence.posture_weights import PostureWeights

        return [_proposal(r) for r in self.s.execute(select(PostureWeights).order_by(PostureWeights.id.desc())
                                                       .limit(limit)).scalars()]

    def record_analysis(self, kind: str, by: Any, output: dict[str, Any], *, weights: dict[str, int] | None = None,
                        question: str = "") -> str:
        row = DomeAnalysis(kind=kind, weights=copy.deepcopy(weights), question=question[:2000],
                           output={k: v for k, v in output.items() if k != "evidence"}, created_by=by.id)
        self.s.add(row)
        self.s.flush()
        return row.id

    def _analysis_for(self, analysis_id: str | None, weights: dict[str, int]) -> dict[str, Any] | None:
        """The review the lead read, if it was of these exact weights (a review of other weights is not theirs)."""
        if not analysis_id:
            return None
        a = self.s.get(DomeAnalysis, analysis_id)
        if a is None or a.kind != "review":
            raise KeyError("that analysis does not exist")
        return {"id": a.id, **a.output, "of_these_weights": a.weights == weights}

    @staticmethod
    def _inputs(mode: str, profile: dict[str, Any], f: dict[str, Any], sug: dict[str, Any] | None,
                weights: dict[str, int]) -> dict[str, Any]:
        return {"profile": profile, "facts": {k: v for k, v in f.items() if k != "evidence"},
                "formula_version": FORMULA_VERSION, "suggestion_reasons": (sug or {}).get("reasons"),
                "suggestion_notes": (sug or {}).get("notes"),
                "human_changes": ({k: {"suggested": sug["weights"][k], "chosen": weights[k]} for k in PILLARS
                                   if sug["weights"][k] != weights[k]} if sug else None)}

    @staticmethod
    def _check(by: Any, mode: str, weights: Any) -> None:
        _is_lead(by)
        if mode not in MODES:
            raise ValueError(f"mode: one of {', '.join(MODES)}")
        problems = validate(weights)
        if problems:
            raise ValueError("; ".join(problems))

    def record_version(self, *, kind: str, mode: str, weights_row: Any, suggested: dict[str, Any] | None,
                       inputs: dict[str, Any] | None, analysis: dict[str, Any] | None, note: str, proposed_by: str,
                       approved_by: str) -> DomeBaseline:
        """Append the next baseline version for the weights document now in force (never updates an earlier one)."""
        from soc_platform.intelligence.posture_weights import clean

        cur = self.current_row()
        doc = clean(weights_row.document)
        row = DomeBaseline(version=(cur.version + 1) if cur else 1, kind=kind, mode=mode, weights=doc["weights"],
                           penalties=doc["penalties"], weights_version=weights_row.id, suggested=suggested,
                           inputs=inputs or {}, analysis=analysis, note=(note or "")[:2000], proposed_by=proposed_by,
                           approved_by=approved_by)
        self.s.add(row)
        self.s.flush()
        return row

    def fix_initial(self, by: Any, *, mode: str, weights: dict[str, int], profile: Any, note: str,
                    f: dict[str, Any], analysis_id: str | None = None) -> dict[str, Any]:
        """The first baseline: one lead. The suggestion is recomputed here - never taken from the request. The
        penalties stay those in force (the draft's, or an agreed version's)."""
        from soc_platform.core.audit import AuditLog
        from soc_platform.intelligence.posture_weights import PostureWeights, WeightsStore, clean

        self._check(by, mode, weights)
        prof = clean_profile(profile)
        if self.current_row() is not None:
            raise BaselineConflict("the weights are already fixed - propose a re-baseline to change them")
        sug = suggest(f, prof) if mode == "autonomous" else None
        analysis = self._analysis_for(analysis_id, weights)
        store = WeightsStore(self.s)
        doc = clean({"weights": dict(weights), "penalties": store.active()[0]["penalties"]})
        now = utcnow()
        self.s.execute(update(PostureWeights).where(PostureWeights.status == "active").values(status="superseded")
                       .execution_options(synchronize_session=False))
        wrow = PostureWeights(status="active", document=doc, reason=(note or f"Baseline 1 ({mode})")[:2000],
                              proposed_by=by.id, proposed_at=now, decided_by=by.id, decided_at=now,
                              note="first baseline: fixed by one lead", preview={"baseline": {"mode": mode}})
        self.s.add(wrow)
        self.s.flush()
        inputs = self._inputs(mode, prof, f, sug, weights)
        row = self.record_version(kind="initial", mode=mode, weights_row=wrow, suggested=sug["weights"] if sug else None,
                                  inputs=inputs, analysis=analysis, note=note, proposed_by=by.id, approved_by=by.id)
        AuditLog(self.s).append(actor_type=by.actor_type, actor_id=by.id, event_type="dome_score.baseline_fixed",
                                subject_type="dome_score", subject_id=f"baseline:{row.version}",
                                payload={"mode": mode, "weights": weights, "suggested": row.suggested,
                                         "weights_version": wrow.id, "human_changes": inputs.get("human_changes"),
                                         "note": (note or "")[:500], "analysis": analysis and analysis.get("id")})
        return _public(row)

    def propose(self, by: Any, *, mode: str, weights: dict[str, int], profile: Any, note: str, f: dict[str, Any],
                impact: dict[str, Any]) -> dict[str, Any]:
        """A re-baseline: the weights document's proposal (a different lead approves), with the baseline's inputs."""
        from soc_platform.intelligence.posture_weights import WeightsStore

        self._check(by, mode, weights)
        prof = clean_profile(profile)
        cur = self.current_row()
        if cur is None:
            raise BaselineConflict("the weights are not fixed yet - fix the first baseline instead")
        if not (note or "").strip():
            raise ValueError("a re-baseline needs a reason")
        store = WeightsStore(self.s)
        if store.pending() is not None:
            raise BaselineConflict("a re-baseline is already waiting for a decision")
        if dict(cur.weights) == weights:
            raise ValueError("these are the weights already in force")
        sug = suggest(f, prof) if mode == "autonomous" else None
        extra = {"mode": mode, "suggested": sug["weights"] if sug else None,
                 "inputs": {**self._inputs(mode, prof, f, sug, weights), "from_version": cur.version,
                            "from_weights": dict(cur.weights)},
                 "impact": {k: v for k, v in impact.items() if k != "evidence"}, "from_version": cur.version}
        row = store.propose(by, {"weights": dict(weights), "penalties": store.active()[0]["penalties"]}, note,
                            baseline=extra)
        return _proposal(row)

    def decide(self, by: Any, proposal_id: str, *, approve: bool, note: str = "") -> dict[str, Any]:
        """A different lead approves, or any lead rejects (the proposer withdraws). Exactly once (``claim``)."""
        from soc_platform.intelligence.posture_weights import WeightsStore

        _is_lead(by)
        try:
            wid = int(proposal_id)
        except (TypeError, ValueError):
            raise KeyError("no such re-baseline proposal") from None
        store = WeightsStore(self.s)
        try:
            row = store.approve(wid, by, note) if approve else store.reject(wid, by, note or "withdrawn")
        except KeyError:
            raise KeyError("no such re-baseline proposal") from None
        except ValueError as exc:
            if "not waiting" in str(exc) or "decided by someone else" in str(exc) or "baseline changed" in str(exc):
                raise BaselineConflict(str(exc)) from exc
            raise
        return {"proposal": _proposal(row), "baseline": self.current() if approve else None}


def on_weights_approved(s: Session, row: Any, by: Any) -> None:
    """Hook from ``WeightsStore.approve``: an approved weights document is a new baseline version (initial when none
    existed - two people then agreed the first one - otherwise a re-baseline)."""
    st = BaselineStore(s)
    base = (row.preview or {}).get("baseline") or {}
    st.record_version(kind="rebaseline" if st.current_row() else "initial", mode=base.get("mode", "manual"),
                      weights_row=row, suggested=base.get("suggested"), inputs=base.get("inputs"),
                      analysis=base.get("impact"), note=row.reason, proposed_by=row.proposed_by, approved_by=by.id)


def check_still_current(s: Session, row: Any) -> None:
    """Approving a re-baseline proposed against another baseline would undo a change nobody reviewed it against."""
    base = (row.preview or {}).get("baseline")
    if not isinstance(base, dict):
        return                         # proposed before baselines were recorded: nothing to compare with
    cur = BaselineStore(s).current_row()
    if (cur.version if cur else None) != base.get("from_version"):
        raise ValueError("the baseline changed since this was proposed - propose again")


def impact(gw: Any, s: Session, old: dict[str, int], new: dict[str, int], f: dict[str, Any]) -> dict[str, Any]:
    """What a re-baseline changes: the recalculated score history under the old and the new weights."""
    from soc_platform.intelligence.models import PostureSnapshot
    from soc_platform.intelligence.posture_weights import WeightsStore

    pen = WeightsStore(s).active()[0]["penalties"]
    rows = [r.document or {} for r in s.execute(select(PostureSnapshot).order_by(PostureSnapshot.day)).scalars()]
    pairs = [(restate(x, {"weights": old, "penalties": pen}), restate(x, {"weights": new, "penalties": pen}))
             for x in rows]
    pairs = [(a, b) for a, b in pairs if a is not None and b is not None]
    ev = [{"id": f"C-{k}", "source": "weights", "claim": f"{NAMES[k]}: {old[k]} now, {new[k]} proposed"}
          for k in PILLARS]
    if pairs:
        mo, mn = round(sum(a for a, _ in pairs) / len(pairs)), round(sum(b for _, b in pairs) / len(pairs))
        ev.append({"id": "H1", "source": "score history", "claim":
                   f"Over {len(pairs)} recorded day(s) the score averages {mo} under the current weights and {mn} "
                   "under the proposed ones"})
        ev.append({"id": "H2", "source": "score history", "claim":
                   f"Latest recorded day: {pairs[-1][0]} under the current weights, {pairs[-1][1]} under the proposed "
                   "ones"})
    ev.append({"id": "H3", "source": "score history", "claim":
               f"{len(rows) - len(pairs)} recorded day(s) have no domain scores and penalty counts and cannot be "
               "recalculated"})
    question = ("Explain what this re-baseline of the Dome Score weights changes: which domains gain or lose "
                "influence and how the recalculated score history moves. Past scores as reported stay in the archive. "
                "Use only the evidence given; never propose another value.")
    out = gw.grounded("dome.rebaseline_impact", question, ev) if gw is not None else None
    if out is not None and out.get("source") == "llm":
        summary, claims = _without_proposals(out)
        return {"summary": summary, "claims": claims, "source": "llm", "evidence": ev}
    up = [k for k in PILLARS if new[k] > old[k]]
    down = [k for k in PILLARS if new[k] < old[k]]
    summary = ("More weight on " + (", ".join(NAMES[k] for k in up) or "no domain") + "; less on "
               + (", ".join(NAMES[k] for k in down) or "no domain") + ".")
    claims = [{"text": e["claim"] + ".", "kind": "fact", "evidence_ids": [e["id"]]} for e in ev if e["id"][0] == "H"]
    return {"summary": summary, "claims": claims, "source": "deterministic", "evidence": ev}
