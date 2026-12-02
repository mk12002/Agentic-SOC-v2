"""The Dome Score as pillars: the five posture domains of ``posture.py`` shown with their weight, share and points.

This build's Dome Score is ``intelligence/posture.py`` (five domains - identity, privileged access, endpoint, data
protection, web - and whole-score penalties). This module presents it the way every screen, report and the executive
view read a posture figure: one row per pillar (= domain) with the count behind it, its weight, whether it counts, its
share of the weighted mean and the points it contributes, so the headline can be recomputed by hand:

    Dome Score = round( sum(weight x pillar) / sum(weight) over the measured pillars ) - penalties, kept within 0-100.

The weights and penalties are the document in force (``posture_weights.py``), fixed once as a baseline and changed only
by a re-baseline (``dome_baseline.py``). Nothing here is written by a model.
"""

from __future__ import annotations

import copy
from typing import Any

from sqlalchemy.orm import Session

from soc_platform.core.models import utcnow
from soc_platform.intelligence.posture_weights import DEFAULT, DOMAINS, WeightsStore, clean

# pillar -> (name, CyberDome module, what it measures, formula, screen)
PILLARS: dict[str, tuple[str, str, str, str, str]] = {
    "identity": ("Identity", "Dome Graph", "people in the directory without a high-risk sign-in",
                 "people without a high-risk sign-in in the 7 days up to the newest sign-in event / people", "#/ciso"),
    "privileged_access": ("Privileged access", "Dome Graph", "privileged sessions and credential check-outs",
                          "not measured until a privileged-access tool is connected", "#/ciso"),
    "endpoint": ("Endpoint", "Dome Graph", "devices that should carry the EDR agent that do, and report",
                 "devices with a reporting EDR agent / devices that should carry one", "#/controls"),
    "data_protection": ("Data protection", "Dome Agents", "DLP agent reporting and disk encryption coverage",
                        ("mean of the DLP-agent and disk-encryption coverage, less tool-health and open-DLP-case "
                         "penalties"), "#/controls"),
    "web": ("Web (WAF)", "Dome Connect", "web application firewall posture",
            "not measured until a web-application-firewall tool is connected", "#/ciso"),
}
assert tuple(PILLARS) == DOMAINS
DEFAULT_WEIGHTS: dict[str, int] = dict(DEFAULT["weights"])
FORMULA = ("Dome Score = round( sum(weight x pillar score) / sum(weight) ), over the pillars that are measured and "
           "weighted above 0, less the whole-score penalties (open critical cases, critical tool-health findings), "
           "kept within 0-100.")


class WeightStore:
    """The pillar weights in force (read-only view of ``posture_weights``; writes go through the baseline)."""

    def __init__(self, session: Session) -> None:
        self.s = session

    def active(self) -> dict[str, int]:
        return dict(WeightsStore(self.s).active()[0]["weights"])

    def document(self) -> dict[str, Any]:
        return WeightsStore(self.s).active()[0]

    def history(self, limit: int = 30) -> list[dict[str, Any]]:
        from sqlalchemy import select

        from soc_platform.intelligence.posture_weights import PostureWeights

        rows = self.s.execute(select(PostureWeights).where(PostureWeights.status.in_(("active", "superseded")))
                              .order_by(PostureWeights.id.desc()).limit(limit)).scalars()
        return [{"id": r.id, "set_by": r.decided_by or r.proposed_by, "note": r.reason,
                 "created_at": (r.decided_at or r.proposed_at).isoformat(), "weights": clean(r.document)["weights"],
                 "status": r.status} for r in rows]


def _detail(d: dict[str, Any]) -> str:
    if not d["measured"]:
        return d.get("reason") or "Not measured"
    parts = [f"{f['label']}: {f['value']}" for f in d["factors"][:2]]
    return "; ".join(parts)


def combine(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """The pillar rows of a posture document: weight, counted, share of the weighted mean, points contributed."""
    W = doc["weights"]
    used = {d["id"]: W[d["id"]] for d in doc["domains"] if d["measured"] and W[d["id"]] > 0}
    total = sum(used.values())
    rows = []
    for d in doc["domains"]:
        name, module, what, how, link = PILLARS[d["id"]]
        share = 100 * used[d["id"]] / total if d["id"] in used else 0.0
        rows.append({"key": d["id"], "name": name, "module": module, "measures": what, "formula": how, "link": link,
                     "score": d["score"], "detail": _detail(d), "weight": W[d["id"]], "counted": d["id"] in used,
                     "share_pct": round(share, 1),
                     "contribution": round(share * d["score"] / 100, 1) if d["id"] in used else 0.0,
                     "factors": d["factors"]})
    return rows


def dome_score(s: Session, registry: Any = None, weights: dict[str, Any] | None = None) -> dict[str, Any]:
    """The score with the weights in force, or with ``weights`` (a preview: nothing is saved; penalties as in force)."""
    from soc_platform.intelligence.dome_baseline import BaselineStore
    from soc_platform.intelligence.posture import posture

    preview = weights is not None
    if preview:
        doc_in = copy.deepcopy(WeightsStore(s).active()[0])
        doc_in["weights"] = weights
        doc = posture(s, config=clean(doc_in))
    else:
        doc = posture(s)
    base = BaselineStore(s).current_row()
    return {"score": doc["score"], "band": doc["band"] or "no data", "bands": {b["band"]: b["from"] for b in doc["bands"]},
            "pillars": combine(doc), "weights": doc["weights"], "weighted_mean": doc["weighted_mean"],
            "penalties": doc["penalties"], "penalty_settings": doc["penalty_settings"],
            "baseline": ({"version": base.version, "kind": base.kind, "mode": base.mode, "approved_by": base.approved_by,
                          "created_at": base.created_at.isoformat()} if base else None),
            "locked": base is not None, "generated_at": utcnow().isoformat(), "formula": FORMULA,
            "formula_version": doc["formula_version"], "preview": preview, "default_weights": dict(DEFAULT_WEIGHTS),
            "weights_version": ({"id": doc["weights_version"], "set_by": doc["weights_source"].get("approved_by"),
                                 "created_at": doc["weights_source"].get("approved_at"), "note": ""}
                                if doc["weights_version"] else None),
            "weights_status": doc["weights_status"]}
