"""Dome Score baseline (intelligence/dome_baseline.py) over this build's five posture domains: the weights are fixed
once, at the start, so the score stays comparable. Rules calculate (a published, deterministic formula), the AI
analyses and challenges (cited words, never a weight), people decide (one lead fixes the first baseline; a re-baseline
is the weights document's proposal with a reason, approved by a second lead). Past scores are never rewritten: the
trend is recalculated from the stored domain scores and penalty counts, and the archive keeps them as reported."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from soc_platform.config import Settings
from soc_platform.connectors.registry import ConnectorRegistry
from soc_platform.core.audit import AuditLog
from soc_platform.core.auth import Principal, Role
from soc_platform.core.models import AuditRecord
from soc_platform.intelligence import dome_baseline as B
from soc_platform.intelligence.dome_score import DEFAULT_WEIGHTS, PILLARS, WeightStore, dome_score
from soc_platform.intelligence.models import PostureSnapshot
from soc_platform.intelligence.posture import snapshot as posture_snapshot
from soc_platform.intelligence.posture_weights import WeightsStore
from soc_platform.llm.gateway import Completion, LLMGateway, Provider
from soc_platform.tests.test_dome_score import _seed
from soc_platform.tests.test_watchlists import client, tok  # noqa: F401 - the module-scoped API client fixture

LENA = Principal("lena@acme-demo.com", "Lena", frozenset({Role.LEAD}))
LEO = Principal("leo@acme-demo.com", "Leo", frozenset({Role.LEAD}))
ANALYST = Principal("al@acme-demo.com", "Al", frozenset({Role.ANALYST}))
SERVICE = Principal("svc", "svc", frozenset({Role.LEAD}), is_service=True)
DLP_LEAD = Principal("dl@acme-demo.com", "Dl", frozenset({Role.LEAD}), domains=frozenset({"dlp"}))
VALID = {"identity": 20, "privileged_access": 20, "endpoint": 20, "data_protection": 25, "web": 15}
OTHER = {"identity": 25, "privileged_access": 10, "endpoint": 25, "data_protection": 35, "web": 5}


def facts(**kw):
    """Facts as the formula reads them: every domain measured, a mid-size estate, enough cases."""
    f = {"tools": {k: [f"{k}-tool"] for k in PILLARS}, "measured": dict.fromkeys(PILLARS, True), "devices": 100,
         "edr_short": 20, "dp_short": 30, "dp_total": 200, "people": 800, "risky_people": 40, "cases_dlp": 30,
         "cases_incident": 10}
    f.update(kw)
    f["evidence"] = B._evidence(f)
    return f


# =============================================================================== rules: the formula
@pytest.mark.parametrize("raw", [
    dict.fromkeys(PILLARS, 0.0),                                         # nothing at all: an even split
    {k: (1000.0 if k == "data_protection" else 0.0) for k in PILLARS},  # one domain would take everything
    {k: (0.0 if k in ("web", "privileged_access") else 10.0) for k in PILLARS},
    {k: float(i * i + 1) for i, k in enumerate(PILLARS)},
    dict.fromkeys(PILLARS, 12.5),
    {**dict.fromkeys(PILLARS, 3.0), "identity": 97.0, "endpoint": 96.0},
])
def test_weights_are_whole_numbers_each_within_the_limits_and_together_exactly_100(raw):
    w = B._allocate(raw)
    assert set(w) == set(PILLARS) and sum(w.values()) == B.TOTAL
    assert all(isinstance(v, int) and B.MIN_WEIGHT <= v <= B.MAX_WEIGHT for v in w.values())
    assert w == B._allocate(dict(raw))                                   # same inputs, same weights
    assert not B.validate(w)


def test_the_same_facts_and_answers_always_give_the_same_weights_with_their_reasons():
    prof = {"industry": "finance", "concerns": ["fraud", "data_theft"]}
    a, b = B.suggest(facts(), prof), B.suggest(facts(), dict(prof))
    assert a["weights"] == b["weights"] and not B.validate(a["weights"])
    assert a["formula_version"] == B.FORMULA_VERSION
    for k in PILLARS:                       # every domain says why, starting from the default weight
        assert a["reasons"][k][0]["points"] == DEFAULT_WEIGHTS[k]
    assert any("EDR" in r["text"] and r["evidence_ids"] == ["X2"] for r in a["reasons"]["endpoint"])
    assert any("setup answer" in r["text"] and "data theft" in r["text"] for r in a["reasons"]["data_protection"])


def test_a_domain_nothing_measures_gets_the_minimum_whatever_else_applies():
    f = facts(measured={**dict.fromkeys(PILLARS, True), "web": False}, tools={**{k: ["t"] for k in PILLARS}, "web": []})
    w = B.suggest(f, {"hosting": "mostly_cloud", "industry": "technology"})["weights"]
    assert w["web"] == B.MIN_WEIGHT
    assert B.suggest(f, {})["reasons"]["web"][0]["evidence_ids"] == ["T-web"]


def test_where_incidents_happen_counts_only_with_enough_cases():
    few = B.suggest(facts(cases_dlp=4, cases_incident=2), {})
    assert any("left out" in n for n in few["notes"])
    assert not any(r["evidence_ids"] == ["X5"] for rs in few["reasons"].values() for r in rs)
    many = B.suggest(facts(cases_dlp=90, cases_incident=10), {})
    assert many["weights"]["data_protection"] > few["weights"]["data_protection"]   # mostly DLP: it counts more


def test_each_setup_answer_adds_only_its_published_points():
    base = B.suggest(facts(), {})["raw_points"]
    ransomware = B.suggest(facts(), {"concerns": ["ransomware"]})["raw_points"]
    assert {k: round(ransomware[k] - base[k], 2) for k in PILLARS if ransomware[k] != base[k]} == \
        B.PROFILE_POINTS[("concerns", "ransomware")]


@pytest.mark.parametrize("bad", [{"industry": "banking"}, {"concerns": "fraud"}, {"nope": "x"},
                                 {"concerns": ["fraud", "ransomware", "data_theft", "availability"]},
                                 {"hosting": ["hybrid"]}, {"concerns": ["fraud", 3]}])
def test_setup_answers_outside_the_fixed_choices_are_refused(bad):
    with pytest.raises(ValueError):
        B.clean_profile(bad)


@pytest.mark.parametrize("bad", [{**VALID, "web": 16}, {**VALID, "web": 4, "identity": 21},
                                 {**VALID, "data_protection": 41, "web": 0}, {k: v for k, v in VALID.items() if k != "web"},
                                 {**VALID, "physical": 5}, {**VALID, "web": 15.0}, {**VALID, "web": True}, []])
def test_a_baselines_weights_must_cover_every_domain_within_the_limits_and_add_to_100(bad):
    assert B.validate(bad)
    assert not B.validate(VALID) and not B.validate(OTHER)


def test_the_facts_are_read_from_this_builds_records(session):
    _seed(session)
    f = B.facts(session, ConnectorRegistry.all_fake())
    assert f["measured"]["endpoint"] and f["measured"]["data_protection"] and not f["measured"]["web"]
    assert f["devices"] > 0 and f["dp_total"] > 0 and f["cases_dlp"] > 0
    assert f["tools"]["endpoint"] and f["tools"]["web"] == []
    assert {e["id"] for e in f["evidence"]} >= {"X1", "X2", "X3", "X4", "X5", "T-web"}


# =============================================================================== AI: words, never a weight
class Model(Provider):
    """Answers like a model that also tries to choose figures: a value for a weight, an invented count, an uncited
    statement, a domain that does not exist. Records what it was asked."""

    name = "fake"

    def __init__(self):
        self.asked: list[str] = []

    def complete(self, system, user, *, tier, max_tokens=None):
        self.asked.append(user)
        if "QUESTIONS:" in user:
            body = {"answers": {"industry": "banking", "hosting": "hybrid", "concerns": ["data_theft", "espionage"],
                                "regulated_data": True, "size": "over_5000"},
                    "reasons": {"hosting": "they mention both data centres and cloud"}}
        elif "re-baseline" in user:
            body = {"summary": "Data protection gains influence. Set Web to 40 instead.",
                    "claims": [{"text": "Web moves from 15 to 5", "kind": "fact", "evidence_ids": ["C-web"]}]}
        elif "A security lead asks" in user:
            body = {"summary": "Data protection counts because of the DLP cases. Lower Web to 5.",
                    "claims": [{"text": "30 data-protection and 10 incident cases", "kind": "fact",
                                "evidence_ids": ["X5"]}]}
        else:
            body = {"summary": "The weights follow the evidence. Raise Endpoint to 25 to be safe.",
                    "claims": [{"text": "30 data-protection and 10 incident cases", "kind": "fact", "evidence_ids": ["X5"]},
                               {"text": "Increase Identity to 30", "kind": "inference", "evidence_ids": ["X5"]}],
                    "tensions": [
                        {"pillar": "data_protection", "text": "Data protection may count too little given the cases.",
                         "evidence_ids": ["X5"]},
                        {"pillar": "data_protection", "text": "Bump it to 35.", "evidence_ids": ["X5"]},
                        {"pillar": "endpoint", "text": "77 devices lack an agent.", "evidence_ids": ["X2"]},
                        {"pillar": "web", "text": "The web matters a lot.", "evidence_ids": ["Z9"]},
                        {"pillar": "physical", "text": "Doors are open.", "evidence_ids": ["X1"]},
                        {"pillar": ["endpoint"], "text": "A list where a word belongs.", "evidence_ids": ["X5"]}]}
        return Completion(json.dumps(body), 300, 120, "fake-1")


def gateway(session, model=None):
    return LLMGateway(session, Settings(llm_provider="fake", llm_monthly_token_budget=1_000_000),
                      provider=model or Model(), actor=LENA)


def test_the_ai_tensions_are_cited_words_and_any_value_or_invented_figure_is_dropped(session):
    f = facts()
    out = B.review(gateway(session), VALID, f, B.suggest(f, {}), "manual")
    ai = [t for t in out["tensions"] if t["by"] == "ai"]
    assert ai == [{"pillar": "data_protection", "text": "Data protection may count too little given the cases.",
                   "evidence_ids": ["X5"], "by": "ai"}]
    assert out["source"] == "llm" and "25" not in out["summary"] and "Raise" not in out["summary"]
    assert [c["text"] for c in out["claims"]] == ["30 data-protection and 10 incident cases"]


def test_the_model_never_changes_a_weight_or_the_suggestion(session):
    f = facts()
    off = B.suggest(f, {"concerns": ["fraud"]})
    B.review(gateway(session), VALID, f, off, "autonomous")
    B.answer(gateway(session), "Why is Web low?", VALID, f, off, "autonomous")
    assert B.suggest(f, {"concerns": ["fraud"]}) == off              # the formula never reads the model
    assert WeightStore(session).active() == DEFAULT_WEIGHTS           # and nothing was saved


def test_answers_to_a_leads_question_come_from_the_evidence_and_propose_no_value(session):
    f = facts()
    out = B.answer(gateway(session), "Why does data protection count?", VALID, f, B.suggest(f, {}), "manual")
    assert out["source"] == "llm" and "Lower" not in out["summary"] and out["claims"]
    plain = B.answer(None, "Why is web weighted like that?", VALID, f, B.suggest(f, {}), "manual")
    assert plain["source"] == "deterministic" and plain["claims"][0]["text"].startswith("Web (WAF) is weighted 15")


def test_the_model_drafts_setup_answers_and_only_the_fixed_choices_survive(session):
    out = B.draft_profile(gateway(session), "We are a fund house with two data centres and a cloud estate.", facts())
    assert out["source"] == "llm"
    assert out["answers"] == {"hosting": "hybrid", "concerns": ["data_theft"], "size": "over_5000"}   # bad words dropped
    assert B.clean_profile(out["answers"]) == out["answers"]
    plain = B.draft_profile(None, "anything", facts(people=120))
    assert plain["source"] == "platform" and plain["answers"] == {"size": "under_500"}


def test_without_a_model_the_analysis_reads_like_the_platform_wrote_it():
    f = facts()
    out = B.review(None, VALID, f, B.suggest(f, {}), "manual")
    assert out["source"] == "deterministic" and out["summary"].startswith("The weights put most emphasis on")
    assert "evidence item" not in out["summary"] and out["claims"]


def test_the_code_flags_its_own_tensions_between_weights_and_facts():
    f = facts(measured={**dict.fromkeys(PILLARS, True), "web": False}, cases_dlp=60, cases_incident=10)
    w = {"identity": 40, "privileged_access": 5, "endpoint": 15, "data_protection": 15, "web": 25}
    got = {(t["pillar"], t["by"]) for t in B.rule_tensions(w, f)}
    assert {("privileged_access", "rule"), ("web", "rule"), ("data_protection", "rule"), ("endpoint", "rule")} <= got
    calm = facts(edr_short=0, cases_dlp=5)
    assert not B.rule_tensions(B.suggest(calm, {})["weights"], calm)


# =============================================================================== people: fix, lock, re-baseline
def test_one_lead_fixes_the_first_baseline_and_the_weights_are_then_locked(session):
    st = B.BaselineStore(session)
    for who in (ANALYST, SERVICE, DLP_LEAD):                         # a domain-scoped lead cannot weigh every domain
        with pytest.raises(PermissionError):
            st.fix_initial(who, mode="manual", weights=VALID, profile={}, note="", f=facts())
    with pytest.raises(ValueError):
        st.fix_initial(LENA, mode="manual", weights={**VALID, "web": 16}, profile={}, note="", f=facts())
    with pytest.raises(ValueError):
        st.fix_initial(LENA, mode="guess", weights=VALID, profile={}, note="", f=facts())
    base = st.fix_initial(LENA, mode="manual", weights=OTHER, profile={}, note="our view", f=facts())
    assert base["version"] == 1 and base["approved_by"] == "lena@acme-demo.com" and base["suggested"] is None
    assert WeightStore(session).active() == OTHER
    doc, src = WeightsStore(session).active()
    assert doc["weights"] == OTHER and src["version"] == base["weights_version"] and base["penalties"] == doc["penalties"]
    with pytest.raises(B.BaselineConflict):                          # locked: no second "first" baseline
        st.fix_initial(LEO, mode="manual", weights=VALID, profile={}, note="", f=facts())
    rec = session.query(AuditRecord).filter(AuditRecord.event_type == "dome_score.baseline_fixed").one()
    assert rec.payload["mode"] == "manual" and rec.payload["weights"] == OTHER
    assert AuditLog(session).verify()["ok"]


def test_autonomous_mode_records_the_formulas_suggestion_recomputed_and_every_change_the_lead_made(session):
    f, prof = facts(), {"concerns": ["fraud"]}
    sug = B.suggest(f, prof)["weights"]
    chosen = dict(sug)
    give = max(PILLARS, key=lambda k: (sug[k] < B.MAX_WEIGHT, -sug[k]))
    take = max(PILLARS, key=lambda k: (sug[k] > B.MIN_WEIGHT and k != give, sug[k]))
    chosen[give] += 1
    chosen[take] -= 1
    base = B.BaselineStore(session).fix_initial(LENA, mode="autonomous", weights=chosen, profile=prof, note="", f=f)
    assert base["suggested"] == sug and base["inputs"]["profile"] == prof
    assert base["inputs"]["human_changes"] == {give: {"suggested": sug[give], "chosen": chosen[give]},
                                               take: {"suggested": sug[take], "chosen": chosen[take]}}
    assert base["inputs"]["formula_version"] == B.FORMULA_VERSION and "evidence" not in base["inputs"]["facts"]


def test_the_review_the_lead_read_is_kept_with_the_baseline(session):
    f = facts()
    st = B.BaselineStore(session)
    out = B.review(None, VALID, f, B.suggest(f, {}), "manual")
    rid = st.record_analysis("review", LENA, out, weights=VALID)
    base = st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=f, analysis_id=rid)
    assert base["analysis"]["id"] == rid and base["analysis"]["of_these_weights"] is True
    assert base["analysis"]["summary"] == out["summary"] and "evidence" not in base["analysis"]


def test_a_rebaseline_needs_a_reason_and_a_second_lead(session):
    st = B.BaselineStore(session)
    with pytest.raises(B.BaselineConflict):                          # nothing fixed yet
        st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="why", f=facts(), impact={})
    st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    with pytest.raises(ValueError):
        st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="  ", f=facts(), impact={})
    with pytest.raises(ValueError):
        st.propose(LENA, mode="manual", weights=VALID, profile={}, note="same", f=facts(), impact={})
    prop = st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="merger", f=facts(),
                      impact={"summary": "x", "evidence": [{"id": "C1"}]})
    assert prop["status"] == "proposed" and prop["inputs"]["from_version"] == 1 and "evidence" not in prop["analysis"]
    with pytest.raises(B.BaselineConflict):                          # one at a time
        st.propose(LEO, mode="manual", weights=OTHER, profile={}, note="again", f=facts(), impact={})
    shouty = Principal("LENA@ACME-DEMO.COM", "Lena", frozenset({Role.LEAD}))
    for who in (LENA, shouty):                                       # the proposer cannot approve, in any case
        with pytest.raises(PermissionError):
            st.decide(who, prop["id"], approve=True)
    with pytest.raises(PermissionError):
        st.decide(ANALYST, prop["id"], approve=True)
    assert WeightStore(session).active() == VALID                    # nothing changed while it waits
    out = st.decide(LEO, prop["id"], approve=True, note="agreed")
    assert out["baseline"]["version"] == 2 and out["baseline"]["kind"] == "rebaseline"
    assert out["baseline"]["proposed_by"] == "lena@acme-demo.com" and out["baseline"]["approved_by"] == "leo@acme-demo.com"
    assert WeightStore(session).active() == OTHER and st.current()["version"] == 2
    with pytest.raises(B.BaselineConflict):                          # decided exactly once
        st.decide(LEO, prop["id"], approve=False)


def test_the_proposer_may_withdraw_a_rebaseline_and_nothing_changes(session):
    st = B.BaselineStore(session)
    st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    prop = st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="try", f=facts(), impact={})
    out = st.decide(LENA, prop["id"], approve=False, note="withdrawn")
    assert out["proposal"]["status"] == "withdrawn" and out["baseline"] is None
    assert WeightStore(session).active() == VALID and st.open_proposal() is None and st.current()["version"] == 1


def test_a_proposal_made_against_another_baseline_cannot_be_approved(session):
    """Two leads agreeing a document before the first baseline was fixed: once a lead fixes one, approving the old
    proposal would replace a baseline nobody reviewed it against."""
    store = WeightsStore(session)
    row = store.propose(LENA, {"weights": OTHER}, "before any baseline")
    B.BaselineStore(session).fix_initial(LEO, mode="manual", weights=VALID, profile={}, note="", f=facts())
    with pytest.raises(ValueError, match="baseline changed"):
        store.approve(row.id, LEO)


def test_a_document_two_leads_agree_through_the_weights_route_is_a_baseline_version(session):
    store = WeightsStore(session)
    row = store.propose(LENA, {"weights": {"endpoint": 35}}, "EDR first")
    store.approve(row.id, LEO)
    base = B.BaselineStore(session).current()
    assert base["version"] == 1 and base["kind"] == "initial" and base["weights"]["endpoint"] == 35
    assert base["proposed_by"] == "lena@acme-demo.com" and base["approved_by"] == "leo@acme-demo.com"
    row2 = store.propose(LEO, {"weights": {"endpoint": 30}}, "back a little")
    store.approve(row2.id, LENA)
    assert [v["version"] for v in B.BaselineStore(session).versions()] == [2, 1]


# =============================================================================== history: trend and archive
def _snap(session, monkeypatch, day):
    monkeypatch.setenv("SOC_CLOCK_FREEZE", datetime(2026, 12, day, 12, 0, tzinfo=UTC).isoformat())
    return posture_snapshot(session)


def test_a_rebaseline_never_rewrites_the_archive_and_the_trend_is_recalculated(session, monkeypatch):
    _seed(session)
    st = B.BaselineStore(session)
    st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    first = _snap(session, monkeypatch, 1)
    row1 = session.get(PostureSnapshot, "2026-12-01")
    assert row1.document["baseline"] == 1 and row1.document["weights"] == VALID
    assert set(row1.document["domains"]) == set(PILLARS) and set(row1.document["penalty_counts"])
    before = {r.day: json.dumps(r.document, sort_keys=True) for r in session.query(PostureSnapshot)}
    prop = st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="merger", f=facts(), impact={})
    st.decide(LEO, prop["id"], approve=True)
    assert {r.day: json.dumps(r.document, sort_keys=True) for r in session.query(PostureSnapshot)} == before
    _snap(session, monkeypatch, 2)
    h = B.history(session)
    assert [a["baseline"] for a in h["archive"]] == [1, 2] and h["archive"][0]["score"] == first["score"]
    cfg = WeightsStore(session).active()[0]
    assert h["trend"][0]["score"] == B.restate(row1.document, cfg) and h["trend"][0]["restated"]
    assert h["trend"][1]["score"] == dome_score(session)["score"] == h["archive"][1]["score"]
    assert [x["version"] for x in h["rebaselines"]] == [1, 2] and h["note"] is None


def test_the_restated_score_is_the_score_those_weights_give_today(session, monkeypatch):
    _seed(session)
    _snap(session, monkeypatch, 1)
    row = session.get(PostureSnapshot, "2026-12-01")
    cfg = WeightsStore(session).active()[0]
    assert B.restate(row.document, cfg) == row.score                  # same weights: the score as reported
    assert B.restate(row.document, {**cfg, "weights": OTHER}) == dome_score(session, None, OTHER)["score"]


def test_days_recorded_before_domain_scores_were_kept_stay_in_the_archive_but_are_not_recalculated(session):
    session.add(PostureSnapshot(day="2026-11-01", score=64, document={"weights": VALID}))
    session.flush()
    h = B.history(session)
    assert h["archive"] == [{"day": "2026-11-01", "score": 64, "baseline": None, "weights_version": None,
                             "weights": VALID}]
    assert h["trend"] == [{"day": "2026-11-01", "score": None, "restated": False}] and "1 day(s)" in h["note"]


def test_the_executive_comparison_uses_the_recalculated_score_so_a_rebaseline_is_no_jump(session, monkeypatch):
    from soc_platform.api.executive import _snapshot_on_or_before, snapshot

    _seed(session)
    st = B.BaselineStore(session)
    st.fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    monkeypatch.setenv("SOC_CLOCK_FREEZE", datetime(2026, 12, 1, 12, 0, tzinfo=UTC).isoformat())
    fig = snapshot(session, ConnectorRegistry.all_fake(), None)["figures"]
    prop = st.propose(LENA, mode="manual", weights=OTHER, profile={}, note="merger", f=facts(), impact={})
    st.decide(LEO, prop["id"], approve=True)
    then = _snapshot_on_or_before(session, datetime(2026, 12, 1, 23, 0, tzinfo=UTC))
    cfg = WeightsStore(session).active()[0]
    assert then["dome_score"] == B.restate(fig["dome"], cfg) == dome_score(session, None, OTHER)["score"]


def test_the_impact_analysis_compares_the_recalculated_history_under_both_weights(session, monkeypatch):
    _seed(session)
    B.BaselineStore(session).fix_initial(LENA, mode="manual", weights=VALID, profile={}, note="", f=facts())
    _snap(session, monkeypatch, 1)
    doc = session.get(PostureSnapshot, "2026-12-01").document
    pen = WeightsStore(session).active()[0]["penalties"]
    out = B.impact(None, session, VALID, OTHER, facts())
    assert out["source"] == "deterministic" and out["summary"].startswith("More weight on Identity")
    h2 = next(e for e in out["evidence"] if e["id"] == "H2")["claim"]
    assert (f"{B.restate(doc, {'weights': VALID, 'penalties': pen})} under the current weights, "
            f"{B.restate(doc, {'weights': OTHER, 'penalties': pen})} under the proposed") in h2
    ai = B.impact(gateway(session), session, VALID, OTHER, facts())
    assert ai["source"] == "llm" and "40" not in ai["summary"]


# =============================================================================== the API
def test_the_api_runs_the_autonomous_flow_and_people_decide(client):  # noqa: F811 - the fixture
    lena, leo, analyst, ciso = (tok(client, "lena.b", "lead"), tok(client, "leo.b", "lead"),
                                tok(client, "al.b", "analyst"), tok(client, "cleo.b", "ciso"))
    g = client.get("/api/v1/dome-score/baseline", headers=ciso).json()
    assert g["baseline"] is None and g["limits"] == {"min": 5, "max": 40, "total": 100} and "concerns" in g["questions"]
    assert client.get("/api/v1/dome-score", headers=ciso).json()["locked"] is False
    # drafting, the review and questions are a lead's work (and cost model tokens)
    for url, body in (("/api/v1/dome-score/profile/draft", {"description": "a fund house"}),
                      ("/api/v1/dome-score/review", {"mode": "manual", "weights": VALID}),
                      ("/api/v1/dome-score/ask", {"mode": "manual", "weights": VALID, "question": "why?"}),
                      ("/api/v1/dome-score/baseline", {"mode": "manual", "weights": VALID})):
        assert client.post(url, headers=analyst, json=body).status_code == 403, url
        assert client.post(url, headers=ciso, json=body).status_code == 403, url
    assert client.post("/api/v1/dome-score/profile/draft", headers=lena,
                       json={"description": "a fund house"}).json()["source"] == "platform"
    sug = client.post("/api/v1/dome-score/suggest", headers=ciso, json={"profile": {"concerns": ["data_theft"]}}).json()
    assert not B.validate(sug["weights"]) and sug["facts"] and sug["profile"] == {"concerns": ["data_theft"]}
    assert client.post("/api/v1/dome-score/suggest", headers=lena, json={"profile": {"concerns": "x"}}).status_code == 400
    assert client.post("/api/v1/dome-score/review", headers=lena,
                       json={"mode": "manual", "weights": {**VALID, "web": 16}}).status_code == 400
    rev = client.post("/api/v1/dome-score/review", headers=lena,
                      json={"mode": "autonomous", "weights": sug["weights"], "profile": {"concerns": ["data_theft"]}}).json()
    assert rev["source"] == "deterministic" and rev["id"] and "tensions" in rev
    ans = client.post("/api/v1/dome-score/ask", headers=lena, json={"mode": "autonomous", "weights": sug["weights"],
                                                                     "question": "Why does data protection count?"}).json()
    assert ans["claims"] and ans["id"]
    fixed = client.post("/api/v1/dome-score/baseline", headers=lena,
                        json={"mode": "autonomous", "weights": sug["weights"], "profile": {"concerns": ["data_theft"]},
                              "note": "first", "review_id": rev["id"]}).json()
    assert fixed["baseline"]["suggested"] == sug["weights"] and fixed["score"]["locked"]
    assert fixed["baseline"]["analysis"]["id"] == rev["id"]
    assert client.post("/api/v1/dome-score/baseline", headers=leo, json={"mode": "manual", "weights": VALID}).status_code == 409
    assert client.put("/api/v1/dome-score/weights", headers=leo, json={"weights": VALID}).status_code == 409
    # a re-baseline: a reason, then a different lead
    new = OTHER if OTHER != sug["weights"] else VALID
    assert client.post("/api/v1/dome-score/rebaseline", headers=lena,
                       json={"mode": "manual", "weights": new}).status_code == 400
    prop = client.post("/api/v1/dome-score/rebaseline", headers=lena,
                       json={"mode": "manual", "weights": new, "note": "merger"}).json()
    assert prop["status"] == "proposed" and prop["analysis"]["summary"]
    assert client.post("/api/v1/dome-score/rebaseline", headers=leo,
                       json={"mode": "manual", "weights": VALID, "note": "x"}).status_code == 409
    assert client.post(f"/api/v1/dome-score/rebaseline/{prop['id']}/approve", headers=lena, json={}).status_code == 403
    assert client.post(f"/api/v1/dome-score/rebaseline/{prop['id']}/approve", headers=ciso, json={}).status_code == 403
    ok = client.post(f"/api/v1/dome-score/rebaseline/{prop['id']}/approve", headers=leo, json={"note": "agreed"})
    assert ok.status_code == 200 and ok.json()["baseline"]["version"] == 2
    assert client.post(f"/api/v1/dome-score/rebaseline/{prop['id']}/approve", headers=leo, json={}).status_code == 409
    assert client.post("/api/v1/dome-score/rebaseline/nope/approve", headers=leo, json={}).status_code == 404
    after = client.get("/api/v1/dome-score", headers=ciso).json()
    assert after["weights"] == new and after["baseline"]["version"] == 2
    h = client.get("/api/v1/dome-score/history", headers=ciso).json()
    assert {"versions", "trend", "archive", "rebaselines"} <= set(h) and [x["version"] for x in h["rebaselines"]] == [1, 2]
    assert len(client.get("/api/v1/dome-score/baseline", headers=ciso).json()["versions"]) == 2
