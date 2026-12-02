"""The Dome Score as pillars (intelligence/dome_score.py): this build's five posture domains, each with the count
behind it, its weight, whether it counts, its share and the points it contributes - so anyone can recompute the
headline from the screen. A preview never saves; the score spans every domain, so it needs all-domain access."""

from __future__ import annotations

import pytest

from soc_platform.connectors.registry import ConnectorRegistry
from soc_platform.intelligence.dome_score import DEFAULT_WEIGHTS, PILLARS, WeightStore, dome_score
from soc_platform.intelligence.posture import posture
from soc_platform.intelligence.posture_weights import DOMAINS
from soc_platform.tests.test_controls_posture import HEALTH, load
from soc_platform.tests.test_dlp import service
from soc_platform.tests.test_watchlists import client, tok  # noqa: F401 - the module-scoped API client fixture


def _seed(session):
    """A measured estate: the device baseline, the control tools and their health, DLP alerts processed."""
    svc = service(session)
    svc.ingest()
    load(session, HEALTH)
    svc.process()


@pytest.fixture()
def world(session):
    _seed(session)


def test_the_pillars_are_this_builds_posture_domains():
    assert tuple(PILLARS) == DOMAINS and DEFAULT_WEIGHTS == dict(zip(DOMAINS, (20, 20, 20, 25, 15), strict=True))


def test_the_headline_is_recomputable_from_the_pillars_shown(world, session):
    d = dome_score(session, ConnectorRegistry.all_fake())
    p = posture(session)
    assert d["score"] == p["score"] is not None and d["band"] == p["band"]
    counted = [x for x in d["pillars"] if x["counted"]]
    assert counted and round(sum(x["share_pct"] for x in counted)) == 100
    mean = sum(x["contribution"] for x in counted)
    assert abs(mean - d["weighted_mean"]) <= 0.1 * len(counted)               # points add up to the weighted mean
    pen = sum(f["effect"] for f in d["penalties"])
    assert d["score"] == round(max(0.0, min(100.0, d["weighted_mean"] + pen)))
    for x in d["pillars"]:
        dom = next(y for y in p["domains"] if y["id"] == x["key"])
        assert x["score"] == dom["score"] and x["weight"] == p["weights"][x["key"]]
        assert x["counted"] == (dom["measured"] and x["weight"] > 0) and x["link"].startswith("#/")
    assert not d["locked"] and d["baseline"] is None and d["weights_version"] is None


def test_a_preview_changes_no_weight_and_never_a_pillars_own_figure(world, session):
    reg = ConnectorRegistry.all_fake()
    now = dome_score(session, reg)
    other = {**now["weights"], "endpoint": 40, "data_protection": 10}
    pv = dome_score(session, reg, other)
    assert pv["preview"] and pv["weights"] == other
    assert [x["score"] for x in pv["pillars"]] == [x["score"] for x in now["pillars"]]    # weights only combine
    assert WeightStore(session).active() == DEFAULT_WEIGHTS                              # nothing saved
    with pytest.raises(ValueError):
        dome_score(session, reg, {**other, "crypto": 5})


def test_an_unmeasured_domain_is_shown_not_counted_and_the_others_share_its_weight(world, session):
    d = dome_score(session, ConnectorRegistry.all_fake())
    web = next(x for x in d["pillars"] if x["key"] == "web")
    assert web["score"] is None and not web["counted"] and web["share_pct"] == 0.0 and "not measured" in web["detail"].lower() \
        or "connected" in web["detail"]


def test_the_api_needs_all_domain_access_and_a_preview_saves_nothing(client):  # noqa: F811 - the fixture
    h = tok(client, "cleo", "ciso")
    got = client.get("/api/v1/dome-score", headers=h)
    assert got.status_code == 200 and [x["key"] for x in got.json()["pillars"]] == list(DOMAINS)
    assert client.get("/api/v1/dome-score", headers=tok(client, "dl", "analyst", "dlp")).status_code == 403
    w = {**got.json()["weights"], "identity": 30, "web": 5}
    pv = client.post("/api/v1/dome-score/preview", headers=h, json={"weights": w})
    assert pv.status_code == 200 and pv.json()["preview"] and pv.json()["weights"] == w
    assert client.post("/api/v1/dome-score/preview", headers=h, json={"weights": {"crypto": 5}}).status_code == 400
    assert client.get("/api/v1/dome-score", headers=h).json()["weights"] == got.json()["weights"]

