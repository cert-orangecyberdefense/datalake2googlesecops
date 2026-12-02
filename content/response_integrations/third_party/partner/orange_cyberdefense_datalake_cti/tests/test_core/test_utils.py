from __future__ import annotations

from ...core import utils


def _scores(*risks: int | None) -> dict:
    return {"scores": [{"threat_type": f"t{i}", "score": {"risk": r}} for i, r in enumerate(risks)]}


def test_max_risk_score() -> None:
    assert utils.get_max_risk_score(_scores(10, 90, 40)) == 90


def test_max_risk_score_none_when_empty_or_null() -> None:
    assert utils.get_max_risk_score({}) is None
    assert utils.get_max_risk_score(_scores(None)) is None


def test_max_risk_score_keeps_zero() -> None:
    assert utils.get_max_risk_score(_scores(0)) == 0


def test_format_risk_scores_skips_empty() -> None:
    assert utils.format_risk_scores(_scores(10, None, 40)) == "t0:10,t2:40"


def test_gui_url() -> None:
    url = utils.get_threat_gui_url({"href_threat": "https://h/api/v3/mrti/threats/abc/"})
    assert url == "https://h/gui/threat/abc/"
    assert utils.get_threat_gui_url({}) is None
