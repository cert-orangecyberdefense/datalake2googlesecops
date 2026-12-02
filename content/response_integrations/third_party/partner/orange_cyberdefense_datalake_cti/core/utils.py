from __future__ import annotations

from typing import Any


def get_max_risk_score(threat_details: dict[str, Any]) -> int | None:
    """Return the highest risk score across all threat types, or None if there is none."""
    risks = [
        score["score"]["risk"]
        for score in threat_details.get("scores") or []
        if (score.get("score") or {}).get("risk") is not None
    ]
    return max(risks) if risks else None


def format_risk_scores(threat_details: dict[str, Any]) -> str:
    """Format risk scores as 'threat_type:risk' pairs, leaving out empty ones."""
    return ",".join(
        f"{score['threat_type']}:{score['score']['risk']}"
        for score in threat_details.get("scores") or []
        if score.get("threat_type") and (score.get("score") or {}).get("risk") is not None
    )


def get_threat_gui_url(threat_details: dict[str, Any]) -> str | None:
    """Return the Datalake GUI URL of the threat from the API URL."""
    href_threat = threat_details.get("href_threat")
    if not href_threat:
        return None
    return href_threat.replace("api/v3/mrti/threats", "gui/threat")
