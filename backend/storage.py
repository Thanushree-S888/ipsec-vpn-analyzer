"""JSON-backed persistence store for analysis results and extended telemetry."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from backend.schemas import AnalysisTelemetry, AnalyzeResponse


STORAGE_DIR = Path(os.environ.get("IPSEC_STORAGE_DIR") or Path(__file__).resolve().parent / "storage" / "analyses")
MAX_RECORDS = int(os.environ.get("MAX_STORED_ANALYSES", "300"))
MAX_AGE_SEC = int(os.environ.get("STORED_ANALYSES_DAYS", "7")) * 86400


def _prune() -> None:
    """Keep the store small on a public site: drop old records and cap the total."""
    try:
        files = sorted(STORAGE_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        now = time.time()
        for i, f in enumerate(files):
            if i >= MAX_RECORDS or now - f.stat().st_mtime > MAX_AGE_SEC:
                f.unlink(missing_ok=True)
    except OSError:
        pass


def save_analysis_record(
    analysis: AnalyzeResponse,
    telemetry: AnalysisTelemetry,
    owner: str | None = None,
) -> None:
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    record = {
        "analysis": analysis.model_dump(),
        "telemetry": telemetry.model_dump(),
        "owner": owner,
    }
    path = STORAGE_DIR / f"{analysis.analysis_id}.json"
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    _prune()


def load_analysis_record(analysis_id: str) -> tuple[AnalyzeResponse, AnalysisTelemetry] | None:
    safe_id = Path(analysis_id).name
    path = STORAGE_DIR / f"{safe_id}.json"
    if not path.exists():
        return None
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return (
        AnalyzeResponse.model_validate(data["analysis"]),
        AnalysisTelemetry.model_validate(data["telemetry"]),
    )


def list_recent_analyses(limit: int = 12, owner: str | None = None) -> list[dict[str, Any]]:
    """If `owner` is given, only that visitor's own analyses are returned."""
    if not STORAGE_DIR.exists():
        return []
    files = sorted(STORAGE_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    summaries: list[dict[str, Any]] = []
    for f in files:
        if len(summaries) >= limit:
            break
        try:
            raw = json.loads(f.read_text(encoding="utf-8"))
            if owner is not None and raw.get("owner") != owner:
                continue
            a = raw["analysis"]
            t = raw["telemetry"]
            summaries.append(
                {
                    "analysis_id": a["analysis_id"],
                    "source_name": t["source_name"],
                    "analyzed_at": t["analyzed_at"],
                    "security_score": a["security_assessment"]["security_score"],
                    "risk_level": a["security_assessment"]["risk_level"],
                    "ike_version": a["protocol_identification"]["ike_version"],
                    "mode": a["protocol_identification"]["mode"],
                }
            )
        except Exception:
            continue
    return summaries
