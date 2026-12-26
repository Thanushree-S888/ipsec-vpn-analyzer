"""FastAPI application server for the AI-Powered IPsec VPN Protocol Analyzer."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import os
import re
import secrets
import tempfile
import uuid

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from backend.assessment.engine import assess_security
from backend.capture.live_capture import attempt_live_capture, list_capture_interfaces
from backend.capture.pcap_loader import (
    get_demo_pcap_path,
    list_demo_scenarios,
    validate_pcap_bytes,
)
from backend.parser.ipsec_dissector import dissect_pcap_file
from backend.reports.markdown_generator import generate_markdown_report
from backend.reports.pdf_generator import generate_pdf_report
from backend.schemas import (
    AnalysisTelemetry,
    AnalyzeResponse,
    DemoScenarioInfo,
    LiveCaptureRequest,
    LiveCaptureStatus,
    SequenceSample,
    TimelinePoint,
)
from backend.storage import list_recent_analyses, load_analysis_record, save_analysis_record
from ml_engine.inference import get_model_metrics, run_hybrid_inference


app = FastAPI(
    title="AI-Powered IPsec VPN Protocol Analyzer & Security Assessment API",
    version="1.0.0",
    description="Analyzes IPsec (IKEv1/IKEv2, ESP, AH, NAT-T) PCAP traces using binary dissection, ML traffic classification, and NIST SP 800-77 / RFC 8221 / RFC 9395 security assessment.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_MB", "25")) * 1024 * 1024
OWNER_COOKIE = "ipsec_owner"
_OWNER_RE = re.compile(r"^[0-9a-f]{32}$")


def _owner_of(request: Request) -> str | None:
    """Anonymous per-browser id, so each visitor only sees their own recent analyses."""
    val = request.cookies.get(OWNER_COOKIE, "")
    return val if _OWNER_RE.match(val) else None


def _ensure_owner(request: Request, response: Response) -> str:
    owner = _owner_of(request)
    if owner is None:
        owner = secrets.token_hex(16)
        response.set_cookie(
            OWNER_COOKIE, owner, max_age=30 * 86400, httponly=True, samesite="lax",
            secure=os.environ.get("PRODUCTION") == "1",
        )
    return owner


def _execute_analysis_pipeline(
    pcap_path: Path, source_name: str, owner: str | None = None
) -> tuple[AnalyzeResponse, AnalysisTelemetry]:
    try:
        trace = dissect_pcap_file(str(pcap_path))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse PCAP capture: {exc}") from exc

    inference = run_hybrid_inference(trace)
    assessment_out = assess_security(
        trace=trace,
        proto=inference.protocol_identification,
        traffic=inference.traffic_classification,
    )

    analysis_id = str(uuid.uuid4())
    analysis = AnalyzeResponse(
        analysis_id=analysis_id,
        protocol_identification=inference.protocol_identification,
        traffic_classification=inference.traffic_classification,
        security_assessment=assessment_out.security_assessment,
    )

    telemetry = AnalysisTelemetry(
        analysis_id=analysis_id,
        source_name=source_name,
        analyzed_at=datetime.now(timezone.utc).isoformat(),
        total_packets=trace.total_packets,
        total_bytes=trace.total_bytes,
        duration_sec=trace.duration_sec,
        ipv4_packets=trace.ipv4_packets,
        ipv6_packets=trace.ipv6_packets,
        esp_packets=trace.esp_packets,
        ike_packets=trace.ike_packets,
        ah_packets=trace.ah_packets,
        baseline_packets=trace.baseline_packets,
        cleartext_ike_ids=trace.cleartext_ike_ids,
        metadata_alerts=inference.metadata_alerts,
        remediation_config=assessment_out.remediation_config,
        timeline=[TimelinePoint(**pt) for pt in trace.timeline_buckets],
        esp_sequence_trace=[SequenceSample(**sp) for sp in trace.esp_sequence_trace],
        protocol_ml_confidence=inference.protocol_ml_confidence,
        mode_ml_confidence=inference.mode_ml_confidence,
    )

    save_analysis_record(analysis, telemetry, owner)
    return analysis, telemetry


@app.get("/api/health")
def health_check() -> dict[str, object]:
    metrics_available = True
    try:
        metrics = get_model_metrics()
        dataset_rows = metrics.get("dataset_rows", 0)
    except Exception:
        metrics_available = False
        dataset_rows = 0

    return {
        "status": "ok",
        "ml_models_ready": metrics_available,
        "dataset_rows": dataset_rows,
        "demo_scenarios": len(list_demo_scenarios()),
    }


@app.get("/api/demos", response_model=list[DemoScenarioInfo])
def get_demos() -> list[DemoScenarioInfo]:
    return list_demo_scenarios()


@app.get("/api/capture/interfaces")
def get_capture_interfaces() -> dict[str, object]:
    return {"interfaces": list_capture_interfaces()}


@app.post("/api/capture/live", response_model=LiveCaptureStatus)
def trigger_live_capture(req: LiveCaptureRequest, request: Request, response: Response) -> LiveCaptureStatus:
    owner = _ensure_owner(request, response)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_pcap = Path(tmpdir) / f"live_{req.interface}.pcap"
        cap = attempt_live_capture(
            interface=req.interface,
            duration_sec=req.duration_sec,
            packet_limit=req.packet_limit,
            out_pcap=tmp_pcap,
            fallback_demo_id=req.fallback_demo_id,
        )
        pcap_path = cap.get("pcap_path")
        analysis_resp = None
        if pcap_path and Path(pcap_path).exists():
            source_label = (
                f"Live Capture ({req.interface})"
                if cap["status"] == "captured"
                else f"Simulated Live Stream ({req.fallback_demo_id})"
            )
            analysis_resp, _ = _execute_analysis_pipeline(Path(pcap_path), source_label, owner)

        return LiveCaptureStatus(
            status=cap["status"],
            interface=req.interface,
            message=cap["message"],
            root_required=bool(cap["root_required"]),
            captured_packets=int(cap["captured_packets"]),
            analysis=analysis_resp,
        )


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze_pcap(
    request: Request,
    response: Response,
    demo_id: str | None = Query(default=None),
) -> AnalyzeResponse:
    """Analyze an uploaded .pcap/.pcapng file or a preloaded demo_id."""
    owner = _ensure_owner(request, response)
    try:
        declared = int(request.headers.get("content-length", "0"))
    except ValueError:
        declared = 0
    if declared > MAX_UPLOAD_BYTES + 65536:
        raise HTTPException(status_code=413, detail=f"File too large. The limit is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    content_type = request.headers.get("content-type", "").lower()
    selected_demo_id = demo_id
    uploaded_file = None

    if "application/json" in content_type:
        try:
            body = await request.json()
            if isinstance(body, dict):
                selected_demo_id = selected_demo_id or body.get("demo_id")
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
    elif "multipart/form-data" in content_type or "application/x-www-form-urlencoded" in content_type:
        form = await request.form()
        if not selected_demo_id and form.get("demo_id"):
            selected_demo_id = str(form.get("demo_id"))
        maybe_file = form.get("file")
        if maybe_file is not None and hasattr(maybe_file, "read"):
            uploaded_file = maybe_file

    if uploaded_file is not None:
        raw_bytes = await uploaded_file.read()
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"File too large. The limit is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
        filename = getattr(uploaded_file, "filename", None) or "upload.pcap"
        try:
            validate_pcap_bytes(filename, raw_bytes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        suffix = Path(filename).suffix.lower() or ".pcap"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir) / f"upload{suffix}"
            tmp_path.write_bytes(raw_bytes)
            analysis, _ = _execute_analysis_pipeline(tmp_path, filename, owner)
            return analysis

    if selected_demo_id:
        try:
            demo_path = get_demo_pcap_path(selected_demo_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        analysis, _ = _execute_analysis_pipeline(demo_path, demo_path.name, owner)
        return analysis

    raise HTTPException(
        status_code=400,
        detail="Provide either a multipart 'file' (.pcap/.pcapng) upload or a 'demo_id' parameter.",
    )


@app.get("/api/analyses")
def get_recent_analyses(request: Request) -> dict[str, object]:
    owner = _owner_of(request)
    if owner is None:
        return {"analyses": []}
    return {"analyses": list_recent_analyses(owner=owner)}


@app.get("/api/analyses/{analysis_id}", response_model=AnalyzeResponse)
def get_analysis(analysis_id: str) -> AnalyzeResponse:
    record = load_analysis_record(analysis_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Analysis '{analysis_id}' not found.")
    return record[0]


@app.get("/api/analyses/{analysis_id}/telemetry", response_model=AnalysisTelemetry)
def get_analysis_telemetry(analysis_id: str) -> AnalysisTelemetry:
    record = load_analysis_record(analysis_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Analysis '{analysis_id}' not found.")
    return record[1]


@app.get("/api/model/metrics")
def model_metrics() -> dict[str, object]:
    try:
        return get_model_metrics()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/reports/{analysis_id}")
def export_report(
    analysis_id: str,
    type: str = Query(default="executive", pattern="^(executive|technical)$"),
    format: str = Query(default="pdf", pattern="^(pdf|markdown)$"),
) -> Response:
    record = load_analysis_record(analysis_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Analysis '{analysis_id}' not found.")
    analysis, telemetry = record

    if format == "markdown":
        md_text = generate_markdown_report(analysis, telemetry, report_type=type)
        fname = f"ipsec_{type}_report_{analysis_id[:8]}.md"
        return Response(
            content=md_text.encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    pdf_bytes = generate_pdf_report(analysis, telemetry, report_type=type)
    fname = f"ipsec_{type}_report_{analysis_id[:8]}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


# Serve the built dashboard (must stay after all /api routes)
from fastapi.staticfiles import StaticFiles

_WEB_DIR = Path(__file__).resolve().parents[1] / "frontend" / "out"
if _WEB_DIR.exists():
    app.mount("/", StaticFiles(directory=_WEB_DIR, html=True), name="web")
