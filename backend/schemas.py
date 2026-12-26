"""Pydantic schemas enforcing the strict API contract and dashboard telemetry models."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field


class SADetail(BaseModel):
    spi: str
    key_lifetime_sec: int | None = None
    replay_protection: bool
    protocol: str | None = None
    packet_count: int | None = None
    duplicate_seq_count: int | None = None
    out_of_window_count: int | None = None


class ProtocolIdentification(BaseModel):
    ipsec_detected: bool
    protocols: list[str]
    ike_version: str
    mode: str
    ip_version: str
    encryption_algorithm: str
    auth_algorithm: str
    key_exchange: str
    pfs_enabled: bool
    sa_details: list[SADetail]
    ai_confidence: float = Field(ge=0.0, le=1.0)


class TrafficClassificationItem(BaseModel):
    traffic_type: str
    percentage: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    metadata_exposure: Literal["Low", "Medium", "High"]


class ComplianceCheckItem(BaseModel):
    check: str
    status: Literal["PASS", "WARN", "FAIL"]
    details: str
    reference: str | None = None


class ThreatMatrixItem(BaseModel):
    threat: str
    category: str | None = None
    likelihood: Literal["Low", "Medium", "High", "Critical"]
    impact: Literal["Low", "Medium", "High", "Critical"]
    risk_level: Literal["Low", "Medium", "High", "Critical"] | None = None
    mitigation: str


class SecurityAssessment(BaseModel):
    security_score: int = Field(ge=0, le=100)
    risk_score: int = Field(ge=0, le=100)
    risk_level: Literal["Low", "Medium", "High", "Critical"]
    compliance_checks: list[ComplianceCheckItem]
    threat_matrix: list[ThreatMatrixItem]


class AnalyzeResponse(BaseModel):
    """Strict top-level response returned by POST /api/analyze."""

    analysis_id: str
    protocol_identification: ProtocolIdentification
    traffic_classification: list[TrafficClassificationItem]
    security_assessment: SecurityAssessment


class TimelinePoint(BaseModel):
    bucket: str
    elapsed_sec: float
    total_packets: int
    esp_packets: int
    ike_packets: int
    ah_packets: int
    baseline_packets: int
    bytes_total: int
    replay_anomalies: int


class SequenceSample(BaseModel):
    index: int
    elapsed_sec: float
    spi: str
    seq: int
    is_anomaly: bool
    anomaly_reason: str | None = None


class AnalysisTelemetry(BaseModel):
    """Extended telemetry & remediation details for the SOC dashboard and reports."""

    analysis_id: str
    source_name: str
    analyzed_at: str
    total_packets: int
    total_bytes: int
    duration_sec: float
    ipv4_packets: int
    ipv6_packets: int
    esp_packets: int
    ike_packets: int
    ah_packets: int
    baseline_packets: int
    cleartext_ike_ids: list[str]
    metadata_alerts: list[str]
    remediation_config: str
    timeline: list[TimelinePoint]
    esp_sequence_trace: list[SequenceSample]
    protocol_ml_confidence: float
    mode_ml_confidence: float


class DemoScenarioInfo(BaseModel):
    demo_id: str
    name: str
    description: str
    filename: str
    expected_profile: str
    severity_badge: Literal["Low", "Medium", "High", "Critical"]


class LiveCaptureRequest(BaseModel):
    interface: str = "eth0"
    duration_sec: int = Field(default=5, ge=1, le=30)
    packet_limit: int = Field(default=200, ge=10, le=2000)
    fallback_demo_id: str | None = "enterprise_ikev2_aes256gcm"


class LiveCaptureStatus(BaseModel):
    status: Literal["captured", "fallback_simulated", "error"]
    interface: str
    message: str
    root_required: bool
    captured_packets: int
    analysis: AnalyzeResponse | None = None
