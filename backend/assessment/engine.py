"""Security Assessment Engine producing Security Score, Risk Rating, Threat Matrix, and strongSwan fixes."""

from __future__ import annotations

from dataclasses import dataclass

from backend.assessment.rules import (
    AssessmentFinding,
    evaluate_auth_algorithm,
    evaluate_dh_group,
    evaluate_encryption_cipher,
    evaluate_ike_version,
    evaluate_mode_and_metadata,
    evaluate_pfs,
    evaluate_replay_protection,
    evaluate_sa_lifetimes,
)
from backend.parser.ipsec_dissector import DissectedTrace
from backend.schemas import (
    ComplianceCheckItem,
    ProtocolIdentification,
    SecurityAssessment,
    ThreatMatrixItem,
    TrafficClassificationItem,
)


@dataclass
class AssessmentOutcome:
    security_assessment: SecurityAssessment
    remediation_config: str


def _risk_level_from_risk_score(risk_score: int) -> str:
    if risk_score >= 75:
        return "Critical"
    if risk_score >= 45:
        return "High"
    if risk_score >= 20:
        return "Medium"
    return "Low"


def _build_remediation_swanctl(proto: ProtocolIdentification) -> str:
    is_v6 = "IPv6" in proto.ip_version
    local_addr = "fd00:28::10" if is_v6 else "172.28.0.10"
    remote_addr = "fd00:28::20" if is_v6 else "172.28.0.20"
    local_ts = "fd00:10:1::/64" if is_v6 else "10.10.1.0/24"
    remote_ts = "fd00:20:1::/64" if is_v6 else "10.20.1.0/24"

    return f"""# Hardened strongSwan swanctl.conf (NIST SP 800-77 Rev.1 / RFC 8221 / RFC 9395)
connections {{
  hardened-ipsec-vpn {{
    version = 2
    local_addrs = {local_addr}
    remote_addrs = {remote_addr}
    proposals = aes256gcm16-prfsha384-ecp256,aes256gcm16-prfsha384-ecp384
    rekey_time = 28800s
    dpd_delay = 30s
    local {{
      auth = pubkey
      certs = gw-a.cert.pem
      id = gw-a.corp.local
    }}
    remote {{
      auth = pubkey
      id = gw-b.corp.local
    }}
    children {{
      hardened-sa {{
        mode = tunnel
        local_ts = {local_ts}
        remote_ts = {remote_ts}
        esp_proposals = aes256gcm16-ecp256
        rekey_time = 3600s
        replay_window = 64
        tfc_padding = mtu
        start_action = trap
      }}
    }}
  }}
}}"""


def assess_security(
    trace: DissectedTrace,
    proto: ProtocolIdentification,
    traffic: list[TrafficClassificationItem],
) -> AssessmentOutcome:
    """Evaluate protocol, SA, replay, and metadata posture to produce SecurityAssessment."""
    if not proto.ipsec_detected:
        checks = [
            ComplianceCheckItem(
                check="IPsec VPN Encryption Presence",
                status="FAIL",
                details="No IKE, ESP, or AH encapsulation detected; traffic traverses the wire without IPsec VPN protection.",
                reference="NIST SP 800-77 Rev.1",
            )
        ]
        threats = [
            ThreatMatrixItem(
                threat="Unencrypted / Non-IPsec Network Traffic",
                category="Confidentiality & Integrity",
                likelihood="Critical",
                impact="Critical",
                risk_level="Critical",
                mitigation="Enforce IPsec Tunnel Mode with IKEv2 + AES-256-GCM between gateway endpoints.",
            )
        ]
        return AssessmentOutcome(
            security_assessment=SecurityAssessment(
                security_score=10,
                risk_score=90,
                risk_level="Critical",
                compliance_checks=checks,
                threat_matrix=threats,
            ),
            remediation_config=_build_remediation_swanctl(proto),
        )

    findings: list[AssessmentFinding] = [
        evaluate_encryption_cipher(proto.encryption_algorithm),
        evaluate_auth_algorithm(proto.auth_algorithm, proto.encryption_algorithm),
        evaluate_ike_version(proto.ike_version),
        evaluate_dh_group(proto.key_exchange),
        evaluate_pfs(proto.pfs_enabled, ike_observed=(trace.ike_packets > 0)),
    ]

    dup_total = sum(sa.duplicate_seq_count for sa in trace.sa_map.values())
    oow_total = sum(sa.out_of_window_count for sa in trace.sa_map.values())
    any_zero_seq = any(sa.zero_seq_only for sa in trace.sa_map.values())
    findings.append(
        evaluate_replay_protection(
            dup_count=dup_total,
            oow_count=oow_total,
            zero_seq=any_zero_seq,
            has_sa=bool(trace.sa_map),
        )
    )

    lifetimes = [sa.key_lifetime_sec for sa in trace.sa_map.values() if sa.key_lifetime_sec is not None]
    findings.append(evaluate_sa_lifetimes(lifetimes, trace.rekey_observed))

    high_exp_classes = [t.traffic_type for t in traffic if t.metadata_exposure == "High" and t.percentage >= 5.0]
    findings.extend(
        evaluate_mode_and_metadata(
            mode=proto.mode,
            cleartext_ids=trace.cleartext_ike_ids,
            high_exposure_classes=high_exp_classes,
        )
    )

    total_penalty = sum(f.penalty for f in findings)
    security_score = max(0, min(100, 100 - total_penalty))
    risk_score = 100 - security_score
    risk_level = _risk_level_from_risk_score(risk_score)

    compliance_checks = [
        ComplianceCheckItem(
            check=f.check,
            status=f.status,
            details=f.details,
            reference=f.reference,
        )
        for f in findings
    ]

    threat_matrix: list[ThreatMatrixItem] = []
    for f in findings:
        if f.threat_entry:
            threat_matrix.append(
                ThreatMatrixItem(
                    threat=f.threat_entry["threat"],
                    category=f.threat_entry["category"],
                    likelihood=f.threat_entry["likelihood"],  # type: ignore[arg-type]
                    impact=f.threat_entry["impact"],          # type: ignore[arg-type]
                    risk_level=f.threat_entry["risk_level"],  # type: ignore[arg-type]
                    mitigation=f.threat_entry["mitigation"],
                )
            )

    if not threat_matrix:
        threat_matrix.append(
            ThreatMatrixItem(
                threat="Residual Side-Channel Traffic Volume Observation",
                category="Metadata Exposure",
                likelihood="Low",
                impact="Low",
                risk_level="Low",
                mitigation="Continue periodic SA rekeying and enable RFC 4303 TFC padding if strict traffic-analysis resistance is required.",
            )
        )

    return AssessmentOutcome(
        security_assessment=SecurityAssessment(
            security_score=security_score,
            risk_score=risk_score,
            risk_level=risk_level,  # type: ignore[arg-type]
            compliance_checks=compliance_checks,
            threat_matrix=threat_matrix,
        ),
        remediation_config=_build_remediation_swanctl(proto),
    )
