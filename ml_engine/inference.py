"""Hybrid IPsec protocol identification and encrypted traffic inference service."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from backend.parser.ipsec_dissector import DissectedTrace
from backend.schemas import ProtocolIdentification, SADetail, TrafficClassificationItem
from ml_engine.features import PacketObservation, extract_flow_features, vectorize_feature_dict


ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"

METADATA_EXPOSURE_BASE: dict[str, str] = {
    "VoIP": "High",             # Steady 20ms RTP packet cadence leaks codec & voice activity
    "Video streaming": "High",  # Constant high-bitrate bursts leak resolution & media segments
    "ICMP": "High",             # Periodic small fixed pings are trivially fingerprinted
    "Web-browsing": "Medium",   # Request/response burst sizes leak page-load structure
    "WhatsApp": "Medium",       # Bimodal chat vs voice-note bursts reveal interaction timing
    "E-mail": "Low",            # Infrequent batch transfers expose minimal real-time metadata
}


@dataclass
class InferenceResult:
    protocol_identification: ProtocolIdentification
    traffic_classification: list[TrafficClassificationItem]
    protocol_ml_confidence: float
    mode_ml_confidence: float
    metadata_alerts: list[str]


@lru_cache(maxsize=1)
def _load_artifacts() -> dict[str, Any]:
    required = [
        "traffic_classifier.joblib",
        "protocol_classifier.joblib",
        "mode_classifier.joblib",
        "cipher_classifier.joblib",
    ]
    loaded: dict[str, Any] = {}
    for fname in required:
        fpath = ARTIFACTS_DIR / fname
        if not fpath.exists():
            raise FileNotFoundError(
                f"Missing ML artifact {fpath}. Run `python -m ml_engine.train` first."
            )
        loaded[fname.replace(".joblib", "")] = joblib.load(fpath)
    return loaded


def get_model_metrics() -> dict[str, Any]:
    metrics_path = ARTIFACTS_DIR / "metrics.json"
    if not metrics_path.exists():
        raise FileNotFoundError("Model metrics.json not found; train ML models first.")
    return json.loads(metrics_path.read_text(encoding="utf-8"))


def _predict_with_confidence(artifact: dict[str, Any], vec: np.ndarray) -> tuple[str, float, dict[str, float]]:
    model = artifact["model"]
    le = artifact["label_encoder"]
    probs = model.predict_proba(vec.reshape(1, -1))[0]
    best_idx = int(np.argmax(probs))
    label = str(le.inverse_transform([best_idx])[0])
    conf = float(probs[best_idx])
    all_probs = {str(le.inverse_transform([i])[0]): float(probs[i]) for i in range(len(probs))}
    return label, conf, all_probs


def _split_into_windows(obs_list: list[PacketObservation], window_size: int = 60) -> list[list[PacketObservation]]:
    if len(obs_list) <= window_size:
        return [obs_list]
    windows: list[list[PacketObservation]] = []
    for start in range(0, len(obs_list), window_size):
        chunk = obs_list[start : start + window_size]
        if len(chunk) >= 18 or not windows:
            windows.append(chunk)
        else:
            windows[-1].extend(chunk)
    return windows


def run_hybrid_inference(trace: DissectedTrace) -> InferenceResult:
    """Combine deterministic header/IKE dissection with trained ML classifiers."""
    artifacts = _load_artifacts()

    # Aggregate trace-level feature vector excluding pure IKE handshake control packets
    data_obs = [p for p in trace.packet_observations if not p.is_ike]
    if not data_obs:
        data_obs = trace.packet_observations

    trace_feats = extract_flow_features(data_obs)
    trace_vec = vectorize_feature_dict(trace_feats)

    ml_proto, ml_proto_conf, _ = _predict_with_confidence(artifacts["protocol_classifier"], trace_vec)
    ml_mode, ml_mode_conf, _ = _predict_with_confidence(artifacts["mode_classifier"], trace_vec)
    ml_cipher, ml_cipher_conf, _ = _predict_with_confidence(artifacts["cipher_classifier"], trace_vec)

    ipsec_detected = (trace.esp_packets + trace.ike_packets + trace.ah_packets) > 0
    if not ipsec_detected and ml_proto != "Normal_NonIPsec" and ml_proto_conf >= 0.78:
        ipsec_detected = True

    protocols = list(trace.protocols_seen)
    if ipsec_detected and not protocols:
        if ml_proto == "IKEv2_ESP":
            protocols = ["IKEv2", "ESP"]
        elif ml_proto == "IKEv1_ESP":
            protocols = ["IKEv1", "ESP"]
        elif ml_proto == "AH_ESP":
            protocols = ["AH", "ESP"]
        else:
            protocols = ["ESP"]
    elif not ipsec_detected:
        protocols = ["TCP/IP"]

    # IKE version determination
    if trace.ike_version:
        ike_version = trace.ike_version
    elif not ipsec_detected:
        ike_version = "None (Non-IPsec)"
    elif ml_proto == "IKEv1_ESP":
        ike_version = "IKEv1 (Inferred)"
    elif ml_proto == "IKEv2_ESP":
        ike_version = "IKEv2 (Inferred)"
    else:
        ike_version = "Unknown (ESP-Only Capture)"

    # Encapsulation Mode determination (IKE Notify/Attr > ML Mode classifier)
    if not ipsec_detected:
        mode = "None"
    elif trace.negotiated_mode:
        mode = trace.negotiated_mode
    elif trace.ike_version == "IKEv2" and trace.ike_packets > 0:
        # RFC 7296: Tunnel is default if USE_TRANSPORT_MODE notify was not sent, cross-checked by ML
        if ml_mode == "Transport" and ml_mode_conf > 0.85:
            mode = "Transport"
        else:
            mode = "Tunnel"
    else:
        mode = ml_mode if ml_mode in ("Tunnel", "Transport") else "Tunnel"

    # IP version breakdown
    if trace.ipv6_packets > 0 and trace.ipv4_packets > 0:
        ip_version = "Dual-Stack (IPv4/IPv6)"
    elif trace.ipv6_packets > 0:
        ip_version = "IPv6"
    else:
        ip_version = "IPv4"

    # Encryption & Auth algorithms
    if not ipsec_detected:
        encryption_algorithm = "None (Cleartext / TLS-Only)"
        auth_algorithm = "None"
        key_exchange = "None"
        pfs_enabled = False
    else:
        if trace.encryption_algorithm:
            encryption_algorithm = trace.encryption_algorithm
        elif ml_cipher == "AES-GCM":
            encryption_algorithm = "AES-256-GCM (ML-Inferred)"
        elif ml_cipher == "AES-CBC":
            encryption_algorithm = "AES-CBC (ML-Inferred)"
        elif ml_cipher == "3DES-CBC":
            encryption_algorithm = "3DES-CBC (ML-Inferred)"
        else:
            encryption_algorithm = "AES-256-CBC (Inferred)"

        if trace.auth_algorithm:
            auth_algorithm = trace.auth_algorithm
        elif "GCM" in encryption_algorithm:
            auth_algorithm = "AEAD-GCM"
        elif "3DES" in encryption_algorithm:
            auth_algorithm = "HMAC-MD5 / SHA1 (Inferred)"
        else:
            auth_algorithm = "HMAC-SHA256 (Inferred)"

        key_exchange = trace.key_exchange or "Unknown (IKE Not Captured)"
        pfs_enabled = bool(trace.pfs_enabled) if trace.pfs_enabled is not None else False

    # SA details list
    sa_details: list[SADetail] = []
    for spi_hex, sa in trace.sa_map.items():
        sa_details.append(
            SADetail(
                spi=spi_hex,
                key_lifetime_sec=sa.key_lifetime_sec,
                replay_protection=sa.replay_protection,
                protocol=sa.protocol,
                packet_count=sa.packet_count,
                duplicate_seq_count=sa.duplicate_seq_count,
                out_of_window_count=sa.out_of_window_count,
            )
        )

    # Calibrated overall AI confidence score combining wire evidence & ML agreement
    if not ipsec_detected:
        ai_confidence = round(float(np.clip(ml_proto_conf, 0.55, 0.99)), 4)
    else:
        wire_signals = 0.0
        wire_signals += 0.35 if trace.ike_packets > 0 else 0.15
        wire_signals += 0.25 if trace.encryption_algorithm else 0.10
        wire_signals += 0.20 if trace.key_exchange else 0.05
        ml_component = 0.20 * ((ml_proto_conf + ml_mode_conf + ml_cipher_conf) / 3.0)
        # Boost slightly if wire mode agrees with ML mode
        agreement_bonus = 0.04 if (trace.negotiated_mode and trace.negotiated_mode == ml_mode) else 0.0
        ai_confidence = round(float(np.clip(wire_signals + ml_component + agreement_bonus, 0.50, 0.99)), 4)

    proto_ident = ProtocolIdentification(
        ipsec_detected=ipsec_detected,
        protocols=protocols,
        ike_version=ike_version,
        mode=mode,
        ip_version=ip_version,
        encryption_algorithm=encryption_algorithm,
        auth_algorithm=auth_algorithm,
        key_exchange=key_exchange,
        pfs_enabled=pfs_enabled,
        sa_details=sa_details,
        ai_confidence=ai_confidence,
    )

    # Encrypted Inner Traffic Classification across flows/windows
    class_pkt_weights: dict[str, float] = defaultdict(float)
    class_confs: dict[str, list[float]] = defaultdict(list)

    target_flows = trace.flow_groups
    if not target_flows and data_obs:
        target_flows = {"default": data_obs}

    total_classified_pkts = 0
    for _flow_key, obs_list in target_flows.items():
        if len(obs_list) < 4:
            continue
        for window in _split_into_windows(obs_list, window_size=55):
            feats = extract_flow_features(window)
            vec = vectorize_feature_dict(feats)
            pred_cls, pred_conf, _ = _predict_with_confidence(artifacts["traffic_classifier"], vec)
            w_pkts = float(len(window))
            class_pkt_weights[pred_cls] += w_pkts
            class_confs[pred_cls].append(pred_conf)
            total_classified_pkts += len(window)

    # Fallback if all flows were tiny (<4 packets)
    if total_classified_pkts == 0 and data_obs:
        feats = extract_flow_features(data_obs)
        vec = vectorize_feature_dict(feats)
        pred_cls, pred_conf, _ = _predict_with_confidence(artifacts["traffic_classifier"], vec)
        class_pkt_weights[pred_cls] = float(len(data_obs))
        class_confs[pred_cls].append(pred_conf)
        total_classified_pkts = len(data_obs)

    traffic_items: list[TrafficClassificationItem] = []
    metadata_alerts: list[str] = []

    if total_classified_pkts > 0:
        for t_cls, weight in sorted(class_pkt_weights.items(), key=lambda x: x[1], reverse=True):
            pct = round((weight / total_classified_pkts) * 100.0, 2)
            mean_conf = round(float(np.mean(class_confs[t_cls])), 4)
            exposure = METADATA_EXPOSURE_BASE.get(t_cls, "Medium")
            if trace.cleartext_ike_ids and exposure == "Low":
                exposure = "Medium"
            traffic_items.append(
                TrafficClassificationItem(
                    traffic_type=t_cls,
                    percentage=pct,
                    confidence=mean_conf,
                    metadata_exposure=exposure,  # type: ignore[arg-type]
                )
            )
            if exposure == "High" and pct >= 5.0:
                metadata_alerts.append(
                    f"{t_cls} ({pct:.1f}% of flow) exhibits strong packet-size/IAT periodicity; "
                    "susceptible to encrypted traffic fingerprinting without RFC 4303 TFC padding."
                )

    if trace.cleartext_ike_ids:
        metadata_alerts.append(
            f"Cleartext IKE Identity payload(s) exposed on the wire: {', '.join(trace.cleartext_ike_ids)}."
        )

    return InferenceResult(
        protocol_identification=proto_ident,
        traffic_classification=traffic_items,
        protocol_ml_confidence=round(ml_proto_conf, 4),
        mode_ml_confidence=round(ml_mode_conf, 4),
        metadata_alerts=metadata_alerts,
    )
