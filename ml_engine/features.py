"""Shared flow-statistical & cryptographic encapsulation feature extractor.

Used identically by both dataset generation (ml_engine/train.py) and live PCAP
inference (ml_engine/inference.py) to prevent train/serve skew.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Iterable, Sequence
import numpy as np


TRAFFIC_CLASSES: list[str] = [
    "VoIP",
    "WhatsApp",
    "E-mail",
    "Web-browsing",
    "ICMP",
    "Video streaming",
]

FEATURE_COLUMNS: list[str] = [
    "pkt_count",
    "pkt_len_mean",
    "pkt_len_std",
    "pkt_len_min",
    "pkt_len_max",
    "pkt_len_median",
    "pkt_len_iqr",
    "pkt_len_skew",
    "small_pkt_ratio",
    "med_pkt_ratio",
    "large_pkt_ratio",
    "iat_mean",
    "iat_std",
    "iat_min",
    "iat_max",
    "iat_median",
    "iat_cv",
    "jitter_ms",
    "packets_per_sec",
    "bytes_per_sec",
    "burstiness_index",
    "iat_autocorr_lag1",
    "fwd_bwd_pkt_ratio",
    "fwd_bwd_byte_ratio",
    "fwd_mean_len",
    "bwd_mean_len",
    "esp_ratio",
    "ah_ratio",
    "ike_ratio",
    "natt_ratio",
    "ipv6_ratio",
    "size_mod16_zero_ratio",
    "size_mod8_zero_ratio",
    "size_mod4_zero_ratio",
    "mod16_concentration",
    "mod8_concentration",
    "min_payload_floor",
]


@dataclass(slots=True)
class PacketObservation:
    """Lightweight normalized representation of a single captured packet."""

    timestamp: float
    length: int
    direction: int  # +1 = initiator/uplink/forward, -1 = responder/downlink/reverse
    is_esp: bool = False
    is_ah: bool = False
    is_ike: bool = False
    is_natt: bool = False
    is_ipv6: bool = False
    encapsulated_payload_len: int = 0
    cipher_block_payload_len: int = 0  # ESP encrypted body excluding IV & ICV


def _safe_skew(arr: np.ndarray) -> float:
    if arr.size < 3:
        return 0.0
    std = float(np.std(arr))
    if std < 1e-9:
        return 0.0
    mean = float(np.mean(arr))
    return float(np.mean(((arr - mean) / std) ** 3))


def _safe_autocorr_lag1(arr: np.ndarray) -> float:
    if arr.size < 3:
        return 0.0
    a = arr[:-1]
    b = arr[1:]
    std_a = float(np.std(a))
    std_b = float(np.std(b))
    if std_a < 1e-9 or std_b < 1e-9:
        return 0.0
    corr = float(np.corrcoef(a, b)[0, 1])
    return 0.0 if math.isnan(corr) else corr


def extract_flow_features(packets: Sequence[PacketObservation]) -> dict[str, float]:
    """Compute the 35-feature flow vector from a sequence of PacketObservation items."""
    n = len(packets)
    if n == 0:
        return {col: 0.0 for col in FEATURE_COLUMNS}

    ordered = sorted(packets, key=lambda p: p.timestamp)
    lengths = np.array([float(p.length) for p in ordered], dtype=np.float64)
    timestamps = np.array([float(p.timestamp) for p in ordered], dtype=np.float64)

    duration = max(float(timestamps[-1] - timestamps[0]), 0.001)
    iats = np.diff(timestamps) if n > 1 else np.array([0.0], dtype=np.float64)
    iats = np.maximum(iats, 1e-6)

    iat_mean = float(np.mean(iats))
    iat_std = float(np.std(iats))
    iat_cv = float(iat_std / iat_mean) if iat_mean > 1e-9 else 0.0

    # RFC 3550-style inter-arrival jitter approximation in milliseconds
    jitter_ms = float(np.mean(np.abs(np.diff(iats))) * 1000.0) if iats.size > 1 else 0.0

    # Burstiness: fraction of inter-arrival times under 15ms
    burstiness_index = float(np.mean(iats < 0.015)) if n > 1 else 0.0

    q75, q25 = np.percentile(lengths, [75, 25])
    pkt_iqr = float(q75 - q25)

    fwd_lens = [float(p.length) for p in ordered if p.direction >= 0]
    bwd_lens = [float(p.length) for p in ordered if p.direction < 0]

    fwd_count = len(fwd_lens)
    bwd_count = len(bwd_lens)
    fwd_bytes = sum(fwd_lens)
    bwd_bytes = sum(bwd_lens)

    fwd_bwd_pkt_ratio = float((fwd_count + 1.0) / (bwd_count + 1.0))
    fwd_bwd_byte_ratio = float((fwd_bytes + 1.0) / (bwd_bytes + 1.0))
    fwd_mean_len = float(np.mean(fwd_lens)) if fwd_lens else 0.0
    bwd_mean_len = float(np.mean(bwd_lens)) if bwd_lens else 0.0

    esp_pkts = [p for p in ordered if p.is_esp]
    cipher_lens = [
        p.cipher_block_payload_len if p.cipher_block_payload_len > 0 else max(p.length - 42, 0)
        for p in esp_pkts
    ]
    if cipher_lens:
        c_arr = np.array(cipher_lens, dtype=np.int64)
        mod16_ratio = float(np.mean((c_arr % 16) == 0))
        mod8_ratio = float(np.mean((c_arr % 8) == 0))
        mod4_ratio = float(np.mean((c_arr % 4) == 0))
        mod16_counts = np.bincount(c_arr % 16, minlength=16)
        mod8_counts = np.bincount(c_arr % 8, minlength=8)
        mod16_concentration = float(np.max(mod16_counts) / c_arr.size)
        mod8_concentration = float(np.max(mod8_counts) / c_arr.size)
    else:
        int_lens = lengths.astype(np.int64)
        mod16_ratio = float(np.mean((int_lens % 16) == 0))
        mod8_ratio = float(np.mean((int_lens % 8) == 0))
        mod4_ratio = float(np.mean((int_lens % 4) == 0))
        mod16_concentration = float(np.max(np.bincount(int_lens % 16, minlength=16)) / int_lens.size)
        mod8_concentration = float(np.max(np.bincount(int_lens % 8, minlength=8)) / int_lens.size)

    encap_lens = [p.encapsulated_payload_len for p in ordered if p.encapsulated_payload_len > 0]
    min_payload_floor = float(min(encap_lens)) if encap_lens else float(np.min(lengths))

    return {
        "pkt_count": float(n),
        "pkt_len_mean": float(np.mean(lengths)),
        "pkt_len_std": float(np.std(lengths)),
        "pkt_len_min": float(np.min(lengths)),
        "pkt_len_max": float(np.max(lengths)),
        "pkt_len_median": float(np.median(lengths)),
        "pkt_len_iqr": pkt_iqr,
        "pkt_len_skew": _safe_skew(lengths),
        "small_pkt_ratio": float(np.mean(lengths < 260.0)),
        "med_pkt_ratio": float(np.mean((lengths >= 260.0) & (lengths <= 850.0))),
        "large_pkt_ratio": float(np.mean(lengths > 850.0)),
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "iat_min": float(np.min(iats)),
        "iat_max": float(np.max(iats)),
        "iat_median": float(np.median(iats)),
        "iat_cv": iat_cv,
        "jitter_ms": jitter_ms,
        "packets_per_sec": float(n / duration),
        "bytes_per_sec": float(np.sum(lengths) / duration),
        "burstiness_index": burstiness_index,
        "iat_autocorr_lag1": _safe_autocorr_lag1(iats),
        "fwd_bwd_pkt_ratio": fwd_bwd_pkt_ratio,
        "fwd_bwd_byte_ratio": fwd_bwd_byte_ratio,
        "fwd_mean_len": fwd_mean_len,
        "bwd_mean_len": bwd_mean_len,
        "esp_ratio": float(sum(1 for p in ordered if p.is_esp) / n),
        "ah_ratio": float(sum(1 for p in ordered if p.is_ah) / n),
        "ike_ratio": float(sum(1 for p in ordered if p.is_ike) / n),
        "natt_ratio": float(sum(1 for p in ordered if p.is_natt) / n),
        "ipv6_ratio": float(sum(1 for p in ordered if p.is_ipv6) / n),
        "size_mod16_zero_ratio": mod16_ratio,
        "size_mod8_zero_ratio": mod8_ratio,
        "size_mod4_zero_ratio": mod4_ratio,
        "mod16_concentration": mod16_concentration,
        "mod8_concentration": mod8_concentration,
        "min_payload_floor": min_payload_floor,
    }


def vectorize_feature_dict(feat_dict: dict[str, float]) -> np.ndarray:
    """Convert feature dictionary into ordered 1D float array matching FEATURE_COLUMNS."""
    return np.array([float(feat_dict.get(col, 0.0)) for col in FEATURE_COLUMNS], dtype=np.float64)


def iter_feature_columns() -> Iterable[str]:
    """Return ordered feature column names."""
    return FEATURE_COLUMNS
