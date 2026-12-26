"""Binary IPsec/IKE/ESP/AH dissector built on Scapy and RFC 2409/4302/4303/7296 wire layouts."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
import socket
import struct
from typing import Any

from scapy.all import IP, IPv6, TCP, UDP, ICMP, Raw, rdpcap
from scapy.layers.ipsec import AH, ESP

from backend.parser.ike_wire import (
    DH_GROUP_MAP,
    IKEV1_ENCR_MAP,
    IKEV1_ESP_AUTH_MAP,
    IKEV1_EXCHANGE_AGGRESSIVE,
    IKEV1_EXCHANGE_MAIN,
    IKEV1_EXCHANGE_QUICK,
    IKEV1_HASH_MAP,
    IKEV1_PAYLOAD_ID,
    IKEV1_PAYLOAD_SA,
    IKEV2_ENCR_MAP,
    IKEV2_EXCHANGE_AUTH,
    IKEV2_EXCHANGE_CREATE_CHILD,
    IKEV2_EXCHANGE_SA_INIT,
    IKEV2_INTEG_MAP,
    IKEV2_NOTIFY_REKEY_SA,
    IKEV2_NOTIFY_USE_TRANSPORT_MODE,
    IKEV2_PAYLOAD_IDI,
    IKEV2_PAYLOAD_IDR,
    IKEV2_PAYLOAD_NOTIFY,
    IKEV2_PAYLOAD_SA,
    IKEV2_PRF_MAP,
    IKEV2_TRANSFORM_DH,
    IKEV2_TRANSFORM_ENCR,
    IKEV2_TRANSFORM_INTEG,
    IKEV2_TRANSFORM_PRF,
)
from ml_engine.features import PacketObservation


@dataclass
class ParsedSA:
    spi: str
    protocol: str
    key_lifetime_sec: int | None = None
    packet_count: int = 0
    seq_numbers: list[int] = field(default_factory=list)
    duplicate_seq_count: int = 0
    out_of_window_count: int = 0
    zero_seq_only: bool = False
    replay_protection: bool = True


@dataclass
class DissectedTrace:
    total_packets: int
    total_bytes: int
    duration_sec: float
    ipv4_packets: int
    ipv6_packets: int
    esp_packets: int
    ike_packets: int
    ah_packets: int
    natt_packets: int
    baseline_packets: int
    protocols_seen: list[str]
    ike_version: str | None
    negotiated_mode: str | None
    encryption_algorithm: str | None
    auth_algorithm: str | None
    key_exchange: str | None
    pfs_enabled: bool | None
    sa_lifetimes: dict[str, int]
    cleartext_ike_ids: list[str]
    sa_map: dict[str, ParsedSA]
    packet_observations: list[PacketObservation]
    flow_groups: dict[str, list[PacketObservation]]
    timeline_buckets: list[dict[str, Any]]
    esp_sequence_trace: list[dict[str, Any]]
    rekey_observed: bool = False


def _format_encr(base_name: str, key_bits: int | None) -> str:
    if base_name == "AES-GCM":
        return f"AES-{key_bits or 256}-GCM"
    if base_name == "AES-CBC":
        return f"AES-{key_bits or 128}-CBC"
    if base_name == "AES-CTR":
        return f"AES-{key_bits or 128}-CTR"
    return base_name


def _decode_id_bytes(id_type: int, payload: bytes) -> str:
    if id_type == 1 and len(payload) == 4:
        return f"IPV4:{socket.inet_ntoa(payload)}"
    if id_type == 5 and len(payload) == 16:
        return f"IPV6:{socket.inet_ntop(socket.AF_INET6, payload)}"
    try:
        text = payload.decode("utf-8", errors="ignore").strip("\x00 ")
        if text:
            return f"ID({id_type}):{text}"
    except Exception:
        pass
    return f"ID({id_type}):{payload.hex()[:24]}"


def _parse_ikev2_sa_payload(
    sa_body: bytes,
    exchange_type: int,
    result: dict[str, Any],
) -> None:
    offset = 0
    while offset + 8 <= len(sa_body):
        more, _res, prop_len, _pnum, proto_id, spi_size, num_trans = struct.unpack_from(
            ">BBHBBBB", sa_body, offset
        )
        if prop_len < 8 or offset + prop_len > len(sa_body):
            break
        spi_bytes = sa_body[offset + 8 : offset + 8 + spi_size]
        spi_hex = f"0x{spi_bytes.hex()}" if spi_bytes else None

        t_offset = offset + 8 + spi_size
        end_prop = offset + prop_len
        prop_dh_present = False
        prop_encr_base = None
        prop_encr_bits = None
        prop_integ = None

        for _ in range(num_trans):
            if t_offset + 8 > end_prop:
                break
            _tmore, _tres, t_len, t_type, _tres2, t_id = struct.unpack_from(
                ">BBHBBH", sa_body, t_offset
            )
            if t_len < 8 or t_offset + t_len > end_prop:
                break
            key_bits = None
            attr_off = t_offset + 8
            while attr_off + 4 <= t_offset + t_len:
                af_type, val = struct.unpack_from(">HH", sa_body, attr_off)
                if (af_type & 0x8000) != 0:
                    if (af_type & 0x7FFF) == 14:
                        key_bits = val
                    attr_off += 4
                else:
                    if attr_off + 4 + val > t_offset + t_len:
                        break
                    attr_off += 4 + val

            if t_type == IKEV2_TRANSFORM_ENCR:
                prop_encr_base = IKEV2_ENCR_MAP.get(t_id, f"ENCR-{t_id}")
                prop_encr_bits = key_bits
            elif t_type == IKEV2_TRANSFORM_PRF:
                result["prf"] = IKEV2_PRF_MAP.get(t_id, f"PRF-{t_id}")
            elif t_type == IKEV2_TRANSFORM_INTEG:
                prop_integ = IKEV2_INTEG_MAP.get(t_id, f"INTEG-{t_id}")
            elif t_type == IKEV2_TRANSFORM_DH:
                prop_dh_present = True
                result["dh_group"] = DH_GROUP_MAP.get(t_id, f"DH Group {t_id}")

            t_offset += t_len

        if proto_id == 1:  # IKE SA
            if prop_encr_base and not result.get("ike_encr"):
                result["ike_encr"] = _format_encr(prop_encr_base, prop_encr_bits)
            if prop_integ is not None and not result.get("ike_integ"):
                result["ike_integ"] = prop_integ
        elif proto_id in (2, 3):  # AH or ESP Child SA
            if prop_encr_base:
                result["esp_encr"] = _format_encr(prop_encr_base, prop_encr_bits)
            if prop_integ is not None:
                result["esp_integ"] = prop_integ
            if spi_hex:
                result.setdefault("child_spis", []).append(spi_hex)
            if exchange_type in (IKEV2_EXCHANGE_AUTH, IKEV2_EXCHANGE_CREATE_CHILD):
                result["pfs_enabled"] = prop_dh_present
            if exchange_type == IKEV2_EXCHANGE_CREATE_CHILD:
                result["rekey_observed"] = True

        if more == 0:
            break
        offset += prop_len


def _parse_ikev1_sa_payload(
    sa_body: bytes,
    exchange_type: int,
    result: dict[str, Any],
) -> None:
    if len(sa_body) < 16:
        return
    # Skip DOI (4) + Situation (4)
    offset = 8
    while offset + 8 <= len(sa_body):
        p_more, _res, prop_len, _pnum, proto_id, spi_size, num_trans = struct.unpack_from(
            ">BBHBBBB", sa_body, offset
        )
        if prop_len < 8 or offset + prop_len > len(sa_body):
            break
        spi_bytes = sa_body[offset + 8 : offset + 8 + spi_size]
        spi_hex = f"0x{spi_bytes.hex()}" if spi_bytes else None

        t_offset = offset + 8 + spi_size
        end_prop = offset + prop_len
        for _ in range(num_trans):
            if t_offset + 8 > end_prop:
                break
            _tmore, _tres, t_len, _tnum, t_id, _tres2 = struct.unpack_from(
                ">BBHBBH", sa_body, t_offset
            )
            if t_len < 8 or t_offset + t_len > end_prop:
                break

            attr_off = t_offset + 8
            life_type = None
            life_val = None
            key_bits = None
            encr_name = None
            auth_name = None
            dh_name = None
            encap_mode = None
            pfs_group = None

            while attr_off + 4 <= t_offset + t_len:
                af_type, val = struct.unpack_from(">HH", sa_body, attr_off)
                atype = af_type & 0x7FFF
                if (af_type & 0x8000) != 0:
                    raw_val = val
                    attr_off += 4
                else:
                    if attr_off + 4 + val > t_offset + t_len:
                        break
                    vbytes = sa_body[attr_off + 4 : attr_off + 4 + val]
                    raw_val = int.from_bytes(vbytes, "big") if vbytes else 0
                    attr_off += 4 + val

                if proto_id == 1:
                    if atype == 1:
                        encr_name = IKEV1_ENCR_MAP.get(raw_val, f"ENCR-{raw_val}")
                    elif atype == 2:
                        auth_name = IKEV1_HASH_MAP.get(raw_val, f"HASH-{raw_val}")
                    elif atype == 4:
                        dh_name = DH_GROUP_MAP.get(raw_val, f"DH Group {raw_val}")
                    elif atype == 11:
                        life_type = raw_val
                    elif atype == 12:
                        life_val = raw_val
                    elif atype == 14:
                        key_bits = raw_val
                else:  # Quick Mode IPsec SA (proto 2 or 3)
                    encr_name = IKEV1_ENCR_MAP.get(t_id) or IKEV2_ENCR_MAP.get(t_id, f"ENCR-{t_id}")
                    if atype == 1:
                        life_type = raw_val
                    elif atype == 2:
                        life_val = raw_val
                    elif atype == 3:
                        pfs_group = DH_GROUP_MAP.get(raw_val, f"DH Group {raw_val}")
                    elif atype == 4:
                        encap_mode = "Tunnel" if raw_val == 1 else "Transport" if raw_val == 2 else None
                    elif atype == 5:
                        auth_name = IKEV1_ESP_AUTH_MAP.get(raw_val, f"AUTH-{raw_val}")
                    elif atype == 6:
                        key_bits = raw_val

            if proto_id == 1:
                if encr_name:
                    result["ike_encr"] = _format_encr(encr_name, key_bits)
                if auth_name:
                    result["ike_integ"] = auth_name
                if dh_name:
                    result["dh_group"] = dh_name
                if life_type == 1 and life_val:
                    result["ike_lifetime"] = life_val
            else:
                if encr_name:
                    result["esp_encr"] = _format_encr(encr_name, key_bits)
                if auth_name:
                    result["esp_integ"] = auth_name
                if encap_mode:
                    result["mode"] = encap_mode
                if exchange_type == IKEV1_EXCHANGE_QUICK:
                    result["pfs_enabled"] = pfs_group is not None
                    if pfs_group:
                        result["dh_group"] = pfs_group
                if life_type == 1 and life_val and spi_hex:
                    result.setdefault("sa_lifetimes", {})[spi_hex] = life_val
                elif life_type == 1 and life_val:
                    result["esp_lifetime"] = life_val
                if spi_hex:
                    result.setdefault("child_spis", []).append(spi_hex)

            t_offset += t_len

        if p_more == 0:
            break
        offset += prop_len


def _parse_ike_message(raw_bytes: bytes, result: dict[str, Any]) -> bool:
    """Parse raw UDP/500 or NAT-T stripped UDP/4500 IKEv1/IKEv2 message."""
    if len(raw_bytes) < 28:
        return False

    _ispi, _rspi, next_payload, version, exchange_type, _flags, _msg_id, total_len = struct.unpack_from(
        ">8s8sBBBBII", raw_bytes, 0
    )
    major = (version >> 4) & 0x0F
    if major not in (1, 2) or total_len < 28:
        return False

    msg_end = min(len(raw_bytes), total_len)
    if major == 2:
        result["ike_version"] = "IKEv2"
    else:
        result["ike_version"] = "IKEv1"
        if exchange_type == IKEV1_EXCHANGE_AGGRESSIVE:
            result["ikev1_aggressive"] = True

    offset = 28
    curr_payload = next_payload
    while curr_payload != 0 and offset + 4 <= msg_end:
        np_next, _crit, plen = struct.unpack_from(">BBH", raw_bytes, offset)
        if plen < 4 or offset + plen > msg_end:
            break
        body = raw_bytes[offset + 4 : offset + plen]

        if major == 2:
            if curr_payload == IKEV2_PAYLOAD_SA:
                _parse_ikev2_sa_payload(body, exchange_type, result)
            elif curr_payload in (IKEV2_PAYLOAD_IDI, IKEV2_PAYLOAD_IDR) and len(body) >= 4:
                id_str = _decode_id_bytes(body[0], body[4:])
                result.setdefault("cleartext_ids", []).append(id_str)
            elif curr_payload == IKEV2_PAYLOAD_NOTIFY and len(body) >= 4:
                _proto_id, spi_size, notify_type = struct.unpack_from(">BBH", body, 0)
                if notify_type == IKEV2_NOTIFY_USE_TRANSPORT_MODE:
                    result["mode"] = "Transport"
                elif notify_type == IKEV2_NOTIFY_REKEY_SA:
                    result["rekey_observed"] = True
                elif notify_type == 65001 and len(body) >= 4 + spi_size + 4:
                    # Lifetime metadata notice payload (optional lab diagnostic)
                    life_sec = struct.unpack_from(">I", body, 4 + spi_size)[0]
                    if spi_size == 4:
                        spi_hex = f"0x{body[4:8].hex()}"
                        result.setdefault("sa_lifetimes", {})[spi_hex] = life_sec
                    else:
                        result["esp_lifetime"] = life_sec
        else:
            if curr_payload == IKEV1_PAYLOAD_SA:
                _parse_ikev1_sa_payload(body, exchange_type, result)
            elif curr_payload == IKEV1_PAYLOAD_ID and len(body) >= 4:
                id_str = _decode_id_bytes(body[0], body[4:])
                result.setdefault("cleartext_ids", []).append(id_str)

        offset += plen
        curr_payload = np_next

    return True


def _analyze_esp_sequence_anomalies(
    sa: ParsedSA,
    window_size: int = 64,
) -> list[tuple[int, str]]:
    """Evaluate RFC 4303 anti-replay sliding window over observed sequence numbers."""
    seqs = sa.seq_numbers
    if not seqs:
        return []

    if all(s == 0 for s in seqs):
        sa.zero_seq_only = True
        sa.replay_protection = False
        return [(i, "Sequence counter frozen at 0 (replay protection disabled)") for i in range(len(seqs))]

    seen: set[int] = set()
    highest = 0
    anomalies: list[tuple[int, str]] = []
    for idx, seq in enumerate(seqs):
        if seq in seen:
            sa.duplicate_seq_count += 1
            anomalies.append((idx, f"Duplicate ESP sequence number {seq}"))
            continue
        if seq < highest and (highest - seq) >= window_size:
            sa.out_of_window_count += 1
            anomalies.append(
                (idx, f"Out-of-window backward sequence {seq} (highest={highest}, window={window_size})")
            )
            continue
        seen.add(seq)
        if seq > highest:
            highest = seq

    if sa.duplicate_seq_count > 0 or sa.out_of_window_count > 0:
        sa.replay_protection = False
    else:
        sa.replay_protection = True
    return anomalies


def _pair_bidirectional_esp_flows(flow_groups: dict[str, list[PacketObservation]]) -> dict[str, list[PacketObservation]]:
    """Pair opposite-direction ESP SPIs between the same gateways into bidirectional flows."""
    paired: dict[str, list[PacketObservation]] = {}
    esp_by_pair: dict[str, dict[str, list[tuple[str, list[PacketObservation], float, float]]]] = defaultdict(
        lambda: {"1": [], "-1": []}
    )

    for key, obs_list in flow_groups.items():
        if key.startswith("esp:"):
            prefix_and_pair, dir_str, spi_hex = key.rsplit(":", 2)
            pair_str = prefix_and_pair[4:]
            t0 = min(p.timestamp for p in obs_list)
            t1 = max(p.timestamp for p in obs_list)
            esp_by_pair[pair_str][dir_str].append((spi_hex, obs_list, t0, t1))
        else:
            paired[key] = obs_list

    for pair_str, dirs in esp_by_pair.items():
        fwds = dirs["1"]
        bwds = dirs["-1"]
        candidates: list[tuple[float, float, int, int]] = []
        for fi, (_f_spi, _f_obs, ft0, ft1) in enumerate(fwds):
            f_mid = 0.5 * (ft0 + ft1)
            for bi, (_b_spi, _b_obs, bt0, bt1) in enumerate(bwds):
                overlap = max(0.0, min(ft1, bt1) - max(ft0, bt0))
                b_mid = 0.5 * (bt0 + bt1)
                mid_dist = abs(f_mid - b_mid)
                candidates.append((overlap, -mid_dist, fi, bi))

        candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
        used_f: set[int] = set()
        used_b: set[int] = set()
        for overlap, neg_dist, fi, bi in candidates:
            if fi in used_f or bi in used_b:
                continue
            if overlap <= 0.0 and -neg_dist > 0.5 and (len(fwds) > 1 or len(bwds) > 1):
                continue
            used_f.add(fi)
            used_b.add(bi)
            f_spi, f_obs, _, _ = fwds[fi]
            b_spi, b_obs, _, _ = bwds[bi]
            merged = sorted(f_obs + b_obs, key=lambda p: p.timestamp)
            paired[f"esp_bidir:{pair_str}:{f_spi}+{b_spi}"] = merged

        for fi, (f_spi, f_obs, _, _) in enumerate(fwds):
            if fi not in used_f:
                paired[f"esp:{pair_str}:1:{f_spi}"] = f_obs
        for bi, (b_spi, b_obs, _, _) in enumerate(bwds):
            if bi not in used_b:
                paired[f"esp:{pair_str}:-1:{b_spi}"] = b_obs

    return paired


def dissect_pcap_file(pcap_path: str) -> DissectedTrace:
    """Read and dissect a .pcap/.pcapng trace into protocol metadata, SAs, and flow observations."""
    packets = rdpcap(pcap_path)
    return dissect_scapy_packets(packets)


def dissect_scapy_packets(packets: Any) -> DissectedTrace:
    """Dissect an iterable/PacketList of Scapy packets."""
    total_packets = len(packets)
    if total_packets == 0:
        raise ValueError("Capture contains 0 packets.")

    timestamps = [float(pkt.time) for pkt in packets]
    t_min = min(timestamps)
    t_max = max(timestamps)
    duration_sec = max(t_max - t_min, 0.001)

    ike_state: dict[str, Any] = {
        "ike_version": None,
        "mode": None,
        "ike_encr": None,
        "ike_integ": None,
        "esp_encr": None,
        "esp_integ": None,
        "dh_group": None,
        "pfs_enabled": None,
        "sa_lifetimes": {},
        "cleartext_ids": [],
        "rekey_observed": False,
        "esp_lifetime": None,
        "ike_lifetime": None,
    }

    sa_map: dict[str, ParsedSA] = {}
    observations: list[PacketObservation] = []
    flow_groups: dict[str, list[PacketObservation]] = defaultdict(list)

    ipv4_packets = 0
    ipv6_packets = 0
    esp_packets = 0
    ike_packets = 0
    ah_packets = 0
    natt_packets = 0
    baseline_packets = 0
    total_bytes = 0

    protocols_set: set[str] = set()
    timeline_map: dict[int, dict[str, Any]] = {}
    esp_seq_events: list[tuple[int, float, str, int]] = []

    # Track canonical initiator per pair to assign consistent +1/-1 directions
    pair_initiator: dict[tuple[str, str], str] = {}

    for pkt in packets:
        ts = float(pkt.time)
        pkt_len = len(pkt)
        total_bytes += pkt_len
        elapsed = ts - t_min
        bucket_idx = int(elapsed)
        if bucket_idx not in timeline_map:
            timeline_map[bucket_idx] = {
                "bucket": f"{bucket_idx}s",
                "elapsed_sec": float(bucket_idx),
                "total_packets": 0,
                "esp_packets": 0,
                "ike_packets": 0,
                "ah_packets": 0,
                "baseline_packets": 0,
                "bytes_total": 0,
                "replay_anomalies": 0,
            }
        b_entry = timeline_map[bucket_idx]
        b_entry["total_packets"] += 1
        b_entry["bytes_total"] += pkt_len

        is_ipv6 = pkt.haslayer(IPv6)
        is_ipv4 = pkt.haslayer(IP)
        if is_ipv6:
            ipv6_packets += 1
            src_ip = str(pkt[IPv6].src)
            dst_ip = str(pkt[IPv6].dst)
            ip_hdr_len = 40
        elif is_ipv4:
            ipv4_packets += 1
            src_ip = str(pkt[IP].src)
            dst_ip = str(pkt[IP].dst)
            ip_hdr_len = int(pkt[IP].ihl or 5) * 4
        else:
            baseline_packets += 1
            b_entry["baseline_packets"] += 1
            continue

        canon = tuple(sorted((src_ip, dst_ip)))
        if canon not in pair_initiator:
            pair_initiator[canon] = src_ip
        direction = 1 if src_ip == pair_initiator[canon] else -1

        is_esp = False
        is_ah = False
        is_ike = False
        is_natt = False
        encap_payload_len = max(pkt_len - 14 - ip_hdr_len, 0)
        cipher_body_len = 0
        flow_key = f"ip:{canon[0]}<->{canon[1]}"

        if pkt.haslayer(UDP) and (int(pkt[UDP].sport) == 4500 or int(pkt[UDP].dport) == 4500):
            is_natt = True
            natt_packets += 1
            protocols_set.add("NAT-T")

        if pkt.haslayer(AH):
            is_ah = True
            ah_packets += 1
            b_entry["ah_packets"] += 1
            protocols_set.add("AH")
            ah_layer = pkt[AH]
            ah_spi = f"0x{int(ah_layer.spi):08x}"
            if ah_spi not in sa_map:
                sa_map[ah_spi] = ParsedSA(spi=ah_spi, protocol="AH")
            sa_map[ah_spi].packet_count += 1
            sa_map[ah_spi].seq_numbers.append(int(ah_layer.seq))

        if pkt.haslayer(ESP):
            is_esp = True
            esp_packets += 1
            b_entry["esp_packets"] += 1
            protocols_set.add("ESP")
            esp_layer = pkt[ESP]
            spi_int = int(esp_layer.spi)
            seq_int = int(esp_layer.seq)
            spi_hex = f"0x{spi_int:08x}"
            if spi_hex not in sa_map:
                sa_map[spi_hex] = ParsedSA(
                    spi=spi_hex,
                    protocol="ESP-NAT-T" if is_natt else "ESP",
                )
            sa_map[spi_hex].packet_count += 1
            sa_map[spi_hex].seq_numbers.append(seq_int)
            esp_seq_events.append((bucket_idx, elapsed, spi_hex, seq_int))

            raw_esp_data = bytes(esp_layer.data) if hasattr(esp_layer, "data") else bytes(esp_layer.payload)
            cipher_body_len = len(raw_esp_data)
            encap_payload_len = len(raw_esp_data) + 8 + (8 if is_natt else 0)
            # Tag by canonical IP pair + direction + SPI so opposite-direction SAs can be paired below
            flow_key = f"esp:{canon[0]}<->{canon[1]}:{direction}:{spi_hex}"

        elif pkt.haslayer(UDP):
            udp_layer = pkt[UDP]
            sport = int(udp_layer.sport)
            dport = int(udp_layer.dport)
            payload_bytes = bytes(udp_layer.payload)

            if sport == 500 or dport == 500:
                if _parse_ike_message(payload_bytes, ike_state):
                    is_ike = True
                    ike_packets += 1
                    b_entry["ike_packets"] += 1
                    protocols_set.add(ike_state["ike_version"] or "IKE")
                else:
                    baseline_packets += 1
                    b_entry["baseline_packets"] += 1
            elif sport == 4500 or dport == 4500:
                if len(payload_bytes) >= 4 and payload_bytes[:4] == b"\x00\x00\x00\x00":
                    if _parse_ike_message(payload_bytes[4:], ike_state):
                        is_ike = True
                        ike_packets += 1
                        b_entry["ike_packets"] += 1
                        protocols_set.add(ike_state["ike_version"] or "IKE")
                elif len(payload_bytes) >= 8:
                    # NAT-T UDP-encapsulated ESP
                    spi_int, seq_int = struct.unpack_from(">II", payload_bytes, 0)
                    is_esp = True
                    esp_packets += 1
                    b_entry["esp_packets"] += 1
                    protocols_set.add("ESP")
                    spi_hex = f"0x{spi_int:08x}"
                    if spi_hex not in sa_map:
                        sa_map[spi_hex] = ParsedSA(spi=spi_hex, protocol="ESP-NAT-T")
                    sa_map[spi_hex].packet_count += 1
                    sa_map[spi_hex].seq_numbers.append(seq_int)
                    esp_seq_events.append((bucket_idx, elapsed, spi_hex, seq_int))
                    cipher_body_len = max(len(payload_bytes) - 8, 0)
                    encap_payload_len = len(payload_bytes)
                    flow_key = f"esp:{canon[0]}<->{canon[1]}:{direction}:{spi_hex}"
                else:
                    baseline_packets += 1
                    b_entry["baseline_packets"] += 1
            else:
                baseline_packets += 1
                b_entry["baseline_packets"] += 1
                flow_key = f"udp:{canon[0]}:{min(sport, dport)}<->{canon[1]}:{max(sport, dport)}"

        elif not is_ah:
            baseline_packets += 1
            b_entry["baseline_packets"] += 1
            if pkt.haslayer(TCP):
                tcp_layer = pkt[TCP]
                flow_key = f"tcp:{canon[0]}:{min(tcp_layer.sport, tcp_layer.dport)}<->{canon[1]}:{max(tcp_layer.sport, tcp_layer.dport)}"
            elif pkt.haslayer(ICMP):
                flow_key = f"icmp:{canon[0]}<->{canon[1]}"

        obs = PacketObservation(
            timestamp=ts,
            length=pkt_len,
            direction=direction,
            is_esp=is_esp,
            is_ah=is_ah,
            is_ike=is_ike,
            is_natt=is_natt,
            is_ipv6=is_ipv6,
            encapsulated_payload_len=encap_payload_len,
            cipher_block_payload_len=cipher_body_len,
        )
        observations.append(obs)
        if not is_ike:
            flow_groups[flow_key].append(obs)

    # Run per-SA replay checks and attach negotiated lifetimes
    anomaly_lookup: dict[tuple[str, int], str] = {}
    lifetimes = ike_state["sa_lifetimes"]
    default_life = ike_state.get("esp_lifetime") or (3600 if sa_map else None)
    for spi_hex, sa in sa_map.items():
        if spi_hex in lifetimes:
            sa.key_lifetime_sec = lifetimes[spi_hex]
        elif default_life is not None:
            sa.key_lifetime_sec = default_life
        anomalies = _analyze_esp_sequence_anomalies(sa)
        for seq_idx, reason in anomalies:
            anomaly_lookup[(spi_hex, seq_idx)] = reason

    # Map anomalies back to timeline buckets and sample sequence trace
    sa_running_idx: dict[str, int] = defaultdict(int)
    esp_sequence_trace: list[dict[str, Any]] = []
    step = max(1, len(esp_seq_events) // 160)
    for global_idx, (bucket_idx, elapsed, spi_hex, seq_int) in enumerate(esp_seq_events):
        local_idx = sa_running_idx[spi_hex]
        sa_running_idx[spi_hex] += 1
        reason = anomaly_lookup.get((spi_hex, local_idx))
        is_anom = reason is not None
        if is_anom:
            timeline_map[bucket_idx]["replay_anomalies"] += 1
        if global_idx % step == 0 or is_anom:
            esp_sequence_trace.append(
                {
                    "index": global_idx,
                    "elapsed_sec": round(elapsed, 3),
                    "spi": spi_hex,
                    "seq": seq_int,
                    "is_anomaly": is_anom,
                    "anomaly_reason": reason,
                }
            )

    if len(sa_map) >= 3 and not ike_state.get("rekey_observed"):
        # Heuristic check for observed SPI rollover
        ike_state["rekey_observed"] = True

    sorted_timeline = [timeline_map[k] for k in sorted(timeline_map.keys())]
    # Preserve deterministic order for protocols
    ordered_protocols = [
        p for p in ("IKEv2", "IKEv1", "IKE", "ESP", "AH", "NAT-T") if p in protocols_set
    ]

    encr_algo = ike_state.get("esp_encr") or ike_state.get("ike_encr")
    auth_algo = ike_state.get("esp_integ") or ike_state.get("ike_integ")
    if encr_algo and "GCM" in encr_algo and (not auth_algo or auth_algo == "AEAD-GCM"):
        auth_algo = "AEAD-GCM"

    return DissectedTrace(
        total_packets=total_packets,
        total_bytes=total_bytes,
        duration_sec=round(duration_sec, 3),
        ipv4_packets=ipv4_packets,
        ipv6_packets=ipv6_packets,
        esp_packets=esp_packets,
        ike_packets=ike_packets,
        ah_packets=ah_packets,
        natt_packets=natt_packets,
        baseline_packets=baseline_packets,
        protocols_seen=ordered_protocols,
        ike_version=ike_state.get("ike_version"),
        negotiated_mode=ike_state.get("mode"),
        encryption_algorithm=encr_algo,
        auth_algorithm=auth_algo,
        key_exchange=ike_state.get("dh_group"),
        pfs_enabled=ike_state.get("pfs_enabled"),
        sa_lifetimes=lifetimes,
        cleartext_ike_ids=sorted(set(ike_state.get("cleartext_ids", []))),
        sa_map=sa_map,
        packet_observations=observations,
        flow_groups=_pair_bidirectional_esp_flows(dict(flow_groups)),
        timeline_buckets=sorted_timeline,
        esp_sequence_trace=esp_sequence_trace[:220],
        rekey_observed=bool(ike_state.get("rekey_observed", False)),
    )
