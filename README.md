# AI-Powered IPsec VPN Protocol Analyzer & Security Assessment Framework

A full-stack cybersecurity engineering prototype that inspects IPsec VPN traffic captures (`.pcap` / `.pcapng`), performs deep binary dissection of IKEv1/IKEv2/ESP/AH/NAT-T packets, classifies encrypted inner ESP application flows with trained Random Forest & XGBoost models, evaluates compliance against **NIST SP 800-77 Rev.1**, **RFC 8221**, and **RFC 9395**, and exports Executive & Technical PDF/Markdown security audit reports.

---

## Architecture Overview

```text
ipsec_vpn_analyzer/
├── testbed/        # Docker Compose + strongSwan swanctl.conf profiles + tcpdump capture script
├── data/           # Scapy PCAP & CSV dataset generator (3,960 labeled flows) + 4 demo PCAPs
├── ml_engine/      # 35-feature extractor, RF & XGBoost training pipeline, persisted models & metrics
├── backend/        # FastAPI server, IKE/ESP/AH binary dissector, NIST/RFC engine, ReportLab PDF/MD
├── frontend/       # Next.js (App Router) + Tailwind CSS + Recharts dark-mode SOC dashboard
└── tests/          # Automated pytest unit & integration test suite
```

### Core Capabilities
1. **strongSwan VPN Testbed (`/testbed`)**: Reproducible Docker Compose configurations covering Tunnel & Transport mode, IPv4 & IPv6 endpoints, AEAD (`AES-256-GCM`, `AES-128-GCM`), `AES-CBC + HMAC`, legacy weak profiles (`3DES-CBC + MD5`, DH Group 2, PFS off), and automated `tcpdump` capture.
2. **Realistic Scapy Traffic & Dataset Generator (`/data/generate_dataset.py`)**: Generates authentic RFC 2409/7296/4302/4303 IKE/ESP/AH wire traces and a 3,960-row labeled dataset (`data/ipsec_traffic_dataset.csv`) across **6 inner traffic classes** (`VoIP`, `WhatsApp`, `E-mail`, `Web-browsing`, `ICMP`, `Video streaming`) plus non-IPsec baseline flows.
3. **Hybrid Protocol & Encrypted Traffic ML Engine (`/ml_engine`)**: Combines deterministic binary wire dissection with Random Forest & XGBoost models trained on packet size distributions, inter-arrival times (IAT), burstiness, directional ratios, and cipher block-padding alignment (`size_mod16`, `mod16_concentration`, `min_payload_floor`) to output calibrated **AI Confidence Scores (0–100%)**.
4. **Automated Security Assessment (`/backend/assessment`)**: Computes Security Score (`0–100`), Risk Score & Rating (`Low` / `Medium` / `High` / `Critical`), NIST/RFC compliance checks, ESP sequence number anti-replay verification (detecting duplicate & out-of-window sequence attacks), cleartext IKE ID leakage checks, encrypted traffic metadata fingerprinting exposure, Threat Matrix heatmap, and hardened `swanctl.conf` fixes.
5. **Interactive SOC Dashboard & Reports (`/frontend` & `/backend/reports`)**: Upload `.pcap`/`.pcapng`, trigger live interface capture (with automatic non-root graceful fallback), launch 4 one-click demo traces, inspect SA SPIs & timelines, and download Executive & Technical PDF/Markdown reports.

---

## Quickstart & Demo Steps

### 1. Python Setup, Data Generation & ML Training
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Generate 3,960-row dataset and 4 preloaded demo PCAPs
python data/generate_dataset.py

# Train Random Forest & XGBoost models and export validation metrics
python -m ml_engine.train
```

### 2. Run Backend API Server
```bash
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```
Verify health & OpenAPI docs: `http://127.0.0.1:8000/docs`

### 3. Run Frontend SOC Dashboard
```bash
cd frontend
npm install
npm run dev
```
Open the dashboard at `http://127.0.0.1:3000`.

### 4. Run Automated Tests
```bash
pytest -v
```

---

## Strict `POST /api/analyze` Response Schema

```json
{
  "analysis_id": "uuid",
  "protocol_identification": {
    "ipsec_detected": true,
    "protocols": ["IKEv2", "ESP"],
    "ike_version": "IKEv2",
    "mode": "Tunnel",
    "ip_version": "IPv4",
    "encryption_algorithm": "AES-256-GCM",
    "auth_algorithm": "AEAD-GCM",
    "key_exchange": "DH Group 19 (ECP-256)",
    "pfs_enabled": true,
    "sa_details": [
      {
        "spi": "0xc0a81001",
        "key_lifetime_sec": 3600,
        "replay_protection": true
      }
    ],
    "ai_confidence": 0.94
  },
  "traffic_classification": [
    {
      "traffic_type": "VoIP",
      "percentage": 42.5,
      "confidence": 0.91,
      "metadata_exposure": "High"
    }
  ],
  "security_assessment": {
    "security_score": 88,
    "risk_score": 12,
    "risk_level": "Low",
    "compliance_checks": [
      {
        "check": "Strong Cipher Suite",
        "status": "PASS",
        "details": "..."
      }
    ],
    "threat_matrix": [
      {
        "threat": "...",
        "likelihood": "Low",
        "impact": "High",
        "mitigation": "..."
      }
    ]
  }
}
```

---

## Hosting online (Render, free)

The included `Dockerfile` builds the dashboard and serves it together with the API on one address.
Put the files in a GitHub repository, then on render.com create a **Web Service** from it
(language: Docker, instance type: Free).
Hosted-mode settings (already set in the Dockerfile): live capture is replaced by a demo replay,
uploads are limited to 10 MB, each visitor only sees their own recent analyses, and results are deleted after 7 days.
A free service sleeps after 15 minutes without visitors and takes about a minute to wake up.
Do not upload captures that contain real, sensitive company traffic to a public site.
