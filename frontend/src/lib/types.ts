export type RiskSeverity = "Low" | "Medium" | "High" | "Critical";
export type CheckStatus = "PASS" | "WARN" | "FAIL";

export interface SADetail {
  spi: string;
  key_lifetime_sec: number | null;
  replay_protection: boolean;
  protocol?: string | null;
  packet_count?: number | null;
  duplicate_seq_count?: number | null;
  out_of_window_count?: number | null;
}

export interface ProtocolIdentification {
  ipsec_detected: boolean;
  protocols: string[];
  ike_version: string;
  mode: string;
  ip_version: string;
  encryption_algorithm: string;
  auth_algorithm: string;
  key_exchange: string;
  pfs_enabled: boolean;
  sa_details: SADetail[];
  ai_confidence: number;
}

export interface TrafficClassificationItem {
  traffic_type: string;
  percentage: number;
  confidence: number;
  metadata_exposure: "Low" | "Medium" | "High";
}

export interface ComplianceCheckItem {
  check: string;
  status: CheckStatus;
  details: string;
  reference?: string | null;
}

export interface ThreatMatrixItem {
  threat: string;
  category?: string | null;
  likelihood: RiskSeverity;
  impact: RiskSeverity;
  risk_level?: RiskSeverity | null;
  mitigation: string;
}

export interface SecurityAssessment {
  security_score: number;
  risk_score: number;
  risk_level: RiskSeverity;
  compliance_checks: ComplianceCheckItem[];
  threat_matrix: ThreatMatrixItem[];
}

export interface AnalyzeResponse {
  analysis_id: string;
  protocol_identification: ProtocolIdentification;
  traffic_classification: TrafficClassificationItem[];
  security_assessment: SecurityAssessment;
}

export interface TimelinePoint {
  bucket: string;
  elapsed_sec: number;
  total_packets: number;
  esp_packets: number;
  ike_packets: number;
  ah_packets: number;
  baseline_packets: number;
  bytes_total: number;
  replay_anomalies: number;
}

export interface SequenceSample {
  index: number;
  elapsed_sec: number;
  spi: string;
  seq: number;
  is_anomaly: boolean;
  anomaly_reason?: string | null;
}

export interface AnalysisTelemetry {
  analysis_id: string;
  source_name: string;
  analyzed_at: string;
  total_packets: number;
  total_bytes: number;
  duration_sec: number;
  ipv4_packets: number;
  ipv6_packets: number;
  esp_packets: number;
  ike_packets: number;
  ah_packets: number;
  baseline_packets: number;
  cleartext_ike_ids: string[];
  metadata_alerts: string[];
  remediation_config: string;
  timeline: TimelinePoint[];
  esp_sequence_trace: SequenceSample[];
  protocol_ml_confidence: number;
  mode_ml_confidence: number;
}

export interface DemoScenarioInfo {
  demo_id: string;
  name: string;
  description: string;
  filename: string;
  expected_profile: string;
  severity_badge: RiskSeverity;
}

export interface CaptureInterface {
  name: string;
  is_loopback: boolean;
  live_capture_permitted: boolean;
}

export interface LiveCaptureStatus {
  status: "captured" | "fallback_simulated" | "error";
  interface: string;
  message: string;
  root_required: boolean;
  captured_packets: number;
  analysis?: AnalyzeResponse | null;
}

export interface ModelMetricsResponse {
  generated_at: string;
  dataset_rows: number;
  feature_count: number;
  top_features: { feature: string; importance: number }[];
  tasks: Record<
    string,
    {
      selected_model: string;
      classes: string[];
      train_samples: number;
      test_samples: number;
      total_samples: number;
      models: Record<
        string,
        {
          accuracy: number;
          macro_f1: number;
          weighted_f1: number;
          cv_macro_f1_mean: number;
          cv_macro_f1_std: number;
          confusion_matrix: number[][];
        }
      >;
    }
  >;
}
