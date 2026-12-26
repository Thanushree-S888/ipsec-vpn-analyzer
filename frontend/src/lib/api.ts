import type {
  AnalysisTelemetry,
  AnalyzeResponse,
  CaptureInterface,
  DemoScenarioInfo,
  LiveCaptureStatus,
  ModelMetricsResponse,
} from "./types";

export function getApiBase(): string {
  if (process.env.NEXT_PUBLIC_API_URL) {
    return process.env.NEXT_PUBLIC_API_URL.replace(/\/$/, "");
  }
  if (typeof window !== "undefined") {
    return "";  // same address as the website
  }
  return "http://127.0.0.1:8000";
}

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${getApiBase()}${path}`, init);
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      if (err?.detail) msg = String(err.detail);
    } catch {
      // ignore non-json error body
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

export async function fetchHealth(): Promise<{
  status: string;
  ml_models_ready: boolean;
  dataset_rows: number;
  demo_scenarios: number;
}> {
  return fetchJson("/api/health");
}

export async function fetchDemos(): Promise<DemoScenarioInfo[]> {
  return fetchJson("/api/demos");
}

export async function fetchCaptureInterfaces(): Promise<CaptureInterface[]> {
  const data = await fetchJson<{ interfaces: CaptureInterface[] }>("/api/capture/interfaces");
  return data.interfaces;
}

export async function analyzeDemo(demoId: string): Promise<AnalyzeResponse> {
  return fetchJson("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ demo_id: demoId }),
  });
}

export async function analyzePcapFile(file: File): Promise<AnalyzeResponse> {
  const fd = new FormData();
  fd.append("file", file);
  return fetchJson("/api/analyze", {
    method: "POST",
    body: fd,
  });
}

export async function runLiveCapture(params: {
  interface: string;
  duration_sec: number;
  packet_limit: number;
  fallback_demo_id: string;
}): Promise<LiveCaptureStatus> {
  return fetchJson("/api/capture/live", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
}

export async function fetchTelemetry(analysisId: string): Promise<AnalysisTelemetry> {
  return fetchJson(`/api/analyses/${encodeURIComponent(analysisId)}/telemetry`);
}

export async function fetchModelMetrics(): Promise<ModelMetricsResponse> {
  return fetchJson("/api/model/metrics");
}

export function getReportDownloadUrl(
  analysisId: string,
  type: "executive" | "technical",
  format: "pdf" | "markdown"
): string {
  return `${getApiBase()}/api/reports/${encodeURIComponent(analysisId)}?type=${type}&format=${format}`;
}
