"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AlertCircle, Loader2 } from "lucide-react";
import CommandBar from "@/components/CommandBar";
import KpiOverview from "@/components/KpiOverview";
import ModelMetricsDrawer from "@/components/ModelMetricsDrawer";
import ProtocolSaInspector from "@/components/ProtocolSaInspector";
import ReportExportBar from "@/components/ReportExportBar";
import SecurityAssessmentPanel from "@/components/SecurityAssessmentPanel";
import TrafficAnalysisPanel from "@/components/TrafficAnalysisPanel";
import {
  analyzeDemo,
  analyzePcapFile,
  fetchCaptureInterfaces,
  fetchDemos,
  fetchHealth,
  fetchModelMetrics,
  fetchTelemetry,
  runLiveCapture,
} from "@/lib/api";
import type {
  AnalysisTelemetry,
  AnalyzeResponse,
  CaptureInterface,
  DemoScenarioInfo,
  LiveCaptureStatus,
  ModelMetricsResponse,
} from "@/lib/types";

export default function DashboardPage() {
  const [demos, setDemos] = useState<DemoScenarioInfo[]>([]);
  const [interfaces, setInterfaces] = useState<CaptureInterface[]>([]);
  const [activeDemoId, setActiveDemoId] = useState<string | null>(
    "enterprise_ikev2_aes256gcm"
  );
  const [analysis, setAnalysis] = useState<AnalyzeResponse | null>(null);
  const [telemetry, setTelemetry] = useState<AnalysisTelemetry | null>(null);
  const [liveBanner, setLiveBanner] = useState<LiveCaptureStatus | null>(null);
  const [mlReady, setMlReady] = useState<boolean>(false);
  const [datasetRows, setDatasetRows] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [metricsOpen, setMetricsOpen] = useState<boolean>(false);
  const [metricsData, setMetricsData] = useState<ModelMetricsResponse | null>(
    null
  );

  const loadAnalysisResult = useCallback(async (result: AnalyzeResponse) => {
    setAnalysis(result);
    try {
      const tel = await fetchTelemetry(result.analysis_id);
      setTelemetry(tel);
    } catch {
      setTelemetry(null);
    }
  }, []);

  const handleSelectDemo = useCallback(
    async (demoId: string) => {
      setLoading(true);
      setError(null);
      setLiveBanner(null);
      setActiveDemoId(demoId);
      try {
        const res = await analyzeDemo(demoId);
        await loadAnalysisResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to analyze demo trace");
      } finally {
        setLoading(false);
      }
    },
    [loadAnalysisResult]
  );

  const handleUploadFile = useCallback(
    async (file: File) => {
      setLoading(true);
      setError(null);
      setLiveBanner(null);
      setActiveDemoId(null);
      try {
        const res = await analyzePcapFile(file);
        await loadAnalysisResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to analyze PCAP upload");
      } finally {
        setLoading(false);
      }
    },
    [loadAnalysisResult]
  );

  const handleLiveCapture = useCallback(
    async (params: {
      interface: string;
      duration_sec: number;
      packet_limit: number;
      fallback_demo_id: string;
    }) => {
      setLoading(true);
      setError(null);
      setActiveDemoId(null);
      try {
        const capStatus = await runLiveCapture(params);
        setLiveBanner(capStatus);
        if (capStatus.analysis) {
          await loadAnalysisResult(capStatus.analysis);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Live capture failed");
      } finally {
        setLoading(false);
      }
    },
    [loadAnalysisResult]
  );

  const handleOpenMetrics = useCallback(async () => {
    setMetricsOpen(true);
    if (!metricsData) {
      try {
        const data = await fetchModelMetrics();
        setMetricsData(data);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load ML metrics");
      }
    }
  }, [metricsData]);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const [health, demoList, ifaceList] = await Promise.all([
          fetchHealth(),
          fetchDemos(),
          fetchCaptureInterfaces(),
        ]);
        if (!mounted) return;
        setMlReady(health.ml_models_ready);
        setDatasetRows(health.dataset_rows);
        setDemos(demoList);
        setInterfaces(ifaceList);

        if (demoList.length > 0) {
          const initialId = demoList[0].demo_id;
          setActiveDemoId(initialId);
          const firstRes = await analyzeDemo(initialId);
          if (mounted) {
            await loadAnalysisResult(firstRes);
          }
        }
      } catch (err) {
        if (mounted) {
          setError(
            err instanceof Error
              ? `${err.message}. Ensure FastAPI backend is running on port 8000.`
              : "Backend unreachable."
          );
        }
      } finally {
        if (mounted) setLoading(false);
      }
    })();

    return () => {
      mounted = false;
    };
  }, [loadAnalysisResult]);

  return (
    <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-6 sm:px-6 lg:px-8">
      <CommandBar
        demos={demos}
        activeDemoId={activeDemoId}
        interfaces={interfaces}
        loading={loading}
        mlReady={mlReady}
        datasetRows={datasetRows}
        liveBanner={liveBanner}
        onSelectDemo={handleSelectDemo}
        onUploadFile={handleUploadFile}
        onRunLiveCapture={handleLiveCapture}
        onOpenMetrics={handleOpenMetrics}
        onDismissBanner={() => setLiveBanner(null)}
      />

      {error && (
        <div className="flex items-center gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {loading && (
        <div className="flex items-center justify-center gap-3 rounded-2xl border border-slate-800 bg-[#0b1220]/90 py-14 text-sm text-cyan-300">
          <Loader2 className="h-5 w-5 animate-spin" />
          <span>Dissecting IPsec headers, running ML flow inference & scoring compliance...</span>
        </div>
      )}

      {!loading && analysis && (
        <>
          <ReportExportBar
            analysisId={analysis.analysis_id}
            sourceName={telemetry?.source_name}
          />
          <KpiOverview analysis={analysis} telemetry={telemetry} />
          <ProtocolSaInspector analysis={analysis} telemetry={telemetry} />
          <TrafficAnalysisPanel
            traffic={analysis.traffic_classification}
            telemetry={telemetry}
          />
          <SecurityAssessmentPanel
            assessment={analysis.security_assessment}
            telemetry={telemetry}
          />
        </>
      )}

      <ModelMetricsDrawer
        open={metricsOpen}
        metrics={metricsData}
        onClose={() => setMetricsOpen(false)}
      />
    </main>
  );
}
