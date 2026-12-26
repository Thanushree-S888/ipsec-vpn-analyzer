"use client";

import React, { useRef, useState } from "react";
import {
  Activity,
  BarChart3,
  FileUp,
  Play,
  Radio,
  ShieldCheck,
  Sparkles,
  Wifi,
  X,
} from "lucide-react";
import type { CaptureInterface, DemoScenarioInfo, LiveCaptureStatus } from "@/lib/types";

interface CommandBarProps {
  demos: DemoScenarioInfo[];
  activeDemoId: string | null;
  interfaces: CaptureInterface[];
  loading: boolean;
  mlReady: boolean;
  datasetRows: number;
  liveBanner: LiveCaptureStatus | null;
  onSelectDemo: (demoId: string) => void;
  onUploadFile: (file: File) => void;
  onRunLiveCapture: (params: {
    interface: string;
    duration_sec: number;
    packet_limit: number;
    fallback_demo_id: string;
  }) => void;
  onOpenMetrics: () => void;
  onDismissBanner: () => void;
}

const BADGE_STYLES: Record<string, string> = {
  Low: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  Medium: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  High: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  Critical: "bg-rose-500/15 text-rose-300 border-rose-500/30",
};

export default function CommandBar({
  demos,
  activeDemoId,
  interfaces,
  loading,
  mlReady,
  datasetRows,
  liveBanner,
  onSelectDemo,
  onUploadFile,
  onRunLiveCapture,
  onOpenMetrics,
  onDismissBanner,
}: CommandBarProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [dragActive, setDragActive] = useState(false);
  const [liveModalOpen, setLiveModalOpen] = useState(false);
  const [selectedIface, setSelectedIface] = useState<string>(
    interfaces[0]?.name || "eth0"
  );
  const [durationSec, setDurationSec] = useState<number>(3);
  const [packetLimit, setPacketLimit] = useState<number>(150);
  const [fallbackDemo, setFallbackDemo] = useState<string>(
    "enterprise_ikev2_aes256gcm"
  );

  const handleFiles = (files: FileList | null) => {
    if (files && files[0]) {
      onUploadFile(files[0]);
    }
  };

  return (
    <header className="space-y-4">
      {/* Top SOC Navigation Bar */}
      <div className="flex flex-col gap-4 rounded-2xl border border-slate-800/90 bg-[#0b1220]/90 p-5 shadow-xl shadow-black/40 backdrop-blur md:flex-row md:items-center md:justify-between">
        <div className="flex items-start gap-3.5">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/10 text-cyan-400 shadow-inner shadow-cyan-500/20">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-lg font-semibold tracking-tight text-white sm:text-xl">
                IPsecGuard AI
              </h1>
              <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-cyan-300">
                SOC ANALYZER v1.0
              </span>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                  mlReady
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    mlReady ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
                  }`}
                />
                {mlReady ? `ML Ready (${datasetRows.toLocaleString()} flows)` : "ML Loading"}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400 sm:text-sm">
              AI-Powered IPsec Protocol Identification, Encrypted Traffic Classification & NIST SP 800-77 / RFC 8221 / RFC 9395 Auditor
            </p>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={onOpenMetrics}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-800/70 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:bg-slate-800 hover:text-cyan-200"
          >
            <BarChart3 className="h-4 w-4 text-cyan-400" />
            ML Model Metrics
          </button>

          <button
            type="button"
            onClick={() => {
              if (interfaces.length > 0 && !interfaces.some((i) => i.name === selectedIface)) {
                setSelectedIface(interfaces[0].name);
              }
              setLiveModalOpen(true);
            }}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-50"
          >
            <Radio className="h-4 w-4" />
            Live Capture
          </button>

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:bg-cyan-400 disabled:opacity-50"
          >
            <FileUp className="h-4 w-4" />
            Upload PCAP / PCAPNG
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept=".pcap,.pcapng,.cap"
            className="hidden"
            onChange={(e) => {
              handleFiles(e.target.files);
              e.target.value = "";
            }}
          />
        </div>
      </div>

      {/* Live Capture Fallback / Status Banner */}
      {liveBanner && (
        <div className="flex items-start justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <div className="flex items-start gap-2.5">
            <Wifi className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div>
              <span className="font-semibold uppercase tracking-wider text-amber-300">
                {liveBanner.status === "captured"
                  ? "Live Packet Capture"
                  : "Live Capture Graceful Fallback"}
              </span>
              <p className="mt-0.5 text-amber-100/90">{liveBanner.message}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onDismissBanner}
            className="rounded-lg p-1 text-amber-300 hover:bg-amber-500/20"
            aria-label="Dismiss capture message"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Drag-and-Drop + 4 Preloaded Demo Scenarios */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
        {/* Dropzone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            handleFiles(e.dataTransfer.files);
          }}
          onClick={() => fileInputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") fileInputRef.current?.click();
          }}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-2xl border border-dashed p-4 text-center transition lg:col-span-3 ${
            dragActive
              ? "border-cyan-400 bg-cyan-500/10"
              : "border-slate-700/90 bg-[#0b1220]/70 hover:border-cyan-500/50 hover:bg-[#0e172a]"
          }`}
        >
          <FileUp className="mb-1.5 h-5 w-5 text-cyan-400" />
          <p className="text-xs font-semibold text-slate-200">
            Drop Wireshark / tcpdump trace
          </p>
          <p className="mt-0.5 text-[11px] text-slate-400">
            Supports <span className="font-mono text-slate-300">.pcap</span> &{" "}
            <span className="font-mono text-slate-300">.pcapng</span>
          </p>
        </div>

        {/* 4 One-Click Demo Trace Selectors */}
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4 lg:col-span-9">
          {demos.map((demo) => {
            const isActive = activeDemoId === demo.demo_id;
            return (
              <button
                key={demo.demo_id}
                type="button"
                disabled={loading}
                onClick={() => onSelectDemo(demo.demo_id)}
                className={`group flex flex-col justify-between rounded-2xl border p-3.5 text-left transition disabled:opacity-60 ${
                  isActive
                    ? "border-cyan-400/80 bg-cyan-950/30 shadow-lg shadow-cyan-950/40"
                    : "border-slate-800 bg-[#0b1220]/80 hover:border-slate-600 hover:bg-[#101a2e]"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-cyan-400">
                    <Sparkles className="h-3 w-3" />
                    Demo Trace
                  </span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                      BADGE_STYLES[demo.severity_badge] || BADGE_STYLES.Medium
                    }`}
                  >
                    {demo.severity_badge} Risk
                  </span>
                </div>
                <div className="mt-2">
                  <div className="text-xs font-semibold text-slate-100 group-hover:text-cyan-200">
                    {demo.name}
                  </div>
                  <div className="mt-1 truncate font-mono text-[10px] text-slate-400">
                    {demo.expected_profile}
                  </div>
                </div>
                <div className="mt-2.5 flex items-center justify-between text-[11px] text-cyan-300/90">
                  <span className="truncate text-slate-500">{demo.filename}</span>
                  <span className="inline-flex shrink-0 items-center gap-1 font-medium">
                    <Play className="h-3 w-3" />
                    {isActive ? "Loaded" : "Analyze"}
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Live Capture Configuration Modal */}
      {liveModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-2xl border border-slate-700 bg-[#0d1526] p-6 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <Activity className="h-5 w-5 text-emerald-400" />
                <h2 className="text-base font-semibold text-white">
                  Live Network Interface Capture (Scapy)
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setLiveModalOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 space-y-4 text-xs">
              <div>
                <label className="mb-1.5 block font-medium text-slate-300">
                  Capture Interface
                </label>
                <select
                  value={selectedIface}
                  onChange={(e) => setSelectedIface(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-slate-100 outline-none focus:border-cyan-500"
                >
                  {interfaces.map((iface) => (
                    <option key={iface.name} value={iface.name}>
                      {iface.name}{" "}
                      {iface.live_capture_permitted
                        ? "(raw capture ready)"
                        : "(non-root -> auto-fallback ready)"}
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1.5 block font-medium text-slate-300">
                    Duration (seconds): {durationSec}s
                  </label>
                  <input
                    type="range"
                    min={1}
                    max={15}
                    value={durationSec}
                    onChange={(e) => setDurationSec(Number(e.target.value))}
                    className="w-full accent-cyan-400"
                  />
                </div>
                <div>
                  <label className="mb-1.5 block font-medium text-slate-300">
                    Packet Limit: {packetLimit}
                  </label>
                  <input
                    type="range"
                    min={20}
                    max={500}
                    step={10}
                    value={packetLimit}
                    onChange={(e) => setPacketLimit(Number(e.target.value))}
                    className="w-full accent-cyan-400"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1.5 block font-medium text-slate-300">
                  Non-Root / Idle Fallback Demo Stream
                </label>
                <select
                  value={fallbackDemo}
                  onChange={(e) => setFallbackDemo(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-slate-100 outline-none focus:border-cyan-500"
                >
                  {demos.map((d) => (
                    <option key={d.demo_id} value={d.demo_id}>
                      {d.name}
                    </option>
                  ))}
                </select>
                <p className="mt-1.5 text-[11px] text-slate-400">
                  If backend runs without <span className="font-mono">CAP_NET_RAW</span> / root privileges or no packets arrive within the window, the capture wrapper falls back cleanly to the selected stream.
                </p>
              </div>
            </div>

            <div className="mt-6 flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setLiveModalOpen(false)}
                className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  setLiveModalOpen(false);
                  onRunLiveCapture({
                    interface: selectedIface,
                    duration_sec: durationSec,
                    packet_limit: packetLimit,
                    fallback_demo_id: fallbackDemo,
                  });
                }}
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                <Radio className="h-4 w-4" />
                Start Capture & Analyze
              </button>
            </div>
          </div>
        </div>
      )}
    </header>
  );
}
