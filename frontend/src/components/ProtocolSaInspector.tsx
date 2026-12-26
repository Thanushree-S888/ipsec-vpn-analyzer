"use client";

import React, { useState } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import { AlertTriangle, Cpu, KeyRound, Layers, Shield } from "lucide-react";
import type { AnalysisTelemetry, AnalyzeResponse } from "@/lib/types";

interface ProtocolSaInspectorProps {
  analysis: AnalyzeResponse;
  telemetry: AnalysisTelemetry | null;
}

export default function ProtocolSaInspector({
  analysis,
  telemetry,
}: ProtocolSaInspectorProps) {
  const [chartTab, setChartTab] = useState<"timeline" | "sequence">("timeline");
  const p = analysis.protocol_identification;

  const normalSeq = (telemetry?.esp_sequence_trace || []).filter((s) => !s.is_anomaly);
  const anomSeq = (telemetry?.esp_sequence_trace || []).filter((s) => s.is_anomaly);

  return (
    <section className="rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-5 shadow-xl">
      <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold text-white">
            <Layers className="h-4 w-4 text-cyan-400" />
            Protocol & Security Association (SA) Inspector
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Deep wire dissection of IKEv1/IKEv2 transforms, ESP/AH Security Associations, and packet sequence monotonicity
          </p>
        </div>
        {telemetry && (
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <span className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-300">
              {telemetry.total_packets} pkts · {(telemetry.total_bytes / 1024).toFixed(1)} KB
            </span>
            <span className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-cyan-300">
              IPv4: {telemetry.ipv4_packets} | IPv6: {telemetry.ipv6_packets}
            </span>
          </div>
        )}
      </div>

      {/* Cryptographic & Protocol Parameters Grid */}
      <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-[#0f172a]/80 p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
            <Shield className="h-3.5 w-3.5 text-cyan-400" /> Encryption Cipher
          </div>
          <div className="mt-1.5 font-mono text-sm font-semibold text-white">
            {p.encryption_algorithm}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f172a]/80 p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
            <Shield className="h-3.5 w-3.5 text-emerald-400" /> Integrity / Auth
          </div>
          <div className="mt-1.5 font-mono text-sm font-semibold text-white">
            {p.auth_algorithm}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f172a]/80 p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
            <KeyRound className="h-3.5 w-3.5 text-amber-400" /> Key Exchange / DH
          </div>
          <div className="mt-1.5 font-mono text-sm font-semibold text-white">
            {p.key_exchange}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f172a]/80 p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
            <Cpu className="h-3.5 w-3.5 text-indigo-400" /> Detected Layers
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {p.protocols.map((proto) => (
              <span
                key={proto}
                className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-xs font-medium text-cyan-200"
              >
                {proto}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* SA Table + Timeline Chart */}
      <div className="mt-5 grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* SA Table */}
        <div className="xl:col-span-5">
          <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
            Security Associations (SPIs)
          </h3>
          {p.sa_details.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-center text-xs text-slate-400">
              No ESP or AH Security Associations present in trace.
            </div>
          ) : (
            <div className="max-h-72 overflow-auto rounded-xl border border-slate-800 bg-[#080d19]">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-slate-900/95 text-[10px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3 py-2.5">SPI</th>
                    <th className="px-3 py-2.5">Proto</th>
                    <th className="px-3 py-2.5">Pkts</th>
                    <th className="px-3 py-2.5">Lifetime</th>
                    <th className="px-3 py-2.5">Replay</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {p.sa_details.map((sa) => (
                    <tr key={`${sa.protocol}-${sa.spi}`} className="hover:bg-slate-800/40">
                      <td className="px-3 py-2 font-mono font-medium text-cyan-300">
                        {sa.spi}
                      </td>
                      <td className="px-3 py-2 text-slate-300">
                        {sa.protocol || "ESP"}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-300">
                        {sa.packet_count ?? "-"}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-400">
                        {sa.key_lifetime_sec ? `${sa.key_lifetime_sec}s` : "N/A"}
                      </td>
                      <td className="px-3 py-2">
                        {sa.replay_protection ? (
                          <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                            PASS
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-300">
                            <AlertTriangle className="h-3 w-3" />
                            FAIL ({(sa.duplicate_seq_count ?? 0) + (sa.out_of_window_count ?? 0)})
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Packet & ESP Sequence Timeline Chart */}
        <div className="xl:col-span-7">
          <div className="mb-2.5 flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              {chartTab === "timeline"
                ? "Packet Capture Timeline (ESP / IKE / Baseline)"
                : "ESP Sequence Number Monotonicity & Replay Anomalies"}
            </h3>
            <div className="flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setChartTab("timeline")}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  chartTab === "timeline"
                    ? "bg-cyan-500/20 text-cyan-300"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Packet Timeline
              </button>
              <button
                type="button"
                onClick={() => setChartTab("sequence")}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  chartTab === "sequence"
                    ? "bg-cyan-500/20 text-cyan-300"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                ESP Seq Trace {anomSeq.length > 0 ? `(${anomSeq.length} alert)` : ""}
              </button>
            </div>
          </div>

          <div className="h-72 rounded-xl border border-slate-800 bg-[#080d19] p-3">
            {!telemetry || telemetry.timeline.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-500">
                No timeline points available.
              </div>
            ) : chartTab === "timeline" ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={telemetry.timeline}>
                  <defs>
                    <linearGradient id="espFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="baseFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#818cf8" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#818cf8" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bucket" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#334155",
                      borderRadius: "0.75rem",
                      fontSize: "12px",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="esp_packets"
                    name="ESP Packets"
                    stroke="#06b6d4"
                    fill="url(#espFill)"
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="ike_packets"
                    name="IKE Packets"
                    stroke="#10b981"
                    fill="#10b981"
                    fillOpacity={0.2}
                    strokeWidth={1.5}
                  />
                  <Area
                    type="monotone"
                    dataKey="baseline_packets"
                    name="Baseline Packets"
                    stroke="#818cf8"
                    fill="url(#baseFill)"
                    strokeWidth={1.5}
                  />
                  <Area
                    type="monotone"
                    dataKey="replay_anomalies"
                    name="Replay Anomalies"
                    stroke="#ef4444"
                    fill="#ef4444"
                    fillOpacity={0.35}
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <ScatterChart>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    type="number"
                    dataKey="elapsed_sec"
                    name="Elapsed"
                    unit="s"
                    stroke="#64748b"
                    fontSize={11}
                  />
                  <YAxis
                    type="number"
                    dataKey="seq"
                    name="ESP Seq"
                    stroke="#64748b"
                    fontSize={11}
                  />
                  <ZAxis range={[36, 120]} />
                  <Tooltip
                    cursor={{ strokeDasharray: "3 3" }}
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#334155",
                      borderRadius: "0.75rem",
                      fontSize: "12px",
                    }}
                  />
                  <Scatter name="Valid Sequence" data={normalSeq} fill="#10b981" />
                  <Scatter name="Replay Anomaly" data={anomSeq} fill="#ef4444" />
                </ScatterChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
