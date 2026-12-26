"use client";

import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Eye, Fingerprint, ShieldAlert } from "lucide-react";
import type { AnalysisTelemetry, TrafficClassificationItem } from "@/lib/types";

interface TrafficAnalysisPanelProps {
  traffic: TrafficClassificationItem[];
  telemetry: AnalysisTelemetry | null;
}

const CLASS_COLORS: Record<string, string> = {
  VoIP: "#06b6d4",
  WhatsApp: "#10b981",
  "E-mail": "#818cf8",
  "Web-browsing": "#38bdf8",
  ICMP: "#f59e0b",
  "Video streaming": "#a855f7",
};

const EXPOSURE_BADGE: Record<string, string> = {
  High: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  Medium: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  Low: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
};

export default function TrafficAnalysisPanel({
  traffic,
  telemetry,
}: TrafficAnalysisPanelProps) {
  return (
    <section className="rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-5 shadow-xl">
      <div className="border-b border-slate-800/80 pb-4">
        <h2 className="flex items-center gap-2 text-base font-semibold text-white">
          <Fingerprint className="h-4 w-4 text-cyan-400" />
          Encrypted Traffic Analysis & Metadata Inference
        </h2>
        <p className="mt-0.5 text-xs text-slate-400">
          ML classification of inner encrypted ESP traffic classes using packet-size distributions, IAT cadence, burstiness & directional asymmetry
        </p>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Distribution Charts */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-6">
          <div className="flex flex-col rounded-xl border border-slate-800 bg-[#080d19] p-3">
            <span className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Inner Traffic Share (%)
            </span>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={traffic}
                    dataKey="percentage"
                    nameKey="traffic_type"
                    cx="50%"
                    cy="50%"
                    innerRadius={45}
                    outerRadius={78}
                    paddingAngle={3}
                  >
                    {traffic.map((item) => (
                      <Cell
                        key={item.traffic_type}
                        fill={CLASS_COLORS[item.traffic_type] || "#64748b"}
                      />
                    ))}
                  </Pie>
                  <Tooltip
                    formatter={(val: number) => `${val.toFixed(1)}%`}
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#334155",
                      borderRadius: "0.75rem",
                      fontSize: "12px",
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="flex flex-col rounded-xl border border-slate-800 bg-[#080d19] p-3">
            <span className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Class Breakdown
            </span>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={traffic} layout="vertical" margin={{ left: 10, right: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                  <XAxis type="number" domain={[0, 100]} stroke="#64748b" fontSize={10} unit="%" />
                  <YAxis
                    type="category"
                    dataKey="traffic_type"
                    width={92}
                    stroke="#94a3b8"
                    fontSize={10}
                  />
                  <Tooltip
                    formatter={(val: number) => `${val.toFixed(1)}%`}
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#334155",
                      borderRadius: "0.75rem",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="percentage" radius={[0, 6, 6, 0]}>
                    {traffic.map((item) => (
                      <Cell
                        key={item.traffic_type}
                        fill={CLASS_COLORS[item.traffic_type] || "#06b6d4"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Confidence Bars & Metadata Exposure */}
        <div className="space-y-4 lg:col-span-6">
          <div className="space-y-2.5">
            {traffic.map((item) => {
              const confPct = (item.confidence * 100).toFixed(1);
              const color = CLASS_COLORS[item.traffic_type] || "#06b6d4";
              return (
                <div
                  key={item.traffic_type}
                  className="rounded-xl border border-slate-800 bg-[#0f172a]/70 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: color }}
                      />
                      <span className="font-semibold text-white">
                        {item.traffic_type}
                      </span>
                      <span className="font-mono text-slate-300">
                        {item.percentage.toFixed(1)}%
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] text-cyan-300">
                        AI Conf: {confPct}%
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                          EXPOSURE_BADGE[item.metadata_exposure]
                        }`}
                      >
                        {item.metadata_exposure} Metadata Risk
                      </span>
                    </div>
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full transition-all duration-500"
                      style={{
                        width: `${Math.min(100, item.confidence * 100)}%`,
                        backgroundColor: color,
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          {/* Metadata Exposure Alerts */}
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-3.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-300">
              <Eye className="h-4 w-4" />
              Metadata & Privacy Exposure Alerts
            </div>
            {telemetry && telemetry.metadata_alerts.length > 0 ? (
              <ul className="mt-2 space-y-1.5 text-xs text-slate-300">
                {telemetry.metadata_alerts.map((alert, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                    <span>{alert}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-1.5 text-xs text-slate-400">
                No elevated cleartext identity leakage or high-periodicity fingerprinting alerts detected.
              </p>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
