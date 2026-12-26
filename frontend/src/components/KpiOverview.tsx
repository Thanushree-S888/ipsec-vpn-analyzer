"use client";

import React from "react";
import {
  BrainCircuit,
  CheckCircle2,
  Lock,
  Network,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import type { AnalysisTelemetry, AnalyzeResponse } from "@/lib/types";

interface KpiOverviewProps {
  analysis: AnalyzeResponse;
  telemetry: AnalysisTelemetry | null;
}

function getScoreStroke(score: number): string {
  if (score >= 80) return "#10b981";
  if (score >= 55) return "#f59e0b";
  if (score >= 30) return "#f97316";
  return "#ef4444";
}

function getRiskBadge(risk: string): string {
  switch (risk) {
    case "Low":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    case "Medium":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    case "High":
      return "border-orange-500/40 bg-orange-500/15 text-orange-300";
    default:
      return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  }
}

export default function KpiOverview({ analysis, telemetry }: KpiOverviewProps) {
  const { protocol_identification: proto, security_assessment: sec } = analysis;
  const score = sec.security_score;
  const strokeColor = getScoreStroke(score);

  // SVG Radial Gauge geometry
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (score / 100) * circumference;

  const anyReplayFail = proto.sa_details.some((sa) => !sa.replay_protection);
  const aiPct = (proto.ai_confidence * 100).toFixed(1);

  return (
    <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
      {/* 1. Security Score Gauge */}
      <div className="flex items-center justify-between rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-4 shadow-lg">
        <div>
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Security Score
          </span>
          <div className="mt-1 flex items-baseline gap-1.5">
            <span className="text-3xl font-bold text-white">{score}</span>
            <span className="text-xs text-slate-500">/ 100</span>
          </div>
          <p className="mt-1 text-[11px] text-slate-400">
            NIST SP 800-77 / RFC 8221
          </p>
        </div>
        <div className="relative flex h-24 w-24 items-center justify-center">
          <svg className="-rotate-90 h-24 w-24" viewBox="0 0 96 96">
            <circle
              cx="48"
              cy="48"
              r={radius}
              stroke="#1e293b"
              strokeWidth="8"
              fill="none"
            />
            <circle
              cx="48"
              cy="48"
              r={radius}
              stroke={strokeColor}
              strokeWidth="8"
              strokeLinecap="round"
              fill="none"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              style={{ transition: "stroke-dashoffset 0.6s ease" }}
            />
          </svg>
          <span className="absolute font-mono text-sm font-bold text-slate-100">
            {score}%
          </span>
        </div>
      </div>

      {/* 2. Risk Rating & Score */}
      <div className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-4 shadow-lg">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Risk Rating
          </span>
          <ShieldAlert className="h-4 w-4 text-slate-400" />
        </div>
        <div className="my-2 flex items-center gap-3">
          <span
            className={`rounded-xl border px-3 py-1 text-sm font-bold ${getRiskBadge(
              sec.risk_level
            )}`}
          >
            {sec.risk_level.toUpperCase()}
          </span>
          <span className="font-mono text-lg font-semibold text-slate-200">
            {sec.risk_score}
            <span className="text-xs text-slate-500">/100</span>
          </span>
        </div>
        <p className="text-[11px] text-slate-400">
          {sec.threat_matrix.length} identified threat vector(s)
        </p>
      </div>

      {/* 3. AI Confidence Score */}
      <div className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-4 shadow-lg">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            AI Confidence Score
          </span>
          <BrainCircuit className="h-4 w-4 text-cyan-400" />
        </div>
        <div className="my-1.5">
          <div className="flex items-baseline justify-between">
            <span className="text-2xl font-bold text-cyan-300">{aiPct}%</span>
            <span className="font-mono text-[11px] text-slate-400">
              RF + XGBoost Hybrid
            </span>
          </div>
          <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-500"
              style={{ width: `${Math.min(100, proto.ai_confidence * 100)}%` }}
            />
          </div>
        </div>
        <p className="text-[11px] text-slate-400">
          {telemetry
            ? `Proto ML ${(telemetry.protocol_ml_confidence * 100).toFixed(0)}% · Mode ML ${(telemetry.mode_ml_confidence * 100).toFixed(0)}%`
            : "Dissector + ML ensemble"}
        </p>
      </div>

      {/* 4. Detected Mode & IKE Version */}
      <div className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-4 shadow-lg">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Mode & IKE Version
          </span>
          <Network className="h-4 w-4 text-indigo-400" />
        </div>
        <div className="my-2 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-0.5 font-mono text-xs font-semibold text-indigo-200">
              {proto.ike_version}
            </span>
            <span className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-xs font-semibold text-cyan-200">
              {proto.mode} Mode
            </span>
          </div>
        </div>
        <p className="truncate font-mono text-[11px] text-slate-400">
          {proto.ip_version} · {proto.protocols.join(" / ")}
        </p>
      </div>

      {/* 5. PFS & Anti-Replay Status */}
      <div className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-4 shadow-lg">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            PFS & Anti-Replay
          </span>
          <Lock className="h-4 w-4 text-slate-400" />
        </div>
        <div className="my-2 space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-300">Perfect Forward Secrecy</span>
            {proto.pfs_enabled ? (
              <span className="inline-flex items-center gap-1 font-semibold text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" /> Enabled
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 font-semibold text-rose-400">
                <XCircle className="h-3.5 w-3.5" /> Disabled
              </span>
            )}
          </div>
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-300">ESP Anti-Replay</span>
            {proto.sa_details.length === 0 ? (
              <span className="font-mono text-[11px] text-slate-400">N/A</span>
            ) : !anyReplayFail ? (
              <span className="inline-flex items-center gap-1 font-semibold text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" /> Clean
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 font-semibold text-rose-400">
                <XCircle className="h-3.5 w-3.5" /> Anomaly
              </span>
            )}
          </div>
        </div>
        <p className="font-mono text-[11px] text-slate-400">
          {proto.sa_details.length} Security Association(s)
        </p>
      </div>
    </section>
  );
}
