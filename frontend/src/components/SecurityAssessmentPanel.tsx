"use client";

import React, { useState } from "react";
import {
  AlertOctagon,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  ShieldAlert,
  Terminal,
  XCircle,
} from "lucide-react";
import type {
  AnalysisTelemetry,
  CheckStatus,
  RiskSeverity,
  SecurityAssessment,
} from "@/lib/types";

interface SecurityAssessmentPanelProps {
  assessment: SecurityAssessment;
  telemetry: AnalysisTelemetry | null;
}

const LEVELS: RiskSeverity[] = ["Critical", "High", "Medium", "Low"];
const IMPACT_COLS: RiskSeverity[] = ["Low", "Medium", "High", "Critical"];

const STATUS_STYLE: Record<CheckStatus, string> = {
  PASS: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  WARN: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  FAIL: "border-rose-500/30 bg-rose-500/10 text-rose-300",
};

const RISK_PILL: Record<string, string> = {
  Low: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  Medium: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  High: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  Critical: "bg-rose-500/15 text-rose-300 border-rose-500/30",
};

function cellColor(lIdx: number, iIdx: number): string {
  const prod = (4 - lIdx) * (iIdx + 1);
  if (prod >= 12) return "border-rose-500/40 bg-rose-500/20 text-rose-200";
  if (prod >= 6) return "border-orange-500/40 bg-orange-500/15 text-orange-200";
  if (prod >= 3) return "border-amber-500/30 bg-amber-500/10 text-amber-200";
  return "border-emerald-500/20 bg-emerald-500/10 text-emerald-200";
}

export default function SecurityAssessmentPanel({
  assessment,
  telemetry,
}: SecurityAssessmentPanelProps) {
  const [filter, setFilter] = useState<"ALL" | CheckStatus>("ALL");
  const [copied, setCopied] = useState(false);

  const checks =
    filter === "ALL"
      ? assessment.compliance_checks
      : assessment.compliance_checks.filter((c) => c.status === filter);

  const handleCopyConfig = async () => {
    if (!telemetry?.remediation_config) return;
    try {
      await navigator.clipboard.writeText(telemetry.remediation_config);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // ignore clipboard errors in headless environments
    }
  };

  return (
    <section className="space-y-5">
      {/* Compliance Checklist + 4x4 Heatmap */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Compliance Checklist */}
        <div className="rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-5 shadow-xl xl:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3.5">
            <div>
              <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                <ClipboardCheck className="h-4 w-4 text-cyan-400" />
                NIST SP 800-77 / RFC 8221 / RFC 9395 Compliance
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Automated evaluation of ciphers, DH groups, PFS, SA lifetimes, replay window, and privacy
              </p>
            </div>
            <div className="flex gap-1 rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[11px]">
              {(["ALL", "PASS", "WARN", "FAIL"] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setFilter(tab)}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    filter === tab
                      ? "bg-cyan-500/20 text-cyan-300"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-4 space-y-2.5">
            {checks.map((chk, idx) => (
              <div
                key={`${chk.check}-${idx}`}
                className="flex items-start justify-between gap-3 rounded-xl border border-slate-800 bg-[#0f172a]/70 p-3.5"
              >
                <div className="flex items-start gap-2.5">
                  {chk.status === "PASS" ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  ) : chk.status === "WARN" ? (
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                  )}
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-semibold text-white">
                        {chk.check}
                      </span>
                      {chk.reference && (
                        <span className="font-mono text-[10px] text-slate-400">
                          [{chk.reference}]
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-300">
                      {chk.details}
                    </p>
                  </div>
                </div>
                <span
                  className={`shrink-0 rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold ${
                    STATUS_STYLE[chk.status]
                  }`}
                >
                  {chk.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Interactive Threat Matrix Heatmap */}
        <div className="rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-5 shadow-xl xl:col-span-5">
          <div className="border-b border-slate-800/80 pb-3.5">
            <h2 className="flex items-center gap-2 text-base font-semibold text-white">
              <AlertOctagon className="h-4 w-4 text-rose-400" />
              Risk Heatmap (Likelihood × Impact)
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Distribution of detected IPsec threats across severity quadrants
            </p>
          </div>

          <div className="mt-4">
            <div className="grid grid-cols-5 gap-1.5 text-center text-[11px]">
              <div className="flex items-end justify-end pr-2 pb-1 text-[10px] font-mono text-slate-500">
                L \ I
              </div>
              {IMPACT_COLS.map((imp) => (
                <div
                  key={imp}
                  className="pb-1 font-semibold uppercase tracking-wider text-slate-400"
                >
                  {imp}
                </div>
              ))}

              {LEVELS.map((lik, lIdx) => (
                <React.Fragment key={lik}>
                  <div className="flex items-center justify-end pr-2 font-semibold text-slate-400">
                    {lik}
                  </div>
                  {IMPACT_COLS.map((imp, iIdx) => {
                    const count = assessment.threat_matrix.filter(
                      (t) => t.likelihood === lik && t.impact === imp
                    ).length;
                    return (
                      <div
                        key={`${lik}-${imp}`}
                        title={`Likelihood: ${lik}, Impact: ${imp} (${count} threat${count === 1 ? "" : "s"})`}
                        className={`flex h-14 flex-col items-center justify-center rounded-lg border transition ${cellColor(
                          lIdx,
                          iIdx
                        )} ${count > 0 ? "ring-1 ring-white/25" : "opacity-60"}`}
                      >
                        <span className="font-mono text-base font-bold">
                          {count}
                        </span>
                        <span className="text-[9px] uppercase opacity-80">
                          {count === 1 ? "threat" : "threats"}
                        </span>
                      </div>
                    );
                  })}
                </React.Fragment>
              ))}
            </div>
          </div>

          {/* Hardened Config Quick Preview */}
          {telemetry?.remediation_config && (
            <div className="mt-5 rounded-xl border border-slate-800 bg-[#080d19] p-3.5">
              <div className="mb-2 flex items-center justify-between">
                <span className="flex items-center gap-1.5 text-xs font-semibold text-cyan-300">
                  <Terminal className="h-3.5 w-3.5" />
                  Recommended strongSwan swanctl.conf Fix
                </span>
                <button
                  type="button"
                  onClick={handleCopyConfig}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/40"
                >
                  {copied ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" /> Copy
                    </>
                  )}
                </button>
              </div>
              <pre className="max-h-48 overflow-auto font-mono text-[11px] leading-relaxed text-slate-300">
                {telemetry.remediation_config}
              </pre>
            </div>
          )}
        </div>
      </div>

      {/* Detailed Threat Matrix Table */}
      <div className="rounded-2xl border border-slate-800 bg-[#0b1220]/90 p-5 shadow-xl">
        <div className="border-b border-slate-800/80 pb-3">
          <h3 className="text-sm font-semibold text-white">
            Threat Matrix & Actionable Mitigation Roadmap
          </h3>
        </div>
        <div className="mt-3 overflow-x-auto rounded-xl border border-slate-800 bg-[#080d19]">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/95 text-[10px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Identified Threat</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Likelihood</th>
                <th className="px-4 py-3">Impact</th>
                <th className="px-4 py-3">Risk Level</th>
                <th className="px-4 py-3">Exact Remediation / Config Fix</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {assessment.threat_matrix.map((th, idx) => {
                const rl = th.risk_level || th.impact;
                return (
                  <tr key={idx} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-semibold text-slate-100">
                      {th.threat}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                      {th.category || "Security Posture"}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                          RISK_PILL[th.likelihood] || RISK_PILL.Medium
                        }`}
                      >
                        {th.likelihood}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                          RISK_PILL[th.impact] || RISK_PILL.Medium
                        }`}
                      >
                        {th.impact}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                          RISK_PILL[rl] || RISK_PILL.Medium
                        }`}
                      >
                        {rl}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-slate-300">{th.mitigation}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
