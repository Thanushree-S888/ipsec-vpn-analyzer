"use client";

import React from "react";
import { Download, FileCode2, FileText } from "lucide-react";
import { getReportDownloadUrl } from "@/lib/api";

interface ReportExportBarProps {
  analysisId: string;
  sourceName?: string;
}

export default function ReportExportBar({
  analysisId,
  sourceName,
}: ReportExportBarProps) {
  return (
    <section className="flex flex-col gap-4 rounded-2xl border border-cyan-500/25 bg-gradient-to-r from-[#0b1528] to-[#0b1220] p-5 shadow-xl md:flex-row md:items-center md:justify-between">
      <div>
        <h2 className="text-sm font-semibold text-white">
          Automated Security Assessment Reports
        </h2>
        <p className="mt-0.5 text-xs text-slate-400">
          Export audit-ready Executive or Technical documentation for{" "}
          <span className="font-mono text-cyan-300">{sourceName || analysisId.slice(0, 8)}</span>
        </p>
      </div>

      <div className="flex flex-wrap gap-2.5">
        <a
          href={getReportDownloadUrl(analysisId, "executive", "pdf")}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
        >
          <Download className="h-3.5 w-3.5" />
          Executive PDF
        </a>
        <a
          href={getReportDownloadUrl(analysisId, "executive", "markdown")}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-800/80 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40"
        >
          <FileText className="h-3.5 w-3.5 text-cyan-400" />
          Executive Markdown
        </a>
        <a
          href={getReportDownloadUrl(analysisId, "technical", "pdf")}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
        >
          <Download className="h-3.5 w-3.5" />
          Technical PDF
        </a>
        <a
          href={getReportDownloadUrl(analysisId, "technical", "markdown")}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-800/80 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40"
        >
          <FileCode2 className="h-3.5 w-3.5 text-emerald-400" />
          Technical Markdown
        </a>
      </div>
    </section>
  );
}
