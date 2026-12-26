"use client";

import React from "react";
import { BarChart3, X } from "lucide-react";
import type { ModelMetricsResponse } from "@/lib/types";

interface ModelMetricsDrawerProps {
  open: boolean;
  metrics: ModelMetricsResponse | null;
  onClose: () => void;
}

export default function ModelMetricsDrawer({
  open,
  metrics,
  onClose,
}: ModelMetricsDrawerProps) {
  if (!open) return null;

  const trafficTask = metrics?.tasks?.traffic_classification;
  const selModel = trafficTask?.selected_model || "RandomForest";
  const selStats = trafficTask?.models?.[selModel];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="max-h-[90vh] w-full max-w-4xl overflow-y-auto rounded-2xl border border-slate-700 bg-[#0b1220] p-6 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3.5">
          <div className="flex items-center gap-2.5">
            <BarChart3 className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="text-base font-semibold text-white">
                ML Validation Metrics & Confusion Matrix
              </h2>
              <p className="text-xs text-slate-400">
                Trained on {metrics?.dataset_rows?.toLocaleString() || "-"} labeled flows across {metrics?.feature_count || "-"} statistical & encapsulation features
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {!metrics || !trafficTask || !selStats ? (
          <div className="py-12 text-center text-sm text-slate-400">
            Model metrics unavailable.
          </div>
        ) : (
          <div className="mt-5 space-y-6">
            {/* Task Benchmark Grid */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {Object.entries(metrics.tasks).map(([taskKey, tData]) => {
                const m = tData.models[tData.selected_model];
                return (
                  <div
                    key={taskKey}
                    className="rounded-xl border border-slate-800 bg-[#0f172a] p-3.5"
                  >
                    <div className="font-mono text-[10px] uppercase tracking-wider text-cyan-400">
                      {taskKey.replace(/_/g, " ")}
                    </div>
                    <div className="mt-1 text-lg font-bold text-white">
                      {(m.accuracy * 100).toFixed(2)}%{" "}
                      <span className="text-xs font-normal text-slate-400">acc</span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-300">
                      Macro-F1: {(m.macro_f1 * 100).toFixed(2)}% · {tData.selected_model}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* RF vs XGBoost Comparison */}
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                Encrypted Traffic Classifier — Model Comparison ({trafficTask.train_samples} train / {trafficTask.test_samples} test)
              </h3>
              <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#080d19]">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-900 text-[10px] uppercase text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5">Estimator</th>
                      <th className="px-4 py-2.5">Test Accuracy</th>
                      <th className="px-4 py-2.5">Macro F1</th>
                      <th className="px-4 py-2.5">Weighted F1</th>
                      <th className="px-4 py-2.5">5-Fold CV F1</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {Object.entries(trafficTask.models).map(([name, m]) => (
                      <tr key={name} className={name === selModel ? "bg-cyan-500/5" : ""}>
                        <td className="px-4 py-2.5 font-semibold text-white">
                          {name}{" "}
                          {name === selModel && (
                            <span className="ml-1.5 rounded bg-cyan-500/20 px-1.5 py-0.5 text-[10px] text-cyan-300">
                              Active
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-emerald-300">
                          {(m.accuracy * 100).toFixed(2)}%
                        </td>
                        <td className="px-4 py-2.5 font-mono text-cyan-300">
                          {(m.macro_f1 * 100).toFixed(2)}%
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-300">
                          {(m.weighted_f1 * 100).toFixed(2)}%
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-300">
                          {(m.cv_macro_f1_mean * 100).toFixed(2)}% ± {(m.cv_macro_f1_std * 100).toFixed(2)}%
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* 6x6 Confusion Matrix */}
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
              <div className="lg:col-span-7">
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Confusion Matrix ({selModel})
                </h3>
                <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#080d19] p-3">
                  <table className="w-full text-center font-mono text-[11px]">
                    <thead>
                      <tr>
                        <th className="p-1.5 text-left text-slate-500">True \ Pred</th>
                        {trafficTask.classes.map((cls) => (
                          <th key={cls} className="p-1.5 text-slate-300">
                            {cls.slice(0, 7)}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {selStats.confusion_matrix.map((row, rIdx) => (
                        <tr key={trafficTask.classes[rIdx]}>
                          <td className="p-1.5 text-left font-semibold text-slate-300">
                            {trafficTask.classes[rIdx]}
                          </td>
                          {row.map((val, cIdx) => (
                            <td
                              key={cIdx}
                              className={`rounded p-1.5 ${
                                rIdx === cIdx
                                  ? "bg-emerald-500/20 font-bold text-emerald-300"
                                  : val > 0
                                  ? "bg-rose-500/20 text-rose-300"
                                  : "text-slate-600"
                              }`}
                            >
                              {val}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="lg:col-span-5">
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Top Discriminative Flow Features
                </h3>
                <div className="space-y-2 rounded-xl border border-slate-800 bg-[#080d19] p-3">
                  {metrics.top_features.slice(0, 8).map((f) => (
                    <div key={f.feature} className="space-y-1">
                      <div className="flex justify-between font-mono text-[11px]">
                        <span className="text-slate-300">{f.feature}</span>
                        <span className="text-cyan-300">{(f.importance * 100).toFixed(1)}%</span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-800">
                        <div
                          className="h-full rounded-full bg-cyan-500"
                          style={{ width: `${Math.min(100, f.importance * 500)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
