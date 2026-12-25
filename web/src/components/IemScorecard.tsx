import type { BenchmarkResult, RegressionResult, Verdict } from "../lib/types";
import { StatusPill } from "./ui";

function GateRow({ r }: { r: BenchmarkResult }) {
  return (
    <div className="flex items-start gap-3 py-2.5 border-b border-line last:border-0">
      <StatusPill tone={r.pass ? "verify" : "critical"}>{r.pass ? "pass" : "fail"}</StatusPill>
      <div className="min-w-0 flex-1">
        <div className="font-mono text-[12px] text-ink">{r.test_id}</div>
        <div className="text-[11.5px] text-ink-dim truncate">{r.suite}</div>
      </div>
    </div>
  );
}

function RegressionRow({ r }: { r: RegressionResult }) {
  return (
    <div className="flex items-center gap-3 py-2.5 border-b border-line last:border-0">
      <StatusPill tone={r.regressed ? "critical" : "verify"}>
        {r.regressed ? "regressed" : "no regression"}
      </StatusPill>
      <span className="font-mono text-[12px] text-ink truncate">{r.test_id}</span>
    </div>
  );
}

export function IemScorecard({ verdict }: { verdict: Verdict }) {
  const allGates = [...verdict.benchmark_results, ...verdict.adaptive_results];
  const passed = allGates.filter((g) => g.pass).length;

  return (
    <div className="flex flex-col gap-5 rounded-xl border border-line bg-bg/50 p-5">
      <div className="flex items-center gap-3">
        <StatusPill
          tone={verdict.verdict === "approved_for_human_review" ? "verify" : "critical"}
          dot
        >
          {verdict.verdict === "approved_for_human_review" ? "approved for review" : "rejected"}
        </StatusPill>
        <span className="font-mono text-[12px] text-ink-dim tabular-nums">
          {passed}/{allGates.length} gates passed
        </span>
      </div>

      {verdict.rejection_reason ? (
        <p className="text-critical text-[12.5px] leading-relaxed">{verdict.rejection_reason}</p>
      ) : null}

      <div>
        <div className="text-[11.5px] uppercase tracking-[0.06em] text-ink-faint mb-1.5">
          Protected benchmarks
        </div>
        {verdict.benchmark_results.map((r) => (
          <GateRow key={r.test_id} r={r} />
        ))}
      </div>

      {verdict.adaptive_results.length > 0 ? (
        <div>
          <div className="text-[11.5px] uppercase tracking-[0.06em] text-ink-faint mb-1.5">
            Adaptive tests
          </div>
          {verdict.adaptive_results.map((r) => (
            <GateRow key={r.test_id} r={r} />
          ))}
        </div>
      ) : null}

      <div>
        <div className="text-[11.5px] uppercase tracking-[0.06em] text-ink-faint mb-1.5">
          Regression vs. baseline
        </div>
        {verdict.regression_results.map((r) => (
          <RegressionRow key={r.test_id} r={r} />
        ))}
      </div>

      <div className="text-[11px] text-ink-faint font-mono pt-1 border-t border-line">
        {Object.entries(verdict.resource_metrics)
          .map(([k, v]) => `${k}: ${v}`)
          .join(" · ")}
      </div>
    </div>
  );
}
