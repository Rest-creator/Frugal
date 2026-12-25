import { useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import type { HypothesesResponse, Hypothesis, UpgradeRequest } from "../lib/types";
import { Button, EmptyState, Panel, StatusPill } from "../components/ui";

function hypothesisTone(status: Hypothesis["status"]): "signal" | "verify" | "critical" | "muted" {
  if (status === "running") return "signal";
  if (status === "completed") return "verify";
  if (status === "failed" || status === "killed") return "critical";
  return "muted";
}

export function HypothesesView({
  passActive,
  onDispatch,
  onHypothesesChanged,
}: {
  passActive: boolean;
  onDispatch: (hyp: Hypothesis) => void;
  onHypothesesChanged: () => void;
}) {
  const [data, setData] = useState<HypothesesResponse | null>(null);
  const [upgrades, setUpgrades] = useState<UpgradeRequest[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<string>("auto");
  const [generating, setGenerating] = useState(false);
  const [showPacket, setShowPacket] = useState(false);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getHypotheses()
      .then((res) => setData(res as HypothesesResponse))
      .catch((e) => setError(e instanceof ApiError ? e.message : "Failed to load hypotheses."));
    api
      .listUpgrades()
      .then((u) => setUpgrades(u as UpgradeRequest[]))
      .catch(() => {});
  }, []);

  async function handleGenerate() {
    setGenerating(true);
    setError(null);
    setWarnings([]);
    try {
      const res = (await api.generateHypotheses({
        target: data?.context_packet.target ?? undefined,
        agent: selectedAgent === "auto" ? undefined : selectedAgent,
      })) as HypothesesResponse;
      setData((prev) => ({
        context_packet: res.context_packet,
        hypotheses: res.hypotheses,
        generated_at: res.generated_at,
        agent: res.agent,
        elapsed_s: res.elapsed_s,
        installed_agents: prev?.installed_agents ?? [],
      }));
      setWarnings(res.warnings ?? []);
      onHypothesesChanged();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Hypothesis generation failed.");
    } finally {
      setGenerating(false);
    }
  }

  const packet = data?.context_packet;
  const hypotheses = data?.hypotheses ?? [];
  const agents = data?.installed_agents ?? [];
  const frictionSignals = packet?.open_friction_signals ?? upgrades;

  return (
    <div className="flex flex-col gap-4">
      <Panel
        title="Hypothesis engine · grounded copilot"
        action={
          <div className="flex items-center gap-2">
            <select
              value={selectedAgent}
              onChange={(e) => setSelectedAgent(e.target.value)}
              disabled={generating}
              className="rounded-sm border border-line-strong bg-bg px-2 py-1 text-[11.5px] font-mono text-ink focus:border-signal-dim"
              aria-label="Local CLI agent"
            >
              <option value="auto">agent: auto</option>
              {agents.map((a) => (
                <option key={a.name} value={a.name}>
                  {a.name}
                </option>
              ))}
            </select>
            <Button variant="primary" onClick={handleGenerate} disabled={generating}>
              {generating ? "Generating…" : "Generate hypotheses"}
            </Button>
          </div>
        }
      >
        <p className="text-ink-dim text-[12.5px] leading-relaxed">
          Reads a compact JSON snapshot of the current Evidence Graph (open incidents, discovered
          surfaces, recent facts, open friction signals, and available <span className="font-mono text-ink">arsenal/</span> tools)
          and asks your local CLI agent (<span className="font-mono text-ink">claude</span> / <span className="font-mono text-ink">agy</span>)
          for testable hypotheses. Hallucinated tool IDs are rejected before display; dispatching a
          card checks <span className="font-mono text-ink">scope.py</span> fail-closed and jumps straight to Stage 1.
        </p>
        {data?.generated_at ? (
          <div className="mt-2.5 flex flex-wrap items-center gap-3 text-[11.5px] font-mono text-ink-faint">
            <span>last run: {data.generated_at}</span>
            {data.agent ? <span>agent: {data.agent}</span> : null}
            {data.elapsed_s != null ? <span>{data.elapsed_s}s</span> : null}
          </div>
        ) : null}
        {error ? <p className="text-critical text-[12px] mt-3 font-mono">{error}</p> : null}
        {warnings.length > 0 ? (
          <div className="mt-3 border border-signal-dim/60 bg-signal/5 rounded-sm px-3 py-2">
            <div className="text-[11px] font-mono text-signal mb-1">Dropped ungrounded entries:</div>
            <ul className="text-[11.5px] font-mono text-ink-dim list-disc list-inside space-y-0.5">
              {warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </Panel>

      <Panel
        title={`Context packet · ${packet?.target ?? "no target resolved"}`}
        action={
          <button
            onClick={() => setShowPacket((s) => !s)}
            className="text-[11.5px] font-mono text-ink-dim hover:text-ink transition-colors"
          >
            {showPacket ? "Hide JSON" : "Inspect JSON"}
          </button>
        }
      >
        {!packet ? (
          <EmptyState>Loading context packet…</EmptyState>
        ) : (
          <>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
              {[
                { label: "Open incidents", value: packet.open_incidents.length },
                { label: "Surfaces", value: packet.discovered_surfaces.length },
                { label: "Recent facts", value: packet.recent_facts.length },
                { label: "Friction signals", value: packet.open_friction_signals.length },
                { label: "Arsenal items", value: packet.available_arsenal.length },
              ].map((stat) => (
                <div key={stat.label} className="border border-line rounded-sm bg-surface-raised px-3 py-2">
                  <div className="text-[11px] text-ink-dim">{stat.label}</div>
                  <div className="font-mono text-[16px] text-ink mt-0.5">{stat.value}</div>
                </div>
              ))}
            </div>
            {showPacket ? (
              <pre className="mt-3 bg-bg border border-line rounded-sm p-3 text-[11px] font-mono text-ink-dim overflow-x-auto max-h-[280px] overflow-y-auto leading-relaxed">
                {JSON.stringify(packet, null, 2)}
              </pre>
            ) : null}
          </>
        )}
      </Panel>

      <Panel title={`Proposed hypotheses · ${hypotheses.length}`}>
        {hypotheses.length === 0 ? (
          <EmptyState>
            No hypotheses generated yet. Click “Generate hypotheses” to query the local CLI agent.
          </EmptyState>
        ) : (
          <div className="grid grid-cols-1 gap-3">
            {hypotheses.map((hyp) => (
              <article
                key={hyp.id}
                className="border border-line-strong bg-surface-raised rounded-sm p-4 flex flex-col gap-2.5"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="font-mono text-[11px] text-ink-faint">{hyp.id}</span>
                      <StatusPill tone={hypothesisTone(hyp.status)}>{hyp.status}</StatusPill>
                    </div>
                    <h3 className="font-display text-[14px] text-ink font-medium">{hyp.title}</h3>
                  </div>
                  <Button
                    variant="primary"
                    disabled={passActive}
                    onClick={() => onDispatch(hyp)}
                  >
                    {passActive ? "Pass active…" : "Dispatch to Coordinator"}
                  </Button>
                </div>

                <p className="text-[12.5px] text-ink-dim leading-relaxed">{hyp.rationale}</p>

                {hyp.evidence_refs.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-ink-faint font-mono mr-1">refs:</span>
                    {hyp.evidence_refs.map((ref, i) => (
                      <span
                        key={i}
                        className="font-mono text-[11px] px-1.5 py-0.5 rounded-sm bg-bg border border-line text-ink-dim"
                      >
                        {ref}
                      </span>
                    ))}
                  </div>
                ) : null}

                <div className="bg-bg border border-line rounded-sm px-3 py-2 font-mono text-[11.5px] flex flex-wrap items-center gap-x-4 gap-y-1">
                  <span className="text-ink-faint">
                    tool: <span className="text-signal">{hyp.probe_spec.item_id}</span>
                  </span>
                  <span className="text-ink-faint">
                    target: <span className="text-ink">{hyp.probe_spec.target}</span>
                  </span>
                  {Object.keys(hyp.probe_spec.args ?? {}).length > 0 ? (
                    <span className="text-ink-faint">
                      args: <span className="text-ink-dim">{JSON.stringify(hyp.probe_spec.args)}</span>
                    </span>
                  ) : null}
                </div>

                {hyp.last_run ? (
                  <div className="text-[11.5px] font-mono text-ink-dim flex flex-wrap items-center gap-3">
                    <span>
                      last run:{" "}
                      <span className={hyp.last_run.ok ? "text-verify" : "text-critical"}>
                        {hyp.last_run.killed ? "killed" : hyp.last_run.ok ? "ok" : "failed"}
                      </span>
                    </span>
                    {hyp.last_run.finished_at ? <span>{hyp.last_run.finished_at}</span> : null}
                    {hyp.last_run.error ? (
                      <span className="text-critical truncate">{hyp.last_run.error}</span>
                    ) : null}
                  </div>
                ) : null}
              </article>
            ))}
          </div>
        )}
      </Panel>

      <Panel title={`Open friction signals · ${frictionSignals.length}`}>
        <p className="text-ink-faint text-[11.5px] mb-2">
          These are signals about Frugal’s own tools (fed into Forge’s Upgrade Queue for IGM code
          changes) and are also included in the context packet above.
        </p>
        {frictionSignals.length === 0 ? (
          <EmptyState>No open friction signals.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line/60">
            {frictionSignals.map((s) => (
              <li key={s.request_id} className="py-2.5">
                <div className="flex items-baseline gap-2">
                  <span className="font-mono text-[11.5px] text-ink-dim">{s.request_id}</span>
                  <StatusPill tone="muted">{s.friction_type}</StatusPill>
                </div>
                <div className="text-[12.5px] text-ink mt-1">{s.arsenal_item_id}</div>
                <div className="text-[11.5px] text-ink-dim mt-0.5 truncate">{s.evidence_summary}</div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
