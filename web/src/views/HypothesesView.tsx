import { useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import type { HypothesesResponse, Hypothesis, UpgradeRequest } from "../lib/types";
import {
  Button,
  EmptyState,
  PageHeader,
  Panel,
  SelectInput,
  StatusPill,
} from "../components/ui";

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
    <div className="flex flex-col gap-6">
      <PageHeader
        kicker="Stage 03 · Grounded Copilot"
        title="Hypotheses"
        description="Synthesizes a compact Evidence Graph snapshot into testable, tool-grounded hypotheses via your local CLI agent. Hallucinated tool IDs are stripped before display."
        action={
          <>
            <SelectInput
              value={selectedAgent}
              onChange={(e) => setSelectedAgent(e.target.value)}
              disabled={generating}
              aria-label="Local CLI agent"
            >
              <option value="auto">agent: auto</option>
              {agents.map((a) => (
                <option key={a.name} value={a.name}>
                  {a.name}
                </option>
              ))}
            </SelectInput>
            <Button variant="accent" onClick={handleGenerate} disabled={generating}>
              {generating ? "Generating…" : "Generate hypotheses"}
            </Button>
          </>
        }
      />

      {data?.generated_at || error || warnings.length > 0 ? (
        <div className="flex flex-col gap-3">
          {data?.generated_at ? (
            <div className="flex flex-wrap items-center gap-4 text-[12px] font-mono text-ink-faint px-1">
              <span>last run: {data.generated_at}</span>
              {data.agent ? <span>agent: {data.agent}</span> : null}
              {data.elapsed_s != null ? <span className="tabular-nums">{data.elapsed_s}s</span> : null}
            </div>
          ) : null}
          {error ? (
            <div className="rounded-xl border border-critical-dim bg-critical/10 px-4 py-3 text-[12.5px] font-mono text-critical">
              {error}
            </div>
          ) : null}
          {warnings.length > 0 ? (
            <div className="rounded-xl border border-signal-dim bg-signal/10 px-4 py-3">
              <div className="text-[11.5px] font-mono font-medium text-signal mb-1.5">
                Dropped ungrounded entries
              </div>
              <ul className="text-[12px] font-mono text-ink-dim list-disc list-inside space-y-0.5">
                {warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}

      <Panel
        title="Context packet"
        subtitle={packet?.target ?? "No target resolved"}
        action={
          <Button size="sm" variant="ghost" onClick={() => setShowPacket((s) => !s)}>
            {showPacket ? "Hide JSON" : "Inspect JSON"}
          </Button>
        }
      >
        {!packet ? (
          <EmptyState>Loading context packet…</EmptyState>
        ) : (
          <>
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
              {[
                { label: "Open incidents", value: packet.open_incidents.length },
                { label: "Surfaces", value: packet.discovered_surfaces.length },
                { label: "Recent facts", value: packet.recent_facts.length },
                { label: "Friction signals", value: packet.open_friction_signals.length },
                { label: "Arsenal items", value: packet.available_arsenal.length },
              ].map((stat) => (
                <div
                  key={stat.label}
                  className="border border-line rounded-xl bg-surface-raised px-4 py-3"
                >
                  <div className="text-[11.5px] text-ink-dim">{stat.label}</div>
                  <div className="font-display text-[20px] font-semibold tracking-[-0.02em] text-ink mt-1 tabular-nums">
                    {stat.value}
                  </div>
                </div>
              ))}
            </div>
            {showPacket ? (
              <pre className="mt-4 bg-bg border border-line rounded-xl p-4 text-[11.5px] font-mono text-ink-dim overflow-x-auto max-h-[300px] overflow-y-auto leading-relaxed">
                {JSON.stringify(packet, null, 2)}
              </pre>
            ) : null}
          </>
        )}
      </Panel>

      <Panel title={`Proposed hypotheses · ${hypotheses.length}`}>
        {hypotheses.length === 0 ? (
          <EmptyState>
            No hypotheses generated yet. Click “Generate hypotheses” to query your local CLI agent.
          </EmptyState>
        ) : (
          <div className="grid grid-cols-1 gap-4">
            {hypotheses.map((hyp) => (
              <article
                key={hyp.id}
                className="border border-line bg-surface-raised hover:border-line-strong rounded-xl p-5 flex flex-col gap-3 transition-colors"
              >
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 mb-1.5">
                      <span className="font-mono text-[11px] text-ink-faint">{hyp.id}</span>
                      <StatusPill tone={hypothesisTone(hyp.status)} dot={hyp.status === "running"}>
                        {hyp.status}
                      </StatusPill>
                    </div>
                    <h3 className="font-display text-[15px] font-semibold tracking-[-0.02em] text-ink">
                      {hyp.title}
                    </h3>
                  </div>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={passActive}
                    onClick={() => onDispatch(hyp)}
                  >
                    {passActive ? "Pass active…" : "Dispatch to Coordinator"}
                  </Button>
                </div>

                <p className="text-[13px] text-ink-dim leading-relaxed">{hyp.rationale}</p>

                {hyp.evidence_refs.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-ink-faint font-mono mr-1">refs</span>
                    {hyp.evidence_refs.map((ref, i) => (
                      <span
                        key={i}
                        className="font-mono text-[11px] px-2 py-0.5 rounded-md bg-bg border border-line text-ink-dim"
                      >
                        {ref}
                      </span>
                    ))}
                  </div>
                ) : null}

                <div className="bg-bg border border-line rounded-xl px-4 py-2.5 font-mono text-[11.5px] flex flex-wrap items-center gap-x-5 gap-y-1">
                  <span className="text-ink-faint">
                    tool <span className="text-signal ml-1">{hyp.probe_spec.item_id}</span>
                  </span>
                  <span className="text-ink-faint">
                    target <span className="text-ink ml-1">{hyp.probe_spec.target}</span>
                  </span>
                  {Object.keys(hyp.probe_spec.args ?? {}).length > 0 ? (
                    <span className="text-ink-faint">
                      args{" "}
                      <span className="text-ink-dim ml-1">
                        {JSON.stringify(hyp.probe_spec.args)}
                      </span>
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

      <Panel
        title={`Open friction signals · ${frictionSignals.length}`}
        subtitle="Signals about Frugal's own tools fed into Forge's Upgrade Queue"
        bodyClassName="px-6 py-2"
      >
        {frictionSignals.length === 0 ? (
          <EmptyState>No open friction signals.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line">
            {frictionSignals.map((s) => (
              <li key={s.request_id} className="py-3.5">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11.5px] text-ink-faint">{s.request_id}</span>
                  <StatusPill tone="muted">{s.friction_type}</StatusPill>
                </div>
                <div className="text-[13px] font-medium text-ink mt-1">{s.arsenal_item_id}</div>
                <div className="text-[12px] text-ink-dim mt-0.5 truncate">{s.evidence_summary}</div>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
