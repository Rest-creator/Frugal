import { useEffect, useState } from "react";
import { api, ApiError } from "../../lib/api";
import type { Candidate, UpgradeRequest } from "../../lib/types";
import { Button, EmptyState, Panel, StatusPill } from "../../components/ui";
import { CandidateDrawer } from "../../components/CandidateDrawer";

export function UpgradesView() {
  const [upgrades, setUpgrades] = useState<UpgradeRequest[]>([]);
  const [candidates, setCandidates] = useState<Candidate[]>([]);
  const [evaluating, setEvaluating] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [openCandidate, setOpenCandidate] = useState<string | null>(null);

  const load = () => {
    api.listUpgrades().then((d) => setUpgrades(d as UpgradeRequest[])).catch(() => {});
    api.listCandidates().then((d) => setCandidates((d as Candidate[]).slice().reverse())).catch(() => {});
  };
  useEffect(load, []);

  async function evaluate(requestId: string) {
    setEvaluating(requestId);
    setError(null);
    try {
      const result = (await api.evalUpgrade(requestId, true)) as { candidate?: { id: string } };
      load();
      if (result.candidate?.id) setOpenCandidate(result.candidate.id);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Evaluation failed.");
    } finally {
      setEvaluating(null);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {error ? <p className="text-critical text-[12px]">{error}</p> : null}

      <Panel title={`Open upgrade requests · ${upgrades.length}`}>
        {upgrades.length === 0 ? (
          <EmptyState>No open upgrade requests. Run Scout probe passes to generate friction.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line/60">
            {upgrades.map((u) => (
              <li key={u.request_id} className="flex items-start gap-3 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="flex items-baseline gap-2">
                    <span className="font-mono text-[11.5px] text-ink-dim">{u.request_id}</span>
                    <StatusPill tone="muted">{u.friction_type}</StatusPill>
                  </div>
                  <div className="text-[12.5px] text-ink mt-1">{u.arsenal_item_id}</div>
                  <div className="text-[11.5px] text-ink-dim mt-0.5 truncate">{u.evidence_summary}</div>
                </div>
                <Button onClick={() => evaluate(u.request_id)} disabled={evaluating === u.request_id}>
                  {evaluating === u.request_id ? "Evaluating…" : "Evaluate"}
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Panel title={`Candidates · ${candidates.length}`}>
        {candidates.length === 0 ? (
          <EmptyState>No candidates generated yet.</EmptyState>
        ) : (
          <ul className="flex flex-col divide-y divide-line/60">
            {candidates.map((c) => (
              <li
                key={c.id}
                className="flex items-center gap-3 py-2.5 cursor-pointer hover:bg-surface-raised px-1 -mx-1 rounded-sm"
                onClick={() => setOpenCandidate(c.id)}
              >
                <div className="min-w-0 flex-1">
                  <span className="font-mono text-[12px] text-ink">{c.id}</span>
                  <div className="text-[11.5px] text-ink-dim truncate">{c.finding_id}</div>
                </div>
                {c.latest_verdict ? (
                  <StatusPill tone={c.latest_verdict.verdict === "approved_for_human_review" ? "verify" : "critical"}>
                    {c.latest_verdict.verdict === "approved_for_human_review" ? "approved for review" : "rejected"}
                  </StatusPill>
                ) : (
                  <StatusPill tone="muted">unevaluated</StatusPill>
                )}
              </li>
            ))}
          </ul>
        )}
      </Panel>

      {openCandidate ? (
        <CandidateDrawer
          candidateId={openCandidate}
          onClose={() => setOpenCandidate(null)}
          onChanged={load}
        />
      ) : null}
    </div>
  );
}
