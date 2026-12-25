import { useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import type { ScopePolicy } from "../lib/types";
import { Button, EmptyState, KeyValue, Panel, TextInput } from "../components/ui";

export function ScopeView({ onScopeUpdated }: { onScopeUpdated?: () => void } = {}) {
  const [scope, setScope] = useState<ScopePolicy | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [addHost, setAddHost] = useState("");
  const [saving, setSaving] = useState(false);

  const load = () => {
    api
      .getTarget()
      .then((s) => {
        setError(null);
        setScope(s as ScopePolicy);
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : "Could not load scope."));
  };

  useEffect(load, []);

  async function addAllowedHost() {
    if (!addHost.trim()) return;
    setSaving(true);
    setError(null);
    try {
      const hosts = [...(scope?.allowlisted_hosts ?? []), addHost.trim()];
      const updated = (await api.setTarget({ allow_host: hosts })) as ScopePolicy;
      setScope(updated);
      setAddHost("");
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not update scope.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="grid grid-cols-2 gap-4">
      <Panel title="Fail-closed allowlist">
        {error ? (
          <div className="mb-3 rounded-sm border border-critical-dim/60 bg-critical/5 px-3 py-2 text-[12px] font-mono text-critical break-words">
            {error}
          </div>
        ) : null}
        {!scope && !error ? <EmptyState>Loading scope…</EmptyState> : null}
        {scope ? (
          <div>
            <KeyValue
              label="Allowed hosts"
              value={scope.allowlisted_hosts.length ? scope.allowlisted_hosts.join(", ") : "none"}
            />
            <KeyValue
              label="Allowed CIDRs"
              value={scope.allowlisted_cidrs.length ? scope.allowlisted_cidrs.join(", ") : "none"}
            />
            <KeyValue
              label="Allowed URLs"
              value={scope.allowlisted_urls.length ? scope.allowlisted_urls.join(", ") : "none"}
            />
            <KeyValue label="Blocked CIDRs" value={scope.blocked_cidrs.join(", ")} />
            <KeyValue label="Updated" value={scope.updated_at} />
          </div>
        ) : null}
      </Panel>

      <Panel title="Rate & duration limits">
        {scope ? (
          <div>
            <KeyValue label="Max requests/sec" value={scope.max_rps} />
            <KeyValue label="Max concurrency" value={scope.max_concurrency} />
            <KeyValue label="Max pass duration" value={`${scope.max_duration_s}s`} />
          </div>
        ) : (
          <EmptyState>—</EmptyState>
        )}
      </Panel>

      <Panel title="Add an authorized host">
        <p className="text-ink-dim text-[12.5px] mb-3">
          Only hosts, CIDRs, and URLs listed here can ever be probed — every
          other request is refused before it leaves the sandbox.
        </p>
        <div className="flex gap-2">
          <TextInput
            value={addHost}
            onChange={(e) => setAddHost(e.target.value)}
            placeholder="example.com"
            onKeyDown={(e) => e.key === "Enter" && addAllowedHost()}
          />
          <Button variant="primary" onClick={addAllowedHost} disabled={saving}>
            Add host
          </Button>
        </div>
      </Panel>
    </div>
  );
}
