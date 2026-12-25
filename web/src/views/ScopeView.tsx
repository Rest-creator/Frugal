import { useEffect, useMemo, useState } from "react";
import { api, ApiError } from "../lib/api";
import type {
  GithubCloneResponse,
  GithubReposResponse,
  LocalCodebasesResponse,
  ScopePolicy,
} from "../lib/types";
import { Button, EmptyState, KeyValue, Panel, StatusPill, TextInput } from "../components/ui";

export function ScopeView({ onScopeUpdated }: { onScopeUpdated?: () => void } = {}) {
  const [scope, setScope] = useState<ScopePolicy | null>(null);
  const [localRes, setLocalRes] = useState<LocalCodebasesResponse | null>(null);
  const [ghRes, setGhRes] = useState<GithubReposResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [addHost, setAddHost] = useState("");
  const [addPath, setAddPath] = useState("");
  const [localFilter, setLocalFilter] = useState("");
  const [ghFilter, setGhFilter] = useState("");
  const [saving, setSaving] = useState(false);
  const [cloningRepo, setCloningRepo] = useState<string | null>(null);

  const load = () => {
    api
      .getTarget()
      .then((s) => {
        setError(null);
        setScope(s as ScopePolicy);
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : "Could not load scope."));
    api
      .listLocalCodebases()
      .then((r) => setLocalRes(r as LocalCodebasesResponse))
      .catch(() => {});
    api
      .listGithubRepos()
      .then((r) => setGhRes(r as GithubReposResponse))
      .catch(() => {});
  };

  useEffect(load, []);

  async function addAllowedHost() {
    if (!addHost.trim()) return;
    setSaving(true);
    setError(null);
    setNotice(null);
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

  async function addAllowedPath(pathToAdd?: string) {
    const target = (pathToAdd ?? addPath).trim();
    if (!target) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const updated = (await api.setTarget({ add_path: [target] })) as ScopePolicy;
      setScope(updated);
      if (!pathToAdd) setAddPath("");
      setNotice(`Authorized codebase path: ${target}`);
      load();
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not authorize path.");
    } finally {
      setSaving(false);
    }
  }

  async function removeAllowedPath(pathToRemove: string) {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const next = (scope?.allowlisted_paths ?? []).filter((p) => p !== pathToRemove);
      const updated = (await api.setTarget({ allow_path: next })) as ScopePolicy;
      setScope(updated);
      load();
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not remove path.");
    } finally {
      setSaving(false);
    }
  }

  async function cloneAndAuthorize(repo: string) {
    setCloningRepo(repo);
    setError(null);
    setNotice(null);
    try {
      const res = (await api.cloneGithubRepo(repo)) as GithubCloneResponse;
      setScope(res.scope);
      setNotice(`${res.action === "updated" ? "Updated" : "Cloned"} & authorized ${res.repo} → ${res.path}`);
      load();
      onScopeUpdated?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : `Failed to clone ${repo}.`);
    } finally {
      setCloningRepo(null);
    }
  }

  const allowedPaths = scope?.allowlisted_paths ?? [];
  const allowedRepos = scope?.allowlisted_repos ?? [];

  const filteredLocal = useMemo(() => {
    const q = localFilter.trim().toLowerCase();
    return (localRes?.codebases ?? []).filter(
      (c) => !q || c.name.toLowerCase().includes(q) || c.path.toLowerCase().includes(q),
    );
  }, [localRes, localFilter]);

  const filteredGh = useMemo(() => {
    const q = ghFilter.trim().toLowerCase();
    return (ghRes?.repos ?? []).filter((r) => !q || r.nameWithOwner.toLowerCase().includes(q));
  }, [ghRes, ghFilter]);

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Panel title="Fail-closed allowlist">
          {error ? (
            <div className="mb-3 rounded-sm border border-critical-dim/60 bg-critical/5 px-3 py-2 text-[12px] font-mono text-critical break-words">
              {error}
            </div>
          ) : null}
          {notice ? (
            <div className="mb-3 rounded-sm border border-verify-dim/60 bg-verify/5 px-3 py-2 text-[12px] font-mono text-verify break-words">
              {notice}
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
              <KeyValue
                label="Allowed codebases"
                value={allowedPaths.length ? allowedPaths.join(", ") : "none"}
              />
              <KeyValue
                label="Allowed GitHub repos"
                value={allowedRepos.length ? allowedRepos.join(", ") : "none"}
              />
              <KeyValue label="Blocked CIDRs" value={scope.blocked_cidrs.join(", ")} />
              <KeyValue label="Updated" value={scope.updated_at} />
            </div>
          ) : null}
        </Panel>

        <div className="flex flex-col gap-4">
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

          <Panel title="Add an authorized web host">
            <p className="text-ink-dim text-[12px] mb-2.5">
              Only hosts, CIDRs, URLs, and codebases listed here can ever be probed.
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
      </div>

      <Panel
        title={`Local codebases · ${localRes?.projects_root ?? "~/Projects"}`}
        action={
          <div className="w-52">
            <TextInput
              value={localFilter}
              onChange={(e) => setLocalFilter(e.target.value)}
              placeholder="Filter local repos…"
            />
          </div>
        }
      >
        <div className="flex gap-2 mb-3">
          <TextInput
            value={addPath}
            onChange={(e) => setAddPath(e.target.value)}
            placeholder="/absolute/path/to/repo"
            onKeyDown={(e) => e.key === "Enter" && addAllowedPath()}
          />
          <Button onClick={() => addAllowedPath()} disabled={saving}>
            Add path
          </Button>
        </div>
        {!localRes ? (
          <EmptyState>Scanning local projects directory…</EmptyState>
        ) : filteredLocal.length === 0 ? (
          <EmptyState>No matching local directories.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2 max-h-[260px] overflow-y-auto pr-1">
            {filteredLocal.map((c) => (
              <div
                key={c.path}
                className={`border rounded-sm px-3 py-2 flex items-center justify-between gap-2 bg-surface-raised ${
                  c.authorized ? "border-verify-dim" : "border-line"
                }`}
              >
                <div className="min-w-0">
                  <div className="font-mono text-[12px] text-ink truncate">{c.name}</div>
                  <div className="flex items-center gap-1.5 mt-0.5">
                    {c.is_git ? (
                      <span className="font-mono text-[10px] text-ink-faint">git</span>
                    ) : null}
                    {c.authorized ? (
                      <StatusPill tone="verify">authorized</StatusPill>
                    ) : null}
                  </div>
                </div>
                <button
                  disabled={saving}
                  onClick={() => (c.authorized ? removeAllowedPath(c.path) : addAllowedPath(c.path))}
                  className={`font-mono text-[11px] px-2 py-0.5 rounded-sm border shrink-0 transition-colors ${
                    c.authorized
                      ? "border-critical-dim text-critical hover:bg-critical/10"
                      : "border-signal-dim text-signal hover:bg-signal/10"
                  }`}
                >
                  {c.authorized ? "Remove" : "Authorize"}
                </button>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title="GitHub repositories (gh CLI)"
        action={
          ghRes?.available ? (
            <div className="w-52">
              <TextInput
                value={ghFilter}
                onChange={(e) => setGhFilter(e.target.value)}
                placeholder="Filter GitHub repos…"
              />
            </div>
          ) : null
        }
      >
        {!ghRes ? (
          <EmptyState>Checking `gh` CLI authentication…</EmptyState>
        ) : !ghRes.available ? (
          <EmptyState>
            GitHub repo listing unavailable: {ghRes.error ?? "run `gh auth login` first."}
          </EmptyState>
        ) : filteredGh.length === 0 ? (
          <EmptyState>No matching GitHub repositories.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 max-h-[260px] overflow-y-auto pr-1">
            {filteredGh.map((repo) => (
              <div
                key={repo.nameWithOwner}
                className={`border rounded-sm px-3 py-2 flex items-center justify-between gap-2 bg-surface-raised ${
                  repo.authorized ? "border-verify-dim" : "border-line"
                }`}
              >
                <div className="min-w-0">
                  <div className="font-mono text-[12px] text-ink truncate">{repo.nameWithOwner}</div>
                  <div className="flex items-center gap-1.5 mt-0.5 text-[10.5px] font-mono text-ink-faint">
                    <span>{repo.isPrivate ? "private" : "public"}</span>
                    <span>·</span>
                    <span>{repo.defaultBranch}</span>
                    {repo.authorized ? <StatusPill tone="verify">authorized</StatusPill> : null}
                  </div>
                </div>
                <button
                  disabled={cloningRepo !== null}
                  onClick={() => cloneAndAuthorize(repo.nameWithOwner)}
                  className="font-mono text-[11px] px-2 py-0.5 rounded-sm border border-signal-dim text-signal hover:bg-signal/10 shrink-0 disabled:opacity-40"
                >
                  {cloningRepo === repo.nameWithOwner
                    ? "Cloning…"
                    : repo.authorized
                      ? "Pull & refresh"
                      : "Clone & authorize"}
                </button>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
