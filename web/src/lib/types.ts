export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type IncidentStatus = "open" | "mitigated" | "accepted_risk";

export interface Incident {
  incident_id: string;
  fingerprint: string;
  target: string;
  vuln_class: string;
  title: string;
  severity: Severity;
  location: string;
  tool_id: string;
  angle: Record<string, unknown>;
  evidence: { snippet: string; artifact: string | null };
  remediation: string;
  first_seen: string;
  last_seen: string;
  occurrence_count: number;
  status: IncidentStatus;
  mitigated_at: string | null;
  affected_paths?: string[];
  verdict?: string;
  last_verified_at?: string | null;
}

export interface EvidenceNode {
  id: string;
  incident_count: number;
  open_count: number;
  max_severity: Severity | null;
}

export interface EvidenceChain {
  chain_id: string;
  description: string;
  nodes: EvidenceNode[];
  edges: { from: string; to: string; input_source: string }[];
}

export interface EvidenceGraph {
  chains: EvidenceChain[];
  unchained: EvidenceNode[];
}

export interface VerifyResult {
  incident_id: string;
  vuln_class: string;
  severity: Severity;
  target: string;
  transition: "FIXED" | "STILL OPEN" | "REGRESSED" | "STILL MITIGATED" | "ERROR";
  passed?: boolean;
  checked_paths?: string[];
  failing_paths?: string[];
  error?: string;
}

export interface VerifyAllResult {
  ok: boolean;
  checked: number;
  counts: Record<string, number>;
  results: VerifyResult[];
}

export interface UpgradeRequest {
  request_id: string;
  target: string;
  arsenal_item_id: string;
  friction_type: string;
  suggested_upgrade_kind: string;
  evidence_summary: string;
  observed_at: string;
  status: string;
}

export interface Candidate {
  id: string;
  finding_id: string;
  target_tool: string;
  base_source_read?: string;
  diff_or_new_artifact: string;
  rationale: string;
  created_at: string;
  generated_by: string;
  latest_verdict: { verdict_id: string; verdict: string } | null;
}

export interface CandidateDiff {
  candidate: Candidate;
  diff: string;
}

export interface BenchmarkResult {
  test_id: string;
  suite: string;
  pass: boolean;
  metrics: Record<string, unknown>;
  evidence_ref: string;
  stderr: string | null;
}

export interface RegressionResult {
  test_id: string;
  suite: string;
  baseline_pass: boolean;
  candidate_pass: boolean;
  regressed: boolean;
  pass: boolean;
}

export interface Verdict {
  verdict_id: string;
  candidate_id: string;
  candidate_artifact: string;
  baseline_compared: string;
  benchmark_results: BenchmarkResult[];
  adaptive_results: BenchmarkResult[];
  regression_results: RegressionResult[];
  resource_metrics: Record<string, unknown>;
  verdict: "approved_for_human_review" | "rejected";
  rejection_reason: string | null;
  approved: boolean;
}

export interface VerdictSummary {
  verdict_id: string;
  candidate_id: string;
  verdict: string;
  rejection_reason: string | null;
  gates_passed: number;
  gates_total: number;
  approved: boolean;
}

export interface Deployment {
  deploy_id: string;
  verdict_id: string;
  candidate_id: string;
  approved_by: string;
  approval_notes: string;
  live_target: string;
  old_artifact_backup: string;
  new_artifact_source: string;
  deployed_at: string;
  rollback_command: string;
}

export interface ScopePolicy {
  allowlisted_hosts: string[];
  allowlisted_cidrs: string[];
  allowlisted_urls: string[];
  blocked_cidrs: string[];
  max_rps: number;
  max_concurrency: number;
  max_duration_s: number;
  updated_at: string;
}

export interface ArsenalItem {
  id: string;
  kind: "profile" | "probe" | "chain";
  source: string;
  target_types: string[];
  angle_summary: string;
  version: string;
  description: string;
  path: string;
}

export interface ProbeStatus {
  circuit_open: boolean;
  circuit_reason?: string | null;
  pass_count: number;
  last_pass_at: string | null;
  last_target: string | null;
  last_item_id: string | null;
  last_angle: string | null;
  [key: string]: unknown;
}

export interface ProbeRunRecord {
  ts: number;
  target: string | null;
  item: string | null;
  outcome: {
    ok: boolean;
    circuit_open?: boolean;
    error?: string | null;
    [key: string]: unknown;
  };
}

export interface ToolEvent {
  run_id: string;
  ts: number;
  kind: "log" | "tool_start" | "tool_done" | "health" | "fact_discovered" | "tool_stdout";
  text?: string;
  item_id?: string;
  sub_item_id?: string;
  parent_item_id?: string;
  tool_id?: string;
  fact_type?: "finding" | "friction" | "surface";
  raw_ref?: string | null;
  summary?: string;
  target?: string;
  step?: string;
  angle?: string;
  ok?: boolean;
  timed_out?: boolean;
  missing_image?: boolean;
  elapsed_ms?: number;
  findings?: number;
  error?: string | null;
  [key: string]: unknown;
}

export type WsEvent =
  | { type: "incident"; data: Incident }
  | { type: "probe_run"; data: ProbeRunRecord }
  | { type: "tool_event"; data: ToolEvent };
