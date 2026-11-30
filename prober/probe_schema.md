# Frugal Prober — Probe Definition Schema (V1)

Each probe in `prober/probes/PROBE-*.json` defines one authorized adversarial
or benign test case that `prober/run_probes.py` executes against Frugal's live
defense stack to actively hunt for detection loopholes (false negatives) and
over-alerting regressions (false positives).

## Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Unique probe identifier, e.g. `PROBE-003-password-spray` |
| `title` | string | yes | Short human-readable description of the scenario |
| `mitre_attack` | string | no | MITRE ATT&CK technique ID (e.g. `T1110.003`) or `null` for benign controls |
| `category` | string | yes | `baseline` \| `evasion` \| `benign` |
| `target_tool` | string | yes | Repo-relative path to the reference tool (prober automatically prefers its sibling `live.py` per ADR-008) |
| `mode` | string | yes | `log_replay` (default, offline) or `live_lab` (Docker/Wazuh/Suricata) |
| `fixture_log` | string | yes | Path relative to `prober/` pointing to the log fixture |
| `threshold` | integer | no | CLI threshold argument passed to the detector (default `5`) |
| `expected_alert` | boolean | yes | `true` for attacks that must alert; `false` for benign traffic that must stay quiet |
| `severity` | string | yes | `critical` \| `high` \| `medium` \| `low` \| `info` |
| `description` | string | yes | Why this probe matters and what blind spot it tests |

## Separation of Duties

The Prober actor:
- **Reads:** `prober/probes/`, `prober/fixtures/`, and live tool outputs/exit codes.
- **Writes:** `prober/results/` (scan logs) and `candidates/FINDING-*.md` (auto-emitted loopholes).
- **Never modifies:** live tools, `benchmarks/protected/`, `benchmarks/adaptive/`, `iem/verdicts/`, or `deploy_actor/`.
