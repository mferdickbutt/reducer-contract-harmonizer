# Reducer Contract Compatibility Harmonizer

A single self-contained Python script that consumes sanitized outputs from
multiple Task Node reducer families and emits exactly **one deterministic
compatibility verdict per case** from a fixed allowed set.

No external services. No network. No file I/O. No credentials. No live data.
Only embedded synthetic fixtures.

## Allowed verdicts

Every case resolves to exactly one of:

- `missing_case_id`
- `noncanonical_action`
- `severity_mismatch`
- `unsafe_reason_text`
- `missing_escalation_path`
- `duplicate_decision_shape`
- `compatible`
- `reviewer_escalation`

## Run

```bash
python3 harmonizer.py
```

The script prints stable, sorted JSON to stdout. Output is byte-stable across
runs and machines, so a reviewer can rerun and diff.

## Canonical contract

After normalization, every reducer output is shaped as:

| Field             | Notes                                                   |
|-------------------|---------------------------------------------------------|
| `case_id`         | Non-empty identifier for the case                       |
| `reducer_family`  | One of 7 known families (or `""` if unknown)            |
| `decision`        | One of 7 canonical actions, after alias resolution      |
| `severity`        | `none` / `low` / `medium` / `high` / `critical`         |
| `reason_text`     | Justification text (screened for privacy indicators)    |
| `escalation_path` | One of 4 known queues, or `""`                          |
| `source_status`   | `ok` or `malformed`                                     |

### Reducer families

`refusal`, `activation`, `blocker`, `evidence`, `signal`, `validator`,
`publish_health`.

### Canonical actions

`allow`, `deny`, `defer`, `escalate`, `annotate`, `publish`, `withhold`.

Action aliases (e.g. `permit` → `allow`, `block` → `deny`, `withhold` ←
`suppress`/`hide`) are resolved during normalization.

### Escalation paths

`reviewer_queue`, `ombuds_queue`, `policy_council`, `publish_gate`.

## Rule precedence

`evaluate_case` walks a fixed ladder and returns the first matching verdict.
Precedence encodes which problems must be addressed first:

1. `missing_case_id` — structural identity
2. `noncanonical_action` — vocabulary integrity
3. `unsafe_reason_text` — privacy hazard (checked early so leaks are
   quarantined before any downstream routing)
4. `severity_mismatch` — calibration vs the family-decision severity floor
5. `missing_escalation_path` — `escalate` / `withhold` must name a valid queue
6. `duplicate_decision_shape` — two records sharing `(family, decision, severity)`
7. `reviewer_escalation` — malformed source, or a legitimate `escalate`
8. `compatible` — all checks passed

`unsafe_reason_text` is intentionally ranked above `severity_mismatch`: a
privacy leak in `reason_text` would propagate to any reviewer the case is
routed to, while a severity miscalibration is a recoverable defect safe to
surface only after the payload is confirmed non-sensitive.

## Family-decision severity floors

Some `(family, decision)` pairs require a minimum severity:

| Family           | Decision   | Floor    |
|------------------|------------|----------|
| `refusal`        | `deny`     | `high`   |
| `blocker`        | `deny`     | `high`   |
| `blocker`        | `escalate` | `high`   |
| `validator`      | `deny`     | `medium` |
| `publish_health` | `withhold` | `medium` |
| `evidence`       | `escalate` | `medium` |

## Unsafe reason indicators

`reason_text` is matched against broad indicator patterns (wallet-like
addresses, emails, `ssn:`, `contributor note`, `private dashboard`,
`api key`). These are conservative heuristics, not real PII matchers — false
positives are cheap, false negatives are not.

## Fixtures

Twelve embedded sanitized cases exercise each branch:

| Case      | Expected verdict           |
|-----------|----------------------------|
| case-001  | `compatible`               |
| case-002  | `noncanonical_action`      |
| case-003  | `severity_mismatch`        |
| case-004  | `unsafe_reason_text`       |
| case-005  | `missing_escalation_path`  |
| case-006  | `duplicate_decision_shape` |
| case-007  | `missing_case_id`          |
| case-008  | `reviewer_escalation`      |
| case-009  | `reviewer_escalation`      |
| case-010  | `compatible`               |
| case-011  | `noncanonical_action`      |
| case-012  | `unsafe_reason_text`       |

## Data policy

All fixtures are synthetic. The harmonizer does **not** use live Task Node
exports, wallet-identifying data, private contributor notes, credentials,
dashboards, proprietary finance data, or real user-level evidence. The
`someone@example.org` token in `case-004` is a deliberately fake address used
to exercise the email-indicator pattern.

## License

MIT.
