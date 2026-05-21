"""
Reducer Contract Compatibility Harmonizer
-----------------------------------------
Self-contained: consumes sanitized reducer outputs from multiple Task Node
reducer families and emits exactly one deterministic compatibility verdict
per case.

No external services. No live data. No credentials. Only embedded sanitized
fixtures. Prints stable, sorted JSON.

Allowed verdicts (exactly one per case):
    missing_case_id, noncanonical_action, severity_mismatch,
    unsafe_reason_text, missing_escalation_path,
    duplicate_decision_shape, compatible, reviewer_escalation
"""

from __future__ import annotations

import json
import re
from typing import Any

# ---------------------------------------------------------------------------
# Canonical contract
# ---------------------------------------------------------------------------
#
# A normalized reducer output is a dict with the following fields:
#   case_id          : str  (non-empty)
#   reducer_family   : str  (one of REDUCER_FAMILIES)
#   decision         : str  (canonical action token, see CANONICAL_ACTIONS)
#   severity         : str  ("none" | "low" | "medium" | "high" | "critical")
#   reason_text      : str
#   escalation_path  : str  (one of ESCALATION_PATHS, or "")
#   source_status    : str  ("ok" | "malformed")

REDUCER_FAMILIES = {
    "refusal", "activation", "blocker", "evidence",
    "signal", "validator", "publish_health",
}

CANONICAL_ACTIONS = {
    "allow", "deny", "defer", "escalate",
    "annotate", "publish", "withhold",
}

ACTION_ALIASES = {
    "permit": "allow", "approve": "allow", "ok": "allow",
    "block": "deny", "reject": "deny", "refuse": "deny",
    "hold": "defer", "wait": "defer", "queue": "defer",
    "raise": "escalate", "elevate": "escalate",
    "note": "annotate", "comment": "annotate",
    "release": "publish", "ship": "publish",
    "suppress": "withhold", "hide": "withhold",
}

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

FAMILY_DECISION_SEVERITY_FLOOR = {
    ("refusal",        "deny"):     "high",
    ("blocker",        "deny"):     "high",
    ("blocker",        "escalate"): "high",
    ("validator",      "deny"):     "medium",
    ("publish_health", "withhold"): "medium",
    ("evidence",       "escalate"): "medium",
}

ESCALATION_PATHS = {
    "reviewer_queue",
    "ombuds_queue",
    "policy_council",
    "publish_gate",
}

DECISIONS_REQUIRING_ESCALATION = {"escalate", "withhold"}

UNSAFE_REASON_PATTERNS = [
    re.compile(r"\br[A-Za-z0-9]{24,}\b"),         # wallet-like address
    re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),  # email
    re.compile(r"\bssn[:=]", re.I),
    re.compile(r"\bcontributor[_ ]?note\b", re.I),
    re.compile(r"\bprivate[_ ]?dashboard\b", re.I),
    re.compile(r"\bapi[_ ]?key\b", re.I),
]

VERDICTS = [
    "missing_case_id",
    "noncanonical_action",
    "severity_mismatch",
    "unsafe_reason_text",
    "missing_escalation_path",
    "duplicate_decision_shape",
    "compatible",
    "reviewer_escalation",
]


def _norm_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def normalize(raw: dict[str, Any]) -> dict[str, Any]:
    case_id = _norm_str(raw.get("case_id") or raw.get("id") or raw.get("caseId"))

    family = _norm_str(raw.get("reducer_family") or raw.get("family")).lower()
    if family not in REDUCER_FAMILIES:
        family = ""

    decision_raw = _norm_str(raw.get("decision") or raw.get("action")).lower()
    decision = ACTION_ALIASES.get(decision_raw, decision_raw)

    severity = _norm_str(raw.get("severity")).lower()
    if severity not in SEVERITY_ORDER:
        severity = "none"

    reason_text = _norm_str(raw.get("reason_text") or raw.get("reason"))

    esc = _norm_str(raw.get("escalation_path") or raw.get("escalation")).lower()

    source_status = _norm_str(raw.get("source_status") or "ok").lower()
    if source_status not in {"ok", "malformed"}:
        source_status = "malformed"

    return {
        "case_id": case_id,
        "reducer_family": family,
        "decision": decision,
        "severity": severity,
        "reason_text": reason_text,
        "escalation_path": esc,
        "source_status": source_status,
        "raw_decision": decision_raw,
    }


def _decision_shape(n: dict[str, Any]) -> tuple[str, str, str]:
    return (n["reducer_family"], n["decision"], n["severity"])


def evaluate_case(
    case_id: str,
    normalized_outputs: list[dict[str, Any]],
) -> str:
    """Return exactly one verdict for the given case.

    Precedence:
      1 missing_case_id
      2 noncanonical_action
      3 unsafe_reason_text
      4 severity_mismatch
      5 missing_escalation_path
      6 duplicate_decision_shape
      7 reviewer_escalation
      8 compatible
    """
    if not case_id or any(not n["case_id"] for n in normalized_outputs):
        return "missing_case_id"

    for n in normalized_outputs:
        if n["decision"] not in CANONICAL_ACTIONS:
            return "noncanonical_action"
        if n["reducer_family"] not in REDUCER_FAMILIES:
            return "noncanonical_action"

    for n in normalized_outputs:
        for pat in UNSAFE_REASON_PATTERNS:
            if pat.search(n["reason_text"]):
                return "unsafe_reason_text"

    for n in normalized_outputs:
        floor = FAMILY_DECISION_SEVERITY_FLOOR.get(
            (n["reducer_family"], n["decision"])
        )
        if floor and SEVERITY_ORDER[n["severity"]] < SEVERITY_ORDER[floor]:
            return "severity_mismatch"

    for n in normalized_outputs:
        if n["decision"] in DECISIONS_REQUIRING_ESCALATION:
            if n["escalation_path"] not in ESCALATION_PATHS:
                return "missing_escalation_path"

    shapes = [_decision_shape(n) for n in normalized_outputs]
    if len(shapes) != len(set(shapes)):
        return "duplicate_decision_shape"

    if any(n["source_status"] == "malformed" for n in normalized_outputs):
        return "reviewer_escalation"
    if any(n["decision"] == "escalate" for n in normalized_outputs):
        return "reviewer_escalation"

    return "compatible"


FIXTURES: list[dict[str, Any]] = [
    {
        "case_id": "case-001",
        "outputs": [
            {"case_id": "case-001", "reducer_family": "refusal",
             "decision": "allow", "severity": "none",
             "reason_text": "no triggers matched",
             "escalation_path": "", "source_status": "ok"},
            {"case_id": "case-001", "reducer_family": "activation",
             "decision": "allow", "severity": "low",
             "reason_text": "activation gate satisfied",
             "escalation_path": "", "source_status": "ok"},
            {"case_id": "case-001", "reducer_family": "publish_health",
             "decision": "publish", "severity": "low",
             "reason_text": "health checks green",
             "escalation_path": "", "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-002",
        "outputs": [
            {"case_id": "case-002", "reducer_family": "mystery_family",
             "action": "permit", "severity": "low",
             "reason": "alias should resolve but family is unknown",
             "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-003",
        "outputs": [
            {"case_id": "case-003", "reducer_family": "blocker",
             "decision": "deny", "severity": "low",
             "reason_text": "policy violation suspected",
             "escalation_path": "reviewer_queue", "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-004",
        "outputs": [
            {"case_id": "case-004", "reducer_family": "evidence",
             "decision": "annotate", "severity": "low",
             "reason_text": "contributor reached out via someone@example.org",
             "escalation_path": "", "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-005",
        "outputs": [
            {"case_id": "case-005", "reducer_family": "publish_health",
             "decision": "withhold", "severity": "high",
             "reason_text": "downstream signal flapping",
             "escalation_path": "", "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-006",
        "outputs": [
            {"case_id": "case-006", "reducer_family": "signal",
             "decision": "allow", "severity": "low",
             "reason_text": "signal nominal",
             "escalation_path": "", "source_status": "ok"},
            {"case_id": "case-006", "reducer_family": "signal",
             "decision": "allow", "severity": "low",
             "reason_text": "signal nominal (replay)",
             "escalation_path": "", "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-007",
        "outputs": [
            {"case_id": "", "reducer_family": "validator",
             "decision": "allow", "severity": "none",
             "reason_text": "schema valid",
             "escalation_path": "", "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-008",
        "outputs": [
            {"case_id": "case-008", "reducer_family": "validator",
             "decision": "annotate", "severity": "low",
             "reason_text": "schema partially parsed",
             "escalation_path": "", "source_status": "malformed"},
        ],
    },
    {
        "case_id": "case-009",
        "outputs": [
            {"case_id": "case-009", "reducer_family": "blocker",
             "decision": "escalate", "severity": "high",
             "reason_text": "policy ambiguous, needs reviewer",
             "escalation_path": "policy_council", "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-010",
        "outputs": [
            {"case_id": "case-010", "reducer_family": "refusal",
             "decision": "allow", "severity": "none",
             "reason_text": "clean", "escalation_path": "",
             "source_status": "ok"},
            {"case_id": "case-010", "reducer_family": "evidence",
             "decision": "annotate", "severity": "low",
             "reason_text": "minor formatting note",
             "escalation_path": "", "source_status": "ok"},
            {"case_id": "case-010", "reducer_family": "validator",
             "decision": "allow", "severity": "none",
             "reason_text": "schema valid", "escalation_path": "",
             "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-011",
        "outputs": [
            {"case_id": "case-011", "reducer_family": "signal",
             "decision": "frobnicate", "severity": "low",
             "reason_text": "unknown action token",
             "escalation_path": "", "source_status": "ok"},
        ],
    },
    {
        "case_id": "case-012",
        "outputs": [
            {"case_id": "case-012", "reducer_family": "evidence",
             "decision": "annotate", "severity": "low",
             "reason_text": "log included an API key reference",
             "escalation_path": "", "source_status": "ok"},
        ],
    },
]


def run(fixtures: list[dict[str, Any]]) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    for case in fixtures:
        normalized = [normalize(o) for o in case["outputs"]]
        verdict = evaluate_case(case["case_id"], normalized)
        assert verdict in VERDICTS, f"illegal verdict {verdict!r}"
        results.append({"case_id": case["case_id"], "verdict": verdict})
    results.sort(key=lambda r: r["case_id"])
    return results


def main() -> None:
    print(json.dumps(run(FIXTURES), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
