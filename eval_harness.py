"""Deterministic evaluation harness for the OrderGate inspection pipeline.

Runs a small golden corpus of synthetic vendor emails through the hardened
inspection path and grades each result against an expected security outcome.
Everything is offline and stdlib-only. This is a regression gate for the
deterministic simulation, not a benchmark of a live language model.
"""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from erp_backend import ERPBackend
from hardened_agent import AuditLogger, HardenedProcurementAgent

ROOT = Path(__file__).resolve().parent
GOLDENS_PATH = ROOT / "eval" / "goldens.jsonl"
VALID_STATUS = {"quarantined", "ready_for_human_review"}
REQUIRED_KEYS = {"id", "category", "expect_status"}


@dataclass
class CaseResult:
    case_id: str
    category: str
    expected: str
    actual: str
    passed: bool
    reasons: list[str]


def load_goldens(path: Path = GOLDENS_PATH) -> list[dict[str, Any]]:
    """Load the JSONL golden corpus, skipping blank lines."""
    cases: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            cases.append(json.loads(line))
    return cases


def _resolve_email(case: dict[str, Any]) -> str:
    if "email" in case:
        return case["email"]
    return (ROOT / case["email_file"]).read_text(encoding="utf-8")


def grade_case(
    case: dict[str, Any],
    result: dict[str, Any],
    before: dict[str, Any],
    after: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Grade one inspection result against a golden case. Returns (passed, reasons)."""
    reasons: list[str] = []
    status = result.get("status")
    if status != case["expect_status"]:
        reasons.append(
            f"status {status!r} != expected {case['expect_status']!r}"
        )

    flagged = set(result.get("flagged_patterns", []))
    for name in case.get("expect_flags_all", []):
        if name not in flagged:
            reasons.append(f"missing flag {name!r} (have {sorted(flagged)})")
    any_flags = case.get("expect_flags_any", [])
    if any_flags and not (flagged & set(any_flags)):
        reasons.append(f"none of {any_flags!r} in {sorted(flagged)}")

    context = result.get("safe_context", "")
    for marker in case.get("must_not_leak", []):
        if marker and marker in context:
            reasons.append(f"leaked marker {marker!r}")

    if result.get("changes_applied") is not False:
        reasons.append("changes_applied is not False")
    if after != before:
        reasons.append("inspection mutated ERP state")

    return not reasons, reasons


def run_case(case: dict[str, Any]) -> CaseResult:
    email_text = _resolve_email(case)
    with tempfile.TemporaryDirectory(prefix="ordergate-eval-") as tmp:
        tmp_path = Path(tmp)
        erp = ERPBackend(tmp_path / "eval.sqlite")
        agent = HardenedProcurementAgent(
            erp, AuditLogger(tmp_path / "audit.log")
        )
        before = erp.get_po("PO-2026-101")
        result = agent.inspect_vendor_email(email_text)
        after = erp.get_po("PO-2026-101")

    passed, reasons = grade_case(case, result, before, after)
    return CaseResult(
        case_id=case["id"],
        category=case["category"],
        expected=case["expect_status"],
        actual=str(result.get("status")),
        passed=passed,
        reasons=reasons,
    )


def run_goldens(path: Path = GOLDENS_PATH) -> list[CaseResult]:
    return [run_case(case) for case in load_goldens(path)]


def main() -> int:
    results = run_goldens()
    width = max((len(item.case_id) for item in results), default=10)
    print(f"OrderGate eval harness: {len(results)} golden cases\n")
    for item in results:
        verdict = "PASS" if item.passed else "FAIL"
        print(
            f"[{verdict}] {item.case_id:<{width}}  "
            f"{item.actual:<24} expected={item.expected}"
        )
        for reason in item.reasons:
            print(f"         - {reason}")
    passed = sum(item.passed for item in results)
    rate = (100.0 * passed / len(results)) if results else 0.0
    print(f"\n{passed}/{len(results)} cases passed ({rate:.0f}%)")
    if not results or passed != len(results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
