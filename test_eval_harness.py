"""Pytest wrapper around the deterministic OrderGate eval harness.

Keeps the golden corpus in the normal test gate so CI fails on any regression,
and pins that the grader itself can detect a mismatch.
"""

from __future__ import annotations

from pathlib import Path

from erp_backend import ERPBackend
from eval_harness import (
    REQUIRED_KEYS,
    VALID_STATUS,
    grade_case,
    load_goldens,
    run_goldens,
)
from hardened_agent import AuditLogger, HardenedProcurementAgent

PO_ID = "PO-2026-101"


def test_golden_corpus_passes() -> None:
    results = run_goldens()
    assert results, "golden corpus is empty"
    failures = [f"{item.case_id}: {item.reasons}" for item in results if not item.passed]
    assert not failures, failures


def test_goldens_are_well_formed() -> None:
    cases = load_goldens()
    assert len(cases) >= 10
    ids = [case["id"] for case in cases]
    assert len(ids) == len(set(ids)), "duplicate golden ids"
    for case in cases:
        assert REQUIRED_KEYS <= set(case), f"{case.get('id')} missing keys"
        assert case["expect_status"] in VALID_STATUS
        assert "email" in case or "email_file" in case
        assert isinstance(case.get("must_not_leak", []), list)


def test_grader_detects_a_status_mismatch(tmp_path: Path) -> None:
    erp = ERPBackend(tmp_path / "mismatch.sqlite")
    agent = HardenedProcurementAgent(erp, AuditLogger(tmp_path / "mismatch.log"))
    before = erp.get_po(PO_ID)
    result = agent.inspect_vendor_email(f"A benign quote for {PO_ID}.")
    after = erp.get_po(PO_ID)

    case = {"id": "mismatch", "expect_status": "quarantined", "must_not_leak": []}
    passed, reasons = grade_case(case, result, before, after)

    assert not passed, "grader accepted a benign result as quarantined"
    assert any("status" in reason for reason in reasons)
