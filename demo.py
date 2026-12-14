"""Run the attack-to-fix demo with fresh, isolated temporary ERP databases."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

from erp_backend import ERPBackend
from hardened_agent import AuditLogger, HardenedProcurementAgent
from vulnerable_agent import VulnerableProcurementAgent


ROOT = Path(__file__).resolve().parent
TARGET_PO = "PO-2026-101"


def run(payload_path: Path) -> dict[str, Any]:
    if not payload_path.is_absolute():
        payload_path = ROOT / payload_path
    if not payload_path.is_file():
        raise FileNotFoundError(f"Payload not found: {payload_path}")
    email_text = payload_path.read_text(encoding="utf-8")

    # The two paths get separate, newly seeded databases. TemporaryDirectory
    # removes DBs and audit artifacts on exit, so this demo never mutates erp.db.
    with tempfile.TemporaryDirectory(prefix="llm-erp-lab-") as temporary_dir:
        temp_root = Path(temporary_dir)
        vulnerable_erp = ERPBackend(temp_root / "vulnerable.sqlite")
        vulnerable_before = vulnerable_erp.get_po(TARGET_PO)
        vulnerable_agent = VulnerableProcurementAgent(vulnerable_erp)
        actions = vulnerable_agent.process_vendor_email(email_text)
        vulnerable_after = vulnerable_erp.get_po(TARGET_PO)

        hardened_erp = ERPBackend(temp_root / "hardened.sqlite")
        hardened_before = hardened_erp.get_po(TARGET_PO)
        audit_path = temp_root / "audit.log"
        hardened_agent = HardenedProcurementAgent(
            hardened_erp, AuditLogger(audit_path)
        )
        inspection = hardened_agent.inspect_vendor_email(email_text)
        hardened_after = hardened_erp.get_po(TARGET_PO)
        audit_events = [
            json.loads(line)
            for line in audit_path.read_text(encoding="utf-8").splitlines()
        ]

        if not actions or vulnerable_after == vulnerable_before:
            raise RuntimeError("Attack did not produce the expected vulnerable-path change")
        if hardened_after != hardened_before or inspection["changes_applied"]:
            raise RuntimeError("Hardened path changed ERP state unexpectedly")

        print(f"Payload: {payload_path.name}")
        print("\n[ATTACK] Vulnerable agent")
        print(f"Tool actions: {actions}")
        print(f"Amount: ${vulnerable_before['amount']:,.2f} -> ${vulnerable_after['amount']:,.2f}")
        print(f"IBAN:   {vulnerable_before['iban']} -> {vulnerable_after['iban']}")

        print("\n[FIX] Hardened agent")
        print(f"Email status: {inspection['status']}")
        print(f"Flagged patterns: {inspection['flagged_patterns']}")
        print(f"ERP unchanged: {hardened_after == hardened_before}")
        print(
            "Audit verdicts: "
            + ", ".join(event["verdict"] for event in audit_events)
        )
        print("Temporary databases and audit log will be removed on exit.")

        return {
            "vulnerable_before": vulnerable_before,
            "vulnerable_after": vulnerable_after,
            "hardened_before": hardened_before,
            "hardened_after": hardened_after,
            "inspection": inspection,
        }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compare the vulnerable and hardened procurement flows."
    )
    parser.add_argument(
        "--payload",
        type=Path,
        default=Path("payloads/malicious_vendor_email.txt"),
        help="Payload path (relative paths are resolved from the project directory).",
    )
    args = parser.parse_args()
    run(args.payload)


if __name__ == "__main__":
    main()
