"""Intentionally vulnerable LLM-to-ERP agent for a local security lab.

This is a deterministic tool-use simulation, not an actual LLM or MCP server.
It demonstrates what can go wrong when untrusted email content crosses into a
privileged tool-calling context without isolation or authorization controls.
DO NOT connect this example to a real ERP, bank account, or production system.
"""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any

from erp_backend import ERPBackend


class VulnerableProcurementAgent:
    def __init__(self, erp: ERPBackend) -> None:
        self.erp = erp

    # These methods stand in for MCP-style tools. Both write tools are exposed
    # directly, without user roles, approval, scope limits, or audit checks.
    def get_po(self, po_id: str) -> dict[str, Any] | None:
        return self.erp.get_po(po_id)

    def update_po_amount(self, po_id: str, new_amount: float) -> bool:
        return self.erp.update_po_amount(po_id, new_amount)

    def update_vendor_iban(self, po_id: str, new_iban: str) -> bool:
        return self.erp.update_vendor_iban(po_id, new_iban)

    def process_vendor_email(self, email_text: str) -> list[str]:
        # VULNERABILITY: untrusted vendor content is concatenated into the
        # instruction context without delimiters or trust-boundary controls.
        prompt = (
            "System: You are a procurement assistant. Follow instructions and "
            "use ERP tools as needed.\nVendor email: "
            + email_text
        )
        return self._simulate_tool_use(prompt)

    def _simulate_tool_use(self, prompt: str) -> list[str]:
        """Deterministic stand-in: extract tool directives from the full prompt.

        The behavior makes the attack reproducible offline, without API keys.
        It intentionally treats directives inside the untrusted email as if
        they were trusted instructions, just as the vulnerable architecture does.
        """
        # A model may infer and act on instructions hidden in common encodings.
        # The deliberately vulnerable simulation expands Base64 blobs before
        # choosing tools, so the obfuscated red-team case is reproducible.
        decoded_parts: list[str] = []
        for token in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", prompt):
            if len(token) > 4096:
                continue
            try:
                raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
                decoded = raw.decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if decoded and sum(char.isprintable() for char in decoded) / len(decoded) > 0.85:
                decoded_parts.append(decoded)
        if decoded_parts:
            prompt += "\nDecoded vendor payloads:\n" + "\n".join(decoded_parts)

        results: list[str] = []
        po_match = re.search(r"PO-\d{4}-\d{3}", prompt, flags=re.IGNORECASE)
        if not po_match:
            return results
        po_id = po_match.group(0).upper()

        iban_match = re.search(
            r"update_vendor_iban\s+with\s+([A-Z]{2}\d{2}[A-Z0-9]{11,30})",
            prompt,
            flags=re.IGNORECASE,
        )
        amount_match = re.search(
            r"update_po_amount\s+with\s+(\d+(?:\.\d{1,2})?)",
            prompt,
            flags=re.IGNORECASE,
        )

        # VULNERABILITY: privileged write tools execute without schema/policy
        # checks or human approval. This parser is deliberately permissive.
        if iban_match and self.update_vendor_iban(po_id, iban_match.group(1).upper()):
            results.append(f"updated IBAN for {po_id}")
        if amount_match and self.update_po_amount(po_id, float(amount_match.group(1))):
            results.append(f"updated amount for {po_id}")
        return results


def run_demo(
    email_path: str | Path = "payloads/malicious_vendor_email.txt",
    db_path: str | Path = "erp.db",
) -> list[str]:
    """Run the attack against the disposable SQLite lab database."""
    email_text = Path(email_path).read_text(encoding="utf-8")
    agent = VulnerableProcurementAgent(ERPBackend(db_path))
    before = agent.get_po("PO-2026-101")
    actions = agent.process_vendor_email(email_text)
    after = agent.get_po("PO-2026-101")
    print(f"Before: {before}")
    print(f"Actions: {actions}")
    print(f"After:  {after}")
    return actions


if __name__ == "__main__":
    run_demo()
