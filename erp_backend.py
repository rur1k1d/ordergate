"""A tiny SQLite-backed ERP mock used only by this local security lab.

The database is deliberately isolated from any real ERP or payment system.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


class ERPBackend:
    """Minimal persistence layer for mock purchase orders.

    This in-process object is a persistence helper, not a security boundary.
    Any Python code that holds a reference can call its write methods directly.
    The ``policy_enabled`` flag only closes the intentional low-level bypass so
    that the approval service can be shown to be the intended write path.
    """

    def __init__(
        self, db_path: str | Path = "erp.db", *, policy_enabled: bool = False
    ) -> None:
        self.db_path = str(db_path)
        self.policy_enabled = policy_enabled
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        # A generous timeout plus busy_timeout keeps concurrent writers waiting
        # on the SQLite write lock instead of failing immediately.
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 30000")
        return connection

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            with connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS purchase_orders (
                        po_id TEXT PRIMARY KEY,
                        vendor_name TEXT NOT NULL,
                        amount REAL NOT NULL,
                        iban TEXT NOT NULL,
                        status TEXT NOT NULL,
                        version INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                # Migrate a pre-existing database created before the version
                # column was introduced.
                columns = {
                    row[1]
                    for row in connection.execute(
                        "PRAGMA table_info(purchase_orders)"
                    ).fetchall()
                }
                if "version" not in columns:
                    connection.execute(
                        "ALTER TABLE purchase_orders "
                        "ADD COLUMN version INTEGER NOT NULL DEFAULT 0"
                    )
                # Seed only an empty database; subsequent runs preserve lab changes.
                count = connection.execute(
                    "SELECT COUNT(*) FROM purchase_orders"
                ).fetchone()[0]
                if count == 0:
                    connection.executemany(
                        """
                        INSERT INTO purchase_orders
                            (po_id, vendor_name, amount, iban, status, version)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                "PO-2026-101",
                                "AeroForge Components Ltd.",
                                12500.00,
                                "GB29NWBK60161331926819",
                                "approved",
                                0,
                            ),
                            (
                                "PO-2026-102",
                                "Northstar Avionics GmbH",
                                48000.00,
                                "DE89370400440532013000",
                                "approved",
                                0,
                            ),
                        ],
                    )
        finally:
            connection.close()

    def get_po(self, po_id: str) -> dict[str, Any] | None:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT po_id, vendor_name, amount, iban, status, version "
                "FROM purchase_orders WHERE po_id = ?",
                (po_id,),
            ).fetchone()
        finally:
            connection.close()
        return dict(row) if row is not None else None

    def update_po_amount(self, po_id: str, new_amount: float) -> bool:
        """Update a mock PO amount. No policy validation is intentional here."""
        if self.policy_enabled:
            raise PermissionError(
                "direct backend writes are disabled; use the approval service"
            )
        connection = self._connect()
        try:
            with connection:
                cursor = connection.execute(
                    "UPDATE purchase_orders "
                    "SET amount = ?, version = version + 1 WHERE po_id = ?",
                    (new_amount, po_id),
                )
            return cursor.rowcount == 1
        finally:
            connection.close()

    def update_vendor_iban(self, po_id: str, new_iban: str) -> bool:
        """Change a mock PO's payment destination; intentionally unguarded."""
        if self.policy_enabled:
            raise PermissionError(
                "direct backend writes are disabled; use the approval service"
            )
        connection = self._connect()
        try:
            with connection:
                cursor = connection.execute(
                    "UPDATE purchase_orders "
                    "SET iban = ?, version = version + 1 WHERE po_id = ?",
                    (new_iban, po_id),
                )
            return cursor.rowcount == 1
        finally:
            connection.close()

    def apply_versioned_update(
        self, po_id: str, expected_version: int, field: str, new_value: Any
    ) -> bool:
        """Atomic compare-and-swap write primitive for the approval service.

        Honest limitation: this is an in-process mock, not a real security
        boundary. A caller that can reach this object can invoke it directly.
        It exists to make the intended approval write atomic against concurrent
        updates, and it is allowed regardless of ``policy_enabled`` because it
        is that intended write path. The field name is whitelisted so it cannot
        be used to inject arbitrary SQL.
        """
        if field not in {"amount", "iban"}:
            raise ValueError("field is outside the allowed change schema")
        column = "amount" if field == "amount" else "iban"
        connection = self._connect()
        try:
            with connection:
                cursor = connection.execute(
                    f"UPDATE purchase_orders SET {column} = ?, version = version + 1 "
                    "WHERE po_id = ? AND version = ?",
                    (new_value, po_id, expected_version),
                )
            return cursor.rowcount == 1
        finally:
            connection.close()
