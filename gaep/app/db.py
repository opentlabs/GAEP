"""SQLite persistence helpers."""

from __future__ import annotations

import sqlite3
from pathlib import Path


class Database:
    """Thin wrapper around SQLite connection creation and schema setup."""

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path

    def connect(self) -> sqlite3.Connection:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(self.database_path))
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS transactions (
                    transaction_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    adapter_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    transaction_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS simulation_reports (
                    transaction_id TEXT PRIMARY KEY,
                    report_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_decisions (
                    transaction_id TEXT PRIMARY KEY,
                    decision_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS execution_records (
                    transaction_id TEXT PRIMARY KEY,
                    record_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS compensation_records (
                    transaction_id TEXT PRIMARY KEY,
                    record_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approval_records (
                    approval_id TEXT PRIMARY KEY,
                    transaction_id TEXT NOT NULL,
                    approver_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS break_glass_approval_records (
                    approval_id TEXT PRIMARY KEY,
                    transaction_id TEXT NOT NULL,
                    approver_id TEXT NOT NULL,
                    incident_reference TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS execution_leases (
                    lease_id TEXT PRIMARY KEY,
                    transaction_id TEXT NOT NULL,
                    lease_status TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bypass_alerts (
                    alert_id TEXT PRIMARY KEY,
                    alert_fingerprint TEXT NOT NULL UNIQUE,
                    provider TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ledger_entries (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ledger_entry_id TEXT NOT NULL UNIQUE,
                    transaction_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    event_payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    actor_type TEXT NOT NULL,
                    actor_id TEXT,
                    request_id TEXT
                );
                """
            )
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(ledger_entries)").fetchall()
            }
            if "signature" not in columns:
                connection.execute(
                    "ALTER TABLE ledger_entries ADD COLUMN signature TEXT"
                )
            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_approval_records_distinct_approver
                ON approval_records (transaction_id, approver_id)
                """
            )
            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_break_glass_distinct_approver
                ON break_glass_approval_records (
                    transaction_id, approver_id, incident_reference
                )
                """
            )
