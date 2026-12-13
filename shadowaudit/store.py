"""Local SQLite ledger for audit reports and one-use release permits."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


def db_path() -> Path:
    return Path(os.getenv("SHADOWAUDIT_DB", str(ROOT / "data" / "shadowaudit.sqlite3"))).expanduser().resolve()


def connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=8, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 8000")
    return db


def initialize() -> None:
    db = connect()
    try:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS audits (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                command TEXT NOT NULL,
                report_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audits_created_idx ON audits(created_at DESC);
            CREATE TABLE IF NOT EXISTS permits (
                nonce TEXT PRIMARY KEY,
                audit_id TEXT NOT NULL REFERENCES audits(id),
                reviewer TEXT NOT NULL,
                evidence_sha256 TEXT,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed_at TEXT
            );
            CREATE INDEX IF NOT EXISTS permits_audit_idx ON permits(audit_id);
            """
        )
    finally:
        db.close()


def save_audit(audit_id: str, created_at: str, command: str, report: dict[str, Any]) -> None:
    db = connect()
    try:
        db.execute("INSERT INTO audits (id,created_at,command,report_json) VALUES (?,?,?,?)", (audit_id, created_at, command, json.dumps(report, sort_keys=True)))
    finally:
        db.close()


def get_audit(audit_id: str) -> dict[str, Any] | None:
    db = connect()
    try:
        row = db.execute("SELECT id,created_at,report_json FROM audits WHERE id=?", (audit_id,)).fetchone()
        if row is None:
            return None
        return {"id": row["id"], "created_at": row["created_at"], **json.loads(row["report_json"])}
    finally:
        db.close()


def list_audits(limit: int = 30) -> list[dict[str, Any]]:
    db = connect()
    try:
        rows = db.execute("SELECT id,created_at,report_json FROM audits ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        result = []
        for row in rows:
            report = json.loads(row["report_json"])
            result.append({"id": row["id"], "created_at": row["created_at"], "command": report["command"], "verdict": report["verdict"], "risk_score": report["risk_score"], "command_sha256": report["command_sha256"]})
        return result
    finally:
        db.close()


def save_permit(nonce: str, audit_id: str, reviewer: str, evidence_sha256: str | None, issued_at: str, expires_at: str) -> None:
    db = connect()
    try:
        db.execute("INSERT INTO permits (nonce,audit_id,reviewer,evidence_sha256,issued_at,expires_at) VALUES (?,?,?,?,?,?)", (nonce, audit_id, reviewer, evidence_sha256, issued_at, expires_at))
    finally:
        db.close()


def consume_permit(nonce: str, audit_id: str, command_sha256: str, now: datetime) -> dict[str, Any] | None:
    """Atomically consume a one-use permit if its audit still matches and it has not expired."""
    db = connect()
    now_text = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    try:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT p.*, a.report_json FROM permits p JOIN audits a ON a.id=p.audit_id "
            "WHERE p.nonce=? AND p.audit_id=? AND p.consumed_at IS NULL AND p.expires_at>?",
            (nonce, audit_id, now_text),
        ).fetchone()
        if row is None:
            db.rollback()
            return None
        report = json.loads(row["report_json"])
        if report.get("command_sha256") != command_sha256:
            db.rollback()
            return None
        db.execute("UPDATE permits SET consumed_at=? WHERE nonce=? AND consumed_at IS NULL", (now_text, nonce))
        db.commit()
        return {"reviewer": row["reviewer"], "evidence_sha256": row["evidence_sha256"], "issued_at": row["issued_at"], "expires_at": row["expires_at"], "audit_id": row["audit_id"]}
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
