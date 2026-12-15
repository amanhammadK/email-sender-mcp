"""Local SQLite outbox with SHA-256 idempotency keys and immutable audit log."""

from __future__ import annotations

import json
import secrets
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mail_outbox_mcp.models import AuditEntry, MessageNotFoundError, OutboxRecord

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('staged', 'sent', 'cancelled', 'failed')),
    sender TEXT NOT NULL,
    to_addrs TEXT NOT NULL,
    cc_addrs TEXT NOT NULL,
    bcc_addrs TEXT NOT NULL,
    subject TEXT NOT NULL,
    text_body TEXT NOT NULL,
    html_body TEXT NOT NULL,
    attachments_json TEXT NOT NULL,
    headers_json TEXT NOT NULL,
    mime_raw TEXT NOT NULL,
    mime_sha256 TEXT NOT NULL,
    guard_findings_json TEXT NOT NULL,
    redactions_json TEXT NOT NULL,
    approval_token TEXT NOT NULL,
    approved_by TEXT,
    approved_at TEXT,
    sent_at TEXT,
    smtp_response TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_status_created
    ON messages (status, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT,
    event TEXT NOT NULL,
    actor TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_message_id
    ON audit_log (message_id, id DESC);
"""


def default_db_path() -> Path:
    """Return the default user-local SQLite outbox path."""
    return Path.home() / ".mail-outbox-mcp" / "outbox.sqlite3"


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class SQLiteOutbox:
    """SQLite-backed outbox store with idempotent staging and audit trail."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path).expanduser() if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def _row_to_record(self, row: sqlite3.Row) -> OutboxRecord:
        return OutboxRecord(
            id=row["id"],
            idempotency_key=row["idempotency_key"],
            status=row["status"],
            sender=row["sender"],
            to=json.loads(row["to_addrs"]),
            cc=json.loads(row["cc_addrs"]),
            bcc=json.loads(row["bcc_addrs"]),
            subject=row["subject"],
            text_body=row["text_body"],
            html_body=row["html_body"],
            attachments=json.loads(row["attachments_json"]),
            headers=json.loads(row["headers_json"]),
            mime_raw=row["mime_raw"],
            mime_sha256=row["mime_sha256"],
            guard_findings=json.loads(row["guard_findings_json"]),
            redactions=json.loads(row["redactions_json"]),
            approval_token=row["approval_token"],
            approved_by=row["approved_by"],
            approved_at=row["approved_at"],
            sent_at=row["sent_at"],
            smtp_response=row["smtp_response"],
            error_message=row["error_message"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _row_to_audit(self, row: sqlite3.Row) -> AuditEntry:
        return AuditEntry(
            id=int(row["id"]),
            message_id=row["message_id"],
            event=row["event"],
            actor=row["actor"],
            details=json.loads(row["details_json"]),
            created_at=row["created_at"],
        )

    def record_audit(
        self,
        *,
        event: str,
        actor: str,
        message_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (message_id, event, actor, details_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (message_id, event, actor, json.dumps(details or {}, sort_keys=True), now),
            )

    def get_by_idempotency_key(self, idempotency_key: str) -> OutboxRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def get_message(self, message_id: str) -> OutboxRecord:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
            if row is None:
                raise MessageNotFoundError(f"Outbox message not found: {message_id}")
            return self._row_to_record(row)

    def stage_message(
        self,
        *,
        idempotency_key: str,
        sender: str,
        to: list[str],
        cc: list[str],
        bcc: list[str],
        subject: str,
        text_body: str,
        html_body: str,
        attachments: list[dict[str, Any]],
        headers: dict[str, str],
        mime_raw: str,
        mime_sha256: str,
        guard_findings: list[dict[str, Any]],
        redactions: list[dict[str, Any]],
        actor: str = "agent",
    ) -> tuple[OutboxRecord, bool]:
        """Insert a staged email or return an existing record matching idempotency_key.

        Returns (record, deduplicated).
        """
        existing = self.get_by_idempotency_key(idempotency_key)
        if existing is not None:
            self.record_audit(
                event="deduplicated",
                actor=actor,
                message_id=existing.id,
                details={"idempotency_key": idempotency_key, "status": existing.status},
            )
            return existing, True

        msg_id = f"msg_{uuid.uuid4().hex[:12]}"
        approval_token = secrets.token_hex(12)
        now = _utc_now()

        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO messages (
                        id, idempotency_key, status, sender, to_addrs, cc_addrs, bcc_addrs,
                        subject, text_body, html_body, attachments_json, headers_json,
                        mime_raw, mime_sha256, guard_findings_json, redactions_json,
                        approval_token, created_at, updated_at
                    ) VALUES (?, ?, 'staged', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        msg_id,
                        idempotency_key,
                        sender,
                        json.dumps(to),
                        json.dumps(cc),
                        json.dumps(bcc),
                        subject,
                        text_body,
                        html_body,
                        json.dumps(attachments),
                        json.dumps(headers, sort_keys=True),
                        mime_raw,
                        mime_sha256,
                        json.dumps(guard_findings),
                        json.dumps(redactions),
                        approval_token,
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO audit_log (message_id, event, actor, details_json, created_at)
                    VALUES (?, 'staged', ?, ?, ?)
                    """,
                    (
                        msg_id,
                        actor,
                        json.dumps(
                            {
                                "idempotency_key": idempotency_key,
                                "mime_sha256": mime_sha256,
                                "recipient_count": len(to) + len(cc) + len(bcc),
                                "redaction_count": len(redactions),
                            },
                            sort_keys=True,
                        ),
                        now,
                    ),
                )
        except sqlite3.IntegrityError:
            existing = self.get_by_idempotency_key(idempotency_key)
            if existing is not None:
                return existing, True
            raise

        return self.get_message(msg_id), False

    def list_messages(self, *, status: str | None = None, limit: int = 50) -> list[OutboxRecord]:
        clamped_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM messages WHERE status = ? "
                    "ORDER BY created_at DESC, id DESC LIMIT ?",
                    (status, clamped_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM messages ORDER BY created_at DESC, id DESC LIMIT ?",
                    (clamped_limit,),
                ).fetchall()
            return [self._row_to_record(r) for r in rows]

    def mark_sent(
        self,
        *,
        message_id: str,
        approved_by: str,
        smtp_response: str,
    ) -> OutboxRecord:
        now = _utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE messages
                SET status = 'sent',
                    approved_by = ?,
                    approved_at = ?,
                    sent_at = ?,
                    smtp_response = ?,
                    error_message = NULL,
                    updated_at = ?
                WHERE id = ? AND status IN ('staged', 'failed')
                """,
                (approved_by, now, now, smtp_response, now, message_id),
            )
            if cur.rowcount == 0:
                raise MessageNotFoundError(
                    f"Message {message_id} cannot be marked sent (missing or already finalized)"
                )
            conn.execute(
                """
                INSERT INTO audit_log (message_id, event, actor, details_json, created_at)
                VALUES (?, 'sent', ?, ?, ?)
                """,
                (message_id, approved_by, json.dumps({"smtp_response": smtp_response}), now),
            )
        return self.get_message(message_id)

    def mark_failed(
        self,
        *,
        message_id: str,
        approved_by: str,
        error_message: str,
    ) -> OutboxRecord:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE messages
                SET status = 'failed',
                    approved_by = ?,
                    approved_at = ?,
                    error_message = ?,
                    updated_at = ?
                WHERE id = ? AND status IN ('staged', 'failed')
                """,
                (approved_by, now, error_message, now, message_id),
            )
            conn.execute(
                """
                INSERT INTO audit_log (message_id, event, actor, details_json, created_at)
                VALUES (?, 'send_failed', ?, ?, ?)
                """,
                (message_id, approved_by, json.dumps({"error": error_message}), now),
            )
        return self.get_message(message_id)

    def cancel_message(
        self,
        *,
        message_id: str,
        actor: str = "operator",
        reason: str = "",
    ) -> OutboxRecord:
        record = self.get_message(message_id)
        if record.status == "sent":
            raise ValueError(f"Cannot cancel message {message_id}: already sent")
        if record.status == "cancelled":
            return record

        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE messages
                SET status = 'cancelled',
                    error_message = ?,
                    updated_at = ?
                WHERE id = ? AND status IN ('staged', 'failed')
                """,
                (reason or None, now, message_id),
            )
            conn.execute(
                """
                INSERT INTO audit_log (message_id, event, actor, details_json, created_at)
                VALUES (?, 'cancelled', ?, ?, ?)
                """,
                (message_id, actor, json.dumps({"reason": reason}), now),
            )
        return self.get_message(message_id)

    def list_audit(self, *, message_id: str | None = None, limit: int = 100) -> list[AuditEntry]:
        clamped_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            if message_id:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE message_id = ? ORDER BY id DESC LIMIT ?",
                    (message_id, clamped_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                    (clamped_limit,),
                ).fetchall()
            return [self._row_to_audit(r) for r in rows]
