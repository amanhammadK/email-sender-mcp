"""Core data models and exception hierarchy for mail_outbox_mcp."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Any


class OutboxError(Exception):
    """Base error for mail_outbox_mcp operations."""


class ValidationError(OutboxError):
    """Raised when an email draft or argument fails validation."""


class PolicyViolationError(OutboxError):
    """Raised when an email fails recipient, attachment, or credential policy."""

    def __init__(self, message: str, findings: list[GuardFinding] | None = None) -> None:
        super().__init__(message)
        self.findings: list[GuardFinding] = findings or []


class MessageNotFoundError(OutboxError):
    """Raised when a requested outbox message ID does not exist."""


class ApprovalError(OutboxError):
    """Raised when approval token validation or state transition fails."""


class SmtpDispatchError(OutboxError):
    """Raised when SMTP dispatch fails."""


@dataclass(frozen=True)
class AttachmentSpec:
    """Metadata describing a resolved file attachment."""

    filename: str
    path: str
    content_type: str
    size_bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EmailDraft:
    """Input payload for checking or staging an email."""

    sender: str
    to: list[str]
    subject: str
    text_body: str = ""
    html_body: str = ""
    cc: list[str] = field(default_factory=list)
    bcc: list[str] = field(default_factory=list)
    reply_to: str | None = None
    in_reply_to: str | None = None
    references: list[str] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    idempotency_key: str | None = None
    allow_missing_attachment: bool = False

    def all_recipients(self) -> list[str]:
        return [*self.to, *self.cc, *self.bcc]


@dataclass(frozen=True)
class GuardFinding:
    """A single policy, attachment, header, or security finding."""

    code: str
    severity: str  # "error" | "warning"
    message: str
    target: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RedactionRecord:
    """Record of an accidental credential scrubbed from an email."""

    kind: str
    location: str
    masked_preview: str
    replacement: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuditEntry:
    """Single immutable audit log entry from the SQLite outbox."""

    id: int
    message_id: str | None
    event: str
    actor: str
    details: dict[str, Any]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class OutboxRecord:
    """Persisted outbox message record."""

    id: str
    idempotency_key: str
    status: str  # "staged" | "sent" | "cancelled" | "failed"
    sender: str
    to: list[str]
    cc: list[str]
    bcc: list[str]
    subject: str
    text_body: str
    html_body: str
    attachments: list[dict[str, Any]]
    headers: dict[str, str]
    mime_raw: str
    mime_sha256: str
    guard_findings: list[dict[str, Any]]
    redactions: list[dict[str, Any]]
    approval_token: str
    approved_by: str | None
    approved_at: str | None
    sent_at: str | None
    smtp_response: str | None
    error_message: str | None
    created_at: str
    updated_at: str

    def to_summary(self) -> dict[str, Any]:
        """Return a concise dictionary without raw MIME body."""
        return {
            "id": self.id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "sender": self.sender,
            "to": self.to,
            "cc": self.cc,
            "bcc": self.bcc,
            "subject": self.subject,
            "attachment_count": len(self.attachments),
            "redaction_count": len(self.redactions),
            "finding_count": len(self.guard_findings),
            "mime_sha256": self.mime_sha256,
            "approval_token": self.approval_token,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "sent_at": self.sent_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    def to_dict(self, include_raw_mime: bool = False) -> dict[str, Any]:
        data = {
            "id": self.id,
            "idempotency_key": self.idempotency_key,
            "status": self.status,
            "sender": self.sender,
            "to": self.to,
            "cc": self.cc,
            "bcc": self.bcc,
            "subject": self.subject,
            "text_body": self.text_body,
            "html_body": self.html_body,
            "attachments": self.attachments,
            "headers": self.headers,
            "mime_sha256": self.mime_sha256,
            "mime_bytes": len(self.mime_raw.encode("utf-8")),
            "guard_findings": self.guard_findings,
            "redactions": self.redactions,
            "approval_token": self.approval_token,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "sent_at": self.sent_at,
            "smtp_response": self.smtp_response,
            "error_message": self.error_message,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if include_raw_mime:
            data["mime_raw"] = self.mime_raw
        return data


@dataclass(frozen=True)
class StageResult:
    """Result returned after staging a message in the local outbox."""

    record: OutboxRecord
    deduplicated: bool
    redactions: list[RedactionRecord]
    findings: list[GuardFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.record.id,
            "status": self.record.status,
            "deduplicated": self.deduplicated,
            "idempotency_key": self.record.idempotency_key,
            "approval_token": self.record.approval_token,
            "mime_sha256": self.record.mime_sha256,
            "mime_bytes": len(self.record.mime_raw.encode("utf-8")),
            "sender": self.record.sender,
            "to": self.record.to,
            "cc": self.record.cc,
            "bcc": self.record.bcc,
            "subject": self.record.subject,
            "attachments": self.record.attachments,
            "redactions": [r.to_dict() for r in self.redactions],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class ApprovalResult:
    """Result returned by approve_and_send (dry-run or live SMTP dispatch)."""

    message_id: str
    mode: str  # "dry_run" | "live"
    status: str
    sender: str
    envelope_recipients: list[str]
    subject: str
    mime_sha256: str
    mime_bytes: int
    smtp_host: str | None
    smtp_port: int | None
    smtp_response: str | None
    approved_by: str
    sent_at: str | None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SmtpConfig:
    """SMTP connection settings."""

    host: str = ""
    port: int = 587
    username: str | None = None
    password: str | None = None
    use_tls: bool = True
    use_ssl: bool = False
    timeout_seconds: float = 15.0

    @classmethod
    def from_env(cls) -> SmtpConfig:
        host = os.environ.get("SMTP_HOST", "").strip()
        port_raw = os.environ.get("SMTP_PORT", "").strip()
        use_ssl = _parse_bool(os.environ.get("SMTP_USE_SSL", "false"))
        default_port = 465 if use_ssl else 587
        port = int(port_raw) if port_raw else default_port
        use_tls = _parse_bool(os.environ.get("SMTP_USE_TLS", "false" if use_ssl else "true"))
        timeout_raw = os.environ.get("SMTP_TIMEOUT", "15").strip()
        return cls(
            host=host,
            port=port,
            username=os.environ.get("SMTP_USER") or None,
            password=os.environ.get("SMTP_PASSWORD") or None,
            use_tls=use_tls,
            use_ssl=use_ssl,
            timeout_seconds=float(timeout_raw) if timeout_raw else 15.0,
        )

    def is_configured(self) -> bool:
        return bool(self.host.strip()) and 1 <= self.port <= 65535


def _parse_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}
