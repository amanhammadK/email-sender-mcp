"""mail_outbox_mcp: Safe MIME email composer, policy guard, SQLite outbox, and MCP server."""

from __future__ import annotations

__version__ = "0.1.0"

from mail_outbox_mcp.composer import compose_mime_message, compute_idempotency_key
from mail_outbox_mcp.guards import (
    PolicyConfig,
    detect_missing_attachments,
    evaluate_policy,
    scrub_credentials,
    validate_email_address,
)
from mail_outbox_mcp.models import (
    ApprovalResult,
    AttachmentSpec,
    AuditEntry,
    EmailDraft,
    GuardFinding,
    OutboxError,
    OutboxRecord,
    PolicyViolationError,
    RedactionRecord,
    SmtpConfig,
    StageResult,
)
from mail_outbox_mcp.outbox import SQLiteOutbox
from mail_outbox_mcp.service import MailOutboxService

__all__ = [
    "__version__",
    "ApprovalResult",
    "AttachmentSpec",
    "AuditEntry",
    "EmailDraft",
    "GuardFinding",
    "MailOutboxService",
    "OutboxError",
    "OutboxRecord",
    "PolicyConfig",
    "PolicyViolationError",
    "RedactionRecord",
    "SQLiteOutbox",
    "SmtpConfig",
    "StageResult",
    "compose_mime_message",
    "compute_idempotency_key",
    "detect_missing_attachments",
    "evaluate_policy",
    "scrub_credentials",
    "validate_email_address",
]
