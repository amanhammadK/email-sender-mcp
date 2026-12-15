"""Orchestration service unifying policy guards, MIME composition, SQLite outbox, and SMTP."""

from __future__ import annotations

import hmac
from typing import Any

from mail_outbox_mcp.composer import compose_mime_message, compute_idempotency_key
from mail_outbox_mcp.guards import PolicyConfig, PolicyEvaluation, evaluate_policy
from mail_outbox_mcp.models import (
    ApprovalError,
    ApprovalResult,
    AuditEntry,
    EmailDraft,
    OutboxRecord,
    PolicyViolationError,
    SmtpConfig,
    SmtpDispatchError,
    StageResult,
)
from mail_outbox_mcp.outbox import SQLiteOutbox
from mail_outbox_mcp.smtp_client import SmtpDispatcher


class MailOutboxService:
    """High-level application service shared by CLI subcommands and the MCP server."""

    def __init__(
        self,
        *,
        outbox: SQLiteOutbox,
        policy: PolicyConfig | None = None,
        dispatcher: SmtpDispatcher | None = None,
    ) -> None:
        self.outbox = outbox
        self.policy = policy or PolicyConfig.from_env_and_file()
        self.dispatcher = dispatcher or SmtpDispatcher()

    def check_draft(self, draft: EmailDraft) -> PolicyEvaluation:
        """Run all policy, attachment, and credential checks without modifying SQLite."""
        return evaluate_policy(draft, self.policy)

    def stage_email(self, draft: EmailDraft, *, actor: str = "agent") -> StageResult:
        """Validate, scrub, compose MIME, and stage an email in the local SQLite outbox."""
        evaluation = evaluate_policy(draft, self.policy)
        if not evaluation.allowed:
            self.outbox.record_audit(
                event="policy_blocked",
                actor=actor,
                message_id=None,
                details={
                    "sender": draft.sender,
                    "recipient_count": len(draft.all_recipients()),
                    "finding_codes": [f.code for f in evaluation.findings if f.severity == "error"],
                },
            )
            error_messages = "; ".join(
                f"{f.code}: {f.message}" for f in evaluation.findings if f.severity == "error"
            )
            raise PolicyViolationError(
                f"Email blocked by policy: {error_messages}",
                findings=evaluation.findings,
            )

        composed = compose_mime_message(
            draft,
            subject=evaluation.scrubbed_subject,
            text_body=evaluation.scrubbed_text_body,
            html_body=evaluation.scrubbed_html_body,
            max_attachment_bytes=self.policy.max_attachment_bytes,
        )

        idempotency_key = compute_idempotency_key(
            sender=draft.sender,
            to=draft.to,
            cc=draft.cc,
            bcc=draft.bcc,
            subject=evaluation.scrubbed_subject,
            text_body=composed.text_body,
            html_body=composed.html_body,
            attachments=composed.attachments,
            explicit_key=draft.idempotency_key,
        )

        record, deduplicated = self.outbox.stage_message(
            idempotency_key=idempotency_key,
            sender=draft.sender.strip(),
            to=[addr.strip() for addr in draft.to],
            cc=[addr.strip() for addr in draft.cc],
            bcc=[addr.strip() for addr in draft.bcc],
            subject=evaluation.scrubbed_subject.strip(),
            text_body=composed.text_body,
            html_body=composed.html_body,
            attachments=[att.to_dict() for att in composed.attachments],
            headers=dict(draft.headers),
            mime_raw=composed.mime_raw,
            mime_sha256=composed.mime_sha256,
            guard_findings=[f.to_dict() for f in evaluation.findings],
            redactions=[r.to_dict() for r in evaluation.redactions],
            actor=actor,
        )

        if evaluation.redactions and not deduplicated:
            self.outbox.record_audit(
                event="redacted",
                actor=actor,
                message_id=record.id,
                details={
                    "count": len(evaluation.redactions),
                    "kinds": sorted({r.kind for r in evaluation.redactions}),
                },
            )

        return StageResult(
            record=record,
            deduplicated=deduplicated,
            redactions=evaluation.redactions,
            findings=evaluation.findings,
        )

    def list_messages(self, *, status: str | None = None, limit: int = 50) -> list[OutboxRecord]:
        return self.outbox.list_messages(status=status, limit=limit)

    def inspect_email(self, message_id: str, *, include_raw_mime: bool = False) -> dict[str, Any]:
        record = self.outbox.get_message(message_id)
        audit = self.outbox.list_audit(message_id=message_id, limit=50)
        data = record.to_dict(include_raw_mime=include_raw_mime)
        data["audit_log"] = [entry.to_dict() for entry in audit]
        return data

    def approve_and_send(
        self,
        *,
        message_id: str,
        approval_token: str | None = None,
        approved_by: str = "operator",
        live: bool = False,
        smtp_override: SmtpConfig | None = None,
    ) -> ApprovalResult:
        """Approve a staged email; defaults to dry-run unless live=True with valid token."""
        record = self.outbox.get_message(message_id)

        if record.status == "sent":
            raise ApprovalError(
                f"Message {message_id} was already sent at {record.sent_at}; "
                "refusing duplicate send."
            )
        if record.status == "cancelled":
            raise ApprovalError(f"Message {message_id} was cancelled and cannot be sent.")

        # Re-verify recipient policy at approval time in case policy tightened since staging.
        recheck = EmailDraft(
            sender=record.sender,
            to=record.to,
            cc=record.cc,
            bcc=record.bcc,
            subject=record.subject,
            text_body=record.text_body,
            html_body=record.html_body,
            attachments=[att["path"] for att in record.attachments],
            headers=record.headers,
            allow_missing_attachment=True,
        )
        policy_eval = evaluate_policy(recheck, self.policy)
        recipient_errors = [
            f
            for f in policy_eval.findings
            if f.severity == "error"
            and f.code
            in {
                "recipient_denied",
                "recipient_not_allowlisted",
                "recipient_limit_exceeded",
                "invalid_recipient",
                "invalid_sender",
            }
        ]
        if recipient_errors:
            raise PolicyViolationError(
                "Approval blocked by current recipient policy: "
                + "; ".join(f.message for f in recipient_errors),
                findings=recipient_errors,
            )

        envelope_sender, envelope_recipients = self.dispatcher.extract_envelope(record)
        effective_smtp = smtp_override or self.dispatcher.config
        mime_bytes = len(record.mime_raw.encode("utf-8"))

        if not live:
            notes = [
                "Dry-run only: no SMTP connection was opened and message remains 'staged'.",
                (
                    "Pass live=true (or CLI --live) with the matching approval_token "
                    "to dispatch via SMTP."
                ),
            ]
            if not effective_smtp.is_configured():
                notes.append(
                    "SMTP_HOST is not currently configured; set SMTP settings before live send."
                )
            self.outbox.record_audit(
                event="dry_run",
                actor=approved_by,
                message_id=record.id,
                details={
                    "envelope_sender": envelope_sender,
                    "recipient_count": len(envelope_recipients),
                    "smtp_configured": effective_smtp.is_configured(),
                },
            )
            return ApprovalResult(
                message_id=record.id,
                mode="dry_run",
                status=record.status,
                sender=envelope_sender,
                envelope_recipients=envelope_recipients,
                subject=record.subject,
                mime_sha256=record.mime_sha256,
                mime_bytes=mime_bytes,
                smtp_host=effective_smtp.host or None,
                smtp_port=effective_smtp.port if effective_smtp.host else None,
                smtp_response=None,
                approved_by=approved_by,
                sent_at=None,
                notes=notes,
            )

        if not approval_token or not hmac.compare_digest(
            approval_token.strip(), record.approval_token
        ):
            self.outbox.record_audit(
                event="approval_rejected",
                actor=approved_by,
                message_id=record.id,
                details={"reason": "invalid_or_missing_approval_token"},
            )
            raise ApprovalError(
                "Live SMTP dispatch requires a valid approval_token matching the "
                "staged outbox record."
            )

        try:
            dispatch_info = self.dispatcher.send_live(record, config_override=smtp_override)
        except SmtpDispatchError as exc:
            self.outbox.mark_failed(
                message_id=record.id,
                approved_by=approved_by,
                error_message=str(exc),
            )
            raise

        updated = self.outbox.mark_sent(
            message_id=record.id,
            approved_by=approved_by,
            smtp_response=str(dispatch_info["smtp_response"]),
        )
        return ApprovalResult(
            message_id=updated.id,
            mode="live",
            status=updated.status,
            sender=str(dispatch_info["envelope_sender"]),
            envelope_recipients=list(dispatch_info["envelope_recipients"]),
            subject=updated.subject,
            mime_sha256=updated.mime_sha256,
            mime_bytes=mime_bytes,
            smtp_host=dispatch_info["smtp_host"],
            smtp_port=dispatch_info["smtp_port"],
            smtp_response=updated.smtp_response,
            approved_by=approved_by,
            sent_at=updated.sent_at,
            notes=["Message dispatched via SMTP and recorded as sent."],
        )

    def cancel_email(
        self, *, message_id: str, actor: str = "operator", reason: str = ""
    ) -> OutboxRecord:
        return self.outbox.cancel_message(message_id=message_id, actor=actor, reason=reason)

    def get_audit_log(self, *, message_id: str | None = None, limit: int = 100) -> list[AuditEntry]:
        return self.outbox.list_audit(message_id=message_id, limit=limit)
