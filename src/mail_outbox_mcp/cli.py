"""Command-line interface for mail-outbox-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from mail_outbox_mcp import __version__
from mail_outbox_mcp.guards import PolicyConfig
from mail_outbox_mcp.mcp_server import MailOutboxMCPServer
from mail_outbox_mcp.models import (
    ApprovalError,
    EmailDraft,
    MessageNotFoundError,
    OutboxError,
    PolicyViolationError,
    SmtpConfig,
    SmtpDispatchError,
    ValidationError,
)
from mail_outbox_mcp.outbox import SQLiteOutbox
from mail_outbox_mcp.service import MailOutboxService
from mail_outbox_mcp.smtp_client import SmtpDispatcher


def _parse_headers(raw_headers: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_headers:
        if ":" not in item:
            raise ValidationError(f"Invalid --header format {item!r}; expected 'Name: Value'")
        name, value = item.split(":", 1)
        parsed[name.strip()] = value.strip()
    return parsed


def _load_body(inline: str | None, file_path: str | None) -> str:
    if inline and file_path:
        raise ValidationError("Specify either inline body or body file, not both")
    if file_path:
        path = Path(file_path).expanduser()
        if not path.is_file():
            raise ValidationError(f"Body file does not exist: {file_path}")
        return path.read_text(encoding="utf-8")
    return inline or ""


def _build_draft_from_args(args: argparse.Namespace) -> EmailDraft:
    sender = args.sender or os.environ.get("SMTP_FROM", "").strip()
    if not sender:
        raise ValidationError("Sender is required (--from or SMTP_FROM environment variable)")
    text_body = _load_body(args.text, args.text_file)
    html_body = _load_body(args.html, args.html_file)
    return EmailDraft(
        sender=sender,
        to=list(args.to or []),
        cc=list(args.cc or []),
        bcc=list(args.bcc or []),
        subject=args.subject,
        text_body=text_body,
        html_body=html_body,
        reply_to=args.reply_to,
        in_reply_to=getattr(args, "in_reply_to", None),
        references=list(getattr(args, "reference", None) or []),
        attachments=list(args.attach or []),
        headers=_parse_headers(list(args.header or [])),
        idempotency_key=getattr(args, "idempotency_key", None),
        allow_missing_attachment=bool(args.allow_missing_attachment),
    )


def _split_csv_list(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    out: list[str] = []
    for item in values:
        out.extend(part.strip() for part in item.split(",") if part.strip())
    return out


def _build_service(args: argparse.Namespace) -> MailOutboxService:
    db_path = args.db or os.environ.get("MAIL_OUTBOX_DB") or None
    policy = PolicyConfig.from_env_and_file(
        policy_path=args.policy,
        allowlist_override=_split_csv_list(args.allowlist),
        denylist_override=_split_csv_list(args.denylist),
        max_recipients_override=args.max_recipients,
        scrub_mode_override=args.scrub_mode,
    )
    outbox = SQLiteOutbox(db_path=db_path)
    dispatcher = SmtpDispatcher(config=SmtpConfig.from_env())
    return MailOutboxService(outbox=outbox, policy=policy, dispatcher=dispatcher)


def _add_draft_flags(parser: argparse.ArgumentParser, *, include_idempotency: bool) -> None:
    parser.add_argument("--from", dest="sender", help="Sender email address (or SMTP_FROM env).")
    parser.add_argument(
        "--to", action="append", required=True, help="Recipient email (repeatable)."
    )
    parser.add_argument("--cc", action="append", help="CC recipient email (repeatable).")
    parser.add_argument("--bcc", action="append", help="BCC recipient email (repeatable).")
    parser.add_argument("--subject", required=True, help="Email subject line.")
    parser.add_argument("--text", help="Plain-text body string.")
    parser.add_argument("--text-file", help="Path to plain-text body file.")
    parser.add_argument("--html", help="HTML body string.")
    parser.add_argument("--html-file", help="Path to HTML body file.")
    parser.add_argument("--attach", action="append", help="File path to attach (repeatable).")
    parser.add_argument("--reply-to", help="Optional Reply-To header address.")
    parser.add_argument(
        "--header", action="append", help="Custom header 'Name: Value' (repeatable)."
    )
    parser.add_argument(
        "--allow-missing-attachment",
        action="store_true",
        help="Downgrade missing-attachment detection from error to warning.",
    )
    if include_idempotency:
        parser.add_argument("--in-reply-to", help="Optional In-Reply-To Message-ID.")
        parser.add_argument("--reference", action="append", help="Optional References Message-ID.")
        parser.add_argument("--idempotency-key", help="Optional explicit deduplication key.")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mail-outbox-mcp",
        description=(
            "MIME email composer, recipient allowlist guard, and local SQLite outbox "
            "MCP server with dry-run approval before SMTP send."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--db", help="Path to SQLite outbox database (or MAIL_OUTBOX_DB env).")
    parser.add_argument(
        "--policy", help="Path to JSON policy file (or MAIL_OUTBOX_POLICY_FILE env)."
    )
    parser.add_argument(
        "--allowlist",
        action="append",
        help="Allowed recipient domains/addresses (comma-separated or repeatable).",
    )
    parser.add_argument(
        "--denylist",
        action="append",
        help="Blocked recipient domains/addresses (comma-separated or repeatable).",
    )
    parser.add_argument("--max-recipients", type=int, help="Maximum total recipients per message.")
    parser.add_argument(
        "--scrub-mode",
        choices=["redact", "block", "off"],
        help="Credential handling mode (default: redact).",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    check_p = subparsers.add_parser("check", help="Run policy, attachment, and secret checks only.")
    _add_draft_flags(check_p, include_idempotency=False)

    stage_p = subparsers.add_parser(
        "stage", help="Compose MIME and stage email in local SQLite outbox."
    )
    _add_draft_flags(stage_p, include_idempotency=True)

    list_p = subparsers.add_parser("list", help="List messages in the local outbox.")
    list_p.add_argument("--status", choices=["staged", "sent", "cancelled", "failed"])
    list_p.add_argument("--limit", type=int, default=50)
    list_p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")

    show_p = subparsers.add_parser("show", help="Inspect a staged or sent outbox message.")
    show_p.add_argument("message_id", help="Outbox message ID.")
    show_p.add_argument(
        "--raw-mime", action="store_true", help="Include raw RFC 5322 MIME payload."
    )
    show_p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")

    approve_p = subparsers.add_parser(
        "approve",
        help="Approve a staged message (dry-run by default; pass --live and --token for SMTP).",
    )
    approve_p.add_argument("message_id", help="Outbox message ID.")
    approve_p.add_argument("--token", help="Approval token required for --live SMTP dispatch.")
    approve_p.add_argument("--approved-by", default="cli-operator", help="Approver identifier.")
    approve_p.add_argument(
        "--live",
        action="store_true",
        help="Actually dispatch via SMTP (requires --token).",
    )
    approve_p.add_argument("--smtp-host", help="Override SMTP_HOST.")
    approve_p.add_argument("--smtp-port", type=int, help="Override SMTP_PORT.")
    approve_p.add_argument("--smtp-user", help="Override SMTP_USER.")
    approve_p.add_argument("--smtp-password", help="Override SMTP_PASSWORD.")
    approve_p.add_argument("--smtp-ssl", action="store_true", help="Use SMTPS (implicit TLS).")
    approve_p.add_argument("--no-smtp-tls", action="store_true", help="Disable STARTTLS.")
    approve_p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")

    cancel_p = subparsers.add_parser("cancel", help="Cancel a staged outbox message.")
    cancel_p.add_argument("message_id", help="Outbox message ID.")
    cancel_p.add_argument("--reason", default="", help="Optional cancellation reason.")
    cancel_p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")

    audit_p = subparsers.add_parser("audit", help="Display audit log entries.")
    audit_p.add_argument("--message-id", help="Filter audit log by message ID.")
    audit_p.add_argument("--limit", type=int, default=50)
    audit_p.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output.")

    subparsers.add_parser("serve", help="Run the stdio JSON-RPC 2.0 MCP server.")

    return parser


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2))


def _resolve_smtp_override(args: argparse.Namespace) -> SmtpConfig | None:
    has_override = any(
        [
            args.smtp_host is not None,
            args.smtp_port is not None,
            args.smtp_user is not None,
            args.smtp_password is not None,
            args.smtp_ssl,
            args.no_smtp_tls,
        ]
    )
    if not has_override:
        return None
    base = SmtpConfig.from_env()
    use_ssl = True if args.smtp_ssl else base.use_ssl
    use_tls = False if (args.no_smtp_tls or use_ssl) else base.use_tls
    return SmtpConfig(
        host=args.smtp_host if args.smtp_host is not None else base.host,
        port=args.smtp_port if args.smtp_port is not None else base.port,
        username=args.smtp_user if args.smtp_user is not None else base.username,
        password=args.smtp_password if args.smtp_password is not None else base.password,
        use_tls=use_tls,
        use_ssl=use_ssl,
        timeout_seconds=base.timeout_seconds,
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        service = _build_service(args)

        if args.command == "serve":
            server = MailOutboxMCPServer(service)
            return server.serve_stdio()

        if args.command == "check":
            draft = _build_draft_from_args(args)
            evaluation = service.check_draft(draft)
            payload = {**evaluation.to_dict(), "policy": service.policy.to_dict()}
            if args.as_json:
                _print_json(payload)
            else:
                verdict = "PASS" if evaluation.allowed else "BLOCKED"
                print(f"Policy check: {verdict}")
                for finding in evaluation.findings:
                    print(f"  [{finding.severity.upper()}] {finding.code}: {finding.message}")
                for red in evaluation.redactions:
                    print(
                        f"  [REDACTED] {red.kind} in {red.location} "
                        f"({red.masked_preview} -> {red.replacement})"
                    )
            return 0 if evaluation.allowed else 2

        if args.command == "stage":
            draft = _build_draft_from_args(args)
            staged = service.stage_email(draft, actor="cli")
            if args.as_json:
                _print_json(staged.to_dict())
            else:
                label = "Deduplicated existing message" if staged.deduplicated else "Staged message"
                print(f"{label}: {staged.record.id}")
                print(f"  Status:          {staged.record.status}")
                print(f"  Idempotency key: {staged.record.idempotency_key}")
                print(f"  Approval token:  {staged.record.approval_token}")
                print(f"  MIME SHA-256:    {staged.record.mime_sha256}")
                print(f"  Recipients:      {', '.join(staged.record.to)}")
                if staged.redactions:
                    print(f"  Redactions:      {len(staged.redactions)} credential(s) scrubbed")
                if staged.findings:
                    for finding in staged.findings:
                        print(f"  [{finding.severity.upper()}] {finding.code}: {finding.message}")
            return 0

        if args.command == "list":
            records = service.list_messages(status=args.status, limit=args.limit)
            if args.as_json:
                _print_json({"count": len(records), "messages": [r.to_summary() for r in records]})
            else:
                if not records:
                    print("Outbox is empty.")
                else:
                    print(f"{'ID':<18} {'STATUS':<10} {'TO':<28} {'SUBJECT'}")
                    for r in records:
                        to_str = ", ".join(r.to)
                        if len(to_str) > 26:
                            to_str = to_str[:23] + "..."
                        print(f"{r.id:<18} {r.status:<10} {to_str:<28} {r.subject}")
            return 0

        if args.command == "show":
            details = service.inspect_email(args.message_id, include_raw_mime=args.raw_mime)
            if args.as_json:
                _print_json(details)
            else:
                print(f"Message ID:      {details['id']}")
                print(f"Status:          {details['status']}")
                print(f"From:            {details['sender']}")
                print(f"To:              {', '.join(details['to'])}")
                if details["cc"]:
                    print(f"Cc:              {', '.join(details['cc'])}")
                if details["bcc"]:
                    print(f"Bcc (envelope):  {', '.join(details['bcc'])}")
                print(f"Subject:         {details['subject']}")
                print(f"Idempotency key: {details['idempotency_key']}")
                print(f"Approval token:  {details['approval_token']}")
                print(f"MIME SHA-256:    {details['mime_sha256']} ({details['mime_bytes']} bytes)")
                print(f"Attachments:     {len(details['attachments'])}")
                print(f"Redactions:      {len(details['redactions'])}")
                print("--- Text Body ---")
                print(details["text_body"])
                if args.raw_mime and "mime_raw" in details:
                    print("--- Raw MIME ---")
                    print(details["mime_raw"])
            return 0

        if args.command == "approve":
            result = service.approve_and_send(
                message_id=args.message_id,
                approval_token=args.token,
                approved_by=args.approved_by,
                live=bool(args.live),
                smtp_override=_resolve_smtp_override(args),
            )
            if args.as_json:
                _print_json(result.to_dict())
            else:
                print(f"Approval ({result.mode}): {result.message_id} -> {result.status}")
                print(f"  Envelope From: {result.sender}")
                print(f"  Envelope To:   {', '.join(result.envelope_recipients)}")
                print(f"  MIME SHA-256:  {result.mime_sha256} ({result.mime_bytes} bytes)")
                if result.smtp_response:
                    print(f"  SMTP Response: {result.smtp_response}")
                for note in result.notes:
                    print(f"  Note: {note}")
            return 0

        if args.command == "cancel":
            cancelled = service.cancel_email(
                message_id=args.message_id,
                actor="cli-operator",
                reason=args.reason,
            )
            if args.as_json:
                _print_json(cancelled.to_summary())
            else:
                print(f"Cancelled message {cancelled.id} (status={cancelled.status})")
            return 0

        if args.command == "audit":
            entries = service.get_audit_log(message_id=args.message_id, limit=args.limit)
            if args.as_json:
                _print_json({"count": len(entries), "entries": [e.to_dict() for e in entries]})
            else:
                if not entries:
                    print("No audit entries found.")
                else:
                    for entry in entries:
                        msg_ref = entry.message_id or "-"
                        print(
                            f"[{entry.created_at}] #{entry.id} "
                            f"{entry.event} ({entry.actor}) msg={msg_ref}"
                        )
            return 0

        parser.error(f"Unknown command: {args.command}")
        return 2

    except PolicyViolationError as exc:
        if getattr(args, "as_json", False):
            _print_json(
                {
                    "error": "policy_violation",
                    "message": str(exc),
                    "findings": [f.to_dict() for f in exc.findings],
                }
            )
        else:
            print(f"Policy violation: {exc}", file=sys.stderr)
        return 2
    except (ValidationError, ValueError) as exc:
        if getattr(args, "as_json", False):
            _print_json({"error": "validation_error", "message": str(exc)})
        else:
            print(f"Validation error: {exc}", file=sys.stderr)
        return 2
    except (MessageNotFoundError, ApprovalError, SmtpDispatchError, OutboxError) as exc:
        if getattr(args, "as_json", False):
            _print_json({"error": type(exc).__name__, "message": str(exc)})
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1
