"""Tests for SQLite outbox staging, idempotency, dry-run/live approval, cancellation, and SMTP."""

from __future__ import annotations

import contextlib
import socket
import threading
from pathlib import Path

import pytest

from mail_outbox_mcp.guards import PolicyConfig
from mail_outbox_mcp.models import (
    ApprovalError,
    EmailDraft,
    MessageNotFoundError,
    PolicyViolationError,
    SmtpConfig,
    SmtpDispatchError,
)
from mail_outbox_mcp.outbox import SQLiteOutbox
from mail_outbox_mcp.service import MailOutboxService
from mail_outbox_mcp.smtp_client import SmtpDispatcher


class _LocalMockSmtpServer:
    """Minimal RFC 5321 localhost SMTP server for real socket dispatch tests."""

    def __init__(self) -> None:
        self.received: list[dict[str, object]] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> _LocalMockSmtpServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._sock.close()
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                break
            with conn:
                self._handle_client(conn)

    def _handle_client(self, conn: socket.socket) -> None:
        rfile = conn.makefile("rb")
        wfile = conn.makefile("wb")

        def send(line: str) -> None:
            wfile.write((line + "\r\n").encode("ascii"))
            wfile.flush()

        send("220 localhost mock-smtp ready")
        mail_from = ""
        rcpt_to: list[str] = []

        while True:
            raw = rfile.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").strip()
            upper = line.upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                send("250-localhost")
                send("250 OK")
            elif upper.startswith("MAIL FROM:"):
                mail_from = line.split(":", 1)[1].strip().strip("<>")
                send("250 OK")
            elif upper.startswith("RCPT TO:"):
                rcpt_to.append(line.split(":", 1)[1].strip().strip("<>"))
                send("250 OK")
            elif upper == "DATA":
                send("354 End data with <CR><LF>.<CR><LF>")
                data_lines: list[bytes] = []
                while True:
                    dline = rfile.readline()
                    if not dline or dline in (b".\r\n", b".\n"):
                        break
                    data_lines.append(dline)
                self.received.append(
                    {
                        "mail_from": mail_from,
                        "rcpt_to": list(rcpt_to),
                        "data": b"".join(data_lines).decode("utf-8", errors="replace"),
                    }
                )
                send("250 Queued")
            elif upper == "QUIT":
                send("221 Bye")
                break
            else:
                send("250 OK")


def test_stage_deduplicates_identical_messages_and_scrubs_secrets(tmp_path: Path) -> None:
    outbox = SQLiteOutbox(tmp_path / "outbox.sqlite3")
    service = MailOutboxService(
        outbox=outbox,
        policy=PolicyConfig(allowlist=("acme.io",)),
    )

    draft = EmailDraft(
        sender="bot@acme.io",
        to=["eng@acme.io"],
        subject="Alert",
        text_body="Found accidental key AKIAIOSFODNN7EXAMPLE in build log.",
    )
    first = service.stage_email(draft)
    assert first.deduplicated is False
    assert first.record.status == "staged"
    assert "AKIAIOSFODNN7EXAMPLE" not in first.record.text_body
    assert "[REDACTED:AWS_ACCESS_KEY]" in first.record.text_body
    assert len(first.redactions) == 1

    second = service.stage_email(draft)
    assert second.deduplicated is True
    assert second.record.id == first.record.id
    assert len(service.list_messages()) == 1


def test_stage_blocks_policy_violation_and_logs_audit_event(tmp_path: Path) -> None:
    outbox = SQLiteOutbox(tmp_path / "outbox.sqlite3")
    service = MailOutboxService(
        outbox=outbox,
        policy=PolicyConfig(allowlist=("acme.io",)),
    )

    bad_draft = EmailDraft(
        sender="bot@acme.io",
        to=["stranger@outside.org"],
        subject="Oops",
        text_body="See attached contract.",
    )
    with pytest.raises(PolicyViolationError) as exc_info:
        service.stage_email(bad_draft)

    codes = {f.code for f in exc_info.value.findings}
    assert "recipient_not_allowlisted" in codes
    assert "missing_attachment" in codes
    assert service.list_messages() == []

    audit = service.get_audit_log()
    assert any(entry.event == "policy_blocked" for entry in audit)


def test_approve_dry_run_and_live_send_against_real_local_smtp(tmp_path: Path) -> None:
    with _LocalMockSmtpServer() as mock_smtp:
        outbox = SQLiteOutbox(tmp_path / "outbox.sqlite3")
        smtp_cfg = SmtpConfig(host="127.0.0.1", port=mock_smtp.port, use_tls=False, use_ssl=False)
        service = MailOutboxService(
            outbox=outbox,
            policy=PolicyConfig(allowlist=("acme.io",)),
            dispatcher=SmtpDispatcher(config=smtp_cfg),
        )

        staged = service.stage_email(
            EmailDraft(
                sender="bot@acme.io",
                to=["alice@acme.io"],
                bcc=["audit@acme.io"],
                subject="Deploy complete",
                text_body="Production deploy finished.",
            )
        )

        # Dry-run never touches SMTP and keeps status='staged'.
        dry = service.approve_and_send(message_id=staged.record.id, live=False)
        assert dry.mode == "dry_run"
        assert dry.status == "staged"
        assert dry.envelope_recipients == ["alice@acme.io", "audit@acme.io"]
        assert mock_smtp.received == []

        # Live send with wrong token fails safely.
        with pytest.raises(ApprovalError, match="approval_token"):
            service.approve_and_send(
                message_id=staged.record.id,
                approval_token="wrong-token",
                live=True,
            )
        assert mock_smtp.received == []

        # Live send with matching token transmits over real TCP SMTP socket.
        live = service.approve_and_send(
            message_id=staged.record.id,
            approval_token=staged.record.approval_token,
            approved_by="aman",
            live=True,
        )
        assert live.mode == "live"
        assert live.status == "sent"
        assert live.sent_at is not None
        assert len(mock_smtp.received) == 1
        assert mock_smtp.received[0]["mail_from"] == "bot@acme.io"
        assert mock_smtp.received[0]["rcpt_to"] == ["alice@acme.io", "audit@acme.io"]
        assert "audit@acme.io" not in str(mock_smtp.received[0]["data"])

        # Re-sending an already sent message is refused.
        with pytest.raises(ApprovalError, match="already sent"):
            service.approve_and_send(
                message_id=staged.record.id,
                approval_token=staged.record.approval_token,
                live=True,
            )


def test_cancel_prevents_approval_and_smtp_failure_records_failed_status(tmp_path: Path) -> None:
    outbox = SQLiteOutbox(tmp_path / "outbox.sqlite3")

    def failing_transport(_cfg: SmtpConfig, _from: str, _to: list[str], _raw: bytes) -> str:
        raise SmtpDispatchError("Simulated 550 mailbox unavailable")

    service = MailOutboxService(
        outbox=outbox,
        policy=PolicyConfig(allowlist=("acme.io",)),
        dispatcher=SmtpDispatcher(
            config=SmtpConfig(host="smtp.test", port=587),
            transport=failing_transport,
        ),
    )

    s1 = service.stage_email(
        EmailDraft(sender="bot@acme.io", to=["a@acme.io"], subject="Cancel me", text_body="Hi")
    )
    cancelled = service.cancel_email(message_id=s1.record.id, reason="superseded")
    assert cancelled.status == "cancelled"
    with pytest.raises(ApprovalError, match="cancelled"):
        service.approve_and_send(message_id=s1.record.id, live=False)

    s2 = service.stage_email(
        EmailDraft(sender="bot@acme.io", to=["b@acme.io"], subject="Fail send", text_body="Hi")
    )
    with pytest.raises(SmtpDispatchError, match="550"):
        service.approve_and_send(
            message_id=s2.record.id,
            approval_token=s2.record.approval_token,
            live=True,
        )
    inspected = service.inspect_email(s2.record.id)
    assert inspected["status"] == "failed"
    assert "550" in inspected["error_message"]

    with pytest.raises(MessageNotFoundError):
        service.inspect_email("msg_nonexistent")
