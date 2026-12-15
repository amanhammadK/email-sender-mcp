"""Tests for RFC 5322 / MIME composition and SHA-256 idempotency key calculation."""

from __future__ import annotations

from email import policy as email_policy
from email.parser import Parser
from pathlib import Path

import pytest

from mail_outbox_mcp.composer import compose_mime_message, compute_idempotency_key
from mail_outbox_mcp.models import EmailDraft, ValidationError


def test_compose_multipart_alternative_with_attachment_and_bcc_omitted(tmp_path: Path) -> None:
    report = tmp_path / "summary.csv"
    report.write_text("metric,value\nerrors,0\n", encoding="utf-8")

    draft = EmailDraft(
        sender="Release Bot <bot@acme.io>",
        to=["alice@acme.io"],
        cc=["bob@acme.io"],
        bcc=["audit@acme.io"],
        reply_to="noreply@acme.io",
        subject="Daily report",
        text_body="Plain report body.",
        html_body="<html><body><h1>Daily Report</h1><p>All checks passed.</p></body></html>",
        attachments=[str(report)],
        headers={"X-Correlation-ID": "run-42"},
    )

    composed = compose_mime_message(draft)
    assert len(composed.mime_sha256) == 64
    assert len(composed.attachments) == 1
    assert composed.attachments[0].filename == "summary.csv"
    assert composed.attachments[0].content_type == "text/csv"

    parsed = Parser(policy=email_policy.default).parsestr(composed.mime_raw)
    assert parsed["From"] == "Release Bot <bot@acme.io>"
    assert parsed["To"] == "alice@acme.io"
    assert parsed["Cc"] == "bob@acme.io"
    assert parsed["Bcc"] is None
    assert "audit@acme.io" not in composed.mime_raw
    assert parsed["Reply-To"] == "noreply@acme.io"
    assert parsed["X-Correlation-ID"] == "run-42"
    assert parsed["Message-ID"].endswith("@acme.io>")
    assert parsed.is_multipart()

    content_types = [part.get_content_type() for part in parsed.walk()]
    assert "multipart/mixed" in content_types
    assert "multipart/alternative" in content_types
    assert "text/plain" in content_types
    assert "text/html" in content_types
    assert "text/csv" in content_types


def test_compose_html_only_synthesizes_plain_text_alternative() -> None:
    draft = EmailDraft(
        sender="bot@acme.io",
        to=["alice@acme.io"],
        subject="HTML only",
        html_body=(
            "<div><h2>Release v1.2</h2><p>Deployed cleanly.</p><script>alert(1)</script></div>"
        ),
    )
    composed = compose_mime_message(draft)
    assert "Release v1.2" in composed.text_body
    assert "Deployed cleanly." in composed.text_body
    assert "alert(1)" not in composed.text_body


def test_compose_rejects_missing_attachment_oversized_attachment_and_reserved_header(
    tmp_path: Path,
) -> None:
    missing_draft = EmailDraft(
        sender="bot@acme.io",
        to=["alice@acme.io"],
        subject="Missing file",
        text_body="Hello",
        attachments=[str(tmp_path / "does-not-exist.pdf")],
    )
    with pytest.raises(ValidationError, match="does not exist"):
        compose_mime_message(missing_draft)

    big_file = tmp_path / "big.bin"
    big_file.write_bytes(b"x" * 2048)
    big_draft = EmailDraft(
        sender="bot@acme.io",
        to=["alice@acme.io"],
        subject="Too big",
        text_body="Hello",
        attachments=[str(big_file)],
    )
    with pytest.raises(ValidationError, match="exceeds limit"):
        compose_mime_message(big_draft, max_attachment_bytes=1024)

    reserved_draft = EmailDraft(
        sender="bot@acme.io",
        to=["alice@acme.io"],
        subject="Reserved",
        text_body="Hello",
        headers={"Bcc": "sneaky@evil.org"},
    )
    with pytest.raises(ValidationError, match="managed automatically"):
        compose_mime_message(reserved_draft)


def test_compute_idempotency_key_is_order_independent_for_recipients() -> None:
    key_a = compute_idempotency_key(
        sender="Bot <bot@acme.io>",
        to=["b@acme.io", "a@acme.io"],
        cc=["d@acme.io", "c@acme.io"],
        bcc=[],
        subject="Digest",
        text_body="Body",
        html_body="",
        attachments=[],
    )
    key_b = compute_idempotency_key(
        sender="bot@ACME.IO",
        to=["a@acme.io", "b@acme.io"],
        cc=["c@acme.io", "d@acme.io"],
        bcc=[],
        subject="Digest",
        text_body="Body",
        html_body="",
        attachments=[],
    )
    assert key_a == key_b
    assert len(key_a) == 64

    explicit = compute_idempotency_key(
        sender="bot@acme.io",
        to=["a@acme.io"],
        cc=[],
        bcc=[],
        subject="Digest",
        text_body="Body",
        html_body="",
        attachments=[],
        explicit_key="invoice-2026-04-01",
    )
    assert explicit != key_a
    assert len(explicit) == 64
