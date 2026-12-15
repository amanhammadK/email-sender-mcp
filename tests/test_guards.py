"""Tests for recipient allowlist/denylist, attachments, header injection, and secret scrubbing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mail_outbox_mcp.guards import (
    PolicyConfig,
    detect_missing_attachments,
    evaluate_policy,
    scrub_credentials,
    validate_email_address,
)
from mail_outbox_mcp.models import EmailDraft


def test_validate_email_address_accepts_display_name_and_normalizes_domain() -> None:
    addr, domain = validate_email_address("Release Bot <Ops.Team+alerts@Example.COM>")
    assert addr == "Ops.Team+alerts@example.com"
    assert domain == "example.com"


@pytest.mark.parametrize(
    "bad_addr",
    [
        "",
        "not-an-email",
        "alice@localhost",
        "alice..bob@example.com",
        "alice@example.com\r\nBcc: attacker@evil.org",
        "alice@example.com\nX-Injected: 1",
    ],
)
def test_validate_email_address_rejects_malformed_and_crlf(bad_addr: str) -> None:
    with pytest.raises(ValueError):
        validate_email_address(bad_addr)


def test_allowlist_and_denylist_precedence_with_subdomains() -> None:
    policy = PolicyConfig(
        allowlist=("*.acme.io", "partner@trusted.org"),
        denylist=("rogue.acme.io", "blocked@trusted.org"),
    )

    ok_draft = EmailDraft(
        sender="bot@acme.io",
        to=["eng@eng.acme.io"],
        cc=["partner@trusted.org"],
        subject="Weekly status",
        text_body="All green.",
    )
    ok_eval = evaluate_policy(ok_draft, policy)
    assert ok_eval.allowed is True
    assert ok_eval.findings == []

    denied_draft = EmailDraft(
        sender="bot@acme.io",
        to=["user@rogue.acme.io"],
        bcc=["external@gmail.com"],
        subject="Weekly status",
        text_body="All green.",
    )
    denied_eval = evaluate_policy(denied_draft, policy)
    assert denied_eval.allowed is False
    codes = {f.code for f in denied_eval.findings}
    assert "recipient_denied" in codes
    assert "recipient_not_allowlisted" in codes


def test_recipient_limit_and_header_injection_blocked() -> None:
    policy = PolicyConfig(max_recipients=2)
    draft = EmailDraft(
        sender="bot@acme.io",
        to=["a@acme.io", "b@acme.io"],
        bcc=["c@acme.io"],
        subject="Status\r\nBcc: leak@evil.org",
        text_body="Hello",
        headers={"X-Custom": "good\nX-Evil: 1"},
    )
    result = evaluate_policy(draft, policy)
    assert result.allowed is False
    codes = {f.code for f in result.findings}
    assert "recipient_limit_exceeded" in codes
    assert "header_injection" in codes


def test_missing_attachment_detector_flags_phrases_and_ignores_quoted_lines() -> None:
    findings = detect_missing_attachments(
        subject="Q4 budget",
        text_body="Hi team, please see attached for the updated numbers.",
        html_body="",
        attachments=[],
    )
    assert len(findings) == 1
    assert findings[0].code == "missing_attachment"
    assert findings[0].severity == "error"

    # Quoted reply text should not trigger a false positive.
    quoted_only = detect_missing_attachments(
        subject="Re: Q4 budget",
        text_body="Thanks, received!\n> Please see attached for the updated numbers.",
        html_body="",
        attachments=[],
    )
    assert quoted_only == []

    # When an attachment path is present, no finding is emitted.
    with_file = detect_missing_attachments(
        subject="Q4 budget",
        text_body="Please find attached the quarterly PDF.",
        html_body="",
        attachments=["report.pdf"],
    )
    assert with_file == []


def test_missing_attachment_can_be_explicitly_overridden_to_warning() -> None:
    policy = PolicyConfig(block_missing_attachment=True)
    draft = EmailDraft(
        sender="bot@acme.io",
        to=["alice@acme.io"],
        subject="Notes",
        html_body="<p>I have attached the link in the portal instead.</p>",
        allow_missing_attachment=True,
    )
    evaluation = evaluate_policy(draft, policy)
    assert evaluation.allowed is True
    assert any(
        f.code == "missing_attachment" and f.severity == "warning" for f in evaluation.findings
    )


def test_credential_scrubber_redacts_common_secrets_without_leaking_raw_values() -> None:
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    gh_tok = "ghp_1234567890abcdefghij1234567890abcd"
    db_pass = "SuperSecretDbPass99"
    sample = (
        f"Deploy failed using {aws_key}\n"
        f"Token: {gh_tok}\n"
        f"DATABASE_URL=postgres://admin:{db_pass}@db.internal:5432/prod\n"
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n"
        "-----END PRIVATE KEY-----\n"
    )
    scrubbed, redactions = scrub_credentials(sample, "text_body")

    assert aws_key not in scrubbed
    assert gh_tok not in scrubbed
    assert db_pass not in scrubbed
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj" not in scrubbed

    assert "[REDACTED:AWS_ACCESS_KEY]" in scrubbed
    assert "[REDACTED:GITHUB_TOKEN]" in scrubbed
    assert "[REDACTED:DATABASE_URL_CREDENTIALS]" in scrubbed
    assert "[REDACTED:PRIVATE_KEY_PEM]" in scrubbed

    kinds = {r.kind for r in redactions}
    assert {
        "aws_access_key",
        "github_token",
        "database_url_credentials",
        "private_key_pem",
    } <= kinds
    for r in redactions:
        assert aws_key not in r.masked_preview
        assert gh_tok not in r.masked_preview
        assert db_pass not in r.masked_preview


def test_policy_block_mode_for_credentials_and_json_file_loader(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "allowlist": ["acme.io"],
                "denylist": ["blocked@acme.io"],
                "max_recipients": 5,
                "scrub_mode": "block",
            }
        ),
        encoding="utf-8",
    )
    policy = PolicyConfig.from_env_and_file(policy_path=policy_file)
    assert policy.scrub_mode == "block"
    assert policy.allowlist == ("acme.io",)

    draft = EmailDraft(
        sender="bot@acme.io",
        to=["eng@acme.io"],
        subject="Debug",
        text_body=(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456"
        ),
    )
    evaluation = evaluate_policy(draft, policy)
    assert evaluation.allowed is False
    assert any(
        f.code == "credential_detected" and f.severity == "error" for f in evaluation.findings
    )
