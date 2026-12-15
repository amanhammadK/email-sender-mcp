"""Tests for CLI subcommands, JSON/text formatting, and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mail_outbox_mcp.cli import main


def test_cli_stage_list_show_approve_dry_run_and_cancel(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db = tmp_path / "cli_outbox.sqlite3"

    # 1. Policy check passes with exit 0.
    rc = main(
        [
            "--db",
            str(db),
            "--allowlist",
            "acme.io",
            "check",
            "--from",
            "bot@acme.io",
            "--to",
            "alice@acme.io",
            "--subject",
            "Hello",
            "--text",
            "Status update.",
            "--json",
        ]
    )
    assert rc == 0
    check_out = json.loads(capsys.readouterr().out)
    assert check_out["allowed"] is True

    # 2. Policy check fails with exit 2 for non-allowlisted domain.
    rc = main(
        [
            "--db",
            str(db),
            "--allowlist",
            "acme.io",
            "check",
            "--from",
            "bot@acme.io",
            "--to",
            "outside@example.org",
            "--subject",
            "Hello",
            "--text",
            "Status update.",
            "--json",
        ]
    )
    assert rc == 2
    bad_out = json.loads(capsys.readouterr().out)
    assert bad_out["allowed"] is False

    # 3. Stage message cleanly.
    rc = main(
        [
            "--db",
            str(db),
            "--allowlist",
            "acme.io",
            "stage",
            "--from",
            "bot@acme.io",
            "--to",
            "alice@acme.io",
            "--subject",
            "Deploy report",
            "--text",
            "Build succeeded.",
            "--json",
        ]
    )
    assert rc == 0
    staged = json.loads(capsys.readouterr().out)
    msg_id = staged["message_id"]
    assert staged["status"] == "staged"

    # 4. List outbox in text format.
    rc = main(["--db", str(db), "list"])
    assert rc == 0
    list_text = capsys.readouterr().out
    assert msg_id in list_text
    assert "Deploy report" in list_text

    # 5. Show message with raw MIME.
    rc = main(["--db", str(db), "show", msg_id, "--raw-mime", "--json"])
    assert rc == 0
    shown = json.loads(capsys.readouterr().out)
    assert "Subject: Deploy report" in shown["mime_raw"]

    # 6. Approve dry-run (default without --live) exits 0 and stays staged.
    rc = main(["--db", str(db), "approve", msg_id, "--json"])
    assert rc == 0
    dry = json.loads(capsys.readouterr().out)
    assert dry["mode"] == "dry_run"
    assert dry["status"] == "staged"

    # 7. Live approve without token exits 1.
    rc = main(["--db", str(db), "approve", msg_id, "--live", "--json"])
    assert rc == 1
    err = json.loads(capsys.readouterr().out)
    assert err["error"] == "ApprovalError"

    # 8. Cancel message and inspect audit log.
    rc = main(["--db", str(db), "cancel", msg_id, "--reason", "not needed", "--json"])
    assert rc == 0
    cancelled = json.loads(capsys.readouterr().out)
    assert cancelled["status"] == "cancelled"

    rc = main(["--db", str(db), "audit", "--message-id", msg_id, "--json"])
    assert rc == 0
    audit = json.loads(capsys.readouterr().out)
    events = {e["event"] for e in audit["entries"]}
    assert {"staged", "dry_run", "approval_rejected", "cancelled"} <= events


def test_cli_stage_returns_exit_2_on_missing_attachment_and_exit_1_on_missing_id(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db = tmp_path / "cli_errors.sqlite3"
    rc = main(
        [
            "--db",
            str(db),
            "stage",
            "--from",
            "bot@acme.io",
            "--to",
            "alice@acme.io",
            "--subject",
            "Invoice",
            "--text",
            "Please see attached invoice.",
            "--json",
        ]
    )
    assert rc == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "policy_violation"

    rc = main(["--db", str(db), "show", "msg_does_not_exist"])
    assert rc == 1
    assert "not found" in capsys.readouterr().err.lower()
