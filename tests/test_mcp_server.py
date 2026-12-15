"""End-to-end tests for the stdio JSON-RPC 2.0 MCP server protocol."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from mail_outbox_mcp.guards import PolicyConfig
from mail_outbox_mcp.mcp_server import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    MailOutboxMCPServer,
)
from mail_outbox_mcp.models import SmtpConfig
from mail_outbox_mcp.outbox import SQLiteOutbox
from mail_outbox_mcp.service import MailOutboxService
from mail_outbox_mcp.smtp_client import SmtpDispatcher


def _run_session(server: MailOutboxMCPServer, requests: list[str]) -> list[dict[str, Any]]:
    stdin = io.StringIO("\n".join(requests) + "\n")
    stdout = io.StringIO()
    exit_code = server.serve_stdio(stdin=stdin, stdout=stdout)
    assert exit_code == 0
    lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def _make_server(tmp_path: Path) -> tuple[MailOutboxMCPServer, list[dict[str, Any]]]:
    sent_log: list[dict[str, Any]] = []

    def fake_transport(cfg: SmtpConfig, sender: str, recipients: list[str], raw: bytes) -> str:
        sent_log.append(
            {"host": cfg.host, "sender": sender, "recipients": recipients, "bytes": len(raw)}
        )
        return "250 OK fake-transport"

    service = MailOutboxService(
        outbox=SQLiteOutbox(tmp_path / "mcp_outbox.sqlite3"),
        policy=PolicyConfig(allowlist=("acme.io",)),
        dispatcher=SmtpDispatcher(
            config=SmtpConfig(host="smtp.acme.io", port=587),
            transport=fake_transport,
        ),
    )
    return MailOutboxMCPServer(service), sent_log


def test_mcp_protocol_handshake_ping_and_tools_list(tmp_path: Path) -> None:
    server, _ = _make_server(tmp_path)
    responses = _run_session(
        server,
        [
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1.0"},
                    },
                }
            ),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        ],
    )

    # Notification produces no response, so exactly 3 responses.
    assert [r["id"] for r in responses] == [1, 2, 3]

    init_res = responses[0]["result"]
    assert init_res["protocolVersion"] == "2024-11-05"
    assert init_res["serverInfo"]["name"] == "mail-outbox-mcp"
    assert "tools" in init_res["capabilities"]

    assert responses[1]["result"] == {}

    tools = responses[2]["result"]["tools"]
    tool_map = {t["name"]: t for t in tools}
    expected_names = {
        "check_email_policy",
        "stage_email",
        "list_outbox",
        "inspect_email",
        "approve_and_send",
        "cancel_email",
        "outbox_audit_log",
    }
    assert set(tool_map.keys()) == expected_names
    assert tool_map["list_outbox"]["annotations"]["readOnlyHint"] is True
    assert tool_map["approve_and_send"]["annotations"]["destructiveHint"] is True
    assert tool_map["stage_email"]["inputSchema"]["required"] == ["sender", "to", "subject"]


def test_mcp_end_to_end_stage_inspect_approve_and_audit(tmp_path: Path) -> None:
    server, sent_log = _make_server(tmp_path)

    # 1. Policy check blocked for external recipient + missing attachment.
    res_check = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "check_email_policy",
                "arguments": {
                    "sender": "bot@acme.io",
                    "to": ["external@other.com"],
                    "subject": "Quarterly report",
                    "text_body": "Please see attached.",
                },
            },
        }
    )
    assert res_check is not None
    check_payload = json.loads(res_check["result"]["content"][0]["text"])
    assert res_check["result"]["isError"] is False
    assert check_payload["allowed"] is False

    # 2. Stage email with accidental secret -> scrubbed & staged.
    res_stage = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "stage_email",
                "arguments": {
                    "sender": "bot@acme.io",
                    "to": ["alice@acme.io"],
                    "subject": "Release notes",
                    "text_body": "Release ready. Key=ghp_1234567890abcdefghij1234567890abcd",
                },
            },
        }
    )
    assert res_stage is not None
    assert res_stage["result"]["isError"] is False
    stage_payload = json.loads(res_stage["result"]["content"][0]["text"])
    msg_id = stage_payload["message_id"]
    token = stage_payload["approval_token"]
    assert stage_payload["status"] == "staged"
    assert len(stage_payload["redactions"]) == 1

    # 3. Inspect email including raw MIME.
    res_inspect = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "inspect_email",
                "arguments": {"message_id": msg_id, "include_raw_mime": True},
            },
        }
    )
    assert res_inspect is not None
    inspect_payload = json.loads(res_inspect["result"]["content"][0]["text"])
    assert "[REDACTED:GITHUB_TOKEN]" in inspect_payload["mime_raw"]
    assert "ghp_1234567890abcdefghij1234567890abcd" not in inspect_payload["mime_raw"]

    # 4. Dry-run approve_and_send does not send.
    res_dry = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "approve_and_send",
                "arguments": {"message_id": msg_id},
            },
        }
    )
    assert res_dry is not None
    dry_payload = json.loads(res_dry["result"]["content"][0]["text"])
    assert dry_payload["mode"] == "dry_run"
    assert sent_log == []

    # 5. Live approve_and_send dispatches via SMTP transport.
    res_live = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "approve_and_send",
                "arguments": {
                    "message_id": msg_id,
                    "approval_token": token,
                    "approved_by": "aman",
                    "live": True,
                },
            },
        }
    )
    assert res_live is not None
    live_payload = json.loads(res_live["result"]["content"][0]["text"])
    assert live_payload["mode"] == "live"
    assert live_payload["status"] == "sent"
    assert len(sent_log) == 1

    # 6. Audit log captures full lifecycle.
    res_audit = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {"name": "outbox_audit_log", "arguments": {"message_id": msg_id}},
        }
    )
    assert res_audit is not None
    audit_payload = json.loads(res_audit["result"]["content"][0]["text"])
    events = {e["event"] for e in audit_payload["entries"]}
    assert {"staged", "redacted", "dry_run", "sent"} <= events


def test_mcp_jsonrpc_error_codes_and_policy_is_error(tmp_path: Path) -> None:
    server, _ = _make_server(tmp_path)
    responses = _run_session(
        server,
        [
            "{not-valid-json",
            json.dumps({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown/method"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "does_not_exist", "arguments": {}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "inspect_email", "arguments": {}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "stage_email",
                        "arguments": {
                            "sender": "bot@acme.io",
                            "to": ["intruder@evil.org"],
                            "subject": "Exfil",
                            "text_body": "Hello",
                        },
                    },
                }
            ),
        ],
    )

    assert responses[0]["error"]["code"] == PARSE_ERROR
    assert responses[1]["error"]["code"] == INVALID_REQUEST
    assert responses[2]["error"]["code"] == METHOD_NOT_FOUND
    assert responses[3]["error"]["code"] == INVALID_PARAMS
    assert responses[4]["error"]["code"] == INVALID_PARAMS

    # Domain policy violation returns MCP tool result with isError=True.
    policy_res = responses[5]["result"]
    assert policy_res["isError"] is True
    err_body = json.loads(policy_res["content"][0]["text"])
    assert err_body["error"] == "policy_violation"


def test_mcp_serve_cli_subprocess_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "subprocess_outbox.sqlite3"
    src_dir = Path(__file__).resolve().parents[1] / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(src_dir)

    messages = (
        "\n".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2024-11-05"},
                    }
                ),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            ]
        )
        + "\n"
    )

    proc = subprocess.run(
        [sys.executable, "-m", "mail_outbox_mcp", "--db", str(db_path), "serve"],
        input=messages,
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert [r["id"] for r in responses] == [1, 2]
    assert responses[0]["result"]["serverInfo"]["name"] == "mail-outbox-mcp"
    assert len(responses[1]["result"]["tools"]) == 7
