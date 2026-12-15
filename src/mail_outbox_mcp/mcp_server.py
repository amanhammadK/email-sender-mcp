"""Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for mail-outbox-mcp."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from mail_outbox_mcp import __version__
from mail_outbox_mcp.models import (
    ApprovalError,
    EmailDraft,
    MessageNotFoundError,
    OutboxError,
    PolicyViolationError,
    SmtpDispatchError,
    ValidationError,
)
from mail_outbox_mcp.service import MailOutboxService

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


def _build_tool_definitions() -> list[dict[str, Any]]:
    """Return MCP tool definitions with strict JSON Schemas and safety annotations."""
    return [
        {
            "name": "check_email_policy",
            "description": (
                "Run recipient allowlist/denylist, missing-attachment detection, header-injection "
                "validation, and credential scanning without writing to the local outbox."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sender": {"type": "string", "description": "Sender email address."},
                    "to": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "Primary recipient email addresses.",
                    },
                    "cc": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional CC recipient email addresses.",
                    },
                    "bcc": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional BCC recipient email addresses.",
                    },
                    "subject": {"type": "string", "description": "Email subject line."},
                    "text_body": {"type": "string", "description": "Plain-text email body."},
                    "html_body": {"type": "string", "description": "Optional HTML email body."},
                    "attachments": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional local file paths to attach.",
                    },
                    "reply_to": {"type": "string", "description": "Optional Reply-To address."},
                    "headers": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Optional custom X-* headers.",
                    },
                    "allow_missing_attachment": {
                        "type": "boolean",
                        "default": False,
                        "description": (
                            "Downgrade missing-attachment detection from error to warning."
                        ),
                    },
                },
                "required": ["sender", "to", "subject"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Check Email Policy",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "stage_email",
            "description": (
                "Validate recipients, detect missing attachments, scrub accidental credentials, "
                "compose an RFC-compliant MIME message, and stage it in the local SQLite outbox "
                "with a SHA-256 idempotency key. Does NOT send via SMTP."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sender": {"type": "string", "description": "Sender email address."},
                    "to": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "Primary recipient email addresses.",
                    },
                    "cc": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional CC recipient email addresses.",
                    },
                    "bcc": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional BCC recipient email addresses (envelope-only).",
                    },
                    "subject": {"type": "string", "description": "Email subject line."},
                    "text_body": {"type": "string", "description": "Plain-text email body."},
                    "html_body": {"type": "string", "description": "Optional HTML email body."},
                    "attachments": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional local file paths to attach.",
                    },
                    "reply_to": {"type": "string", "description": "Optional Reply-To address."},
                    "in_reply_to": {
                        "type": "string",
                        "description": "Optional In-Reply-To Message-ID.",
                    },
                    "references": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional References Message-IDs.",
                    },
                    "headers": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Optional custom headers.",
                    },
                    "idempotency_key": {
                        "type": "string",
                        "description": "Optional caller-supplied deduplication key.",
                    },
                    "allow_missing_attachment": {
                        "type": "boolean",
                        "default": False,
                        "description": "Allow staging even when body mentions an attachment.",
                    },
                },
                "required": ["sender", "to", "subject"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Stage Email in Local Outbox",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "list_outbox",
            "description": (
                "List messages stored in the local SQLite outbox, optionally filtered by status."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["staged", "sent", "cancelled", "failed"],
                        "description": "Optional status filter.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "default": 50,
                        "description": "Maximum number of messages to return.",
                    },
                },
                "additionalProperties": False,
            },
            "annotations": {
                "title": "List Outbox Messages",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "inspect_email",
            "description": (
                "Inspect a staged, sent, failed, or cancelled outbox email including bodies, "
                "attachments, redactions, policy findings, audit trail, and optional raw RFC MIME."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": {
                        "type": "string",
                        "description": "Outbox message ID (e.g. msg_...).",
                    },
                    "include_raw_mime": {
                        "type": "boolean",
                        "default": False,
                        "description": "Include the raw RFC 5322 MIME payload.",
                    },
                },
                "required": ["message_id"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Inspect Outbox Message",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "approve_and_send",
            "description": (
                "Approve a staged email. Defaults to dry-run (live=false), which validates the "
                "envelope without connecting to SMTP. Live SMTP dispatch requires live=true AND "
                "the exact approval_token from the staged outbox record."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": {
                        "type": "string",
                        "description": "Outbox message ID to approve.",
                    },
                    "approval_token": {
                        "type": "string",
                        "description": "Confirmation token required when live=true.",
                    },
                    "approved_by": {
                        "type": "string",
                        "default": "operator",
                        "description": "Name or identifier of the approving human/operator.",
                    },
                    "live": {
                        "type": "boolean",
                        "default": False,
                        "description": "Must be explicitly set to true to dispatch over SMTP.",
                    },
                },
                "required": ["message_id"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Approve and Send Staged Email",
                "readOnlyHint": False,
                "destructiveHint": True,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        },
        {
            "name": "cancel_email",
            "description": "Cancel a staged outbox email so it can no longer be approved or sent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": {"type": "string", "description": "Outbox message ID to cancel."},
                    "reason": {"type": "string", "description": "Optional cancellation reason."},
                },
                "required": ["message_id"],
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Cancel Staged Email",
                "readOnlyHint": False,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "outbox_audit_log",
            "description": "Read immutable audit log events from the local SQLite outbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message_id": {
                        "type": "string",
                        "description": "Optional message ID to filter audit entries.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "default": 100,
                        "description": "Maximum number of audit records to return.",
                    },
                },
                "additionalProperties": False,
            },
            "annotations": {
                "title": "Read Outbox Audit Log",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
    ]


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
        "isError": is_error,
    }


def _require_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise _ParamError(f"Argument {key!r} must be a non-empty string")
    return val


def _optional_str(args: dict[str, Any], key: str, default: str = "") -> str:
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, str):
        raise _ParamError(f"Argument {key!r} must be a string")
    return val


def _optional_str_list(args: dict[str, Any], key: str, required: bool = False) -> list[str]:
    val = args.get(key)
    if val is None:
        if required:
            raise _ParamError(f"Argument {key!r} is required and must be a list of strings")
        return []
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        raise _ParamError(f"Argument {key!r} must be a list of strings")
    if required and not val:
        raise _ParamError(f"Argument {key!r} must contain at least one entry")
    return list(val)


def _optional_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, bool):
        raise _ParamError(f"Argument {key!r} must be a boolean")
    return val


def _optional_int(args: dict[str, Any], key: str, default: int) -> int:
    val = args.get(key)
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise _ParamError(f"Argument {key!r} must be an integer")
    return val


def _optional_str_dict(args: dict[str, Any], key: str) -> dict[str, str]:
    val = args.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in val.items()
    ):
        raise _ParamError(f"Argument {key!r} must be an object mapping strings to strings")
    return dict(val)


class _ParamError(Exception):
    """Internal exception mapped to JSON-RPC INVALID_PARAMS (-32602)."""


class MailOutboxMCPServer:
    """JSON-RPC 2.0 stdio MCP server exposing safe email staging and approval tools."""

    def __init__(self, service: MailOutboxService) -> None:
        self.service = service
        self._tools = _build_tool_definitions()
        self._tool_names = {tool["name"] for tool in self._tools}
        self._initialized = False

    def handle_raw_line(self, line: str) -> dict[str, Any] | None:
        """Parse and dispatch a single JSON-RPC 2.0 line."""
        stripped = line.strip()
        if not stripped:
            return None
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return _jsonrpc_error(None, PARSE_ERROR, f"Parse error: {exc.msg}")
        return self.handle_message(payload)

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        """Handle a parsed JSON-RPC 2.0 message dictionary."""
        if not isinstance(message, dict):
            return _jsonrpc_error(None, INVALID_REQUEST, "Request must be a JSON object")

        has_id = "id" in message
        req_id = message.get("id")

        if message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(
                req_id if has_id else None, INVALID_REQUEST, "jsonrpc must be '2.0'"
            )

        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(
                req_id if has_id else None,
                INVALID_REQUEST,
                "Request must include a non-empty string 'method'",
            )

        params = message.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            if not has_id:
                return None
            return _jsonrpc_error(req_id, INVALID_PARAMS, "params must be a JSON object")

        # Notifications do not receive a response per JSON-RPC 2.0.
        if not has_id or method.startswith("notifications/"):
            if method == "notifications/initialized":
                self._initialized = True
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion")
            negotiated = (
                client_version
                if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": "mail-outbox-mcp",
                        "version": __version__,
                    },
                    "instructions": (
                        "Stage outbound emails via stage_email into the local SQLite outbox. "
                        "Inspect staged messages before calling approve_and_send. Live SMTP "
                        "dispatch requires explicit live=true and the matching approval_token."
                    ),
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": self._tools})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        return _jsonrpc_error(req_id, METHOD_NOT_FOUND, f"Method not found: {method}")

    def _handle_tool_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(req_id, INVALID_PARAMS, "tools/call requires string 'name'")
        if tool_name not in self._tool_names:
            return _jsonrpc_error(req_id, INVALID_PARAMS, f"Unknown tool: {tool_name}")

        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _jsonrpc_error(
                req_id, INVALID_PARAMS, "tools/call 'arguments' must be an object"
            )

        try:
            result_payload = self._dispatch_tool(tool_name, arguments)
            return _jsonrpc_result(req_id, _tool_result(result_payload, is_error=False))
        except _ParamError as exc:
            return _jsonrpc_error(req_id, INVALID_PARAMS, str(exc))
        except PolicyViolationError as exc:
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "error": "policy_violation",
                        "message": str(exc),
                        "findings": [f.to_dict() for f in exc.findings],
                    },
                    is_error=True,
                ),
            )
        except (
            ValidationError,
            MessageNotFoundError,
            ApprovalError,
            SmtpDispatchError,
            OutboxError,
        ) as exc:
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "error": type(exc).__name__,
                        "message": str(exc),
                    },
                    is_error=True,
                ),
            )
        except ValueError as exc:
            return _jsonrpc_result(
                req_id,
                _tool_result({"error": "ValueError", "message": str(exc)}, is_error=True),
            )
        except Exception as exc:  # pragma: no cover - defensive fallback
            return _jsonrpc_error(req_id, INTERNAL_ERROR, f"Internal server error: {exc}")

    def _draft_from_args(self, args: dict[str, Any]) -> EmailDraft:
        return EmailDraft(
            sender=_require_str(args, "sender"),
            to=_optional_str_list(args, "to", required=True),
            cc=_optional_str_list(args, "cc"),
            bcc=_optional_str_list(args, "bcc"),
            subject=_require_str(args, "subject"),
            text_body=_optional_str(args, "text_body"),
            html_body=_optional_str(args, "html_body"),
            reply_to=_optional_str(args, "reply_to") or None,
            in_reply_to=_optional_str(args, "in_reply_to") or None,
            references=_optional_str_list(args, "references"),
            attachments=_optional_str_list(args, "attachments"),
            headers=_optional_str_dict(args, "headers"),
            idempotency_key=_optional_str(args, "idempotency_key") or None,
            allow_missing_attachment=_optional_bool(args, "allow_missing_attachment", False),
        )

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "check_email_policy":
            draft = self._draft_from_args(args)
            evaluation = self.service.check_draft(draft)
            return {
                **evaluation.to_dict(),
                "policy": self.service.policy.to_dict(),
            }

        if name == "stage_email":
            draft = self._draft_from_args(args)
            staged = self.service.stage_email(draft, actor="mcp-agent")
            return staged.to_dict()

        if name == "list_outbox":
            status = _optional_str(args, "status") or None
            if status is not None and status not in {"staged", "sent", "cancelled", "failed"}:
                raise _ParamError(
                    "Argument 'status' must be one of staged, sent, cancelled, failed"
                )
            limit = _optional_int(args, "limit", 50)
            records = self.service.list_messages(status=status, limit=limit)
            return {
                "count": len(records),
                "messages": [r.to_summary() for r in records],
            }

        if name == "inspect_email":
            message_id = _require_str(args, "message_id")
            include_raw = _optional_bool(args, "include_raw_mime", False)
            return self.service.inspect_email(message_id, include_raw_mime=include_raw)

        if name == "approve_and_send":
            message_id = _require_str(args, "message_id")
            token = _optional_str(args, "approval_token") or None
            approved_by = _optional_str(args, "approved_by", "operator")
            live = _optional_bool(args, "live", False)
            result = self.service.approve_and_send(
                message_id=message_id,
                approval_token=token,
                approved_by=approved_by,
                live=live,
            )
            return result.to_dict()

        if name == "cancel_email":
            message_id = _require_str(args, "message_id")
            reason = _optional_str(args, "reason")
            cancelled = self.service.cancel_email(
                message_id=message_id,
                actor="mcp-operator",
                reason=reason,
            )
            return cancelled.to_summary()

        if name == "outbox_audit_log":
            message_id = _optional_str(args, "message_id") or None
            limit = _optional_int(args, "limit", 100)
            entries = self.service.get_audit_log(message_id=message_id, limit=limit)
            return {
                "count": len(entries),
                "entries": [e.to_dict() for e in entries],
            }

        raise _ParamError(f"Unknown tool: {name}")  # pragma: no cover

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        """Run the newline-delimited JSON-RPC 2.0 loop over stdin/stdout."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for raw_line in in_stream:
            response = self.handle_raw_line(raw_line)
            if response is not None:
                out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
                out_stream.flush()
        return 0
