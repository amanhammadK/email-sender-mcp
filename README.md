# email-sender-mcp (`mail-outbox-mcp`)

MIME email composer, recipient allowlist guard, and local SQLite outbox MCP server with dry-run approval before SMTP send.

`email-sender-mcp` prevents AI agents from firing unreviewed or malformed emails. Every outbound message passes through recipient allowlist/denylist rules, CRLF header-injection checks, missing-attachment detection ("see attached" with no file), and accidental credential scrubbing before being composed as RFC 5322 / MIME and staged in a local SQLite outbox with a SHA-256 idempotency key. SMTP dispatch never happens during staging; it requires an explicit approval step (`approve_and_send` with `live=true` or `mail-outbox-mcp approve --live --token <token>`).

Zero third-party runtime dependencies. Runs on standard library Python 3.10+.

## Architecture

```
  AI Agent / CLI Caller
           |
           v
  +---------------------------+     JSON-RPC 2.0 over stdio (`serve`)
  |  mail-outbox-mcp          |     or direct CLI subcommands
  +-------------+-------------+
                |
                v
  +---------------------------+
  |  Security & Policy Guard  |  - Domain/address allowlist & denylist
  |                           |  - Max recipient cap & CRLF header check
  |                           |  - Missing-attachment detector
  |                           |  - Credential & secret scrubber
  +-------------+-------------+
                |
                v
  +---------------------------+
  |  RFC 5322 MIME Composer   |  - multipart/alternative (plain + HTML)
  |                           |  - multipart/mixed file attachments
  |                           |  - Bcc stripped from MIME headers
  |                           |  - Canonical SHA-256 idempotency key
  +-------------+-------------+
                |
                v
  +---------------------------+
  |  Local SQLite Outbox      |  - Deduplicated staged messages
  |  (~/.mail-outbox-mcp/     |  - Per-message approval_token
  |   outbox.sqlite3)         |  - Immutable audit_log table
  +-------------+-------------+
                |
        [explicit approval + token + --live]
                |
                v
  +---------------------------+
  |  SMTP Dispatcher          |  - Dry-run default (no socket opened)
  |  (STARTTLS / SMTPS)       |  - Live SMTP send only when approved
  +---------------------------+
```

## Installation

```bash
pip install git+https://github.com/amanhammadK/email-sender-mcp.git
```

Verify the CLI entrypoint:

```bash
mail-outbox-mcp --help
```

## Quick Start (CLI)

### 1. Preflight policy check (no outbox write)

```bash
mail-outbox-mcp --allowlist acme.io check \
  --from bot@acme.io \
  --to eng@acme.io \
  --subject "Q2 deploy summary" \
  --text "All 42 checks passed."
```

Sample output:

```text
Policy check: PASS
```

### 2. Stage an email into the local SQLite outbox

```bash
mail-outbox-mcp --allowlist acme.io stage \
  --from bot@acme.io \
  --to eng@acme.io \
  --bcc audit@acme.io \
  --subject "Release v1.4.0" \
  --text "Deployed cleanly. Build log had AKIAIOSFODNN7EXAMPLE." \
  --html "<p>Deployed cleanly.</p>"
```

Sample output:

```text
Staged message: msg_4f91c2a7e3b0
  Status:          staged
  Idempotency key: 8d2f4e901a7e5c3b...
  Approval token:  9b7a2c61f0e84d31a5c2f90e
  MIME SHA-256:    c34b8a1f02d47b99...
  Recipients:      eng@acme.io
  Redactions:      1 credential(s) scrubbed
  [WARNING] credential_detected: Detected and redacted 1 potential credential(s) (aws_access_key)
```

Re-running the exact same command returns the existing record with `Deduplicated existing message` instead of queuing a duplicate email.

### 3. Inspect, dry-run approve, and live send

```bash
# Inspect staged bodies, redactions, and raw MIME
mail-outbox-mcp show msg_4f91c2a7e3b0 --raw-mime

# Dry-run approval (default: validates envelope without connecting to SMTP)
mail-outbox-mcp approve msg_4f91c2a7e3b0

# Live SMTP dispatch (requires explicit --live and matching --token)
export SMTP_HOST=smtp.example.com
export SMTP_PORT=587
export SMTP_USER=bot@acme.io
export SMTP_PASSWORD=app-password
mail-outbox-mcp approve msg_4f91c2a7e3b0 \
  --token 9b7a2c61f0e84d31a5c2f90e \
  --approved-by aman \
  --live
```

## MCP Server Usage

Start the stdio JSON-RPC 2.0 MCP server:

```bash
mail-outbox-mcp --allowlist acme.io --denylist noreply@acme.io serve
```

Example MCP client configuration (`claude_desktop_config.json` or compatible hosts):

```json
{
  "mcpServers": {
    "mail-outbox": {
      "command": "mail-outbox-mcp",
      "args": ["--allowlist", "acme.io", "serve"],
      "env": {
        "MAIL_OUTBOX_DB": "/path/to/outbox.sqlite3",
        "SMTP_HOST": "smtp.acme.io",
        "SMTP_PORT": "587",
        "SMTP_USER": "bot@acme.io",
        "SMTP_PASSWORD": "app-password"
      }
    }
  }
}
```

### MCP Tools

| Tool | Read-Only | Destructive | Purpose |
| --- | --- | --- | --- |
| `check_email_policy` | Yes | No | Run allowlist/denylist, attachment, header, and secret checks without writing to SQLite |
| `stage_email` | No | No | Validate, scrub secrets, compose RFC MIME, and stage in SQLite with SHA-256 idempotency |
| `list_outbox` | Yes | No | List outbox messages filtered by status (`staged`, `sent`, `cancelled`, `failed`) |
| `inspect_email` | Yes | No | Return full message metadata, bodies, redactions, findings, audit trail, and optional raw MIME |
| `approve_and_send` | No | Yes | Dry-run validate by default (`live=false`); dispatch via SMTP only with `live=true` and `approval_token` |
| `cancel_email` | No | No | Permanently cancel a staged message so it cannot be sent |
| `outbox_audit_log` | Yes | No | Query immutable outbox audit events |

## CLI Reference

### Global Flags

| Flag | Environment Variable | Description |
| --- | --- | --- |
| `--db PATH` | `MAIL_OUTBOX_DB` | SQLite outbox path (default: `~/.mail-outbox-mcp/outbox.sqlite3`) |
| `--policy PATH` | `MAIL_OUTBOX_POLICY_FILE` | JSON policy file (`allowlist`, `denylist`, `max_recipients`, `max_attachment_bytes`, `block_missing_attachment`, `scrub_mode`) |
| `--allowlist RULES` | `MAIL_OUTBOX_ALLOWLIST` | Allowed recipient domains (`acme.io`, `*.acme.io`) or exact addresses |
| `--denylist RULES` | `MAIL_OUTBOX_DENYLIST` | Denied recipient domains or addresses (always overrides allowlist) |
| `--max-recipients N` | `MAIL_OUTBOX_MAX_RECIPIENTS` | Maximum total recipients (`to + cc + bcc`, default: `25`) |
| `--scrub-mode MODE` | `MAIL_OUTBOX_SCRUB_MODE` | Credential handling: `redact` (default), `block`, or `off` |

### Subcommands

| Subcommand | Description |
| --- | --- |
| `check` | Run policy, attachment, and credential checks without writing to SQLite |
| `stage` | Compose MIME and stage message in the local outbox |
| `list` | List outbox records (`--status`, `--limit`, `--json`) |
| `show <id>` | Inspect a message (`--raw-mime`, `--json`) |
| `approve <id>` | Dry-run approve by default; add `--live --token <token>` for SMTP send |
| `cancel <id>` | Cancel a staged message (`--reason`, `--json`) |
| `audit` | View audit log entries (`--message-id`, `--limit`, `--json`) |
| `serve` | Run the stdio JSON-RPC 2.0 MCP server |

### Exit Codes

- `0`: Success
- `1`: Runtime error (message not found, invalid approval token, already sent/cancelled, SMTP failure)
- `2`: Validation or policy violation error (blocked recipient, header injection, missing attachment, malformed input)

## Development & Testing

```bash
pip install -e ".[dev]"
ruff check src tests
ruff format --check src tests
pytest
```

## License

MIT License. See [LICENSE](LICENSE).
