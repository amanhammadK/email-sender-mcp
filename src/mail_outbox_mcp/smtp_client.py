"""SMTP dispatch client with dry-run default and injectable transport for testing."""

from __future__ import annotations

import smtplib
import ssl
from collections.abc import Callable
from typing import Any

from mail_outbox_mcp.guards import validate_email_address
from mail_outbox_mcp.models import OutboxRecord, SmtpConfig, SmtpDispatchError

SmtpTransport = Callable[[SmtpConfig, str, list[str], bytes], str]


def _default_smtp_transport(
    config: SmtpConfig,
    envelope_sender: str,
    envelope_recipients: list[str],
    raw_bytes: bytes,
) -> str:
    """Transmit a raw RFC 5322 message over SMTP or SMTPS."""
    if not config.is_configured():
        raise SmtpDispatchError(
            "SMTP is not configured. Set SMTP_HOST/SMTP_PORT (or pass --smtp-host/--smtp-port)."
        )

    context = ssl.create_default_context()
    try:
        if config.use_ssl:
            with smtplib.SMTP_SSL(
                config.host,
                config.port,
                timeout=config.timeout_seconds,
                context=context,
            ) as client:
                client.ehlo()
                if config.username:
                    client.login(config.username, config.password or "")
                refused = client.sendmail(envelope_sender, envelope_recipients, raw_bytes)
        else:
            with smtplib.SMTP(
                config.host,
                config.port,
                timeout=config.timeout_seconds,
            ) as client:
                client.ehlo()
                if config.use_tls:
                    client.starttls(context=context)
                    client.ehlo()
                if config.username:
                    client.login(config.username, config.password or "")
                refused = client.sendmail(envelope_sender, envelope_recipients, raw_bytes)
    except (OSError, smtplib.SMTPException) as exc:
        raise SmtpDispatchError(f"SMTP send failed: {exc}") from exc

    if refused:
        refused_summary = ", ".join(f"{addr}: {err}" for addr, err in refused.items())
        raise SmtpDispatchError(f"SMTP server refused recipients: {refused_summary}")

    return f"250 Accepted ({len(envelope_recipients)} recipient(s) via {config.host}:{config.port})"


class SmtpDispatcher:
    """Dispatches staged outbox records via SMTP only when live=True."""

    def __init__(
        self,
        config: SmtpConfig | None = None,
        transport: SmtpTransport | None = None,
    ) -> None:
        self.config = config or SmtpConfig.from_env()
        self._transport = transport or _default_smtp_transport

    def extract_envelope(self, record: OutboxRecord) -> tuple[str, list[str]]:
        """Extract normalized SMTP MAIL FROM and RCPT TO addresses."""
        sender_addr, _ = validate_email_address(record.sender)
        seen: set[str] = set()
        recipients: list[str] = []
        for raw in [*record.to, *record.cc, *record.bcc]:
            addr, _ = validate_email_address(raw)
            if addr not in seen:
                seen.add(addr)
                recipients.append(addr)
        if not recipients:
            raise SmtpDispatchError("Cannot dispatch message with zero recipients")
        return sender_addr, recipients

    def send_live(
        self, record: OutboxRecord, config_override: SmtpConfig | None = None
    ) -> dict[str, Any]:
        """Execute a live SMTP transfer and return structured response metadata."""
        effective_config = config_override or self.config
        envelope_sender, envelope_recipients = self.extract_envelope(record)
        raw_bytes = record.mime_raw.encode("utf-8")
        response_text = self._transport(
            effective_config,
            envelope_sender,
            envelope_recipients,
            raw_bytes,
        )
        return {
            "envelope_sender": envelope_sender,
            "envelope_recipients": envelope_recipients,
            "smtp_host": effective_config.host or None,
            "smtp_port": effective_config.port if effective_config.host else None,
            "smtp_response": response_text,
        }
