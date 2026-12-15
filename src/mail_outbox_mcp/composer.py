"""RFC-compliant multipart text/HTML/attachment MIME composer and SHA-256 idempotency."""

from __future__ import annotations

import hashlib
import json
import mimetypes
from dataclasses import dataclass
from email import policy as email_policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

from mail_outbox_mcp.guards import html_to_plain_text, validate_email_address
from mail_outbox_mcp.models import AttachmentSpec, EmailDraft, ValidationError


@dataclass(frozen=True)
class ComposedEmail:
    """Composed RFC 5322 / MIME message and deterministic metadata."""

    mime_raw: str
    mime_sha256: str
    message_id_header: str
    attachments: list[AttachmentSpec]
    text_body: str
    html_body: str


def _load_attachments(
    paths: list[str], max_attachment_bytes: int
) -> list[tuple[AttachmentSpec, bytes]]:
    loaded: list[tuple[AttachmentSpec, bytes]] = []
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if not path.exists() or not path.is_file():
            raise ValidationError(f"Attachment file does not exist: {raw_path}")
        size = path.stat().st_size
        if size > max_attachment_bytes:
            raise ValidationError(
                f"Attachment {path.name!r} ({size} bytes) exceeds limit "
                f"({max_attachment_bytes} bytes)"
            )
        payload = path.read_bytes()
        guessed, _ = mimetypes.guess_type(path.name)
        content_type = guessed or "application/octet-stream"
        digest = hashlib.sha256(payload).hexdigest()
        spec = AttachmentSpec(
            filename=path.name,
            path=str(path.resolve()),
            content_type=content_type,
            size_bytes=len(payload),
            sha256=digest,
        )
        loaded.append((spec, payload))
    return loaded


def compute_idempotency_key(
    *,
    sender: str,
    to: list[str],
    cc: list[str],
    bcc: list[str],
    subject: str,
    text_body: str,
    html_body: str,
    attachments: list[AttachmentSpec],
    explicit_key: str | None = None,
) -> str:
    """Compute a canonical SHA-256 idempotency key for an email."""
    if explicit_key and explicit_key.strip():
        return hashlib.sha256(f"explicit:{explicit_key.strip()}".encode()).hexdigest()

    norm_sender, _ = validate_email_address(sender)
    norm_to = sorted(validate_email_address(a)[0] for a in to)
    norm_cc = sorted(validate_email_address(a)[0] for a in cc)
    norm_bcc = sorted(validate_email_address(a)[0] for a in bcc)
    att_fingerprint = sorted((a.filename, a.sha256) for a in attachments)

    canonical = {
        "sender": norm_sender,
        "to": norm_to,
        "cc": norm_cc,
        "bcc": norm_bcc,
        "subject": subject.strip(),
        "text_body": text_body,
        "html_body": html_body,
        "attachments": att_fingerprint,
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compose_mime_message(
    draft: EmailDraft,
    *,
    subject: str | None = None,
    text_body: str | None = None,
    html_body: str | None = None,
    max_attachment_bytes: int = 10 * 1024 * 1024,
) -> ComposedEmail:
    """Compose an RFC 5322 / MIME multipart email message.

    Bcc recipients are intentionally excluded from transmitted MIME headers
    per RFC 5322 and kept solely in the SMTP envelope.
    """
    final_subject = draft.subject if subject is None else subject
    final_text = draft.text_body if text_body is None else text_body
    final_html = draft.html_body if html_body is None else html_body

    if not final_text.strip() and not final_html.strip():
        raise ValidationError("At least one of text_body or html_body must be non-empty")

    _, sender_domain = validate_email_address(draft.sender)
    for recipient in draft.all_recipients():
        validate_email_address(recipient)

    loaded_attachments = _load_attachments(draft.attachments, max_attachment_bytes)

    msg = EmailMessage(policy=email_policy.SMTP)
    msg_id = make_msgid(domain=sender_domain)
    msg["Message-ID"] = msg_id
    msg["Date"] = formatdate(localtime=True)
    msg["From"] = draft.sender.strip()
    msg["To"] = ", ".join(addr.strip() for addr in draft.to)
    if draft.cc:
        msg["Cc"] = ", ".join(addr.strip() for addr in draft.cc)
    msg["Subject"] = final_subject.strip()
    if draft.reply_to:
        msg["Reply-To"] = draft.reply_to.strip()
    if draft.in_reply_to:
        msg["In-Reply-To"] = draft.in_reply_to.strip()
    if draft.references:
        msg["References"] = " ".join(ref.strip() for ref in draft.references if ref.strip())

    reserved_headers = {
        "from",
        "to",
        "cc",
        "bcc",
        "subject",
        "date",
        "message-id",
        "mime-version",
        "content-type",
        "content-transfer-encoding",
    }
    for name, value in draft.headers.items():
        if name.strip().lower() in reserved_headers:
            raise ValidationError(
                f"Header {name!r} is managed automatically and cannot be overridden"
            )
        msg[name.strip()] = value.strip()

    effective_text = final_text if final_text.strip() else html_to_plain_text(final_html)
    msg.set_content(effective_text, subtype="plain", charset="utf-8")
    if final_html.strip():
        msg.add_alternative(final_html, subtype="html", charset="utf-8")

    attachment_specs: list[AttachmentSpec] = []
    for spec, payload in loaded_attachments:
        maintype, subtype = spec.content_type.split("/", 1)
        msg.add_attachment(
            payload,
            maintype=maintype,
            subtype=subtype,
            filename=spec.filename,
        )
        attachment_specs.append(spec)

    mime_raw = msg.as_string()
    mime_sha256 = hashlib.sha256(mime_raw.encode("utf-8")).hexdigest()
    return ComposedEmail(
        mime_raw=mime_raw,
        mime_sha256=mime_sha256,
        message_id_header=msg_id,
        attachments=attachment_specs,
        text_body=effective_text,
        html_body=final_html,
    )
