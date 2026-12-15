"""Security guards: address validation, domain policies, attachment checks, secret scrubbing."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from mail_outbox_mcp.models import EmailDraft, GuardFinding, RedactionRecord

_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
_EMAIL_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
_CRLF_RE = re.compile(r"[\r\n\x00]")

_ATTACHMENT_PHRASES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsee\s+(?:the\s+)?attached\b", re.IGNORECASE),
    re.compile(r"\bplease\s+find\s+(?:the\s+)?attached\b", re.IGNORECASE),
    re.compile(r"\battached\s+(?:is|are|herewith|please\s+find)\b", re.IGNORECASE),
    re.compile(r"\b(?:i|we)(?:'ve|'d|\s+have)\s+attached\b", re.IGNORECASE),
    re.compile(r"\b(?:in|within)\s+the\s+attachment(?:s)?\b", re.IGNORECASE),
    re.compile(r"\battachment(?:s)?\s+(?:is|are)\s+included\b", re.IGNORECASE),
    re.compile(
        r"\battached\s+(?:file|document|doc|pdf|report|spreadsheet|csv|deck|slides|archive|zip|invoice|contract|log)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\benclosed\s+(?:file|document|pdf|report|invoice|contract)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bas\s+attached\b", re.IGNORECASE),
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key_pem",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
            re.MULTILINE,
        ),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{20,255}\b"
        ),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,120}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "api_secret_key",
        re.compile(
            r"\b(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,})\b"
        ),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{12,})"),
    ),
    (
        "database_url_credentials",
        re.compile(
            r"(?i)(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s]+)(@)"
        ),
    ),
    (
        "generic_secret_assignment",
        re.compile(
            r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|smtp[_-]?password|aws[_-]?secret[_-]?access[_-]?key)\b\s*[:=]\s*['\"]?)([^\s'\",;]{8,})(['\"]?)"
        ),
    ),
)


class _TextExtractor(HTMLParser):
    """Minimal stdlib HTML-to-plain-text extractor."""

    _SKIP_TAGS = {"script", "style"}
    _BLOCK_TAGS = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"}

    def __init__(self) -> None:
        super().__init__()
        self._chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS:
            self._skip_depth += 1
        elif lower in self._BLOCK_TAGS and self._skip_depth == 0:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif lower in self._BLOCK_TAGS and self._skip_depth == 0:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [line.strip() for line in raw.splitlines()]
        collapsed = "\n".join(line for line in lines if line)
        return collapsed.strip()


def html_to_plain_text(html_content: str) -> str:
    """Convert an HTML fragment into readable plain text."""
    parser = _TextExtractor()
    parser.feed(html_content)
    parser.close()
    return parser.get_text()


@dataclass(frozen=True)
class PolicyConfig:
    """Security policy governing recipient domains, limits, and credential handling."""

    allowlist: tuple[str, ...] = ()
    denylist: tuple[str, ...] = ()
    max_recipients: int = 25
    max_attachment_bytes: int = 10 * 1024 * 1024  # 10 MiB
    block_missing_attachment: bool = True
    scrub_mode: str = "redact"  # "redact" | "block" | "off"

    @classmethod
    def from_env_and_file(
        cls,
        policy_path: str | Path | None = None,
        allowlist_override: list[str] | None = None,
        denylist_override: list[str] | None = None,
        max_recipients_override: int | None = None,
        scrub_mode_override: str | None = None,
    ) -> PolicyConfig:
        data: dict[str, Any] = {}
        env_path = os.environ.get("MAIL_OUTBOX_POLICY_FILE", "").strip()
        resolved_path = Path(policy_path) if policy_path else (Path(env_path) if env_path else None)
        if resolved_path is not None:
            raw = json.loads(resolved_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(f"Policy file must contain a JSON object: {resolved_path}")
            data.update(raw)

        allow = list(data.get("allowlist", []))
        deny = list(data.get("denylist", []))
        env_allow = os.environ.get("MAIL_OUTBOX_ALLOWLIST", "").strip()
        env_deny = os.environ.get("MAIL_OUTBOX_DENYLIST", "").strip()
        if env_allow:
            allow = _split_csv(env_allow)
        if env_deny:
            deny = _split_csv(env_deny)
        if allowlist_override is not None:
            allow = allowlist_override
        if denylist_override is not None:
            deny = denylist_override

        max_recip = int(data.get("max_recipients", 25))
        env_max = os.environ.get("MAIL_OUTBOX_MAX_RECIPIENTS", "").strip()
        if env_max:
            max_recip = int(env_max)
        if max_recipients_override is not None:
            max_recip = max_recipients_override

        max_attach = int(data.get("max_attachment_bytes", 10 * 1024 * 1024))
        block_missing = bool(data.get("block_missing_attachment", True))
        scrub_mode = str(
            scrub_mode_override
            or os.environ.get("MAIL_OUTBOX_SCRUB_MODE", "").strip()
            or data.get("scrub_mode", "redact")
        ).lower()
        if scrub_mode not in {"redact", "block", "off"}:
            raise ValueError(
                f"Invalid scrub_mode {scrub_mode!r}; expected 'redact', 'block', or 'off'"
            )

        return cls(
            allowlist=tuple(_normalize_rule(x) for x in allow if x.strip()),
            denylist=tuple(_normalize_rule(x) for x in deny if x.strip()),
            max_recipients=max_recip,
            max_attachment_bytes=max_attach,
            block_missing_attachment=block_missing,
            scrub_mode=scrub_mode,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowlist": list(self.allowlist),
            "denylist": list(self.denylist),
            "max_recipients": self.max_recipients,
            "max_attachment_bytes": self.max_attachment_bytes,
            "block_missing_attachment": self.block_missing_attachment,
            "scrub_mode": self.scrub_mode,
        }


def _split_csv(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _normalize_rule(rule: str) -> str:
    return rule.strip().lower().lstrip("@")


def validate_email_address(raw: str) -> tuple[str, str]:
    """Validate an email address or 'Display Name <addr@domain>' header value.

    Returns (normalized_email, domain). Raises ValueError if invalid or containing CRLF.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Email address must be a non-empty string")
    if _CRLF_RE.search(raw):
        raise ValueError("Email address contains forbidden CR/LF/NUL characters")

    _, addr = parseaddr(raw.strip())
    addr = addr.strip()
    if not addr or addr.count("@") != 1:
        raise ValueError(f"Invalid email address: {raw!r}")

    local, domain = addr.split("@", 1)
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
    ):
        raise ValueError(f"Invalid local part in email address: {raw!r}")
    if not _EMAIL_LOCAL_RE.match(local):
        raise ValueError(f"Invalid characters in local part: {raw!r}")

    domain_lower = domain.lower()
    if not _EMAIL_DOMAIN_RE.match(domain_lower):
        raise ValueError(f"Invalid domain in email address: {raw!r}")

    return f"{local}@{domain_lower}", domain_lower


def _matches_rule(email_addr: str, domain: str, rule: str) -> bool:
    normalized = _normalize_rule(rule)
    if not normalized:
        return False
    if "@" in normalized:
        return email_addr.lower() == normalized
    if normalized.startswith("*."):
        suffix = normalized[2:]
        return domain == suffix or domain.endswith(f".{suffix}")
    return domain == normalized


def detect_missing_attachments(
    subject: str,
    text_body: str,
    html_body: str,
    attachments: list[str],
) -> list[GuardFinding]:
    """Detect phrases referencing attachments when no files are attached."""
    if attachments:
        return []

    combined_parts = [subject]
    if text_body:
        combined_parts.append(_strip_quoted_lines(text_body))
    if html_body:
        combined_parts.append(_strip_quoted_lines(html_to_plain_text(html_body)))
    corpus = "\n".join(part for part in combined_parts if part)

    matched_phrases: list[str] = []
    for pattern in _ATTACHMENT_PHRASES:
        match = pattern.search(corpus)
        if match:
            phrase = match.group(0).strip()
            if phrase.lower() not in {p.lower() for p in matched_phrases}:
                matched_phrases.append(phrase)

    if not matched_phrases:
        return []

    quoted = ", ".join(f"'{p}'" for p in matched_phrases[:3])
    return [
        GuardFinding(
            code="missing_attachment",
            severity="error",
            message=(
                f"Message references an attachment ({quoted}) but no attachments were provided. "
                "Attach the file or explicitly set allow_missing_attachment=true."
            ),
            target="attachments",
        )
    ]


def _strip_quoted_lines(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(">"))


def _mask_secret(value: str) -> str:
    cleaned = value.strip().replace("\r", "").replace("\n", "")
    if len(cleaned) <= 8:
        return "***"
    return f"{cleaned[:4]}...{cleaned[-2:]}"


def scrub_credentials(text: str, location: str) -> tuple[str, list[RedactionRecord]]:
    """Detect and redact accidental credentials/secrets in a text field."""
    if not text:
        return text, []

    redactions: list[RedactionRecord] = []
    updated = text

    for kind, pattern in _SECRET_PATTERNS:
        replacement_tag = f"[REDACTED:{kind.upper()}]"

        if kind == "bearer_token":

            def _replace_bearer(
                match: re.Match[str], tag: str = replacement_tag, k: str = kind
            ) -> str:
                secret = match.group(2)
                if secret.startswith("[REDACTED:"):
                    return match.group(0)
                redactions.append(
                    RedactionRecord(
                        kind=k,
                        location=location,
                        masked_preview=_mask_secret(secret),
                        replacement=tag,
                    )
                )
                return f"{match.group(1)}{tag}"

            updated = pattern.sub(_replace_bearer, updated)
        elif kind == "database_url_credentials":

            def _replace_db(match: re.Match[str], tag: str = replacement_tag, k: str = kind) -> str:
                secret = match.group(2)
                if secret.startswith("[REDACTED:"):
                    return match.group(0)
                redactions.append(
                    RedactionRecord(
                        kind=k,
                        location=location,
                        masked_preview=_mask_secret(secret),
                        replacement=tag,
                    )
                )
                return f"{match.group(1)}{tag}{match.group(3)}"

            updated = pattern.sub(_replace_db, updated)
        elif kind == "generic_secret_assignment":

            def _replace_generic(
                match: re.Match[str], tag: str = replacement_tag, k: str = kind
            ) -> str:
                secret = match.group(2)
                if secret.startswith("[REDACTED:"):
                    return match.group(0)
                redactions.append(
                    RedactionRecord(
                        kind=k,
                        location=location,
                        masked_preview=_mask_secret(secret),
                        replacement=tag,
                    )
                )
                return f"{match.group(1)}{tag}{match.group(3)}"

            updated = pattern.sub(_replace_generic, updated)
        else:

            def _replace_full(
                match: re.Match[str], tag: str = replacement_tag, k: str = kind
            ) -> str:
                secret = match.group(0)
                redactions.append(
                    RedactionRecord(
                        kind=k,
                        location=location,
                        masked_preview=_mask_secret(secret),
                        replacement=tag,
                    )
                )
                return tag

            updated = pattern.sub(_replace_full, updated)

    return updated, redactions


@dataclass
class PolicyEvaluation:
    """Complete policy check output including scrubbed copies of text fields."""

    allowed: bool
    findings: list[GuardFinding] = field(default_factory=list)
    redactions: list[RedactionRecord] = field(default_factory=list)
    scrubbed_subject: str = ""
    scrubbed_text_body: str = ""
    scrubbed_html_body: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "findings": [f.to_dict() for f in self.findings],
            "redactions": [r.to_dict() for r in self.redactions],
        }


def evaluate_policy(draft: EmailDraft, policy: PolicyConfig) -> PolicyEvaluation:
    """Validate headers, recipients, attachment references, and accidental secrets."""
    findings: list[GuardFinding] = []
    redactions: list[RedactionRecord] = []

    # 1. Sender validation
    try:
        validate_email_address(draft.sender)
    except ValueError as exc:
        findings.append(
            GuardFinding(code="invalid_sender", severity="error", message=str(exc), target="sender")
        )

    # 2. Subject & custom header injection validation
    if not draft.subject or not draft.subject.strip():
        findings.append(
            GuardFinding(
                code="empty_subject",
                severity="error",
                message="Subject must not be empty",
                target="subject",
            )
        )
    elif _CRLF_RE.search(draft.subject):
        findings.append(
            GuardFinding(
                code="header_injection",
                severity="error",
                message="Subject contains forbidden CR/LF/NUL characters",
                target="subject",
            )
        )

    if draft.reply_to:
        try:
            validate_email_address(draft.reply_to)
        except ValueError as exc:
            findings.append(
                GuardFinding(
                    code="invalid_reply_to", severity="error", message=str(exc), target="reply_to"
                )
            )

    if draft.in_reply_to and _CRLF_RE.search(draft.in_reply_to):
        findings.append(
            GuardFinding(
                code="header_injection",
                severity="error",
                message="In-Reply-To contains forbidden CR/LF/NUL characters",
                target="in_reply_to",
            )
        )

    for ref in draft.references:
        if _CRLF_RE.search(ref):
            findings.append(
                GuardFinding(
                    code="header_injection",
                    severity="error",
                    message="References header contains forbidden CR/LF/NUL characters",
                    target="references",
                )
            )
            break

    for h_name, h_val in draft.headers.items():
        if _CRLF_RE.search(h_name) or _CRLF_RE.search(h_val) or ":" in h_name:
            findings.append(
                GuardFinding(
                    code="header_injection",
                    severity="error",
                    message=f"Custom header {h_name!r} contains forbidden characters",
                    target=f"header:{h_name}",
                )
            )

    # 3. Body presence
    if not draft.text_body.strip() and not draft.html_body.strip():
        findings.append(
            GuardFinding(
                code="empty_body",
                severity="error",
                message="At least one of text_body or html_body must be provided",
                target="body",
            )
        )

    # 4. Recipient validation, max recipient cap, denylist, and allowlist
    all_recipients = draft.all_recipients()
    if not draft.to:
        findings.append(
            GuardFinding(
                code="missing_recipients",
                severity="error",
                message="At least one 'to' recipient is required",
                target="to",
            )
        )
    if len(all_recipients) > policy.max_recipients:
        findings.append(
            GuardFinding(
                code="recipient_limit_exceeded",
                severity="error",
                message=(
                    f"Total recipients ({len(all_recipients)}) exceeds policy "
                    f"max_recipients ({policy.max_recipients})"
                ),
                target="recipients",
            )
        )

    for raw_addr in all_recipients:
        try:
            normalized_addr, domain = validate_email_address(raw_addr)
        except ValueError as exc:
            findings.append(
                GuardFinding(
                    code="invalid_recipient",
                    severity="error",
                    message=str(exc),
                    target=raw_addr,
                )
            )
            continue

        if any(_matches_rule(normalized_addr, domain, rule) for rule in policy.denylist):
            findings.append(
                GuardFinding(
                    code="recipient_denied",
                    severity="error",
                    message=f"Recipient {normalized_addr!r} is blocked by policy denylist",
                    target=normalized_addr,
                )
            )
            continue

        if policy.allowlist and not any(
            _matches_rule(normalized_addr, domain, rule) for rule in policy.allowlist
        ):
            findings.append(
                GuardFinding(
                    code="recipient_not_allowlisted",
                    severity="error",
                    message=(
                        f"Recipient {normalized_addr!r} (domain {domain!r}) "
                        "is not in the configured allowlist"
                    ),
                    target=normalized_addr,
                )
            )

    # 5. Missing attachment detection
    missing_findings = detect_missing_attachments(
        subject=draft.subject,
        text_body=draft.text_body,
        html_body=draft.html_body,
        attachments=draft.attachments,
    )
    for finding in missing_findings:
        if draft.allow_missing_attachment or not policy.block_missing_attachment:
            findings.append(
                GuardFinding(
                    code=finding.code,
                    severity="warning",
                    message=finding.message,
                    target=finding.target,
                )
            )
        else:
            findings.append(finding)

    # 6. Credential scrubbing / blocking
    scrubbed_subject = draft.subject
    scrubbed_text = draft.text_body
    scrubbed_html = draft.html_body

    if policy.scrub_mode != "off":
        scrubbed_subject, subj_red = scrub_credentials(draft.subject, "subject")
        scrubbed_text, text_red = scrub_credentials(draft.text_body, "text_body")
        scrubbed_html, html_red = scrub_credentials(draft.html_body, "html_body")
        redactions = [*subj_red, *text_red, *html_red]

        if redactions:
            severity = "error" if policy.scrub_mode == "block" else "warning"
            action = "blocked" if policy.scrub_mode == "block" else "redacted"
            kinds = sorted({r.kind for r in redactions})
            findings.append(
                GuardFinding(
                    code="credential_detected",
                    severity=severity,
                    message=(
                        f"Detected and {action} {len(redactions)} potential credential(s) "
                        f"({', '.join(kinds)})"
                    ),
                    target="body",
                )
            )

    has_errors = any(f.severity == "error" for f in findings)
    return PolicyEvaluation(
        allowed=not has_errors,
        findings=findings,
        redactions=redactions,
        scrubbed_subject=scrubbed_subject,
        scrubbed_text_body=scrubbed_text,
        scrubbed_html_body=scrubbed_html,
    )
