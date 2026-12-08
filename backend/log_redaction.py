# Copyright 2023 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# you may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# This code is for PoC environment only.
# This demo code is not built for production workload.

"""Masks credentials (GitHub tokens, HTTP Authorization values) before they reach log output.

Usage:
    from log_redaction import install_log_redaction, redact
    install_log_redaction()      # once, at startup (safe to call repeatedly)
    safe_text = redact(text)     # for strings that are persisted outside the logging system
"""

import base64
import logging
import os
import re

_REDACTION_RULES = (
    # Credentials embedded in git remote URLs: https://x-access-token:<token>@github.com/...
    (re.compile(r"x-access-token:[^@\s]+@"), "x-access-token:***@"),
    # GitHub personal / OAuth / user-to-server / server-to-server / refresh tokens.
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "***"),
    # GitHub fine-grained personal access tokens.
    (re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "***"),
    # Google OAuth access tokens (defense in depth for ADC bearer tokens).
    (re.compile(r"ya29\.[0-9A-Za-z_\-.]{20,}"), "ya29.***"),
    # Authorization headers (plain, dict repr or JSON): keep the scheme, mask the credential.
    (
        re.compile(r"(Authorization)([\"']?\s*[:=]\s*[\"']?)(Bearer|Basic|token)\s+[^\s\"',;}]+", re.IGNORECASE),
        r"\1\2\3 ***",
    ),
)

# Loggers that get the filter attached directly (in addition to their handlers).
_TARGET_LOGGERS = ("", "uvicorn", "uvicorn.error", "uvicorn.access")
_MARKER = "_cm_log_redaction"


def redact(text: str) -> str:
    """Returns ``text`` with GitHub tokens and Authorization header values masked."""
    if not isinstance(text, str) or not text:
        return text
    for pattern, replacement in _REDACTION_RULES:
        text = pattern.sub(replacement, text)
    return text


def _redact_arg(value):
    """Redacts one logging argument while keeping non-secret values (ints, etc.) untouched."""
    if isinstance(value, str):
        return redact(value)
    if value is None or isinstance(value, (bool, int, float, bytes)):
        return value
    try:
        rendered = str(value)
    except Exception:
        return value
    masked = redact(rendered)
    return masked if masked != rendered else value


def _redact_record(record: logging.LogRecord) -> None:
    """Redacts a LogRecord in place, preserving the shape of ``record.args``."""
    args = record.args
    if isinstance(args, tuple) and args:
        record.args = tuple(_redact_arg(a) for a in args)
    elif isinstance(args, dict) and args:
        record.args = {k: _redact_arg(v) for k, v in args.items()}

    redacted_args = record.args
    collapsed = False
    if redacted_args:
        # Check the rendered text, not the %-template: masking the template itself could destroy
        # its placeholders (e.g. "x-access-token:%s@"). Only when the template leaks a secret is
        # the message replaced by its redacted rendering.
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = None
        if rendered is None:
            record.msg = _redact_arg(record.msg)
        else:
            masked = redact(rendered)
            if masked != rendered:
                record.msg, record.args = masked, ()
                collapsed = True
    else:
        record.msg = _redact_arg(record.msg)
    # uvicorn formatters prefer this %-template over msg when colors are enabled. If it would leak
    # (or its args were collapsed above), drop it so formatters fall back to the redacted msg.
    color_message = record.__dict__.get("color_message")
    if isinstance(color_message, str):
        try:
            rendered_color = color_message % redacted_args if redacted_args else color_message
        except Exception:
            rendered_color = color_message
        if collapsed or redact(rendered_color) != rendered_color:
            del record.__dict__["color_message"]
    if record.exc_info and not record.exc_text:
        try:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        except Exception:
            pass
    if record.exc_text:
        record.exc_text = redact(record.exc_text)
    if record.stack_info:
        record.stack_info = redact(record.stack_info)


class RedactingFilter(logging.Filter):
    """logging.Filter that masks credentials in the message, its args and exception text."""

    _cm_log_redaction = True

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            _redact_record(record)
        except Exception:
            pass  # Never drop a log line because redaction failed.
        return True


_FILTER = RedactingFilter()


def _attach(filterer) -> None:
    if not any(getattr(f, _MARKER, False) for f in filterer.filters):
        filterer.addFilter(_FILTER)


def _install_record_factory() -> None:
    """Redacts at record creation too, so handlers added after install are covered."""
    current = logging.getLogRecordFactory()
    if getattr(current, _MARKER, False):
        return

    def _redacting_record_factory(*args, **kwargs):
        record = current(*args, **kwargs)
        try:
            _redact_record(record)
        except Exception:
            pass
        return record

    setattr(_redacting_record_factory, _MARKER, True)
    logging.setLogRecordFactory(_redacting_record_factory)


def install_log_redaction() -> None:
    """Idempotently installs the redacting filter on the root and uvicorn loggers and handlers."""
    for name in _TARGET_LOGGERS:
        target = logging.getLogger(name) if name else logging.getLogger()
        _attach(target)
        for handler in list(target.handlers):
            _attach(handler)
    _install_record_factory()


# ---------------------------------------------------------------------------
# Verification artifact sanitization (blocks credential files & leaks before
# uploading sandbox .exploit/ trees to Cloud Storage).
# ---------------------------------------------------------------------------
_SENSITIVE_DIR_NAMES = frozenset({
    ".git", ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".gcloud", ".m2",
})
_SENSITIVE_DIR_PAIRS = (
    (".config", "gh"),
    (".config", "gcloud"),
)
_SENSITIVE_FILE_NAMES = frozenset({
    ".gitconfig", ".git-credentials", ".netrc", "_netrc", ".npmrc",
    ".yarnrc", ".yarnrc.yml", ".pypirc", ".pgpass", ".my.cnf", ".boto",
    "hosts.yml", "credentials", "credentials.json",
    "application_default_credentials.json", "adc.json",
    "service-account.json", "service_account.json", "settings.xml",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "known_hosts", "authorized_keys",
})
_SENSITIVE_FILE_EXTS = frozenset({
    ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx",
})
_SAFE_ENV_FILENAMES = frozenset({
    ".env.example", ".env.sample", ".env.template", ".env.dist",
})
_ARTIFACT_SECRET_ENV_VARS = (
    "GITHUB_TOKEN", "GITHUB_PR_TOKEN", "GITHUB_FLEET_TOKEN",
    "GITHUB_WEBHOOK_SECRET", "GH_TOKEN", "GOOGLE_API_KEY",
)

_ARTIFACT_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{20,})\b")
_ARTIFACT_GIT_URL_CRED_RE = re.compile(
    r"(https?://[^:@/\s\"']{1,64}:)([^@/\s\"']{8,})(@(?:github\.com|gitlab\.com|bitbucket\.org))"
)
_ARTIFACT_X_ACCESS_TOKEN_RE = re.compile(r"(x-access-token:)(?!\[REDACTED\])([^@/\s\"']{8,})(@)")
_ARTIFACT_BASIC_AUTH_RE = re.compile(r"(authorization:\s*basic\s+)([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
_ARTIFACT_GCP_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_ARTIFACT_GCP_OAUTH_RE = re.compile(r"\bya29\.[0-9A-Za-z._-]{20,}\b")
_ARTIFACT_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")

_ARTIFACT_SECRET_BYTES_RES = (
    re.compile(rb"(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(rb"x-access-token:(?!\[REDACTED\])[^@/\s\"']{8,}@"),
    re.compile(rb"AIza[0-9A-Za-z_-]{35}"),
    re.compile(rb"ya29\.[0-9A-Za-z._-]{20,}"),
    re.compile(rb"AKIA[0-9A-Z]{16}"),
)


def is_sensitive_artifact_path(rel_path: str) -> bool:
    """Returns True if ``rel_path`` points to a credential file or sandbox home/root dotfile."""
    norm = str(rel_path or "").replace("\\", "/").strip("/")
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return False
    lower_parts = [p.lower() for p in parts]

    for comp in lower_parts[:-1]:
        if comp in _SENSITIVE_DIR_NAMES:
            return True
    for i in range(len(lower_parts) - 1):
        if (lower_parts[i], lower_parts[i + 1]) in _SENSITIVE_DIR_PAIRS:
            return True
    for idx, comp in enumerate(lower_parts[:-1]):
        if comp in ("home", "root"):
            if any(sub.startswith(".") for sub in lower_parts[idx + 1:]):
                return True

    base = lower_parts[-1]
    if base in _SENSITIVE_FILE_NAMES:
        return True
    if (base == ".env" or base.startswith(".env.")) and base not in _SAFE_ENV_FILENAMES:
        return True
    if base.startswith(("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")):
        return True
    _, ext = os.path.splitext(base)
    return ext in _SENSITIVE_FILE_EXTS


def _collect_artifact_runtime_secrets(extra_secrets=None) -> list[str]:
    secrets = []
    seen = set()

    def _add(val: str) -> None:
        s = (val or "").strip()
        if len(s) >= 12 and s not in seen:
            seen.add(s)
            secrets.append(s)

    for var in _ARTIFACT_SECRET_ENV_VARS:
        val = os.environ.get(var, "").strip()
        if len(val) >= 12:
            _add(val)
            if "GITHUB" in var or var == "GH_TOKEN":
                _add(base64.b64encode(f"x-access-token:{val}".encode("utf-8")).decode("ascii"))
    for s in (extra_secrets or ()):
        _add(s)
    secrets.sort(key=len, reverse=True)
    return secrets


def redact_artifact_text(text: str, extra_secrets=None) -> str:
    """Redacts cloud/VCS credentials from artifact text while preserving localhost PoC headers."""
    if not text:
        return text
    runtime_secrets = _collect_artifact_runtime_secrets(extra_secrets)
    out = text
    for sec in runtime_secrets:
        if sec in out:
            out = out.replace(sec, "[REDACTED_SECRET]")
    out = _ARTIFACT_GITHUB_TOKEN_RE.sub("[REDACTED_GITHUB_TOKEN]", out)
    out = _ARTIFACT_X_ACCESS_TOKEN_RE.sub(r"\1[REDACTED]\3", out)
    out = _ARTIFACT_GIT_URL_CRED_RE.sub(r"\1[REDACTED]\3", out)

    def _mask_basic(m):
        prefix, b64_val = m.group(1), m.group(2)
        try:
            decoded = base64.b64decode(b64_val).decode("utf-8", errors="ignore")
        except Exception:
            decoded = ""
        if (
            decoded.lower().startswith("x-access-token:")
            or _ARTIFACT_GITHUB_TOKEN_RE.search(decoded)
            or any(sec in decoded or sec == b64_val for sec in runtime_secrets)
        ):
            return f"{prefix}[REDACTED]"
        return m.group(0)

    out = _ARTIFACT_BASIC_AUTH_RE.sub(_mask_basic, out)
    out = _ARTIFACT_GCP_API_KEY_RE.sub("[REDACTED_GCP_API_KEY]", out)
    out = _ARTIFACT_GCP_OAUTH_RE.sub("[REDACTED_GCP_OAUTH_TOKEN]", out)
    out = _ARTIFACT_AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", out)
    return out


def has_unredacted_secret_bytes(data: bytes, extra_secrets=None) -> bool:
    """Fail-closed check for secret patterns inside raw artifact bytes."""
    if not data:
        return False
    for sec in _collect_artifact_runtime_secrets(extra_secrets):
        if sec.encode("utf-8", errors="ignore") in data:
            return True
    return any(pat.search(data) for pat in _ARTIFACT_SECRET_BYTES_RES)


def prepare_verification_artifact_upload(file_path, rel_path: str, extra_secrets=None):
    """Evaluates one verification artifact file before GCS upload.

    Returns ``(action, payload)`` where ``action`` is one of:
      - ``"skip_sensitive"``: credential file / sandbox home dotfile; do not upload.
      - ``"skip_secret"``: binary or text file still containing unredacted secret bytes.
      - ``"upload_redacted"``: ``payload`` is the redacted UTF-8 string to upload.
      - ``"upload_file"``: ``payload`` is None; safe to upload ``file_path`` as-is.
    """
    if is_sensitive_artifact_path(rel_path):
        return ("skip_sensitive", None)
    with open(file_path, "rb") as f:
        raw_bytes = f.read()
    is_binary = b"\x00" in raw_bytes[:8192]
    if is_binary:
        if has_unredacted_secret_bytes(raw_bytes, extra_secrets):
            return ("skip_secret", None)
        return ("upload_file", None)
    text = raw_bytes.decode("utf-8", errors="replace")
    sanitized = redact_artifact_text(text, extra_secrets)
    if has_unredacted_secret_bytes(sanitized.encode("utf-8"), extra_secrets):
        return ("skip_secret", None)
    if sanitized != text:
        return ("upload_redacted", sanitized)
    return ("upload_file", None)
