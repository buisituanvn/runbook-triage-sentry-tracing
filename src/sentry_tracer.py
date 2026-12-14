"""OpenTelemetry GenAI / Sentry Agent Tracing instrumentation & PII scrubber.

Supports three execution paths cleanly:
1. Official `sentry_sdk` transport when `SENTRY_DSN` is set AND `sentry_sdk` is installed:
   - Initializes a scoped Sentry Client with a mandatory `before_send_transaction`
     Zero-Trust PII/financial scrubber and emits `gen_ai.invoke_agent`,
     `gen_ai.chat`, and `gen_ai.execute_tool` spans.
2. Zero-dependency Sentry Envelope v7 HTTP transmitter when `SENTRY_DSN` is set
   and `sentry_sdk` is not installed:
   - Uses Python stdlib `urllib.request` to POST standard Sentry transactions to
     `/api/{project_id}/envelope/`, catching HTTP/network errors safely without
     leaking DSN keys in error strings.
3. Offline / CI mode when `SENTRY_DSN` is empty:
   - Builds the exact Sentry transaction payload in memory so tests and local
     comparisons verify every span, token counter, latency, and scrubber rule
     deterministically without network access.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, Iterator, List, Optional

# Patterns scrubbed from span data, descriptions, and transaction names before emission.
_SCRUB_PATTERNS: List[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"https?://[A-Za-z0-9]{12,}@[^/\s\"']+\.sentry\.io(?::\d+)?/\d+", re.IGNORECASE),
        "[REDACTED_SENTRY_DSN]",
    ),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]{8,}", re.IGNORECASE), "Bearer [REDACTED]"),
    (
        re.compile(r"\b(?:sk|pk|gh[pousr]|xox[baprs]|AIza|AKIA|sntrys)[-_A-Za-z0-9]{12,}\b"),
        "[REDACTED_API_KEY]",
    ),
    # IBAN (strict uppercase ISO-3166 country code + 2 check digits; avoids lowercase hex UUIDs)
    (
        re.compile(
            r"(?:(?:IBAN|iban)[\s:=#-]*|(?<![A-Za-z0-9]))[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b"
        ),
        "[REDACTED_IBAN]",
    ),
    # Bank / account / card / Vietnamese STK identifiers (also matches snake_case like bank_account=...)
    (
        re.compile(
            r"(?:bank[_\s-]?)?(?:account|acct|routing|card|swift|stk|so[_\s-]?tk)[_\s:=#-]*[0-9\- ]{8,24}\b",
            re.IGNORECASE,
        ),
        "[REDACTED_FINANCIAL_ID]",
    ),
    (re.compile(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b"), "[REDACTED_CARD]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (
        re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s\"']+|/Users/[^/\s\"']+|/home/[^/\s\"']+)"),
        "[REDACTED_LOCAL_PATH]",
    ),
]


def scrub_sensitive_data(value: Any) -> Any:
    """Recursively redact secrets, financial/bank IDs, IBANs, DSNs, emails, and local paths."""
    if isinstance(value, str):
        sanitized = value
        for pattern, replacement in _SCRUB_PATTERNS:
            sanitized = pattern.sub(replacement, sanitized)
        return sanitized
    if isinstance(value, dict):
        return {
            (scrub_sensitive_data(k) if isinstance(k, str) else k): scrub_sensitive_data(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [scrub_sensitive_data(v) for v in value]
    if isinstance(value, tuple):
        return tuple(scrub_sensitive_data(v) for v in value)
    return value


def contains_sensitive_data(value: Any) -> bool:
    """Return True if any sensitive token, bank/financial ID, email, DSN, or local path appears."""
    if isinstance(value, str):
        return any(pattern.search(value) for pattern, _ in _SCRUB_PATTERNS)
    if isinstance(value, dict):
        return any(
            (isinstance(k, str) and contains_sensitive_data(k)) or contains_sensitive_data(v)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple, set)):
        return any(contains_sensitive_data(v) for v in value)
    return False


def parse_sentry_dsn(dsn: str) -> tuple[str, str, str]:
    """Parse a Sentry DSN into (envelope_url, public_key, project_id)."""
    parsed = urllib.parse.urlparse(dsn.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or not parsed.username:
        raise ValueError("Invalid Sentry DSN format")
    path_parts = [p for p in parsed.path.split("/") if p]
    if not path_parts:
        raise ValueError("Sentry DSN is missing project_id")
    project_id = path_parts[-1]
    prefix = "/" + "/".join(path_parts[:-1]) if len(path_parts) > 1 else ""
    port = f":{parsed.port}" if parsed.port else ""
    envelope_url = f"{parsed.scheme}://{parsed.hostname}{port}{prefix}/api/{project_id}/envelope/"
    return envelope_url, parsed.username, project_id


@dataclass
class AgentSpan:
    span_id: str
    trace_id: str
    parent_span_id: Optional[str]
    op: str
    description: str
    start_timestamp: float
    timestamp: float = 0.0
    status: str = "ok"
    data: Dict[str, Any] = field(default_factory=dict)

    @property
    def duration_ms(self) -> float:
        return max(0.0, (self.timestamp - self.start_timestamp) * 1000.0)

    def set_data(self, key: str, value: Any) -> None:
        self.data[key] = value

    def set_status(self, status: str) -> None:
        self.status = status

    def to_sentry_dict(self, scrub: bool = True) -> Dict[str, Any]:
        payload_data = scrub_sensitive_data(self.data) if scrub else dict(self.data)
        desc = scrub_sensitive_data(self.description) if scrub else self.description
        return {
            "span_id": self.span_id,
            "trace_id": self.trace_id,
            "parent_span_id": self.parent_span_id,
            "op": self.op,
            "description": desc,
            "start_timestamp": round(self.start_timestamp, 6),
            "timestamp": round(self.timestamp, 6),
            "status": self.status,
            "data": payload_data,
        }


class AgentTracer:
    """Hierarchical Sentry Agent Tracer conforming to OTel GenAI conventions."""

    def __init__(
        self,
        dsn: Optional[str] = None,
        environment: str = "development",
        release: str = "runbook-triage-agent@1.0.0",
        scrub_enabled: bool = True,
        prefer_sentry_sdk: bool = True,
    ) -> None:
        self.dsn = (dsn if dsn is not None else os.environ.get("SENTRY_DSN", "")).strip()
        self.environment = environment
        self.release = release
        self.scrub_enabled = scrub_enabled
        self.prefer_sentry_sdk = prefer_sentry_sdk

        self.trace_id = uuid.uuid4().hex
        self.root_span: Optional[AgentSpan] = None
        self.spans: List[AgentSpan] = []
        self._stack: List[AgentSpan] = []

    @contextmanager
    def start_agent_transaction(
        self, agent_name: str, conversation_id: str
    ) -> Iterator[AgentSpan]:
        # Reset per-transaction state so reusing a tracer never bleeds spans across runs
        self.trace_id = uuid.uuid4().hex
        self.spans = []
        self._stack = []

        span = AgentSpan(
            span_id=uuid.uuid4().hex[:16],
            trace_id=self.trace_id,
            parent_span_id=None,
            op="gen_ai.invoke_agent",
            description=f"invoke_agent {agent_name}",
            start_timestamp=time.time(),
            data={
                "gen_ai.operation.name": "invoke_agent",
                "gen_ai.agent.name": agent_name,
                "gen_ai.conversation.id": conversation_id,
            },
        )
        self.root_span = span
        self._stack.append(span)
        try:
            yield span
        except Exception as exc:
            span.set_status("internal_error")
            span.set_data("error.type", type(exc).__name__)
            span.set_data("error.message", str(exc))
            raise
        finally:
            span.timestamp = time.time()
            self._stack.pop()

    @contextmanager
    def start_span(
        self, op: str, description: str, data: Optional[Dict[str, Any]] = None
    ) -> Iterator[AgentSpan]:
        parent_id = self._stack[-1].span_id if self._stack else None
        span = AgentSpan(
            span_id=uuid.uuid4().hex[:16],
            trace_id=self.trace_id,
            parent_span_id=parent_id,
            op=op,
            description=description,
            start_timestamp=time.time(),
            data=dict(data or {}),
        )
        self._stack.append(span)
        try:
            yield span
        except Exception as exc:
            span.set_status("internal_error")
            span.set_data("error.type", type(exc).__name__)
            span.set_data("error.message", str(exc))
            raise
        finally:
            span.timestamp = time.time()
            self._stack.pop()
            self.spans.append(span)

    def build_transaction_payload(self) -> Dict[str, Any]:
        if self.root_span is None:
            raise RuntimeError("No root agent transaction recorded")
        root_dict = self.root_span.to_sentry_dict(scrub=self.scrub_enabled)
        child_dicts = [s.to_sentry_dict(scrub=self.scrub_enabled) for s in self.spans]
        return {
            "event_id": uuid.uuid4().hex,
            "type": "transaction",
            "transaction": root_dict["description"],
            "platform": "python",
            "environment": self.environment,
            "release": self.release,
            "start_timestamp": root_dict["start_timestamp"],
            "timestamp": root_dict["timestamp"],
            "contexts": {
                "trace": {
                    "trace_id": self.root_span.trace_id,
                    "span_id": self.root_span.span_id,
                    "op": self.root_span.op,
                    "status": self.root_span.status,
                    "data": root_dict["data"],
                }
            },
            "spans": child_dicts,
        }

    def serialize_envelope(self, payload: Dict[str, Any]) -> bytes:
        """Encode a Sentry Envelope v7 body ready for POST /api/{project}/envelope/."""
        header = {
            "event_id": payload["event_id"],
            "sent_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "sdk": {"name": "sentry.python.agent-tracing-demo", "version": "1.1.0"},
        }
        if self.dsn:
            header["dsn"] = self.dsn
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        item_header = {"type": "transaction", "length": len(body_bytes)}
        lines = [
            json.dumps(header, separators=(",", ":")).encode("utf-8"),
            json.dumps(item_header, separators=(",", ":")).encode("utf-8"),
            body_bytes,
        ]
        return b"\n".join(lines) + b"\n"

    def _flush_via_official_sdk(self, payload: Dict[str, Any], timeout_s: float) -> Optional[Dict[str, Any]]:
        """Transmit via official `sentry_sdk` if installed; returns None if unavailable."""
        if not self.prefer_sentry_sdk:
            return None
        try:
            import sentry_sdk  # type: ignore[import-not-found]
        except ImportError:
            return None

        def _before_send_tx(event: Dict[str, Any], _hint: Any) -> Dict[str, Any]:
            return scrub_sensitive_data(event) if self.scrub_enabled else event

        client = sentry_sdk.Client(
            dsn=self.dsn,
            environment=self.environment,
            release=self.release,
            traces_sample_rate=1.0,
            before_send_transaction=_before_send_tx,
        )
        try:
            client.capture_event(payload)
            client.flush(timeout=timeout_s)
        finally:
            client.close(timeout=timeout_s)

        return {
            "sent": True,
            "transport": "sentry_sdk",
            "status_code": 200,
            "payload": payload,
        }

    def flush(self, timeout_s: float = 5.0) -> Dict[str, Any]:
        """Transmit transaction to Sentry if `SENTRY_DSN` is set; always return payload."""
        payload = self.build_transaction_payload()
        if not self.dsn:
            return {"sent": False, "transport": "offline", "payload": payload}

        # Validate DSN upfront so malformed env vars fail clearly
        envelope_url, public_key, _ = parse_sentry_dsn(self.dsn)

        sdk_result = self._flush_via_official_sdk(payload, timeout_s=timeout_s)
        if sdk_result is not None:
            return sdk_result

        envelope = self.serialize_envelope(payload)
        auth_header = (
            f"Sentry sentry_version=7, sentry_client=agent-tracing-demo/1.1.0, "
            f"sentry_key={public_key}"
        )
        req = urllib.request.Request(
            envelope_url,
            data=envelope,
            headers={
                "Content-Type": "application/x-sentry-envelope",
                "X-Sentry-Auth": auth_header,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return {
                    "sent": True,
                    "transport": "sentry_envelope_v7",
                    "status_code": resp.status,
                    "payload": payload,
                }
        except urllib.error.HTTPError as exc:
            return {
                "sent": False,
                "transport": "sentry_envelope_v7",
                "status_code": exc.code,
                "error": scrub_sensitive_data(f"HTTP {exc.code}: {exc.reason}"),
                "payload": payload,
            }
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {
                "sent": False,
                "transport": "sentry_envelope_v7",
                "status_code": None,
                "error": scrub_sensitive_data(str(exc)),
                "payload": payload,
            }
