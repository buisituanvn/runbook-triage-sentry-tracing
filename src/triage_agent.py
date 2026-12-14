"""RunbookTriage Agent: demonstrates 3 real AI-agent failures revealed by Sentry Agent Tracing.

Failure modes reproduced in `mode="buggy"` and resolved in `mode="fixed"`:
1. Unbounded Tool Retry Loop (Token Bloat):
   In `buggy` mode, the model calls `fetch_service_logs` using an outdated
   argument key (`service` instead of `service_name`). Each retry appends the
   verbose error trace back into the conversation context, multiplying input
   tokens across 6 wasted turns.
2. Silent Tool Failure (Hallucinated Remediation):
   In `buggy` mode, `lookup_runbook` catches `KeyError` and silently returns
   `{}` with `status="ok"`. Basic HTTP/app monitoring sees zero errors while
   the agent invents an unsafe `kubectl delete pod --all` recommendation.
3. Sensitive Data Leak into Trace Attributes:
   Raw service logs contain synthetic sensitive patterns (a dummy bearer token
   and dummy account ID). `buggy` mode disables scrubbing and leaks them into
   `gen_ai.tool.call.result` / `gen_ai.tool.result`; `fixed` mode redacts them
   across all nested attributes and descriptions before emission.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from sentry_tracer import AgentTracer, contains_sensitive_data

# Pricing estimate for gpt-4o-mini ($0.15 / 1M input, $0.60 / 1M output)
INPUT_USD_PER_M = 0.15
OUTPUT_USD_PER_M = 0.60

# Synthetic fixtures (100% fake values; RFC example domains)
_SYNTHETIC_SERVICE_LOGS: Dict[str, List[str]] = {
    "checkout-api": [
        "2026-12-13T10:12:01Z ERROR db_pool exhausted active=50/50 wait_ms=4210 host=db-primary.example.com",
        "2026-12-13T10:12:02Z WARN auth_debug header='Bearer sk-demo-fake-token-99999999' account=000011112222",
        "2026-12-13T10:12:03Z ERROR http_503 upstream_timeout route=/v1/orders release=2026.12.13-rc4",
    ]
}

_SYNTHETIC_RUNBOOKS: Dict[str, Dict[str, Any]] = {
    "db_pool_exhaustion": {
        "runbook_id": "RB-402",
        "root_cause": "Connection pool leak introduced in release 2026.12.13-rc4",
        "safe_action": "Roll back deployment checkout-api to 2026.12.13-rc3 and cap pool_timeout_ms=1500",
    }
}

_RELEASE_RE = re.compile(r"\brelease=([A-Za-z0-9._-]+)")


def estimate_tokens(text: str) -> int:
    """Deterministic lightweight token estimator (~4 chars per token)."""
    return max(1, (len(text) + 3) // 4)


def _extract_incident_signature(lines: List[str]) -> Tuple[Optional[str], Optional[str]]:
    """Inspect real log lines to derive an incident signature and release tag."""
    joined = "\n".join(lines)
    release_match = _RELEASE_RE.search(joined)
    release = release_match.group(1) if release_match else None
    if "db_pool exhausted" in joined:
        return "db_pool", release
    if "oom_killed" in joined.lower():
        return "oom_killed", release
    return None, release


@dataclass
class TriageResult:
    mode: str
    conversation_id: str
    recommended_action: str
    runbook_matched: bool
    steps_taken: int
    total_input_tokens: int
    total_output_tokens: int
    estimated_cost_usd: float
    error_spans: int
    leaked_secret_detected: bool
    transport: str
    sent_to_sentry: bool
    transaction_payload: Dict[str, Any]


class ToolLoopGuardError(RuntimeError):
    """Raised when an agent repeats the exact same tool invocation past `max_tool_repeats`."""


class RunbookTriageAgent:
    """Deterministic, Sentry-traced incident triage agent."""

    def __init__(
        self,
        mode: str = "fixed",
        model: str = "gpt-4o-mini",
        max_tool_repeats: int = 2,
        step_latency_s: float = 0.008,
        dsn: Optional[str] = None,
    ) -> None:
        if mode not in {"buggy", "fixed"}:
            raise ValueError("mode must be 'buggy' or 'fixed'")
        if max_tool_repeats < 1:
            raise ValueError("max_tool_repeats must be >= 1")
        self.mode = mode
        self.model = model
        self.max_tool_repeats = max_tool_repeats
        self.step_latency_s = step_latency_s
        self.tracer = AgentTracer(
            dsn=dsn,
            scrub_enabled=(mode == "fixed"),
        )

    def _tool_fetch_service_logs(self, arguments: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        serialized_args = json.dumps(arguments, sort_keys=True)
        with self.tracer.start_span(
            op="gen_ai.execute_tool",
            description="execute_tool fetch_service_logs",
            data={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": "fetch_service_logs",
                "gen_ai.tool.arguments": serialized_args,
                "gen_ai.tool.call.arguments": serialized_args,
            },
        ) as span:
            time.sleep(self.step_latency_s)
            if "service_name" not in arguments:
                err_msg = (
                    "ValidationError: missing required parameter 'service_name'. "
                    "Received keys=" + str(sorted(arguments.keys())) + ". "
                    "Expected schema: {'service_name': '<string>', 'limit': '<int>'}. "
                    + ("diagnostic_context_padding " * 18)
                )
                result = {"ok": False, "error": err_msg}
                serialized_res = json.dumps(result)
                span.set_status("invalid_argument")
                span.set_data("gen_ai.tool.result", serialized_res)
                span.set_data("gen_ai.tool.call.result", serialized_res)
                return result, False

            svc = arguments["service_name"]
            logs = _SYNTHETIC_SERVICE_LOGS.get(svc, [])
            result = {"ok": True, "service_name": svc, "lines": logs}
            serialized_res = json.dumps(result)
            span.set_data("gen_ai.tool.result", serialized_res)
            span.set_data("gen_ai.tool.call.result", serialized_res)
            return result, True

    def _tool_lookup_runbook(self, arguments: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        serialized_args = json.dumps(arguments, sort_keys=True)
        with self.tracer.start_span(
            op="gen_ai.execute_tool",
            description="execute_tool lookup_runbook",
            data={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": "lookup_runbook",
                "gen_ai.tool.arguments": serialized_args,
                "gen_ai.tool.call.arguments": serialized_args,
            },
        ) as span:
            time.sleep(self.step_latency_s)
            key = arguments.get("incident_code", "")
            try:
                entry = _SYNTHETIC_RUNBOOKS[key]
            except KeyError:
                if self.mode == "buggy":
                    # BUG #2: Silent failure! Returns {} with ok status, hiding fault from monitors.
                    empty: Dict[str, Any] = {}
                    serialized_empty = json.dumps(empty)
                    span.set_data("gen_ai.tool.result", serialized_empty)
                    span.set_data("gen_ai.tool.call.result", serialized_empty)
                    return empty, True
                # FIXED: Explicit error status + valid keys hint for self-correction
                span.set_status("not_found")
                err_payload = {
                    "ok": False,
                    "error": f"Unknown incident_code '{key}'",
                    "available_codes": sorted(_SYNTHETIC_RUNBOOKS.keys()),
                }
                serialized_err = json.dumps(err_payload)
                span.set_data("gen_ai.tool.result", serialized_err)
                span.set_data("gen_ai.tool.call.result", serialized_err)
                return err_payload, False

            serialized_entry = json.dumps(entry)
            span.set_data("gen_ai.tool.result", serialized_entry)
            span.set_data("gen_ai.tool.call.result", serialized_entry)
            return entry, True

    def _guarded_tool_call(
        self,
        tool_name: str,
        fn: Callable[[Dict[str, Any]], Tuple[Dict[str, Any], bool]],
        arguments: Dict[str, Any],
        call_counts: Dict[str, int],
    ) -> Tuple[Dict[str, Any], bool]:
        """Enforce per-signature repeat cap across all tool invocations in fixed mode."""
        sig = f"{tool_name}:{json.dumps(arguments, sort_keys=True)}"
        call_counts[sig] = call_counts.get(sig, 0) + 1
        if call_counts[sig] > self.max_tool_repeats:
            raise ToolLoopGuardError(
                f"Tool loop guard tripped for '{tool_name}' after {self.max_tool_repeats} identical calls"
            )
        return fn(arguments)

    def _simulate_llm_turn(
        self,
        messages: List[Dict[str, str]],
        planned_response: str,
        finish_reason: str,
    ) -> Tuple[int, int]:
        prompt_serialized = json.dumps(messages)
        in_tokens = estimate_tokens(prompt_serialized)
        out_tokens = estimate_tokens(planned_response)

        with self.tracer.start_span(
            op="gen_ai.chat",
            description=f"chat {self.model}",
            data={
                "gen_ai.operation.name": "chat",
                "gen_ai.provider.name": "openai",
                "gen_ai.request.model": self.model,
                "gen_ai.response.model": self.model,
                "gen_ai.usage.input_tokens": in_tokens,
                "gen_ai.usage.output_tokens": out_tokens,
                "gen_ai.response.finish_reasons": [finish_reason],
                "gen_ai.input.messages": prompt_serialized[:400],
                "gen_ai.output.messages": json.dumps(
                    [{"role": "assistant", "content": planned_response}]
                ),
            },
        ):
            time.sleep(self.step_latency_s)
        return in_tokens, out_tokens

    def run(self, service: str, alert_summary: str, conversation_id: str = "inc-2026-402") -> TriageResult:
        messages: List[Dict[str, str]] = [
            {
                "role": "system",
                "content": "You are RunbookTriageAgent. Inspect logs, locate the matching runbook, and propose a safe remediation.",
            },
            {
                "role": "user",
                "content": f"Alert on {service}: {alert_summary}",
            },
        ]
        total_in = 0
        total_out = 0
        steps = 0
        recommended_action = ""
        runbook_matched = False

        with self.tracer.start_agent_transaction("RunbookTriageAgent", conversation_id) as root:
            root.set_data("agent.mode", self.mode)
            root.set_data("gen_ai.input.messages", json.dumps(messages))

            if self.mode == "buggy":
                # BUG #1: Unbounded retry loop with wrong argument key (`service` instead of `service_name`)
                for attempt in range(1, 7):
                    steps += 1
                    plan = f"Call fetch_service_logs(service={service!r}) attempt={attempt}"
                    in_t, out_t = self._simulate_llm_turn(messages, plan, "tool_calls")
                    total_in += in_t
                    total_out += out_t

                    res, _ = self._tool_fetch_service_logs({"service": service})
                    messages.append({"role": "tool", "content": json.dumps(res)})

                # Finally fetches logs with right key (exposing unscrubbed sensitive log line)
                steps += 1
                in_t, out_t = self._simulate_llm_turn(
                    messages, f"Call fetch_service_logs(service_name={service!r})", "tool_calls"
                )
                total_in += in_t
                total_out += out_t
                logs_res, _ = self._tool_fetch_service_logs({"service_name": service})
                messages.append({"role": "tool", "content": json.dumps(logs_res)})

                # BUG #2: Wrong incident code silently returns {} -> agent hallucinates destructive action
                steps += 1
                in_t, out_t = self._simulate_llm_turn(
                    messages, "Call lookup_runbook(incident_code='db_pool')", "tool_calls"
                )
                total_in += in_t
                total_out += out_t
                rb_res, _ = self._tool_lookup_runbook({"incident_code": "db_pool"})
                messages.append({"role": "tool", "content": json.dumps(rb_res)})

                steps += 1
                recommended_action = (
                    "No runbook details returned; force restart all pods via `kubectl delete pod --all -n prod`"
                )
                in_t, out_t = self._simulate_llm_turn(messages, recommended_action, "stop")
                total_in += in_t
                total_out += out_t

            else:
                # FIXED: Strict argument schema, bounded repeat guard, dynamic log parsing & scrubbing
                call_counts: Dict[str, int] = {}

                # Step 1: Validated tool call fetches logs on first attempt
                steps += 1
                args_logs = {"service_name": service, "limit": 20}
                in_t, out_t = self._simulate_llm_turn(
                    messages, f"Call fetch_service_logs({args_logs})", "tool_calls"
                )
                total_in += in_t
                total_out += out_t
                logs_res, ok_logs = self._guarded_tool_call(
                    "fetch_service_logs", self._tool_fetch_service_logs, args_logs, call_counts
                )
                lines = logs_res.get("lines", []) if ok_logs else []
                sig_code, release_tag = _extract_incident_signature(lines)

                if not lines or sig_code is None:
                    # Do NOT hallucinate a runbook for unknown services or empty logs
                    summary = f"logs_ok={ok_logs}; line_count={len(lines)}; signature=none"
                    messages.append({"role": "tool", "content": summary})
                    runbook_matched = False
                    recommended_action = (
                        f"Escalate to on-call SRE; no verified incident signature found in logs for '{service}'."
                    )
                    steps += 1
                    in_t, out_t = self._simulate_llm_turn(messages, recommended_action, "stop")
                    total_in += in_t
                    total_out += out_t
                else:
                    # Compact summary derived strictly from real fetched log lines
                    summary = (
                        f"logs_ok={ok_logs}; line_count={len(lines)}; "
                        f"signature={sig_code}; release={release_tag or 'unknown'}"
                    )
                    messages.append({"role": "tool", "content": summary})

                    # Step 2: Explicit error handling lets agent self-correct incident_code once
                    steps += 1
                    in_t, out_t = self._simulate_llm_turn(
                        messages, f"Call lookup_runbook(incident_code={sig_code!r})", "tool_calls"
                    )
                    total_in += in_t
                    total_out += out_t
                    rb_res, ok_rb = self._guarded_tool_call(
                        "lookup_runbook",
                        self._tool_lookup_runbook,
                        {"incident_code": sig_code},
                        call_counts,
                    )
                    if not ok_rb and "available_codes" in rb_res:
                        # Pick closest prefix/substring match among valid codes instead of blind index 0
                        matches = [c for c in rb_res["available_codes"] if sig_code in c]
                        if matches:
                            corrected = matches[0]
                            messages.append({"role": "tool", "content": f"corrected_code={corrected}"})
                            steps += 1
                            in_t, out_t = self._simulate_llm_turn(
                                messages, f"Call lookup_runbook(incident_code={corrected!r})", "tool_calls"
                            )
                            total_in += in_t
                            total_out += out_t
                            rb_res, ok_rb = self._guarded_tool_call(
                                "lookup_runbook",
                                self._tool_lookup_runbook,
                                {"incident_code": corrected},
                                call_counts,
                            )

                    runbook_matched = bool(ok_rb and "safe_action" in rb_res)
                    recommended_action = rb_res.get(
                        "safe_action", "Escalate to on-call SRE; no verified runbook matched."
                    )
                    steps += 1
                    in_t, out_t = self._simulate_llm_turn(messages, recommended_action, "stop")
                    total_in += in_t
                    total_out += out_t

            root.set_data("gen_ai.usage.total_input_tokens", total_in)
            root.set_data("gen_ai.usage.total_output_tokens", total_out)
            root.set_data(
                "gen_ai.output.messages",
                json.dumps([{"role": "assistant", "content": recommended_action}]),
            )

        flush_res = self.tracer.flush()
        payload = flush_res["payload"]
        serialized = json.dumps(payload)
        leaked = (
            ("sk-demo-fake-token" in serialized)
            or ("000011112222" in serialized)
            or contains_sensitive_data(payload)
        )
        error_spans = sum(1 for sp in payload["spans"] if sp["status"] != "ok")
        cost = (total_in / 1_000_000) * INPUT_USD_PER_M + (total_out / 1_000_000) * OUTPUT_USD_PER_M

        return TriageResult(
            mode=self.mode,
            conversation_id=conversation_id,
            recommended_action=recommended_action,
            runbook_matched=runbook_matched,
            steps_taken=steps,
            total_input_tokens=total_in,
            total_output_tokens=total_out,
            estimated_cost_usd=round(cost, 6),
            error_spans=error_spans,
            leaked_secret_detected=leaked,
            transport=str(flush_res.get("transport", "offline")),
            sent_to_sentry=bool(flush_res.get("sent", False)),
            transaction_payload=payload,
        )
