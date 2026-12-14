---
title: "Tracing an Incident Triage AI Agent with Sentry: Catching a 93.6% Token-Bloat Loop, a Silent Tool Failure, and a Trace PII Leak"
published: false
description: "How OpenTelemetry GenAI spans in Sentry Agent Tracing uncovered three production-style failures in an incident triage agent and cut token usage from 6,729 down to 432."
tags: sentrychallenge, ai, observability, python
---

*This is a submission for the [Sentry Agent Tracing Challenge](https://dev.to/challenges).*

## What I Built

An incident triage agent returned a recommendation in 146 milliseconds without raising a single unhandled exception. From standard APM charts, the service looked green. Inside the response, however, the agent had burned 6,729 tokens across 17 spans, leaked a synthetic Bearer token and account ID from service logs into telemetry attributes, and recommended `kubectl delete pod --all -n prod` because its runbook lookup had silently failed.

Traditional request-level monitoring cannot tell you *why* an agent spent 15x more tokens on one alert than another, or why a tool call succeeded at the HTTP layer while returning empty data. I built **RunbookTriageAgent** (`https://github.com/buisituanvn/runbook-triage-sentry-tracing`), a reproducible Python 3.13 incident-triage agent that handles an incoming production alert (`HTTP 503 spike (18.4%) on /v1/orders after 2026.12.13-rc4 deploy`) through two tools:

- `fetch_service_logs`: pulls recent error lines for a target service.
- `lookup_runbook`: maps an incident signature to a verified rollback runbook (`RB-402`).

The repository runs side-by-side in `mode="buggy"` and `mode="fixed"`, instrumented with **Sentry Agent Tracing** so every failure and fix is visible in the exact same trace waterfall.

## Demo

Full repository (zero third-party dependencies required): `https://github.com/buisituanvn/runbook-triage-sentry-tracing`

```bash
python -m unittest discover -s tests -v
python src/run_comparison.py
```

Set `SENTRY_DSN` in your shell environment to stream both transactions directly to **Sentry Explore -> Agents**:

> `[ANH_CHEN_ANH_CHUP_1: Waterfall trace cua mode="buggy" hien 17 spans va 6 invalid_argument loops trong Sentry Explore -> Agents]`
>
> `[ANH_CHEN_ANH_CHUP_2: Waterfall trace cua mode="fixed" hien 7 spans, span not_found tu sua loi, va thuoc tinh [REDACTED] da loc sach]`

## How I Traced My Agent with Sentry

In `src/sentry_tracer.py`, `AgentTracer` instruments every agent turn, model call, and tool execution using OpenTelemetry GenAI semantic conventions (`gen_ai.invoke_agent`, `gen_ai.chat`, `gen_ai.execute_tool`):

- **Root transaction (`gen_ai.invoke_agent`):** Tagged with `gen_ai.agent.name` and `gen_ai.conversation.id` to group the full multi-step incident triage session.
- **Model spans (`gen_ai.chat`):** Records `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.input.messages`, and `gen_ai.output.messages`.
- **Tool spans (`gen_ai.execute_tool`):** Emits both `gen_ai.tool.arguments` / `gen_ai.tool.result` and OTel `gen_ai.tool.call.*` attributes alongside explicit span status (`ok`, `invalid_argument`, `not_found`).
- **Dual transport with mandatory scrubbing:** When `SENTRY_DSN` is present in the environment, `AgentTracer.flush()` transmits via official `sentry_sdk` if installed (enforcing a `before_send_transaction` scrubber) or falls back to a zero-dependency Sentry Envelope v7 POST to `/api/{project_id}/envelope/`.

```python
with self.tracer.start_agent_transaction("RunbookTriageAgent", conversation_id) as root:
    root.set_data("agent.mode", self.mode)
    # Child spans emit gen_ai.chat and gen_ai.execute_tool under this trace_id
```

## What the Traces Showed

Running `python src/run_comparison.py` against `mode="buggy"` surfaced three distinct failure patterns immediately in the span waterfall:

### 1. Unbounded Tool Retry Loop Causing 93.6% Token Waste
In the span timeline, six consecutive `execute_tool fetch_service_logs` spans fired with `status="invalid_argument"` because the agent passed `{"service": "checkout-api"}` instead of the required `service_name` key. Worse, every retry appended the verbose validation error back into `messages`. Input tokens grew quadratically turn over turn, reaching **6,592 input tokens** (6,729 total tokens) and **17 spans** for a single alert.

### 2. Silent Tool Failure Behind an `ok` Span
After finally retrieving logs, the agent queried `lookup_runbook` with `incident_code="db_pool"` instead of `"db_pool_exhaustion"`. The buggy tool handler caught `KeyError` and returned `{}` without marking the span as failed:

```python
except KeyError:
    if self.mode == "buggy":
        empty = {}
        span.set_data("gen_ai.tool.call.result", json.dumps(empty))
        return empty, True
```

Because `status` stayed `"ok"`, error-rate alerts never fired. Looking at the `gen_ai.tool.call.result` attribute inside the Sentry trace showed `{}` right before the final `gen_ai.chat` span fabricated a destructive pod-deletion command.

### 3. Sensitive Log Data Leaking into Trace Attributes
Service logs often contain debug headers or customer identifiers. With payload scrubbing disabled in `buggy` mode, the raw log line containing a synthetic Bearer token and account number copied straight into `gen_ai.tool.call.result`. Turning on full prompt/tool capture without a scrubber turns your observability pipeline into a data-leak vector.

### How I Fixed All Three Bugs (`mode="fixed"`)

1. **Schema validation + repeat guard + context compaction:** Validated tool arguments (`{"service_name": service, "limit": 20}`), added a per-signature `max_tool_repeats = 2` breaker, and summarized log lines before appending them to conversation memory.
2. **Explicit span failure status + structured recovery hint:** Replaced the silent `{}` fallback with `span.set_status("not_found")` and returned `available_codes` in the tool response so the agent self-corrected on the next turn (`db_pool` -> `db_pool_exhaustion`) while preserving full failure visibility in Sentry.
3. **Mandatory Zero-Trust span scrubber (`scrub_sensitive_data`):** Applied regex redaction across every nested span attribute, dict key, span description, and transaction name before serialization, stripping Bearer tokens, API keys, bank/financial IDs (`account`, `bank_account`, `stk`, IBANs, 16-digit cards), Sentry DSNs, emails, and local machine paths.

### Before vs. After Trace Comparison

Measured directly on Python 3.13.13 (Windows 11) via `python src/run_comparison.py` (11/11 unit tests passing in `tests/test_triage_agent.py`):

| Metric | `buggy` Mode | `fixed` Mode | Change |
|---|---:|---:|---:|
| Total Spans | 17 | 7 | **-58.8%** |
| Agent Steps | 9 | 4 | **-55.6%** |
| Input Tokens | 6,592 | 369 | **-94.4%** |
| Output Tokens | 137 | 63 | **-54.0%** |
| **Total Tokens** | **6,729** | **432** | **-93.6%** |
| Estimated Cost (`gpt-4o-mini`) | $0.001071 | $0.000093 | **-91.3%** |
| End-to-End Duration | 145.6 ms | 60.5 ms | **-58.4%** |
| Error Spans Captured | 6 (runbook miss hidden) | 1 (`not_found` visible) | Silent failure eliminated |
| Runbook Matched Safely | `false` (destructive cmd) | `true` (`RB-402` rollback) | Safe remediation verified |
| Secret Leak in Trace | `true` | `false` | **Eliminated** |

## Trade-Offs & Practical Caveats

- **Regex scrubbing is defense-in-depth, not magic:** `scrub_sensitive_data()` catches common token, card, account, email, and path formats, but custom internal IDs still need domain-specific patterns and allow-listed tool outputs.
- **Compacting tool output trades verbosity for cost:** Summarizing log lines cut input tokens by 94.4%, but over-aggressive summarization can hide rare stack frames if you strip error codes prematurely. Keep raw logs in your log store and pass structured summaries + log IDs into prompts.
- **Sample rates in high-volume production:** Setting `traces_sample_rate=1.0` works for debugging and staging; in production, sample healthy agent runs dynamically while retaining 100% of traces where any `gen_ai.execute_tool` span ends with a non-`ok` status or exceeds your token budget.
