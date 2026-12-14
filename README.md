# RunbookTriage Agent — Sentry Agent Tracing Demo (`#sentrychallenge`)

An incident-triage AI agent instrumented with **Sentry Agent Tracing** (OpenTelemetry GenAI semantic conventions: `gen_ai.invoke_agent`, `gen_ai.chat`, `gen_ai.execute_tool`) that reproduces three real production agent failure modes and demonstrates how tracing isolates and fixes each one.

## What It Demonstrates

1. **Unbounded Tool Retry Loop (Token Bloat):** Argument mismatch (`service` vs `service_name`) triggers 6 repeated tool calls and balloons prompt context from 369 input tokens to 6,592 input tokens.
2. **Silent Tool Failure:** Swallowing `KeyError` and returning `{}` with `status="ok"` hides a broken runbook lookup from HTTP monitors while the agent proposes a destructive `kubectl delete pod --all` command.
3. **Trace Attribute Privacy Scrubbing:** A built-in `scrub_sensitive_data()` filter strips Bearer tokens, API keys, financial/account identifiers, emails, and local user paths before any Sentry Envelope leaves the process.

## Quick Start (Python 3.11+, Zero External Dependencies)

```bash
# 1. Run all unit tests
python -m unittest discover -s tests -v

# 2. Run offline buggy vs. fixed trace comparison
python src/run_comparison.py

# 3. Send live traces to your own Sentry Explore -> Agents dashboard
# PowerShell:
$env:SENTRY_DSN = "https://<public_key>@<org>.ingest.sentry.io/<project_id>"
python src/run_comparison.py
```

*(Never commit `.env` or real DSN values. Copy `.env.example` locally if needed.)*
