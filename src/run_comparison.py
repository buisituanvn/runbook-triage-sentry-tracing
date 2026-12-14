"""Run side-by-side Buggy vs. Fixed RunbookTriageAgent and print Sentry trace metrics.

Usage:
    # Offline verification (no DSN required):
    python src/run_comparison.py

    # Send real traces to your Sentry Explore -> Agents dashboard:
    $env:SENTRY_DSN="https://<key>@<org>.ingest.sentry.io/<project_id>"
    python src/run_comparison.py
"""

from __future__ import annotations

import json
import os
import platform
import sys

from triage_agent import RunbookTriageAgent


def summarize(mode: str) -> dict:
    agent = RunbookTriageAgent(mode=mode, step_latency_s=0.008)
    result = agent.run(
        service="checkout-api",
        alert_summary="HTTP 503 spike (18.4%) on /v1/orders after 2026.12.13-rc4 deploy",
        conversation_id=f"inc-2026-402-{mode}",
    )
    payload = result.transaction_payload
    total_ms = round((payload["timestamp"] - payload["start_timestamp"]) * 1000.0, 1)
    return {
        "mode": mode,
        "trace_id": payload["contexts"]["trace"]["trace_id"],
        "transport": result.transport,
        "sent_to_sentry": result.sent_to_sentry,
        "span_count": len(payload["spans"]),
        "steps_taken": result.steps_taken,
        "total_input_tokens": result.total_input_tokens,
        "total_output_tokens": result.total_output_tokens,
        "total_tokens": result.total_input_tokens + result.total_output_tokens,
        "estimated_cost_usd": result.estimated_cost_usd,
        "duration_ms": total_ms,
        "error_spans_captured": result.error_spans,
        "runbook_matched": result.runbook_matched,
        "leaked_secret_detected": result.leaked_secret_detected,
        "recommended_action": result.recommended_action,
    }


def main() -> None:
    dsn_configured = bool(os.environ.get("SENTRY_DSN", "").strip())
    buggy = summarize("buggy")
    fixed = summarize("fixed")

    token_reduction_pct = round(
        (1.0 - (fixed["total_tokens"] / buggy["total_tokens"])) * 100.0, 1
    )
    span_reduction_pct = round(
        (1.0 - (fixed["span_count"] / buggy["span_count"])) * 100.0, 1
    )

    output = {
        "environment": {
            "python": sys.version.split()[0],
            "os": f"{platform.system()} {platform.release()}",
            "sentry_dsn_configured": dsn_configured,
        },
        "comparison": [buggy, fixed],
        "deltas": {
            "token_reduction_pct": token_reduction_pct,
            "span_reduction_pct": span_reduction_pct,
            "secret_leak_eliminated": buggy["leaked_secret_detected"] and not fixed["leaked_secret_detected"],
        },
    }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
