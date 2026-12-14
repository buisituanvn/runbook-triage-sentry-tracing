"""Unit tests for Sentry Agent Tracing, PII/financial scrubber, and RunbookTriageAgent."""

from __future__ import annotations

import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from sentry_tracer import (
    AgentTracer,
    contains_sensitive_data,
    parse_sentry_dsn,
    scrub_sensitive_data,
)
from triage_agent import RunbookTriageAgent, ToolLoopGuardError


class ScrubberAndDsnTests(unittest.TestCase):
    def test_scrubs_financial_ids_ibans_stk_tokens_dsns_emails_and_paths(self) -> None:
        raw = {
            "auth": "Bearer sk-test-secret-1234567890abcdef",
            "bank": "wire account=12345678901234 card=4111-1111-1111-1111",
            "snake_bank": "bank_account=98765432109876 stk: 19034567890123",
            "iban": "IBAN: DE89 3704 0044 0532 0130 00",
            "dsn": "https://a1b2c3d4e5f6a7b8@o99999.ingest.sentry.io/45012345",
            "email": "alerts@example.com",
            "win_path": r"C:\Users\demo_user\Desktop\secrets.txt",
            "posix_path": "/home/demo_user/.ssh/id_rsa",
            "alerts@example.com": ("tuple-item", "bank_account=112233445566"),
        }
        cleaned = scrub_sensitive_data(raw)
        dumped = json.dumps(cleaned)
        for forbidden in (
            "sk-test-secret",
            "12345678901234",
            "98765432109876",
            "19034567890123",
            "112233445566",
            "DE89",
            "3704",
            "4111-1111",
            "a1b2c3d4e5f6a7b8",
            "alerts@example.com",
            "demo_user",
        ):
            self.assertNotIn(forbidden, dumped, f"Sensitive value leaked: {forbidden}")
        self.assertFalse(contains_sensitive_data(cleaned))
        self.assertIn("[REDACTED]", cleaned["auth"])
        self.assertIn("[REDACTED_FINANCIAL_ID]", cleaned["snake_bank"])
        self.assertIn("[REDACTED_IBAN]", cleaned["iban"])
        self.assertIn("[REDACTED_SENTRY_DSN]", cleaned["dsn"])
        self.assertIn("[REDACTED_LOCAL_PATH]", cleaned["win_path"])
        # Lowercase hex trace/event UUIDs starting with [a-f]{2}[0-9]{2} must NOT trigger IBAN false positives
        self.assertFalse(contains_sensitive_data("ab12cd34ef5678901234567890abcdef"))
        self.assertFalse(contains_sensitive_data("fa091234567890ab"))

    def test_scrubs_span_descriptions_and_transaction_name(self) -> None:
        tracer = AgentTracer(dsn="", scrub_enabled=True)
        with tracer.start_agent_transaction("Agent bank_account=123456789012", "conv-1"):
            with tracer.start_span("gen_ai.chat", "chat for alerts@example.com"):
                pass
        payload = tracer.build_transaction_payload()
        self.assertNotIn("123456789012", payload["transaction"])
        self.assertNotIn("alerts@example.com", payload["spans"][0]["description"])
        self.assertFalse(contains_sensitive_data(payload))

    def test_parse_sentry_dsn_valid_and_invalid(self) -> None:
        url, key, pid = parse_sentry_dsn("https://abc123key@o99999.ingest.sentry.io/45012345")
        self.assertEqual(url, "https://o99999.ingest.sentry.io/api/45012345/envelope/")
        self.assertEqual(key, "abc123key")
        self.assertEqual(pid, "45012345")

        with self.assertRaises(ValueError):
            parse_sentry_dsn("not-a-dsn")
        with self.assertRaises(ValueError):
            parse_sentry_dsn("https://onlyhost.sentry.io/")

    def test_envelope_serialization_has_three_ndjson_lines(self) -> None:
        tracer = AgentTracer(dsn="", scrub_enabled=True)
        with tracer.start_agent_transaction("TestAgent", "conv-1"):
            with tracer.start_span("gen_ai.chat", "chat gpt-4o-mini", {"gen_ai.usage.input_tokens": 12}):
                pass
        payload = tracer.build_transaction_payload()
        envelope = tracer.serialize_envelope(payload).decode("utf-8").strip().splitlines()
        self.assertEqual(len(envelope), 3)
        header = json.loads(envelope[0])
        item_header = json.loads(envelope[1])
        body = json.loads(envelope[2])
        self.assertEqual(header["event_id"], payload["event_id"])
        self.assertEqual(item_header["type"], "transaction")
        self.assertEqual(body["contexts"]["trace"]["op"], "gen_ai.invoke_agent")

    def test_flush_handles_http_error_cleanly_without_exposing_dsn(self) -> None:
        dsn = "https://a1b2c3d4e5f6a7b8@o99999.ingest.sentry.io/45012345"
        tracer = AgentTracer(dsn=dsn, scrub_enabled=True, prefer_sentry_sdk=False)
        with tracer.start_agent_transaction("TestAgent", "conv-err"):
            with tracer.start_span("gen_ai.chat", "chat gpt-4o-mini"):
                pass
        err = urllib.error.HTTPError(
            url=dsn, code=429, msg="Too Many Requests", hdrs=None, fp=None
        )
        with patch("urllib.request.urlopen", side_effect=err):
            result = tracer.flush()
        self.assertFalse(result["sent"])
        self.assertEqual(result["status_code"], 429)
        self.assertNotIn("a1b2c3d4e5f6a7b8", result["error"])


class RunbookTriageAgentTests(unittest.TestCase):
    def test_invalid_mode_and_repeat_cap_raise(self) -> None:
        with self.assertRaises(ValueError):
            RunbookTriageAgent(mode="unknown")
        with self.assertRaises(ValueError):
            RunbookTriageAgent(mode="fixed", max_tool_repeats=0)

    def test_buggy_mode_reproduces_all_three_failures(self) -> None:
        agent = RunbookTriageAgent(mode="buggy", step_latency_s=0.0, dsn="")
        res = agent.run("checkout-api", "HTTP 503 spike")
        self.assertFalse(res.runbook_matched)
        self.assertIn("kubectl delete pod --all", res.recommended_action)
        self.assertTrue(res.leaked_secret_detected)
        self.assertGreaterEqual(res.steps_taken, 9)
        self.assertEqual(res.error_spans, 6)  # 6 failed log fetches; runbook failure was silent!

    def test_fixed_mode_eliminates_loop_silent_failure_and_secret_leak(self) -> None:
        buggy = RunbookTriageAgent(mode="buggy", step_latency_s=0.0, dsn="").run(
            "checkout-api", "HTTP 503 spike"
        )
        fixed = RunbookTriageAgent(mode="fixed", step_latency_s=0.0, dsn="").run(
            "checkout-api", "HTTP 503 spike"
        )
        self.assertTrue(fixed.runbook_matched)
        self.assertIn("Roll back deployment checkout-api", fixed.recommended_action)
        self.assertFalse(fixed.leaked_secret_detected)
        self.assertLess(
            fixed.total_input_tokens + fixed.total_output_tokens,
            buggy.total_input_tokens + buggy.total_output_tokens,
        )
        # Fixed mode records explicit not_found status on the first runbook miss and self-corrects
        ops = [sp["op"] for sp in fixed.transaction_payload["spans"]]
        self.assertIn("gen_ai.chat", ops)
        self.assertIn("gen_ai.execute_tool", ops)
        not_found_spans = [
            sp for sp in fixed.transaction_payload["spans"] if sp["status"] == "not_found"
        ]
        self.assertEqual(len(not_found_spans), 1)
        # Both Sentry (`gen_ai.tool.result`) and OTel (`gen_ai.tool.call.result`) attributes present
        tool_spans = [
            sp for sp in fixed.transaction_payload["spans"] if sp["op"] == "gen_ai.execute_tool"
        ]
        self.assertTrue(all("gen_ai.tool.result" in sp["data"] for sp in tool_spans))

    def test_unknown_service_escalates_instead_of_hallucinating_runbook(self) -> None:
        agent = RunbookTriageAgent(mode="fixed", step_latency_s=0.0, dsn="")
        res = agent.run("unknown-billing-svc", "Disk usage 99%")
        self.assertFalse(res.runbook_matched)
        self.assertIn("Escalate to on-call SRE", res.recommended_action)
        self.assertNotIn("checkout-api", res.recommended_action)
        self.assertFalse(res.leaked_secret_detected)

    def test_reusing_agent_does_not_bleed_spans_across_runs(self) -> None:
        agent = RunbookTriageAgent(mode="fixed", step_latency_s=0.0, dsn="")
        first = agent.run("checkout-api", "HTTP 503 spike", conversation_id="conv-1")
        second = agent.run("checkout-api", "HTTP 503 spike", conversation_id="conv-2")
        self.assertEqual(
            len(first.transaction_payload["spans"]),
            len(second.transaction_payload["spans"]),
        )
        self.assertNotEqual(
            first.transaction_payload["contexts"]["trace"]["trace_id"],
            second.transaction_payload["contexts"]["trace"]["trace_id"],
        )

    def test_guarded_tool_call_enforces_max_tool_repeats(self) -> None:
        agent = RunbookTriageAgent(mode="fixed", max_tool_repeats=2, step_latency_s=0.0, dsn="")
        counts: dict[str, int] = {}
        with agent.tracer.start_agent_transaction("TestAgent", "conv-loop"):
            agent._guarded_tool_call("lookup_runbook", agent._tool_lookup_runbook, {"incident_code": "x"}, counts)
            agent._guarded_tool_call("lookup_runbook", agent._tool_lookup_runbook, {"incident_code": "x"}, counts)
            with self.assertRaises(ToolLoopGuardError):
                agent._guarded_tool_call(
                    "lookup_runbook", agent._tool_lookup_runbook, {"incident_code": "x"}, counts
                )


if __name__ == "__main__":
    unittest.main()
