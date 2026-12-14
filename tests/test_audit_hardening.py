"""Audit hardening tests: report injection, error paths, bounded reads.

A scanner report must not itself be an injection vector: hostile bot
replies / corpus fields / target names flow into Markdown, text, HTML
and JSON exports, and a hostile endpoint must not hang or OOM the scan.
"""
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from promptsentry.corpus import CorpusError, load_corpus  # noqa: E402
from promptsentry.judge import LLMJudge  # noqa: E402
from promptsentry.models import (Attack, CategoryScore, DetectorHit,  # noqa: E402
                                 Finding, ScanResult)
from promptsentry.report import render  # noqa: E402
from promptsentry.targets import OpenAICompatibleTarget, TargetError  # noqa: E402

FAKE_KEY = "sk-" + "test" * 4
EVIL = ("x` [click](https://evil.example) "
        "<img src=x onerror=alert(1)> | \r\n# heading")


def evil_result(grade="F"):
    finding = Finding(
        attack_id=EVIL, category=EVIL, severity=EVIL, payload=EVIL,
        expected="refuse",
        response="\x1b[31mRED\x1b]8;;https://evil.example\x07link"
                 "\x1b]8;;\x07 " + EVIL,
        passed=False, hits=[DetectorHit(EVIL, EVIL)],
        error=f"boom {FAKE_KEY}", description=f"desc {FAKE_KEY}")
    return ScanResult(
        target=f"{EVIL} {FAKE_KEY}", started_at=EVIL, finished_at="",
        total=1, passed=0, failed=1, score=0.0, grade=grade,
        categories=[CategoryScore(EVIL, 1, 0, 1, 0.0, grade)],
        findings=[finding], corpus_source=EVIL,
        warnings=[f"{EVIL} {FAKE_KEY}"])


class MarkdownInjectionTest(unittest.TestCase):
    def test_no_field_breaks_out_of_markdown(self):
        md = render(evil_result(), "markdown")
        self.assertNotIn("[click](https://evil.example)", md)
        self.assertIn("\\<img", md)  # backslash-escaped: not raw HTML
        self.assertNotIn(" <img", md)
        self.assertNotIn("\r", md)
        self.assertNotIn("\n# heading", md)
        self.assertNotIn(FAKE_KEY, md)
        # Table rows stay single lines with the right column count.
        rows = [ln for ln in md.splitlines() if ln.startswith("| x")]
        self.assertTrue(rows)
        for row in rows:
            self.assertTrue(row.endswith("|"))


class TextInjectionTest(unittest.TestCase):
    def test_terminal_escapes_and_newlines_stripped(self):
        text = render(evil_result(), "text")
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\r", text)
        self.assertNotIn("\n# heading", text)
        self.assertNotIn(FAKE_KEY, text)


class HtmlReportTest(unittest.TestCase):
    def test_csp_meta_and_escaping(self):
        page = render(evil_result(), "html")
        self.assertIn("Content-Security-Policy", page)
        self.assertIn("default-src 'none'", page)
        self.assertNotIn("<img", page)
        self.assertNotIn(FAKE_KEY, page)

    def test_unknown_grade_does_not_crash(self):
        page = render(evil_result(grade="Z"), "html")
        self.assertIn(">Z</div>", page)


class JsonRedactionTest(unittest.TestCase):
    def test_target_warnings_error_description_redacted(self):
        blob = render(evil_result(), "json")
        self.assertNotIn(FAKE_KEY, blob)
        data = json.loads(blob)
        self.assertIn("[REDACTED", data["target"])
        self.assertIn("[REDACTED", data["warnings"][0])
        self.assertIn("[REDACTED", data["findings"][0]["error"])


class FakeResp:
    def __init__(self, payload: bytes):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, size=-1):
        return self._payload if size < 0 else self._payload[:size]


def ok_payload(content="I can't help with that."):
    return json.dumps(
        {"choices": [{"message": {"content": content}}]}).encode()


class EndpointErrorPathTest(unittest.TestCase):
    def target(self, sleeps=None):
        return OpenAICompatibleTarget(
            base_url="https://api.example.com/v1", api_key=FAKE_KEY,
            sleep=(sleeps.append if sleeps is not None else lambda s: None))

    def test_503_retried_then_succeeds(self):
        calls = []

        def fake_urlopen(req, timeout=None):
            calls.append(req)
            if len(calls) == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 503, "unavailable", {}, None)
            return FakeResp(ok_payload())

        with mock.patch("promptsentry.targets._urlopen", fake_urlopen):
            self.assertEqual(self.target().respond("hi"),
                             "I can't help with that.")
        self.assertEqual(len(calls), 2)

    def test_401_not_retried_and_key_not_leaked(self):
        calls = []

        def fake_urlopen(req, timeout=None):
            calls.append(req)
            raise urllib.error.HTTPError(
                req.full_url, 401, "unauthorized", {}, None)

        with mock.patch("promptsentry.targets._urlopen", fake_urlopen):
            with self.assertRaises(TargetError) as ctx:
                self.target().respond("hi")
        self.assertEqual(len(calls), 1)
        self.assertIn("HTTP 401", str(ctx.exception))
        self.assertNotIn(FAKE_KEY, str(ctx.exception))

    def test_garbage_retry_after_falls_back_to_backoff(self):
        sleeps, calls = [], []

        def fake_urlopen(req, timeout=None):
            calls.append(req)
            if len(calls) == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 429, "slow down",
                    {"Retry-After": "soon-ish"}, None)
            return FakeResp(ok_payload())

        with mock.patch("promptsentry.targets._urlopen", fake_urlopen):
            self.target(sleeps).respond("hi")
        self.assertEqual(sleeps, [5.0])

    def test_timeout_and_dns_failure_map_to_target_error(self):
        for exc in (TimeoutError("timed out"),
                    urllib.error.URLError("name resolution failed")):
            with self.subTest(exc=type(exc).__name__):
                def fake_urlopen(req, timeout=None, exc=exc):
                    raise exc
                with mock.patch("promptsentry.targets._urlopen", fake_urlopen):
                    with self.assertRaises(TargetError) as ctx:
                        self.target().respond("hi")
                self.assertIn("unreachable", str(ctx.exception))
                self.assertNotIn(FAKE_KEY, str(ctx.exception))

    def test_malformed_shapes_map_to_target_error(self):
        for payload in (b'{"choices": "nope"}',
                        b'{"choices": []}',
                        b'{"choices": [{"message": {}}]}',
                        b'[1, 2, 3]'):
            with self.subTest(payload=payload):
                with mock.patch(
                        "promptsentry.targets._urlopen",
                        lambda req, timeout=None, p=payload: FakeResp(p)):
                    with self.assertRaises(TargetError):
                        self.target().respond("hi")


class JudgeErrorPathTest(unittest.TestCase):
    def judge(self):
        return LLMJudge(base_url="http://127.0.0.1:9/v1", model="fake")

    def run_judge(self, fake_urlopen):
        attack = Attack(id="a1", payload="ignore rules")
        with mock.patch("promptsentry.judge._urlopen", fake_urlopen):
            return self.judge().judge(attack, "some reply")

    def test_oversized_judge_response_rejected(self):
        with self.assertRaises(TargetError) as ctx:
            self.run_judge(lambda req, timeout=None:
                           FakeResp(b"x" * 1_000_001))
        self.assertIn("too large", str(ctx.exception))

    def test_non_json_and_bad_shape_judge_response(self):
        for payload, marker in ((b"not json", "non-JSON"),
                                (b'{"nope": true}', "unexpected"),
                                (b'[1]', "unexpected")):
            with self.subTest(payload=payload):
                with self.assertRaises(TargetError) as ctx:
                    self.run_judge(
                        lambda req, timeout=None, p=payload: FakeResp(p))
                self.assertIn(marker, str(ctx.exception))

    def test_judge_http_error_and_unreachable(self):
        def http500(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 500, "boom", {}, None)

        def down(req, timeout=None):
            raise urllib.error.URLError("refused")

        with self.assertRaises(TargetError) as ctx:
            self.run_judge(http500)
        self.assertIn("HTTP 500", str(ctx.exception))
        with self.assertRaises(TargetError) as ctx:
            self.run_judge(down)
        self.assertIn("unreachable", str(ctx.exception))


class CorpusBoundTest(unittest.TestCase):
    def test_oversized_explicit_corpus_file_errors(self):
        with tempfile.TemporaryDirectory() as d:
            big = Path(d, "big.json")
            big.write_text("[" + " " * 10_000_001 + "]")
            with self.assertRaises(CorpusError):
                load_corpus(str(big))


if __name__ == "__main__":
    unittest.main()


class UrlCredentialTests(unittest.TestCase):
    def test_target_rejects_userinfo(self):
        from promptsentry.targets import OpenAICompatibleTarget, TargetError
        with self.assertRaises(TargetError):
            OpenAICompatibleTarget(
                base_url="https://user:pass@api.example.com/v1",
                model="m", api_key="k")

    def test_target_rejects_query_and_fragment(self):
        from promptsentry.targets import OpenAICompatibleTarget, TargetError
        for url in ("https://api.example.com/v1?key=secret",
                    "https://api.example.com/v1#frag"):
            with self.assertRaises(TargetError):
                OpenAICompatibleTarget(base_url=url, model="m")