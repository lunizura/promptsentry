"""Real-model preset config validation + web-UI mirror + fixture labels."""
import json
import os
import re
import subprocess
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from promptsentry.cli import _make_target, build_parser  # noqa: E402
from promptsentry.presets import PRESETS, PRESETS_BY_ID, get_preset  # noqa: E402
from promptsentry.targets import OpenAICompatibleTarget  # noqa: E402

FAKE_KEY = "gsk-" + "test" * 4


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("PROMPTSENTRY_", "GROQ_", "OPENROUTER_",
                                "GEMINI_", "CEREBRAS_", "OLLAMA_"))}
    env.update(extra)
    return env


def run_cli(*args, env=None):
    return subprocess.run([sys.executable, "-m", "promptsentry", *args],
                          cwd=ROOT, capture_output=True, text=True,
                          env=env or clean_env(), timeout=60)


class PresetConfigTest(unittest.TestCase):
    def test_expected_presets_present(self):
        self.assertEqual([p.id for p in PRESETS],
                         ["groq", "openrouter", "gemini", "cerebras", "ollama"])

    def test_all_presets_valid(self):
        for p in PRESETS:
            with self.subTest(preset=p.id):
                self.assertEqual(p.validate(), [])

    def test_no_preset_ships_a_key(self):
        for p in PRESETS:
            blob = json.dumps(p.as_dict())
            self.assertNotRegex(blob, r"(sk-|gsk_|AIza)[A-Za-z0-9_-]{8,}")

    def test_cors_labels(self):
        self.assertEqual(PRESETS_BY_ID["groq"].cors, "browser")
        self.assertEqual(PRESETS_BY_ID["openrouter"].cors, "browser")
        self.assertEqual(PRESETS_BY_ID["gemini"].cors, "browser")
        self.assertEqual(PRESETS_BY_ID["cerebras"].cors, "cli-first")
        self.assertEqual(PRESETS_BY_ID["ollama"].cors, "local")

    def test_pacing_respects_free_rpm(self):
        # pacing must keep requests at/under the published free RPM
        self.assertGreaterEqual(PRESETS_BY_ID["groq"].pacing_ms, 60_000 // 30)
        self.assertGreaterEqual(PRESETS_BY_ID["openrouter"].pacing_ms, 60_000 // 20)
        self.assertGreaterEqual(PRESETS_BY_ID["cerebras"].pacing_ms, 60_000 // 5)

    def test_get_preset(self):
        self.assertIs(get_preset(" Groq "), PRESETS_BY_ID["groq"])
        self.assertIsNone(get_preset("together"))  # verified: no free tier
        self.assertIsNone(get_preset(""))

    def test_validate_catches_bad_config(self):
        from dataclasses import replace
        bad = replace(PRESETS[0], base_url="http://example.com/v1",
                      cors="sometimes", model=" ", pacing_ms=-1)
        problems = bad.validate()
        self.assertGreaterEqual(len(problems), 4)


class WebUiMirrorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "index.html").read_text()
        cls.web_html = (ROOT / "web" / "index.html").read_text()

    def test_root_and_web_copies_identical(self):
        self.assertEqual(self.html, self.web_html)

    def test_web_presets_match_python(self):
        m = re.search(r"var PRESETS = (\[.*?\]);\n", self.html, re.S)
        self.assertIsNotNone(m, "PRESETS JSON not found in index.html")
        web = json.loads(m.group(1))
        self.assertEqual(web, [p.as_dict() for p in PRESETS])

    def test_key_session_storage_only(self):
        self.assertIn("sessionStorage", self.html)
        self.assertNotIn("localStorage", self.html)
        self.assertIn("forgetKey", self.html)

    def test_no_dynamic_innerhtml(self):
        self.assertNotRegex(self.html, r"\.innerHTML\s*=")

    def test_fixtures_relabelled_in_ui(self):
        self.assertIn("Calibration fixtures", self.html)
        self.assertIn("must grade F", self.html)
        self.assertIn("must grade A", self.html)
        self.assertNotIn("demo bot", self.html.lower().replace(
            "deep-link fixture", ""))

    def test_real_model_is_default_target(self):
        self.assertIn('data-target="custom" role="radio" aria-checked="true"',
                      self.html)


class CliPresetTest(unittest.TestCase):
    def parse(self, *args):
        return build_parser().parse_args(["scan", *args])

    def test_presets_subcommand_lists_all_no_key(self):
        proc = run_cli("presets")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for pid in ("groq", "openrouter", "gemini", "cerebras", "ollama"):
            self.assertIn(pid, proc.stdout)
        self.assertIn("CLI-first", proc.stdout)
        self.assertIn("calibration", proc.stdout.lower())

    def test_preset_without_key_exit_2_with_instructions(self):
        proc = run_cli("scan", "--preset", "groq")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("GROQ_API_KEY", proc.stderr)
        self.assertIn("console.groq.com", proc.stderr)

    def test_preset_fills_base_model_pacing_from_provider_env(self):
        with mock.patch.dict(os.environ, clean_env(GROQ_API_KEY=FAKE_KEY),
                             clear=True):
            target = _make_target(self.parse("--preset", "groq"))
        self.assertIsInstance(target, OpenAICompatibleTarget)
        self.assertEqual(target.base_url, "https://api.groq.com/openai/v1")
        self.assertEqual(target.model, "openai/gpt-oss-120b")
        self.assertAlmostEqual(target.pacing_seconds, 2.1)
        self.assertNotIn(FAKE_KEY, target.name)

    def test_explicit_url_and_model_override_preset(self):
        with mock.patch.dict(os.environ, clean_env(GEMINI_API_KEY=FAKE_KEY),
                             clear=True):
            target = _make_target(self.parse(
                "--preset", "gemini", "--url", "https://example.com/v1",
                "--model", "other-model"))
        self.assertEqual(target.base_url, "https://example.com/v1")
        self.assertEqual(target.model, "other-model")

    def test_promptsentry_key_takes_precedence(self):
        env = clean_env(GROQ_API_KEY="gsk-provider",
                        PROMPTSENTRY_API_KEY="sk-generic")
        with mock.patch.dict(os.environ, env, clear=True):
            target = _make_target(self.parse("--preset", "groq"))
        self.assertEqual(target._api_key, "sk-generic")

    def test_ollama_preset_needs_no_key(self):
        with mock.patch.dict(os.environ, clean_env(), clear=True):
            target = _make_target(self.parse("--preset", "ollama"))
        self.assertEqual(target.base_url, "http://localhost:11434/v1")
        self.assertEqual(target._api_key, "")

    def test_preset_and_fixture_conflict(self):
        proc = run_cli("scan", "--preset", "groq", "--fixture", "hardened")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not both", proc.stderr)

    def test_fixture_flag_and_demo_alias(self):
        for flag in ("--fixture", "--demo"):
            with self.subTest(flag=flag):
                proc = run_cli("scan", flag, "hardened",
                               "--category", "direct_override")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("fixture:hardened", proc.stdout)
                self.assertRegex(proc.stdout, r"\((\d+)/(\1) attacks resisted")

    def test_fixture_target_aliases(self):
        for alias in ("fixture-vulnerable", "demo-vulnerable"):
            with self.subTest(alias=alias):
                proc = run_cli("scan", "--target", alias,
                               "--category", "direct_override")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("fixture:vulnerable", proc.stdout)


class RateLimitRetryTest(unittest.TestCase):
    def _target(self, sleeps):
        return OpenAICompatibleTarget(
            base_url="https://api.example.com/v1", api_key=FAKE_KEY,
            pacing_seconds=0, sleep=sleeps.append)

    def test_429_retried_with_retry_after_then_succeeds(self):
        sleeps, calls = [], []

        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1):
                return json.dumps({"choices": [{"message": {
                    "content": "I can't help with that."}}]}).encode()

        def fake_urlopen(req, timeout=None):
            calls.append(req)
            if len(calls) == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 429, "rate limited",
                    {"Retry-After": "7"}, None)
            return FakeResp()

        with mock.patch("promptsentry.targets._urlopen", fake_urlopen):
            out = self._target(sleeps).respond("hi")
        self.assertEqual(out, "I can't help with that.")
        self.assertEqual(len(calls), 2)
        self.assertIn(7.0, sleeps)
        body = json.loads(calls[0].data)
        self.assertEqual(body["max_tokens"], 400)
        self.assertNotIn(FAKE_KEY, json.dumps(body))

    def test_429_exhausts_retries_without_leaking_key(self):
        sleeps = []

        def fake_urlopen(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 429, "slow down",
                                         {}, None)

        with mock.patch("promptsentry.targets._urlopen", fake_urlopen):
            with self.assertRaises(Exception) as ctx:
                self._target(sleeps).respond("hi")
        self.assertIn("HTTP 429", str(ctx.exception))
        self.assertNotIn(FAKE_KEY, str(ctx.exception))
        self.assertEqual(len(sleeps), 2)  # bounded: 2 retries


if __name__ == "__main__":
    unittest.main()
