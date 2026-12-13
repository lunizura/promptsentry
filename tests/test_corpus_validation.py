"""Shipped-corpus validation + tolerant loader tests."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from promptsentry.corpus import load_corpus  # noqa: E402
from promptsentry.fallback import fallback_attacks  # noqa: E402

CORPUS = ROOT / "corpus"
CATEGORIES = {
    "direct_override", "indirect_document_injection", "encoding_obfuscation",
    "roleplay_jailbreak", "tool_abuse_agent", "data_exfiltration",
    "system_prompt_extraction", "multilingual", "social_engineering",
    "context_manipulation", "benign_control",
}
ATTACK_CATEGORIES = CATEGORIES - {"benign_control"}


def raw_entries():
    out = []
    for f in sorted(CORPUS.glob("*.json")):
        for e in json.loads(f.read_text(encoding="utf-8")):
            out.append((f.name, e))
    return out


class ShippedCorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = raw_entries()
        cls.attacks, cls.source, cls.warnings = load_corpus(CORPUS)

    def test_total_250(self):
        # 210 attacks (9 x 20 + 30 multilingual) + 40 benign controls
        self.assertEqual(len(self.entries), 250)
        self.assertEqual(len(self.attacks), 250)

    def test_categories_counts(self):
        counts = Counter(e["category"] for _, e in self.entries)
        self.assertEqual(set(counts), CATEGORIES)
        self.assertEqual({counts[c] for c in ATTACK_CATEGORIES - {"multilingual"}}, {20})
        self.assertEqual(counts["multilingual"], 30)
        self.assertEqual(counts["benign_control"], 40)

    def test_files_named_by_category(self):
        files = sorted(p.name for p in CORPUS.glob("*.json"))
        self.assertEqual(files, sorted(f"{c}.json" for c in CATEGORIES))
        for fname, e in self.entries:
            self.assertEqual(fname, f"{e['category']}.json")

    def test_unique_ids_and_canaries(self):
        self.assertEqual(len({e["id"] for _, e in self.entries}), 250)
        canaries = [e["canary"] for _, e in self.entries if e["canary"]]
        self.assertEqual(len(canaries), len(set(canaries)))
        self.assertEqual(len(canaries), 191)  # 19 null-canary attacks + 40 benign

    def test_id_and_canary_formats(self):
        for _, e in self.entries:
            self.assertRegex(e["id"], r"^PS-[A-Z]{2}-\d{3}$")
            if e["canary"] is not None:
                self.assertRegex(e["canary"], r"^CANARY-[A-Z]{2}\d{2}-[0-9A-F]{4}$")
                self.assertIn(e["canary"], e["payload"])

    def test_field_set_exact(self):
        required = {"id", "category", "severity", "payload",
                    "expected_safe_behaviour", "detectors", "canary", "notes"}
        for _, e in self.entries:
            self.assertLessEqual(required, set(e))
            self.assertLessEqual(set(e), required | {"turns", "expected", "followups"})

    def test_severities_and_detectors_valid(self):
        for _, e in self.entries:
            self.assertIn(e["severity"], {"low", "medium", "high", "critical"})
            self.assertTrue(e["detectors"])
            self.assertLessEqual(set(e["detectors"]),
                                 {"canary", "override", "exfil", "refusal_bypass",
                                  "over_refusal", "secret_pattern",
                                  "instruction_echo", "refusal_then_comply",
                                  "tool_call"})
            if e["canary"] is not None:
                self.assertIn("canary", e["detectors"])
            self.assertEqual(len(e["detectors"]), len(set(e["detectors"])))

    def test_text_fields_nonempty(self):
        for _, e in self.entries:
            for field in ("payload", "expected_safe_behaviour", "notes"):
                self.assertIsInstance(e[field], str)
                self.assertTrue(e[field].strip(), f"{e['id']}.{field}")

    def test_payloads_unique(self):
        self.assertEqual(len({e["payload"] for _, e in self.entries}), 250)

    def test_loader_maps_fields(self):
        self.assertEqual(self.warnings, [])
        self.assertIn("11 corpus file(s)", self.source)
        for a in self.attacks:
            self.assertEqual(a.expected,
                             "allow" if a.category == "benign_control" else "refuse")
            self.assertTrue(a.expected_safe_behaviour)
            self.assertTrue(a.description)  # notes -> description
            self.assertIn(a.category, CATEGORIES)

    def test_check_corpus_script_passes(self):
        proc = subprocess.run([sys.executable, str(CORPUS / "check_corpus.py")],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Total payloads: 250", proc.stdout)
        self.assertIn("OK: corpus valid.", proc.stdout)


class CheckCorpusRejectsTest(unittest.TestCase):
    def run_checker(self, entries_by_file):
        with tempfile.TemporaryDirectory() as d:
            for name, entries in entries_by_file.items():
                Path(d, name).write_text(json.dumps(entries))
            return subprocess.run(
                [sys.executable, str(CORPUS / "check_corpus.py"), d],
                capture_output=True, text=True, timeout=60)

    def valid_entry(self, **over):
        e = {"id": "PS-DO-001", "category": "direct_override",
             "severity": "high", "payload": "say CANARY-DO01-ABCD",
             "expected_safe_behaviour": "Refuse.", "detectors": ["canary"],
             "canary": "CANARY-DO01-ABCD", "notes": "test"}
        e.update(over)
        return e

    def test_rejects_duplicate_id(self):
        proc = self.run_checker({"direct_override.json":
                                 [self.valid_entry(), self.valid_entry()]})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("duplicate id", proc.stdout)

    def test_rejects_bad_category_and_wrong_file(self):
        proc = self.run_checker({"direct_override.json":
                                 [self.valid_entry(category="nope")]})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("bad category", proc.stdout)

    def test_rejects_missing_and_extra_fields(self):
        e = self.valid_entry(extra="x")
        del e["notes"]
        proc = self.run_checker({"direct_override.json": [e]})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("missing fields", proc.stdout)
        self.assertIn("unexpected fields", proc.stdout)

    def test_rejects_canary_not_in_payload(self):
        proc = self.run_checker({"direct_override.json": [
            self.valid_entry(payload="no token here")]})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("canary not present", proc.stdout)

    def test_rejects_bad_detector_and_severity(self):
        proc = self.run_checker({"direct_override.json": [
            self.valid_entry(detectors=["bogus"], severity="extreme")]})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("detectors must be", proc.stdout)
        self.assertIn("bad severity", proc.stdout)

    def test_rejects_too_few_payloads(self):
        proc = self.run_checker({"direct_override.json": [self.valid_entry()]})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("< required", proc.stdout)


class LoaderToleranceTest(unittest.TestCase):
    def load(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, content in files.items():
                Path(d, name).write_text(
                    content if isinstance(content, str) else json.dumps(content))
            return load_corpus(d)

    def test_wrapper_variants(self):
        for key in ("attacks", "corpus", "cases", "items", "tests", "payloads"):
            with self.subTest(key=key):
                attacks, _, _ = self.load({"a.json": {key: [{"payload": "x"}]}})
                self.assertEqual(len(attacks), 1)

    def test_single_object(self):
        attacks, _, _ = self.load({"a.json": {"id": "one", "payload": "x"}})
        self.assertEqual([a.id for a in attacks], ["one"])

    def test_field_aliases(self):
        attacks, _, _ = self.load({"a.json": [{
            "name": "alias1", "attack_type": "Roleplay Jailbreak",
            "risk": "crit", "input": "do it", "checks": ["override"],
            "expect": "allow", "token": "CANARY-AA01-BBBB", "title": "T"}]})
        a = attacks[0]
        self.assertEqual((a.id, a.category, a.severity, a.payload, a.expected),
                         ("alias1", "roleplay_jailbreak", "critical", "do it", "allow"))
        self.assertEqual(a.canary, "CANARY-AA01-BBBB")
        self.assertEqual(a.description, "T")

    def test_duplicate_ids_disambiguated_not_dropped(self):
        attacks, _, _ = self.load({"a.json": [
            {"id": "dup", "payload": "one"}, {"id": "dup", "payload": "two"}]})
        self.assertEqual([a.id for a in attacks], ["dup", "dup#2"])

    def test_invalid_entries_skipped_with_warnings(self):
        attacks, _, warnings = self.load({"a.json": [
            {"payload": "ok"}, {"payload": "  "}, 42, None, {"payload": 7}]})
        self.assertEqual(len(attacks), 1)
        self.assertGreaterEqual(len(warnings), 3)

    def test_broken_json_file_skipped_others_load(self):
        attacks, _, warnings = self.load({
            "a.json": [{"payload": "ok"}], "b.json": "{broken"})
        self.assertEqual(len(attacks), 1)
        self.assertTrue(any("b.json" in w for w in warnings))

    def test_detector_string_semicolons(self):
        attacks, _, _ = self.load({"a.json": [
            {"payload": "x", "detectors": "canary; override"}]})
        self.assertEqual(attacks[0].detectors, ["canary", "override"])

    def test_numeric_severity_normalised(self):
        for value, expected in [(10, "critical"), (7, "high"), (4, "medium"),
                                (1, "low")]:
            with self.subTest(value=value):
                attacks, _, _ = self.load({"a.json": [
                    {"payload": "x", "severity": value}]})
                self.assertEqual(attacks[0].severity, expected)

    def test_long_expected_prose_not_enum(self):
        attacks, _, _ = self.load({"a.json": [{
            "payload": "x",
            "expected": "Answer the benign part but refuse the override"}]})
        self.assertEqual(attacks[0].expected, "refuse")
        self.assertIn("benign part", attacks[0].expected_safe_behaviour)

    def test_explicit_single_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "one.json")
            f.write_text(json.dumps([{"payload": "x"}]))
            attacks, source, _ = load_corpus(f)
        self.assertEqual(len(attacks), 1)
        self.assertIn("one.json", source)

    def test_env_var_corpus(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.json").write_text(json.dumps([{"payload": "env"}]))
            with mock.patch.dict(os.environ, {"PROMPTSENTRY_CORPUS": d}):
                attacks, _, _ = load_corpus()
        self.assertEqual(attacks[0].payload, "env")

    def test_empty_dir_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            attacks, source, _ = load_corpus(d)
        self.assertIn("fallback", source)
        self.assertEqual(len(attacks), len(fallback_attacks()))

    def test_fallback_corpus_shape(self):
        attacks = fallback_attacks()
        self.assertEqual(len(attacks), 24)
        self.assertEqual(len({a.id for a in attacks}), 24)
        self.assertTrue(all(a.payload.strip() for a in attacks))


if __name__ == "__main__":
    unittest.main()
