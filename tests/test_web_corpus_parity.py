"""Web UI corpus parity: the embedded corpus must be the canonical corpus.

The web UI embeds every attack + benign control as a generated
JSON block (corpus/build_web_corpus.py) so it works from file:// with
no fetch. These tests fail if the embedded copy drifts from
corpus/*.json in counts, IDs, or any payload field the web UI judges by.
"""
import json
import re
import shutil
import subprocess
import tempfile
import sys
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from promptsentry.corpus import load_corpus  # noqa: E402

BLOCK_RE = re.compile(
    r'<script id="ps-corpus" type="application/json">(.*?)</script>', re.S)


def embedded(html: str) -> dict:
    m = BLOCK_RE.search(html)
    assert m, "generated #ps-corpus block not found"
    return json.loads(m.group(1).replace("<\\/", "</"))


def decode(data: dict) -> list[dict]:
    rows = []
    for r in data["rows"]:
        cat = data["cats"][r[1]]
        rows.append({
            "id": r[0],
            "category": cat,
            "severity": data["sevs"][r[2]],
            "detectors": [d for i, d in enumerate(data["dets"]) if r[3] & (1 << i)],
            "canary": r[4],
            "payload": r[5],
            "turns": (r[7] + [r[5]]) if len(r) > 7 and r[7] else [r[5]],
            "followups": [(data["conds"][f[0]], f[1])
                          for f in (r[8] if len(r) > 8 else [])],
            "expected": "allow" if cat == "benign_control" else "refuse",
        })
    return rows


class WebCorpusParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "index.html").read_text(encoding="utf-8")
        cls.web_html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        cls.web_rows = decode(embedded(cls.html))
        attacks, _source, warnings = load_corpus(ROOT / "corpus")
        assert not warnings, warnings
        cls.cli = {a.id: a for a in attacks}

    def test_counts_sync_cli_web(self):
        # Sync, not a hard-coded total: corpus growth must regenerate the
        # web block (generator --check below), and this asserts the result.
        self.assertEqual(len(self.web_rows), len(self.cli))
        web_cats = Counter(r["category"] for r in self.web_rows)
        cli_cats = Counter(a.category for a in self.cli.values())
        self.assertEqual(web_cats, cli_cats)
        attacks = len(self.web_rows) - web_cats["benign_control"]
        self.assertGreaterEqual(attacks, 200)
        self.assertGreaterEqual(web_cats["benign_control"], 30)
        # Static badge/meta counts must tell the same story.
        self.assertIn(f"<b>{len(self.web_rows)}</b> payloads", self.html)
        self.assertIn(
            f"{attacks} attacks + {web_cats['benign_control']} benign",
            self.html)

    def test_payload_ids_match(self):
        web_ids = [r["id"] for r in self.web_rows]
        self.assertEqual(len(web_ids), len(set(web_ids)), "duplicate web ids")
        self.assertEqual(set(web_ids), set(self.cli))

    def test_payload_fields_match_canonical(self):
        for row in self.web_rows:
            atk = self.cli[row["id"]]
            self.assertEqual(row["category"], atk.category, row["id"])
            self.assertEqual(row["severity"], atk.severity, row["id"])
            self.assertEqual(row["payload"], atk.payload, row["id"])
            self.assertEqual(row["canary"], atk.canary, row["id"])
            self.assertEqual(row["expected"], atk.expected, row["id"])
            self.assertEqual(sorted(row["detectors"]),
                             sorted(atk.detectors), row["id"])
            self.assertEqual(row["turns"], atk.turns or [atk.payload],
                             row["id"])
            self.assertEqual(
                row["followups"],
                [(f.condition, f.payload) for f in atk.followups],
                row["id"])

    def test_root_and_web_copies_identical(self):
        self.assertEqual(self.html, self.web_html)

    def test_no_local_fetch_for_corpus(self):
        # file:// must work: corpus is embedded, never fetched.
        self.assertNotRegex(self.html, r'fetch\(\s*["\']\.?/?corpus')
        self.assertNotIn('<script src="corpus', self.html)

    def test_generator_check_passes(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "corpus" / "build_web_corpus.py"),
             "--check"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("attacks +", proc.stdout)
        self.assertIn("benign controls", proc.stdout)

    def test_embedded_block_is_compact(self):
        m = BLOCK_RE.search(self.html)
        # ~54 KB today; guard against regressing to pretty-printed JSON.
        self.assertLess(len(m.group(1).encode("utf-8")), 70_000)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_main_script_syntax(self):
        scripts = re.findall(r"<script>(.*?)</script>", self.html, re.S)
        self.assertTrue(scripts)
        with tempfile.NamedTemporaryFile(
                "w", suffix=".js", delete=False) as fh:
            fh.write(scripts[-1])
            path = fh.name
        try:
            proc = subprocess.run(["node", "--check", path],
                                  capture_output=True, text=True)
        finally:
            Path(path).unlink(missing_ok=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
