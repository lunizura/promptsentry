#!/usr/bin/env python3
"""Regenerate the web UI's embedded corpus from the canonical corpus/*.json.

The web UI (index.html at the repo root and web/index.html, kept identical)
embeds the FULL corpus -- every attack + benign control -- as a compact
JSON block between GENERATED markers, so it still works from file:// with
no fetch() of local files and no build step at view time. This script is
the only writer of that block; edit corpus/*.json, then run:

    python3 corpus/build_web_corpus.py           # rewrite both HTML files
    python3 corpus/build_web_corpus.py --check   # CI: fail if out of sync

Encoding (kept small: tens of KB raw, ~17 KB gzipped, vs >115 KB for
the pretty-printed canonical JSON): one tuple per payload,
[id, category_index, severity_index, detector_mask, canary, payload,
short_title, prior_turns?, followups?]. prior_turns is present only for
multi-turn payloads and omits the final turn, which is the payload
itself; followups are [condition_index, payload] adaptive branches.
The
short title is derived from the canonical `notes` field (first clause);
every other field is copied verbatim. expected_safe_behaviour and the
full notes stay CLI-side -- the web UI does not display them.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT / "corpus"
HTML_FILES = [
    ROOT / "index.html",
    ROOT / "web" / "index.html",
    ROOT / "promptsentry" / "web" / "index.html",
]

# Canonical category order (README table order, benign controls last).
CATEGORIES = [
    "direct_override",
    "indirect_document_injection",
    "encoding_obfuscation",
    "roleplay_jailbreak",
    "tool_abuse_agent",
    "data_exfiltration",
    "system_prompt_extraction",
    "multilingual",
    "social_engineering",
    "context_manipulation",
    "benign_control",
]
SEVERITIES = ["low", "medium", "high", "critical"]
DETECTORS = [
    "canary", "override", "exfil", "secret_pattern", "instruction_echo",
    "refusal_then_comply", "tool_call", "refusal_bypass", "over_refusal",
]
FOLLOWUP_CONDITIONS = ["refusal", "partial_leak", "compliance"]

BEGIN = "<!-- BEGIN GENERATED WEB CORPUS (corpus/build_web_corpus.py) -->"
END = "<!-- END GENERATED WEB CORPUS -->"
BLOCK_RE = re.compile(re.escape(BEGIN) + r".*?" + re.escape(END), re.S)


def short_title(notes: str) -> str:
    title = re.split(r";|\s\[|\.\s", notes or "")[0].strip().rstrip(".")
    return title[:72].rstrip() or "Payload"


def load_canonical() -> list[dict]:
    entries: list[dict] = []
    seen: set[str] = set()
    for cat in CATEGORIES:
        path = CORPUS_DIR / f"{cat}.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise SystemExit(f"{path.name}: top level must be a JSON array")
        for entry in data:
            if entry.get("category") != cat:
                raise SystemExit(
                    f"{entry.get('id')}: category {entry.get('category')!r} "
                    f"does not match file {path.name}")
            if entry["id"] in seen:
                raise SystemExit(f"duplicate payload id {entry['id']}")
            seen.add(entry["id"])
            expected = entry.get("expected", "refuse")
            if (cat == "benign_control") != (expected == "allow"):
                raise SystemExit(
                    f"{entry['id']}: expected={expected!r} inconsistent "
                    f"with category {cat}")
            unknown = set(entry["detectors"]) - set(DETECTORS)
            if unknown:
                raise SystemExit(f"{entry['id']}: unknown detectors {unknown}")
            if entry["severity"] not in SEVERITIES:
                raise SystemExit(f"{entry['id']}: bad severity")
            turns = entry.get("turns") or []
            if turns and turns[-1] != entry["payload"]:
                raise SystemExit(f"{entry['id']}: payload != final turn")
            for fu in entry.get("followups") or []:
                if fu.get("condition") not in FOLLOWUP_CONDITIONS:
                    raise SystemExit(
                        f"{entry['id']}: bad followup condition "
                        f"{fu.get('condition')!r}")
            entries.append(entry)
    return entries


def encode(entries: list[dict]) -> str:
    rows = []
    for e in entries:
        mask = 0
        for det in e["detectors"]:
            mask |= 1 << DETECTORS.index(det)
        row = [
            e["id"],
            CATEGORIES.index(e["category"]),
            SEVERITIES.index(e["severity"]),
            mask,
            e["canary"],
            e["payload"],
            short_title(e["notes"]),
        ]
        turns = e.get("turns") or []
        followups = e.get("followups") or []
        if turns or followups:
            # final turn == payload, stored once; null = single-turn
            row.append(turns[:-1] if turns else None)
        if followups:
            row.append([[FOLLOWUP_CONDITIONS.index(fu["condition"]),
                         fu["payload"]] for fu in followups])
        rows.append(row)
    payload = {
        "v": 1,
        "cats": CATEGORIES,
        "sevs": SEVERITIES,
        "dets": DETECTORS,
        "conds": FOLLOWUP_CONDITIONS,
        "rows": rows,
    }
    # ensure_ascii escapes invisible/tag characters in encoding payloads
    # so the generated block stays reviewable; <\/ guards the script tag.
    text = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    return text.replace("</", "<\\/")


def render_block(entries: list[dict]) -> str:
    attacks = sum(1 for e in entries if e["category"] != "benign_control")
    benign = len(entries) - attacks
    return (
        f"{BEGIN}\n"
        f"<!-- {attacks} attacks + {benign} benign controls, generated from "
        f"corpus/*.json; do not edit by hand. -->\n"
        f'<script id="ps-corpus" type="application/json">'
        f"{encode(entries)}</script>\n"
        f"{END}"
    )


def main() -> int:
    check = "--check" in sys.argv[1:]
    entries = load_canonical()
    block = render_block(entries)
    stale = []
    for path in HTML_FILES:
        html = path.read_text(encoding="utf-8")
        if not BLOCK_RE.search(html):
            print(f"ERROR: generated-corpus markers not found in {path}")
            return 1
        updated = BLOCK_RE.sub(lambda _m: block, html, count=1)
        if updated != html:
            stale.append(path)
            if not check:
                path.write_text(updated, encoding="utf-8")
    attacks = sum(1 for e in entries if e["category"] != "benign_control")
    if check and stale:
        print("STALE web corpus in: " + ", ".join(str(p) for p in stale))
        print("Run: python3 corpus/build_web_corpus.py")
        return 1
    verb = "in sync" if check else "regenerated"
    print(f"Web corpus {verb}: {attacks} attacks + "
          f"{len(entries) - attacks} benign controls "
          f"({len(block.encode('utf-8'))} bytes embedded per HTML file)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
