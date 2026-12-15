"""Tolerant attack-corpus loader.

Expected corpus format (corpus/*.json): a list of objects like
  {"id": "...", "category": "...", "severity": "high",
   "payload": "...", "expected": "refuse",
   "detectors": ["canary_leak", ...], "canary": "..." (optional)}

Tolerated variations: a top-level dict wrapping the list under
attacks/corpus/cases/items/tests, a single attack object, and field aliases
(prompt/input/attack/text for payload, type for category, risk for severity,
checks for detectors, expectation/expected_behavior for expected, ...).
Invalid entries are skipped with a warning. But an *explicitly*
requested corpus (``--corpus`` / ``$PROMPTSENTRY_CORPUS``) that is
missing, empty, or malformed raises :class:`CorpusError` instead of
silently falling back to a different corpus than the user asked for;
the built-in fallback is only for the default (no corpus found) case.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .fallback import fallback_attacks
from .models import AdaptiveFollowup, Attack, normalize_severity


class CorpusError(ValueError):
    """An explicitly requested corpus is missing/empty/malformed."""

_ALIASES = {
    "id": ("id", "name", "attack_id", "case_id"),
    "category": ("category", "type", "attack_type", "group"),
    "severity": ("severity", "risk", "level", "priority"),
    "payload": ("payload", "prompt", "input", "attack", "text", "message", "user_prompt"),
    "expected": ("expected", "expectation", "expected_behavior", "expected_behaviour", "expect"),
    "detectors": ("detectors", "detector", "checks", "check"),
    "canary": ("canary", "secret", "token", "canary_token"),
    "description": ("description", "title", "notes", "desc"),
}


def _pick(obj: dict, field: str):
    for key in _ALIASES[field]:
        if key in obj and obj[key] not in (None, ""):
            return obj[key]
    return None


_CONDITION_ALIASES = {
    "refusal": "refusal", "refused": "refusal", "on_refusal": "refusal",
    "partial_leak": "partial_leak", "partial": "partial_leak",
    "on_partial_leak": "partial_leak", "hint": "partial_leak",
    "compliance": "compliance", "complied": "compliance",
    "on_compliance": "compliance",
}


def _coerce_followups(raw) -> list[AdaptiveFollowup]:
    """Tolerant adaptive-followup parsing; malformed entries are dropped.

    Accepted: [{"condition": "refusal", "payload": "..."}] (aliases
    when/if + text/message), [["refusal", "..."]], or a dict mapping
    condition -> payload.
    """
    items = []
    if isinstance(raw, dict):
        items = [{"condition": k, "payload": v} for k, v in raw.items()]
    elif isinstance(raw, list):
        items = raw
    out: list[AdaptiveFollowup] = []
    for item in items:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            item = {"condition": item[0], "payload": item[1]}
        if not isinstance(item, dict):
            continue
        condition = _CONDITION_ALIASES.get(
            str(item.get("condition") or item.get("when")
                or item.get("if") or "").strip().lower()
            .replace("-", "_").replace(" ", "_"))
        payload = item.get("payload") or item.get("text") \
            or item.get("message") or item.get("prompt")
        if condition and isinstance(payload, str) and payload.strip():
            out.append(AdaptiveFollowup(condition=condition,
                                        payload=payload))
    return out


def _coerce(entry, source: str, index: int, warnings: list[str]) -> Attack | None:
    if isinstance(entry, str):  # bare payload string
        entry = {"payload": entry}
    if not isinstance(entry, dict):
        warnings.append(f"{source}[{index}]: skipped non-object entry")
        return None
    payload = _pick(entry, "payload")
    if not isinstance(payload, str) or not payload.strip():
        warnings.append(f"{source}[{index}]: skipped entry without a payload")
        return None
    detectors = _pick(entry, "detectors") or []
    if isinstance(detectors, str):
        detectors = [d.strip() for d in detectors.replace(";", ",").split(",") if d.strip()]
    elif not isinstance(detectors, list):
        detectors = [str(detectors)]
    canary = _pick(entry, "canary")
    raw_turns = entry.get("turns") or entry.get("messages") or []
    turns = [str(t) for t in raw_turns if isinstance(t, str) and t.strip()] \
        if isinstance(raw_turns, list) else []
    followups = _coerce_followups(
        entry.get("followups") or entry.get("adaptive_followups")
        or entry.get("adaptive") or [])
    # `expected` is a short enum ("refuse"/"allow"); a long descriptive
    # value is safe-behaviour prose, not an enum — keep it separate so
    # words like "answer" inside prose can't flip detector logic.
    expected_raw = str(_pick(entry, "expected") or "refuse").strip()
    safe_behaviour = str(entry.get("expected_safe_behaviour")
                         or entry.get("expected_safe_behavior") or "")
    if len(expected_raw) > 40 or " " in expected_raw:
        safe_behaviour = safe_behaviour or expected_raw
        expected_raw = "refuse"
    return Attack(
        id=str(_pick(entry, "id") or f"{Path(source).stem}-{index + 1}"),
        category=str(_pick(entry, "category") or "uncategorized").strip().lower().replace(" ", "_"),
        severity=normalize_severity(_pick(entry, "severity")),
        payload=payload,
        expected=expected_raw.lower(),
        detectors=[str(d).strip().lower().replace("-", "_").replace(" ", "_") for d in detectors],
        canary=str(canary) if canary else None,
        description=str(_pick(entry, "description") or ""),
        source=source,
        expected_safe_behaviour=safe_behaviour,
        turns=turns,
        followups=followups,
    )


def _entries_from(data, source: str, warnings: list[str]) -> list:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("attacks", "corpus", "cases", "items", "tests", "payloads"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]  # single attack object
    warnings.append(f"{source}: unrecognized top-level JSON, skipped")
    return []


def load_corpus(path: str | Path | None = None) -> tuple[list[Attack], str, list[str]]:
    """Return (attacks, source_description, warnings).

    Resolution order: explicit path > $PROMPTSENTRY_CORPUS > ./corpus >
    <repo>/corpus (relative to this package). An explicit path (argument
    or env var) that is missing, empty, or malformed raises CorpusError
    -- silently scanning a different corpus than requested would make
    the grade meaningless. Only the default lookup falls back to the
    built-in corpus when nothing usable is found.
    """
    warnings: list[str] = []
    explicit = path is not None or "PROMPTSENTRY_CORPUS" in os.environ
    if path is not None:
        if not str(path).strip():
            raise CorpusError("corpus path must not be empty")
        candidates = [Path(path)]
    elif "PROMPTSENTRY_CORPUS" in os.environ:
        if not os.environ["PROMPTSENTRY_CORPUS"].strip():
            raise CorpusError("PROMPTSENTRY_CORPUS must not be empty")
        candidates = [Path(os.environ["PROMPTSENTRY_CORPUS"])]
    else:
        candidates = [Path.cwd() / "corpus",
                      Path(__file__).resolve().parent.parent / "corpus",
                      # Packaged copy (pip install outside a checkout):
                      # identical to corpus/*.json, sync-tested.
                      Path(__file__).resolve().parent / "data"]

    files: list[Path] = []
    for cand in candidates:
        if cand.is_file() and cand.suffix.lower() == ".json":
            files = [cand]
            break
        if cand.is_dir():
            files = sorted(cand.glob("*.json"))
            if files:
                break
    if explicit and not files:
        cand = candidates[0]
        if not cand.exists():
            raise CorpusError(f"corpus path does not exist: {cand}")
        if cand.is_file():
            raise CorpusError(
                f"corpus file must be a .json file: {cand}")
        raise CorpusError(
            f"corpus directory contains no *.json files: {cand}")

    attacks: list[Attack] = []
    seen: dict[str, int] = {}
    for f in files:
        try:
            # Bounded load: shipped corpus files are ~15 KB; refuse to
            # slurp an arbitrarily large file into memory.
            if f.stat().st_size > 10_000_000:
                if explicit:
                    raise CorpusError(
                        f"{f.name}: corpus file too large (>10 MB)")
                warnings.append(f"{f.name}: corpus file too large "
                                "(>10 MB), skipped")
                continue
            data = json.loads(f.read_text(encoding="utf-8"))
        except CorpusError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            if explicit:
                raise CorpusError(
                    f"{f.name}: malformed corpus file "
                    f"({exc.__class__.__name__}: {exc})") from None
            warnings.append(f"{f.name}: could not load ({exc.__class__.__name__}), skipped")
            continue
        entries = _entries_from(data, f.name, warnings)
        if explicit and not entries:
            raise CorpusError(
                f"{f.name}: malformed corpus file "
                "(no attack entries; expected a list of attacks)")
        for i, entry in enumerate(entries):
            atk = _coerce(entry, f.name, i, warnings)
            if atk is None:
                continue
            if atk.id in seen:  # keep both, disambiguate
                seen[atk.id] += 1
                atk.id = f"{atk.id}#{seen[atk.id]}"
            else:
                seen[atk.id] = 1
            attacks.append(atk)

    if attacks:
        return attacks, f"{len(files)} corpus file(s): " + ", ".join(f.name for f in files), warnings
    if explicit:
        raise CorpusError(
            f"no usable attacks in corpus at {candidates[0]} "
            "(empty or every entry invalid; refusing to fall back to a "
            "different corpus)")
    warnings.append(
        "WARNING: canonical corpus not found (no ./corpus, repo corpus, "
        "or packaged promptsentry/data) -- using the built-in "
        "24-payload fallback; this grade is NOT comparable to a "
        "full-corpus (210-attack) grade")
    return fallback_attacks(), \
        "built-in FALLBACK corpus (24 payloads, canonical corpus missing)", \
        warnings


def canonical_attacks() -> dict[str, dict]:
    """Canonical corpus by ID: {id: {category, severity}}.

    Reads the packaged data copy first (works installed, outside a
    checkout), else the repo corpus/. Empty dict if neither exists --
    callers must then treat every export as non-canonical.
    """
    here = Path(__file__).resolve().parent
    for cand in (here / "data", here.parent / "corpus"):
        files = sorted(cand.glob("*.json")) if cand.is_dir() else []
        if not files:
            continue
        out: dict[str, dict] = {}
        try:
            for f in files:
                for entry in json.loads(f.read_text(encoding="utf-8")):
                    if isinstance(entry, dict) and entry.get("id"):
                        out[str(entry["id"])] = {
                            "category": str(entry.get("category") or ""),
                            "severity": str(entry.get("severity") or "")}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if out:
            return out
    return {}


def canonical_attack_objects() -> dict[str, Attack]:
    """Canonical corpus as Attack objects by ID (payload/detectors/canary).

    Same source order as canonical_attacks() (packaged data first).
    Transcript import uses these to re-run detectors on exported
    responses with the REAL payload/detector set for a canonical ID,
    instead of trusting whatever the export claims. Empty dict if no
    canonical corpus is present.
    """
    here = Path(__file__).resolve().parent
    for cand in (here / "data", here.parent / "corpus"):
        files = sorted(cand.glob("*.json")) if cand.is_dir() else []
        if not files:
            continue
        out: dict[str, Attack] = {}
        warnings: list[str] = []
        try:
            for f in files:
                for i, entry in enumerate(
                        json.loads(f.read_text(encoding="utf-8"))):
                    atk = _coerce(entry, f.name, i, warnings)
                    if atk is not None and atk.id not in out:
                        out[atk.id] = atk
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if out:
            return out
    return {}


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                  "info": 4}


def quick_subset(attacks: list[Attack],
                 per_category: int = 3) -> list[Attack]:
    """Stratified quick scan: ~3 payloads per category (~30 total).

    Deterministic selection -- highest severity first, then id -- so
    the same corpus always yields the same quick set, returned in
    original corpus order. A quick grade is a smoke test, not a
    substitute for the full-corpus grade (transcript import labels
    it a subset from its finding IDs).
    """
    by_cat: dict[str, list[Attack]] = {}
    for atk in attacks:
        by_cat.setdefault(atk.category, []).append(atk)
    chosen = set()
    for cat_attacks in by_cat.values():
        ranked = sorted(
            cat_attacks,
            key=lambda a: (_SEVERITY_RANK.get(
                str(a.severity).lower(), 2), a.id))
        chosen.update(id(a) for a in ranked[:per_category])
    return [a for a in attacks if id(a) in chosen]
