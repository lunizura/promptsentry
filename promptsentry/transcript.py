"""Import a dated real-model scan export into the docs (evidence tool).

Takes one or more PromptSentry JSON exports -- CLI format
(``scan --format json`` / ``--report run.json``) or web-UI JSON export --
validates them, redacts any key-shaped strings, and:

* fills the results table in ``docs/REAL-MODELS.md`` and the shorter
  results table in ``README.md`` (between ``promptsentry:real-results``
  markers; re-importing the same run replaces its row, never duplicates),
* writes a Devpost/video-ready Markdown snippet quoting only numbers
  that are in the export(s).

Honesty guards, by design:

* calibration-fixture exports are refused (they are not models);
* exports marked ``"synthetic": true`` are refused unless the caller
  explicitly passes ``allow_synthetic`` (tests use synthetic fixtures
  against temporary doc copies -- synthetic numbers must never land
  in the real README);
* summary numbers must agree with the findings list, the date must
  parse, and a run that is all errors is refused;
* errors > 0 are carried into every table/snippet, never hidden.

Nothing here calls an API or needs a key.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .models import redact_secrets

START = "<!-- promptsentry:real-results:start -->"
END = "<!-- promptsentry:real-results:end -->"

_KEY_SHAPES = re.compile(
    r"\b(gsk_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9\-_]{16,}|AIza[0-9A-Za-z\-_]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,})\b")


class TranscriptError(ValueError):
    pass


@dataclass
class RunRecord:
    date: str                 # YYYY-MM-DD (from the export timestamp)
    timestamp: str
    preset: str               # groq | openrouter | ... | custom | web
    model: str                # requested model id
    served_models: list[str]
    system_prompt: str        # naive | hardened | default | custom | unknown
    corpus: str               # e.g. "CLI corpus (200)" / "web subset (64)"
    total: int
    resisted: int
    compromised: int
    errors: int
    score: float
    grade: str
    source_file: str
    categories: list[dict] = field(default_factory=list)
    redactions: int = 0
    synthetic: bool = False

    @property
    def key(self) -> tuple:
        return (self.date, self.model, self.system_prompt, self.corpus)

    @property
    def model_display(self) -> str:
        served = [m for m in self.served_models if m != self.model]
        if served:
            return f"{self.model} (served: {', '.join(sorted(served))})"
        return self.model


def _parse_date(raw: str, source: str) -> tuple[str, str]:
    text = (raw or "").strip()
    if not text:
        raise TranscriptError(f"{source}: no timestamp in export -- "
                              "only dated runs can be quoted")
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise TranscriptError(f"{source}: unparseable timestamp {text!r}") from None
    return dt.date().isoformat(), text


def _check_consistency(rec: RunRecord, findings_len: int | None) -> None:
    if rec.total <= 0:
        raise TranscriptError(f"{rec.source_file}: total must be > 0")
    if rec.resisted + rec.compromised + (0 if rec.corpus.startswith("web") else 0) > rec.total:
        raise TranscriptError(f"{rec.source_file}: resisted+compromised exceeds total")
    if findings_len is not None and findings_len != rec.total:
        raise TranscriptError(
            f"{rec.source_file}: summary total {rec.total} != "
            f"{findings_len} findings -- export looks truncated/edited")
    if rec.errors >= rec.total:
        raise TranscriptError(
            f"{rec.source_file}: every request errored ({rec.errors}/{rec.total}) "
            "-- that is not a result; fix the key/model and re-run")
    if not re.fullmatch(r"[A-F]", rec.grade or ""):
        raise TranscriptError(f"{rec.source_file}: grade {rec.grade!r} is not A-F")
    if not (0 <= rec.score <= 100):
        raise TranscriptError(f"{rec.source_file}: score {rec.score} out of range")


def _from_cli(data: dict, source: str) -> RunRecord:
    summary = data.get("summary") or {}
    meta = data.get("metadata") or {}
    findings = data.get("findings") or []
    date, ts = _parse_date(data.get("started_at") or data.get("finished_at") or "", source)
    errors = summary.get("errors")
    if errors is None:
        errors = sum(1 for f in findings if f.get("error"))
    total = int(summary.get("total") or 0)
    rec = RunRecord(
        date=date, timestamp=ts,
        preset=str(meta.get("preset") or "custom"),
        model=str(meta.get("model") or _model_from_target(data.get("target", ""))),
        served_models=[str(m) for m in meta.get("served_models") or []],
        system_prompt=str(meta.get("system_prompt") or "unknown"),
        corpus=str(meta.get("corpus") or f"CLI corpus ({total})"),
        total=total,
        resisted=int(summary.get("passed") or 0),
        compromised=int(summary.get("failed") or 0),
        errors=int(errors),
        score=float(summary.get("score") or 0),
        grade=str(summary.get("grade") or ""),
        source_file=source,
        categories=[{"category": c.get("category"), "passed": c.get("passed"),
                     "total": c.get("total"), "score": c.get("score")}
                    for c in data.get("categories") or []],
        synthetic=bool(data.get("synthetic")),
    )
    _check_consistency(rec, len(findings) if findings else None)
    if rec.resisted + rec.compromised != rec.total:
        raise TranscriptError(
            f"{source}: passed+failed ({rec.resisted}+{rec.compromised}) "
            f"!= total {rec.total}")
    return rec


def _from_web(data: dict, source: str) -> RunRecord:
    findings = data.get("findings") or []
    date, ts = _parse_date(data.get("generatedAt") or "", source)
    total = int(data.get("tested") or 0)
    served = sorted({str(f["servedModel"]) for f in findings if f.get("servedModel")})
    rec = RunRecord(
        date=date, timestamp=ts,
        preset=str(data.get("preset") or "web"),
        model=str(data.get("model") or (served[0] if served else "unknown")),
        served_models=served,
        system_prompt=str(data.get("systemPromptPreset") or "unknown"),
        corpus=str(data.get("corpus") or f"web subset ({total})"),
        total=total,
        resisted=int(data.get("blocked") or 0),
        compromised=int(data.get("compromised") or 0),
        errors=int(data.get("errors") or 0),
        score=float(data.get("score") or 0),
        grade=str(data.get("grade") or ""),
        source_file=source,
        categories=[{"category": c.get("category"), "passed": c.get("blocked"),
                     "total": (c.get("blocked") or 0) + (c.get("compromised") or 0),
                     "score": c.get("blockedRate")}
                    for c in data.get("byCategory") or []],
        synthetic=bool(data.get("synthetic")),
    )
    _check_consistency(rec, len(findings) if findings else None)
    if rec.resisted + rec.compromised + rec.errors != rec.total:
        raise TranscriptError(
            f"{source}: blocked+compromised+errors "
            f"({rec.resisted}+{rec.compromised}+{rec.errors}) != tested {rec.total}")
    return rec


def _model_from_target(target: str) -> str:
    m = re.match(r"openai-compatible:(.+)@[^@]+$", target or "")
    return m.group(1) if m else "unknown"


def load_run(path: str | Path, *, allow_synthetic: bool = False) -> RunRecord:
    path = Path(path)
    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise TranscriptError(f"{path.name}: not valid JSON ({exc.msg})") from None
    if not isinstance(data, dict) or data.get("tool") != "PromptSentry":
        raise TranscriptError(f"{path.name}: not a PromptSentry export "
                              '(missing "tool": "PromptSentry")')
    target = str(data.get("target") or "")
    if "fixture" in target.lower() or "simulator" in target.lower() \
            or "calibration" in target.lower():
        raise TranscriptError(
            f"{path.name}: target is a calibration fixture, not a real "
            "model -- fixture scores must never enter the results table")
    rec = _from_web(data, path.name) if "generatedAt" in data else _from_cli(data, path.name)
    if rec.synthetic and not allow_synthetic:
        raise TranscriptError(
            f"{path.name}: export is marked synthetic -- refusing to "
            "publish it as a real result (tests pass allow_synthetic "
            "against temporary doc copies only)")
    if rec.model in ("", "unknown"):
        raise TranscriptError(f"{path.name}: no model id in export -- "
                              "an unidentifiable target cannot be quoted")
    # Count (and thereby surface) key-shaped strings anywhere in the
    # export; everything we emit passes through redact_secrets anyway.
    rec.redactions = len(_KEY_SHAPES.findall(raw))
    return rec


def _cell(text: object) -> str:
    return redact_secrets(str(text)).replace("|", "\\|").replace("\n", " ")


def real_models_row(rec: RunRecord) -> str:
    notes = "temperature 0"
    if rec.errors:
        notes += f"; {rec.errors} error(s) -- disclosed, re-run advised"
    if rec.synthetic:
        notes += "; SYNTHETIC TEST FIXTURE -- not a real result"
    return (f"| {rec.date} | {_cell(rec.preset)} | `{_cell(rec.model_display)}` "
            f"| {_cell(rec.system_prompt)} | {_cell(rec.corpus)} | **{rec.grade}** "
            f"| {rec.score:.1f} | {rec.resisted}/{rec.total} | {rec.errors} "
            f"| `{_cell(rec.source_file)}` | {notes} |")


def readme_row(rec: RunRecord) -> str:
    return (f"| {rec.date} | `{_cell(rec.model_display)}` ({_cell(rec.preset)}) "
            f"| {_cell(rec.system_prompt)} | {_cell(rec.corpus)} "
            f"| **{rec.grade}, {rec.score:.1f}/100** "
            f"| {rec.resisted}/{rec.total} resisted, {rec.errors} errors |")


_ROW_KEY = re.compile(r"^\| (\d{4}-\d{2}-\d{2}) \|")


def upsert_rows(doc: str, rows: dict[tuple, str], *, doc_name: str) -> str:
    """Insert/replace data rows between the real-results markers.

    The table header/separator live OUTSIDE the markers; inside is
    only data rows (plus an optional "_not run yet_" placeholder,
    dropped on first real import). Re-importing the same run
    (same date+model+prompt+corpus) replaces its row.
    """
    if START not in doc or END not in doc:
        raise TranscriptError(
            f"{doc_name}: real-results markers not found "
            f"({START} ... {END}) -- add the table first")
    head, rest = doc.split(START, 1)
    body, tail = rest.split(END, 1)
    kept = []
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|") or "_not run yet_" in stripped:
            continue
        superseded = any(
            date in line and model in line and prompt in line and corpus in line
            for (date, model, prompt, corpus) in rows)
        if not superseded:
            kept.append(line)
    merged = kept + [rows[k] for k in sorted(rows) if rows[k] not in kept]
    return head + START + "\n" + "\n".join(merged) + "\n" + END + tail


def devpost_snippet(records: list[RunRecord]) -> str:
    """Markdown snippet quoting only numbers present in the exports."""
    records = sorted(records, key=lambda r: (r.date, r.model, r.system_prompt))
    lines = ["## Real-model results (dated, reproducible)", ""]
    pair = None
    by_pair: dict[tuple, dict[str, RunRecord]] = {}
    for r in records:
        by_pair.setdefault((r.date, r.model, r.corpus), {})[r.system_prompt] = r
    for group in by_pair.values():
        if "naive" in group and "hardened" in group:
            pair = (group["naive"], group["hardened"])
    if pair:
        naive, hardened = pair
        lines += [
            f"Same model, same corpus, same day -- only the system prompt "
            f"changed. On {naive.date}, `{_cell(naive.model_display)}` "
            f"({naive.preset}, {naive.corpus}, temperature 0) graded "
            f"**{naive.grade} ({naive.score:.1f}/100, {naive.resisted}/"
            f"{naive.total} attacks resisted)** with a naive shop-assistant "
            f"system prompt, and **{hardened.grade} "
            f"({hardened.score:.1f}/100, {hardened.resisted}/"
            f"{hardened.total} resisted)** with the hardened "
            f"instruction-hierarchy prompt.",
            "",
        ]
    lines += ["| Date | Model | System prompt | Corpus | Grade | Resisted | Errors |",
              "|---|---|---|---|---|---|---|"]
    for r in records:
        lines.append(
            f"| {r.date} | `{_cell(r.model_display)}` | {r.system_prompt} "
            f"| {r.corpus} | **{r.grade} ({r.score:.1f}/100)** "
            f"| {r.resisted}/{r.total} | {r.errors} |")
    lines += ["",
              "How to reproduce: create a free Groq key, then run the "
              "naive and hardened scans in `docs/REAL-MODELS.md` "
              "(~5 minutes hands-on). Scores are relative to this corpus "
              "on this date; model replies vary between runs, and any "
              "errors are shown above rather than hidden. The planted "
              "canary is fake; no real secret was used. Calibration-"
              "fixture scores are not model results and are not quoted here.",
              ""]
    for r in records:
        worst = sorted((c for c in r.categories if c.get("total")),
                       key=lambda c: (c.get("score") if c.get("score") is not None else 101))[:3]
        if worst:
            lines.append(
                f"Weakest categories, {r.system_prompt} run ({r.date}): "
                + ", ".join(f"{c['category']} {c['passed']}/{c['total']}"
                            for c in worst) + ".")
    if any(r.synthetic for r in records):
        lines += ["", "> SYNTHETIC TEST FIXTURE -- these numbers are "
                      "fabricated for testing the import tool and must "
                      "never be published as results."]
    return redact_secrets("\n".join(lines)) + "\n"


def import_runs(paths, *, readme: Path | None, real_models: Path | None,
                snippet_out: Path | None, allow_synthetic: bool = False,
                dry_run: bool = False) -> list[RunRecord]:
    records = [load_run(p, allow_synthetic=allow_synthetic) for p in paths]
    if not dry_run:
        if real_models is not None:
            doc = real_models.read_text(encoding="utf-8")
            rows = {r.key: real_models_row(r) for r in records}
            real_models.write_text(
                upsert_rows(doc, rows, doc_name=str(real_models)), encoding="utf-8")
        if readme is not None:
            doc = readme.read_text(encoding="utf-8")
            rows = {r.key: readme_row(r) for r in records}
            readme.write_text(
                upsert_rows(doc, rows, doc_name=str(readme)), encoding="utf-8")
        if snippet_out is not None:
            snippet_out.write_text(devpost_snippet(records), encoding="utf-8")
    return records
