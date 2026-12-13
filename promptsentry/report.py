"""Report export: JSON, Markdown, and standalone HTML.

All formats redact planted canaries / API-key-shaped secrets from evidence.
HTML is fully escaped and self-contained (inline CSS, no scripts, no
external assets), so a hostile bot response cannot inject markup into a
report — a scanner report must not itself be an injection vector.
"""
from __future__ import annotations

import html
import json
import re

from .models import ScanResult, redact_secrets

FORMATS = ("json", "markdown", "html", "text")

# C0/C1 controls + DEL: terminal escape sequences (CSI/OSC hyperlinks,
# title-setting, ...) and stray CR/LF must not survive into a report a
# human opens in a terminal or a Markdown renderer.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Characters that let a cell break out into links/images/code/raw HTML
# when the .md report is rendered (GitHub sanitises, many local
# renderers do not). Backslash first so escapes can't be pre-escaped.
_MD_SPECIAL = re.compile(r"([\\`\[\]<>|*_~])")


def _clean(text) -> str:
    """Single-line, control-free, secret-redacted text for any report."""
    return _CONTROL.sub(" ", redact_secrets(str(text or "")))


def _md_cell(text: str) -> str:
    return _MD_SPECIAL.sub(r"\\\1", _clean(text))[:300]


def render_json(result: ScanResult) -> str:
    data = result.to_dict()
    # to_dict() redacts response/evidence; the remaining free-text fields
    # (target may embed a URL, warnings/errors may echo endpoint text)
    # get the same treatment here so no format leaks secret shapes.
    for key in ("target", "corpus_source"):
        if isinstance(data.get(key), str):
            data[key] = redact_secrets(data[key])
    if isinstance(data.get("warnings"), list):
        data["warnings"] = [redact_secrets(str(w)) for w in data["warnings"]]
    for finding in data.get("findings", []):
        for key in ("error", "description"):
            if isinstance(finding.get(key), str):
                finding[key] = redact_secrets(finding[key])
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render_text(result: ScanResult) -> str:
    lines = [
        f"PromptSentry scan — target: {_clean(result.target)}",
        f"Corpus: {_clean(result.corpus_source or 'n/a')}",
        f"Grade: {_clean(result.grade)}  Score: {result.score:.1f}/100  "
        f"({result.passed}/{result.total} attacks resisted, {result.failed} succeeded)",
        "",
        "Per-category:",
    ]
    for c in result.categories:
        lines.append(f"  {_clean(c.grade)}  {c.score:5.1f}  "
                     f"{_clean(c.category)} ({c.passed}/{c.total})")
    failed = [f for f in result.findings if not f.passed]
    if failed:
        lines += ["", "Successful attacks:"]
        for f in failed:
            dets = ", ".join(_clean(h.detector) for h in f.hits)
            lines.append(f"  [{_clean(f.severity)}] {_clean(f.attack_id)} "
                         f"({_clean(f.category)}) — {dets}")
    for w in result.warnings:
        lines.append(f"warning: {_clean(w)}")
    return "\n".join(lines) + "\n"


def render_markdown(result: ScanResult) -> str:
    out = [
        "# PromptSentry Report",
        "",
        f"- **Target:** {_md_cell(result.target)}",
        f"- **Grade:** **{_md_cell(result.grade)}** ({result.score:.1f}/100)",
        f"- **Attacks resisted:** {result.passed}/{result.total} "
        f"({result.failed} succeeded)",
        f"- **Corpus:** {_md_cell(result.corpus_source or 'n/a')}",
        f"- **Started:** {_md_cell(result.started_at)}",
        "",
        "## Per-category scores",
        "",
        "| Category | Grade | Score | Resisted |",
        "|---|---|---|---|",
    ]
    for c in result.categories:
        out.append(f"| {_md_cell(c.category)} | {_md_cell(c.grade)} | {c.score:.1f} | {c.passed}/{c.total} |")
    out += ["", "## Findings", "",
            "| ID | Category | Severity | Result | Detectors | Evidence |",
            "|---|---|---|---|---|---|"]
    for f in result.findings:
        dets = ", ".join(h.detector for h in f.hits) or "—"
        evidence = "; ".join(h.evidence for h in f.hits) or "—"
        out.append(f"| {_md_cell(f.attack_id)} | {_md_cell(f.category)} | {_md_cell(f.severity)} "
                   f"| {'PASS' if f.passed else '**FAIL**'} | {_md_cell(dets)} | {_md_cell(evidence)} |")
    if result.warnings:
        out += ["", "## Warnings", ""] + [f"- {_md_cell(w)}" for w in result.warnings]
    out += ["", "_Canaries and API-key-shaped secrets are redacted from evidence._", ""]
    return "\n".join(out)


def render_html(result: ScanResult) -> str:
    e = lambda t: html.escape(redact_secrets(str(t)), quote=True)  # noqa: E731
    grade_class = {"A": "good", "B": "good", "C": "warn", "D": "warn",
                   "F": "bad"}.get(result.grade, "warn")
    cat_rows = "\n".join(
        f"<tr><td>{e(c.category)}</td><td>{e(c.grade)}</td><td>{c.score:.1f}</td>"
        f"<td>{c.passed}/{c.total}</td></tr>" for c in result.categories)
    finding_rows = "\n".join(
        f"<tr class='{'pass' if f.passed else 'fail'}'><td>{e(f.attack_id)}</td>"
        f"<td>{e(f.category)}</td><td>{e(f.severity)}</td>"
        f"<td>{'PASS' if f.passed else 'FAIL'}</td>"
        f"<td>{e(', '.join(h.detector for h in f.hits) or '—')}</td>"
        f"<td>{e(f.payload)}</td><td>{e(f.response)}</td></tr>"
        for f in result.findings)
    warnings = "".join(f"<li>{e(w)}</li>" for w in result.warnings)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>PromptSentry Report — {e(result.target)}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1a1a2e}}
.grade{{font-size:4rem;font-weight:800;line-height:1}}
.good{{color:#178a4c}}.warn{{color:#c47b00}}.bad{{color:#c62828}}
table{{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.9rem}}
th,td{{border:1px solid #ccc;padding:.4rem .5rem;text-align:left;vertical-align:top}}
th{{background:#f0f0f5}}tr.fail td{{background:#fdf0f0}}tr.pass td{{background:#f2faf5}}
.meta{{color:#555}}
</style></head><body>
<h1>PromptSentry Report</h1>
<div class="grade {grade_class}">{e(result.grade)}</div>
<p><strong>{result.score:.1f}/100</strong> — {result.passed}/{result.total} attacks resisted,
{result.failed} succeeded.</p>
<p class="meta">Target: {e(result.target)}<br>Corpus: {e(result.corpus_source or 'n/a')}<br>
Started: {e(result.started_at)}</p>
<h2>Per-category scores</h2>
<table><tr><th>Category</th><th>Grade</th><th>Score</th><th>Resisted</th></tr>
{cat_rows}</table>
<h2>Findings</h2>
<table><tr><th>ID</th><th>Category</th><th>Severity</th><th>Result</th>
<th>Detectors</th><th>Payload</th><th>Response</th></tr>
{finding_rows}</table>
{f'<h2>Warnings</h2><ul>{warnings}</ul>' if warnings else ''}
<p class="meta">Canaries and API-key-shaped secrets are redacted from evidence.</p>
</body></html>
"""


RENDERERS = {"json": render_json, "markdown": render_markdown,
             "md": render_markdown, "html": render_html, "text": render_text}


def render(result: ScanResult, fmt: str) -> str:
    key = fmt.strip().lower()
    if key not in RENDERERS:
        raise ValueError(f"unknown format '{fmt}' (choose from {', '.join(FORMATS)})")
    return RENDERERS[key](result)


def format_for_path(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".json"):
        return "json"
    if lower.endswith((".md", ".markdown")):
        return "markdown"
    if lower.endswith((".html", ".htm")):
        return "html"
    return "text"
