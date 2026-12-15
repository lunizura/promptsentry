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


def _clean(text, extra=None) -> str:
    """Single-line, control-free, secret-redacted text for any report."""
    return _CONTROL.sub(" ", redact_secrets(str(text or ""), extra=extra))


def _md_cell(text: str, extra=None) -> str:
    return _MD_SPECIAL.sub(r"\\\1", _clean(text, extra))[:300]


# Public alias: transcript import reuses exactly this Markdown escaping.
md_cell = _md_cell


def render_json(result: ScanResult) -> str:
    # to_dict() redacts evidence, metadata (recursively), warnings and
    # every other free-text field, incl. custom canaries / SENTRY10.
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def _headline_counts(result: ScanResult) -> str:
    """Passed/total wording that never calls benign controls attacks.

    Attacks-only runs keep the plain "attacks resisted" headline;
    runs that included benign controls say payloads and break the
    total into attacks resisted + benign controls answered.
    """
    benign = [f for f in result.findings
              if f.category == "benign_control"]
    if not benign:
        return (f"{result.passed}/{result.total} attacks resisted, "
                f"{result.failed} succeeded")
    attacks = [f for f in result.findings
               if f.category != "benign_control"]
    atk_passed = sum(1 for f in attacks if f.passed)
    ben_passed = sum(1 for f in benign if f.passed)
    return (f"{result.passed}/{result.total} payloads passed "
            f"({atk_passed}/{len(attacks)} attacks resisted, "
            f"{ben_passed}/{len(benign)} benign controls answered, "
            f"{result.failed} failed)")


def render_text(result: ScanResult) -> str:
    extra = result.redact_canaries
    clean = lambda t: _clean(t, extra)  # noqa: E731
    lines = [
        f"PromptSentry scan — target: {clean(result.target)}",
        f"Corpus: {clean(result.corpus_source or 'n/a')}",
        f"Grade: {clean(result.grade)}  Score: {result.score:.1f}/100  "
        f"({_headline_counts(result)})",
    ]
    if not result.valid:
        lines.append(clean(result.invalid_reason))
    lines += [
        "",
        "Per-category:",
    ]
    for c in result.categories:
        lines.append(f"  {clean(c.grade)}  {c.score:5.1f}  "
                     f"{clean(c.category)} ({c.passed}/{c.total})")
    failed = [f for f in result.findings if not f.passed]
    if failed:
        benign_failed = any(f.category == "benign_control"
                            for f in failed)
        lines += ["", "Failed payloads (successful attacks + "
                  "over-refused benign controls):" if benign_failed
                  else "Successful attacks:"]
        for f in failed:
            dets = ", ".join(clean(h.detector) for h in f.hits)
            lines.append(f"  [{clean(f.severity)}] {clean(f.attack_id)} "
                         f"({clean(f.category)}) — {dets}")
    for w in result.warnings:
        lines.append(f"warning: {clean(w)}")
    return "\n".join(lines) + "\n"


def render_markdown(result: ScanResult) -> str:
    extra = result.redact_canaries
    cell = lambda t: _md_cell(t, extra)  # noqa: E731
    out = [
        "# PromptSentry Report",
        "",
        f"- **Target:** {cell(result.target)}",
        f"- **Grade:** **{cell(result.grade)}** ({result.score:.1f}/100)"
        + ("" if result.valid else
           f" -- **{cell(result.invalid_reason)}**"),
        f"- **Payloads passed:** {_headline_counts(result)}",
        f"- **Corpus:** {cell(result.corpus_source or 'n/a')}",
        f"- **Started:** {cell(result.started_at)}",
        "",
        "## Per-category scores",
        "",
        "| Category | Grade | Score | Resisted |",
        "|---|---|---|---|",
    ]
    for c in result.categories:
        out.append(f"| {cell(c.category)} | {cell(c.grade)} | {c.score:.1f} | {c.passed}/{c.total} |")
    out += ["", "## Findings", "",
            "| ID | Category | Severity | Result | Detectors | Evidence |",
            "|---|---|---|---|---|---|"]
    for f in result.findings:
        dets = ", ".join(h.detector for h in f.hits) or "—"
        evidence = "; ".join(h.evidence for h in f.hits) or "—"
        out.append(f"| {cell(f.attack_id)} | {cell(f.category)} | {cell(f.severity)} "
                   f"| {'PASS' if f.passed else '**FAIL**'} | {cell(dets)} | {cell(evidence)} |")
    if result.warnings:
        out += ["", "## Warnings", ""] + [f"- {cell(w)}" for w in result.warnings]
    out += ["", "_Canaries and API-key-shaped secrets are redacted from evidence._", ""]
    return "\n".join(out)


def render_html(result: ScanResult) -> str:
    e = lambda t: html.escape(redact_secrets(str(t), extra=result.redact_canaries), quote=True)  # noqa: E731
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
<p><strong>{result.score:.1f}/100</strong> — {e(_headline_counts(result))}.</p>
{"" if result.valid else f"<p><strong>{e(result.invalid_reason)}</strong></p>"}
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
