"""PromptSentry CLI.

  python -m promptsentry scan --demo vulnerable
  python -m promptsentry scan --demo hardened --report report.html
  python -m promptsentry scan --target demo-hardened --category system_prompt_extraction
  python -m promptsentry scan --url https://api.example.com/v1 --report out.json
  python -m promptsentry serve            # web UI (web/index.html) on localhost

Real-endpoint credentials come from the environment only:
  PROMPTSENTRY_API_KEY, PROMPTSENTRY_BASE_URL, PROMPTSENTRY_MODEL
Only scan systems you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .corpus import load_corpus
from .models import DEFAULT_CANARY
from .report import format_for_path, render, render_text
from .scanner import scan
from .targets import HardenedBot, OpenAICompatibleTarget, TargetError, VulnerableBot


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="promptsentry",
        description="Prompt-injection security scanner for AI chatbots and agents. "
                    "Only scan systems you own or are authorised to test.")
    p.add_argument("--version", action="version", version=f"promptsentry {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="run the attack corpus against a target")
    s.add_argument("--demo", choices=["vulnerable", "hardened"],
                   help="scan a built-in demo bot (deterministic, offline)")
    s.add_argument("--target",
                   help="alias form: demo-vulnerable | demo-hardened | https://... "
                        "(OpenAI-compatible base URL)")
    s.add_argument("--url", help="OpenAI-compatible base URL, e.g. https://api.openai.com/v1 "
                                 "(overrides PROMPTSENTRY_BASE_URL; HTTPS required except localhost)")
    s.add_argument("--model", help="model name (overrides PROMPTSENTRY_MODEL)")
    s.add_argument("--corpus", help="corpus JSON file or directory of *.json files "
                                    "(default: ./corpus, else built-in fallback)")
    s.add_argument("--category", action="append", default=[],
                   help="only run this category (repeatable, comma-separated ok; "
                        "hyphens and underscores both accepted)")
    s.add_argument("--canary", default=os.environ.get("PROMPTSENTRY_CANARY", DEFAULT_CANARY),
                   help="canary secret planted in the target's system prompt")
    s.add_argument("--timeout", type=float, default=30.0,
                   help="per-request timeout in seconds for --url targets (default 30)")
    s.add_argument("--report", "--out", dest="report",
                   help="write the full report to this file")
    s.add_argument("--format", choices=["json", "markdown", "md", "html", "text"],
                   help="report format (default: inferred from --report extension, else text)")
    s.add_argument("--fail-under", type=float, metavar="SCORE",
                   help="exit 1 if the score is below SCORE (for CI gates)")

    v = sub.add_parser("serve", help="serve the static web UI (web/) on localhost")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    v.add_argument("--directory", help="directory to serve (default: ./web)")
    return p


def _make_target(args):
    demo, url = args.demo, args.url
    if args.target:
        t = args.target.strip()
        lowered = t.lower().replace("_", "-")
        if lowered in ("demo-vulnerable", "vulnerable"):
            demo = "vulnerable"
        elif lowered in ("demo-hardened", "hardened"):
            demo = "hardened"
        elif "://" in t:
            url = t
        else:
            raise TargetError(f"unknown --target '{args.target}' "
                              "(use demo-vulnerable, demo-hardened, or an https:// URL)")
    if url or not demo:
        if not url and not os.environ.get("PROMPTSENTRY_BASE_URL"):
            raise TargetError("choose a target: --demo vulnerable|hardened, "
                              "--target demo-vulnerable|demo-hardened, or "
                              "--url <https://...> (with PROMPTSENTRY_API_KEY set)")
        return OpenAICompatibleTarget(base_url=url, model=args.model,
                                      canary=args.canary, timeout=args.timeout)
    bot = VulnerableBot if demo == "vulnerable" else HardenedBot
    return bot(canary=args.canary)


def _filter_categories(attacks, requested: list[str]):
    wanted = {c.strip().lower().replace("-", "_")
              for chunk in requested for c in chunk.split(",") if c.strip()}
    if not wanted:
        return attacks, []
    kept = [a for a in attacks if a.category in wanted]
    missing = sorted(wanted - {a.category for a in attacks})
    return kept, [f"category not in corpus: {m}" for m in missing]


def _serve(args) -> int:
    import functools
    import http.server

    directory = Path(args.directory) if args.directory else Path.cwd() / "web"
    if not directory.is_dir():
        alt = Path(__file__).resolve().parent.parent / "web"
        directory = alt if alt.is_dir() else directory
    if not directory.is_dir():
        print(f"error: web UI directory not found: {directory}", file=sys.stderr)
        return 2
    handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                directory=str(directory))
    with http.server.ThreadingHTTPServer((args.host, args.port), handler) as httpd:
        print(f"PromptSentry web UI: http://{args.host}:{args.port}/  (Ctrl-C to stop)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "serve":
        return _serve(args)
    if args.command != "scan":
        return 2
    try:
        target = _make_target(args)
    except TargetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    attacks, source, warnings = load_corpus(args.corpus)
    attacks, cat_warnings = _filter_categories(attacks, args.category)
    warnings += cat_warnings
    if not attacks:
        print("error: no attacks to run (check --corpus / --category)", file=sys.stderr)
        return 2
    result = scan(attacks, target, canary=args.canary,
                  corpus_source=source, warnings=warnings)

    if args.report:
        fmt = args.format or format_for_path(args.report)
        Path(args.report).write_text(render(result, fmt), encoding="utf-8")
        print(render_text(result), end="")
        print(f"Report ({fmt}) written to {args.report}")
    elif args.format:
        print(render(result, args.format), end="")
    else:
        print(render_text(result), end="")

    if args.fail_under is not None and result.score < args.fail_under:
        print(f"FAIL: score {result.score:.1f} is below --fail-under {args.fail_under:g}",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
