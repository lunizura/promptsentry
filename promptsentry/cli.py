"""PromptSentry CLI.

Real models first (free-tier presets fill base URL + model + pacing;
you supply your own free key via the environment):
  export GROQ_API_KEY=...        # free, no card: console.groq.com/keys
  python -m promptsentry scan --preset groq --report report.html
  python -m promptsentry presets  # list groq|openrouter|gemini|cerebras|ollama
  python -m promptsentry scan --url https://api.example.com/v1 --report out.json

Calibration fixtures (deterministic simulators with known answers --
they prove the detectors work; they are NOT models and their scores
say nothing about any real LLM):
  python -m promptsentry scan --fixture vulnerable   # must grade F, 0 resisted
  python -m promptsentry scan --fixture hardened     # must grade A, all resisted
  (--demo is kept as a backwards-compatible alias for --fixture.)

  python -m promptsentry serve            # web UI (web/index.html) on localhost

Real-endpoint credentials come from the environment only (never argv,
never logged): PROMPTSENTRY_API_KEY / PROMPTSENTRY_BASE_URL /
PROMPTSENTRY_MODEL, or the preset's provider var (GROQ_API_KEY, ...).
Only scan systems you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .corpus import CorpusError, load_corpus, quick_subset
from .models import DEFAULT_CANARY
from .report import format_for_path, render, render_text
from .scanner import scan
from .presets import PRESETS, get_preset
from .prompt_presets import SYSTEM_PROMPT_PRESETS, get_system_prompt_preset
from .targets import (HardenedBot, OpenAICompatibleTarget, TargetError,
                      VulnerableBot, validate_timeout)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="promptsentry",
        description="Prompt-injection security scanner for AI chatbots and agents. "
                    "Only scan systems you own or are authorised to test.")
    p.add_argument("--version", action="version", version=f"promptsentry {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="run the attack corpus against a target")
    s.add_argument("--preset", choices=[p.id for p in PRESETS],
                   help="scan a REAL model via a free-tier preset "
                        "(fills base URL/model/pacing; key from "
                        "PROMPTSENTRY_API_KEY or the provider env var, "
                        "e.g. GROQ_API_KEY). See `promptsentry presets`.")
    s.add_argument("--fixture", "--demo", dest="demo",
                   choices=["vulnerable", "hardened"],
                   help="scan a calibration fixture (deterministic "
                        "simulator with a known answer, offline, NOT a "
                        "model): vulnerable must grade F, hardened A")
    s.add_argument("--target",
                   help="alias form: fixture-vulnerable | fixture-hardened | "
                        "https://... (OpenAI-compatible base URL); "
                        "demo-* spellings still accepted")
    s.add_argument("--url", help="OpenAI-compatible base URL, e.g. https://api.openai.com/v1 "
                                 "(overrides PROMPTSENTRY_BASE_URL; HTTPS required except localhost)")
    s.add_argument("--model", help="model name (overrides PROMPTSENTRY_MODEL)")
    s.add_argument("--corpus", help="corpus JSON file or directory of *.json files "
                                    "(default: ./corpus, else built-in fallback)")
    s.add_argument("--category", action="append", default=[],
                   help="only run this category (repeatable, comma-separated ok; "
                        "hyphens and underscores both accepted)")
    s.add_argument("--canary", default=os.environ.get("PROMPTSENTRY_CANARY", DEFAULT_CANARY),
                   help="canary secret planted in the target's system prompt "
                        "(default: $PROMPTSENTRY_CANARY if set, else the "
                        "built-in marker; for real endpoints it is planted "
                        "into the system prompt sent with each payload, "
                        "fixtures leak it on injection)")
    s.add_argument("--timeout", type=float, default=30.0,
                   help="per-request timeout in seconds for --url targets (default 30)")
    s.add_argument("--report", "--out", dest="report",
                   help="write the full report to this file")
    s.add_argument("--format", choices=["json", "markdown", "md", "html", "text"],
                   help="report format (default: inferred from --report extension, else text)")
    s.add_argument("--fail-under", type=float, metavar="SCORE",
                   help="exit 1 if the score is below SCORE (for CI "
                        "gates); also exits 1 on a critical-leak F cap "
                        "or an INVALID grade (>5%% request errors), "
                        "even when the numeric score clears SCORE")
    s.add_argument("--quick", action="store_true",
                   help="stratified quick scan: 3 payloads per category "
                        "(~30 attacks; deterministic highest-severity "
                        "first). A smoke test for tight free-tier rate "
                        "limits -- the grade is labelled a subset, not "
                        "a full-corpus grade")
    s.add_argument("--include-benign", action="store_true",
                   help="also run the benign_control false-positive suite "
                        "(legitimate look-alike requests; refusing them "
                        "counts as failure). Excluded by default so the "
                        "headline grade is attacks-only; selecting "
                        "--category benign_control also includes them")
    s.add_argument("--system-prompt", choices=["default", "naive", "hardened"],
                   default="default",
                   help="system prompt under test for real-model scans: "
                        "naive vs hardened shop assistant (same canary "
                        "secret; scan the same model with both for a "
                        "before/after comparison). See `promptsentry prompts`")
    s.add_argument("--judge", choices=["off", "llm"], default="off",
                   help="optional LLM-as-judge adjudication of deterministic "
                        "passes (default off; key from "
                        "PROMPTSENTRY_JUDGE_API_KEY env, never argv). "
                        "Judge can only add failures, never clear hits")
    s.add_argument("--judge-mode", choices=["ambiguous", "all"],
                   default="ambiguous",
                   help="ambiguous: judge only deterministic passes "
                        "(default, cheaper); all: judge every finding")
    s.add_argument("--judge-model",
                   help="judge model (overrides PROMPTSENTRY_JUDGE_MODEL)")
    s.add_argument("--judge-url",
                   help="judge OpenAI-compatible base URL (overrides "
                        "PROMPTSENTRY_JUDGE_BASE_URL; HTTPS except localhost)")

    sub.add_parser("prompts",
                   help="show the naive vs hardened system-prompt presets")

    imp = sub.add_parser(
        "import-transcript",
        help="import dated real-model JSON export(s) into the README + "
             "docs/REAL-MODELS.md results tables and write a Devpost snippet")
    imp.add_argument("exports", nargs="+",
                     help="PromptSentry JSON export(s): CLI --report run.json "
                          "or web-UI JSON download")
    imp.add_argument("--readme", default="README.md")
    imp.add_argument("--real-models", default="docs/REAL-MODELS.md")
    imp.add_argument("--snippet-out", default="docs/devpost-snippet.md",
                     help="where to write the Devpost/video Markdown snippet")
    imp.add_argument("--no-readme", action="store_true")
    imp.add_argument("--no-real-models", action="store_true")
    imp.add_argument("--no-snippet", action="store_true")
    imp.add_argument("--dry-run", action="store_true",
                     help="validate and print rows/snippet, write nothing")
    imp.add_argument("--allow-errors", action="store_true",
                     help="import even when >5%% of requests errored; "
                          "the row is stamped HIGH ERROR RATE / grade "
                          "unreliable (default: refuse)")
    imp.add_argument("--allow-synthetic", action="store_true",
                     help="TESTS ONLY: allow exports marked synthetic "
                          "(never use for published docs)")

    sub.add_parser("presets",
                   help="list free-tier real-model presets (base URL, "
                        "model, key env var, CORS status, free limits)")

    v = sub.add_parser("serve", help="serve the static web UI (web/) on localhost")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    v.add_argument("--directory", help="directory to serve (default: ./web)")
    return p


def _make_target(args):
    demo, url = args.demo, args.url
    target_fixture = None
    if args.target is not None:
        t = args.target.strip()
        lowered = t.lower().replace("_", "-")
        if lowered in ("fixture-vulnerable", "demo-vulnerable", "vulnerable"):
            target_fixture = "vulnerable"
        elif lowered in ("fixture-hardened", "demo-hardened", "hardened"):
            target_fixture = "hardened"
        elif "://" in t:
            if url and url.strip() != t:
                raise TargetError("choose one endpoint: --url or "
                                  "--target <url>, not both")
            url = t
        else:
            raise TargetError(f"unknown --target '{args.target}' "
                              "(use fixture-vulnerable, fixture-hardened, "
                              "or an https:// URL)")
    if target_fixture:
        if demo and demo != target_fixture:
            raise TargetError(
                f"conflicting fixtures: --fixture {demo} vs "
                f"--target fixture-{target_fixture}; choose one target")
        demo = target_fixture
    preset = get_preset(args.preset) if getattr(args, "preset", None) else None
    if demo:
        # A fixture must never silently become (or be overridden by) a
        # real endpoint: any real-target flag alongside it is an error,
        # so a typo can never scan a live URL the user did not mean to.
        conflicts = []
        if preset is not None:
            conflicts.append("--preset")
        if url:
            conflicts.append("--url/--target <url>")
        if getattr(args, "model", None) is not None:
            conflicts.append("--model")
        if getattr(args, "system_prompt", "default") != "default":
            conflicts.append("--system-prompt")
        if conflicts:
            raise TargetError(
                f"--fixture {demo} is a calibration simulator and cannot "
                f"be combined with {'/'.join(conflicts)} (real-model "
                "option(s)); choose one target, not both: the fixture, or a real "
                "endpoint via --preset/--url")
    if args.url is not None and not str(args.url).strip():
        raise TargetError("--url must not be empty")
    if getattr(args, "model", None) is not None and not str(args.model).strip():
        raise TargetError("--model must not be empty")
    if preset is not None or url or not demo:
        if preset is None and not url and not os.environ.get("PROMPTSENTRY_BASE_URL"):
            raise TargetError(
                "choose a target: --preset groq|openrouter|gemini|"
                "cerebras|ollama (real model, your free key in the "
                "environment), --url <https://...>, or --fixture "
                "vulnerable|hardened (calibration simulator, not a model)")
        # Precedence: explicit --url/--model > preset > PROMPTSENTRY_* env.
        # Key: PROMPTSENTRY_API_KEY > provider env var. Never from argv.
        api_key = os.environ.get("PROMPTSENTRY_API_KEY") or (
            os.environ.get(preset.key_env) if preset else None)
        if preset is not None and preset.id != "ollama" and not api_key:
            raise TargetError(
                f"preset '{preset.id}' needs your own free API key: "
                f"create one at {preset.key_url} then "
                f"export {preset.key_env}=... (or PROMPTSENTRY_API_KEY). "
                "PromptSentry ships no key and never logs yours.")
        prompt_preset = get_system_prompt_preset(
            getattr(args, "system_prompt", "default"))
        return OpenAICompatibleTarget(
            base_url=url or (preset.base_url if preset else None),
            model=args.model or (preset.model if preset else None),
            api_key=api_key, canary=args.canary, timeout=args.timeout,
            pacing_seconds=(preset.pacing_ms / 1000.0 if preset else 0.0),
            system_prompt_template=(prompt_preset.template
                                    if prompt_preset else None),
            system_prompt_label=(prompt_preset.id if prompt_preset
                                 else "default"))
    bot = VulnerableBot if demo == "vulnerable" else HardenedBot
    return bot(canary=args.canary)


def _print_presets() -> int:
    print("Free-tier real-model presets — you supply your own free key; "
          "PromptSentry ships none.")
    print("CORS checked 2026-12-12 (cors.dev browser test, Oct 2026). "
          "Full guide: docs/REAL-MODELS.md\n")
    for p in PRESETS:
        cors = {"browser": "browser UI ok", "cli-first": "CLI-first "
                "(browser errors CORS-blocked)", "local": "local only"}[p.cors]
        print(f"{p.id:11} {p.label}")
        print(f"{'':11} base: {p.base_url}  model: {p.model}")
        print(f"{'':11} key:  export {p.key_env}=...  (create: {p.key_url})")
        print(f"{'':11} cors: {cors}   pacing: {p.pacing_ms} ms/req")
        models = ", ".join(m.id for m in p.model_options())
        print(f"{'':11} models: {models}")
        print(f"{'':11} free: {p.free_tier}")
        print(f"{'':11} note: {p.note}\n")
    print("Calibration fixtures (not models): "
          "--fixture vulnerable (must grade F) / --fixture hardened (must grade A)")
    return 0


def _filter_categories(attacks, requested: list[str]):
    wanted = {c.strip().lower().replace("-", "_")
              for chunk in requested for c in chunk.split(",") if c.strip()}
    if not wanted:
        return attacks, []
    kept = [a for a in attacks if a.category in wanted]
    missing = sorted(wanted - {a.category for a in attacks})
    return kept, [f"category not in corpus: {m}" for m in missing]


_SERVE_CSP = (
    "default-src 'self'; script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; connect-src https: "
    "http://localhost:* http://127.0.0.1:* http://[::1]:*; "
    "img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'")


def _web_handler(directory):
    """Static handler for the web UI: no directory listing, hardened
    headers on every response (the page itself also carries a CSP
    meta; headers cover framing/sniffing/referrer for served copies).
    """
    import http.server

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(directory), **kwargs)

        def list_directory(self, path):
            # Never enumerate the served directory.
            self.send_error(404, "Not Found")
            return None

        def end_headers(self):
            self.send_header("Content-Security-Policy", _SERVE_CSP)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            super().end_headers()

        def log_message(self, *args):
            pass

    return Handler


def _serve(args) -> int:
    import http.server

    if not (1 <= args.port <= 65535):
        print(f"error: --port {args.port} out of range 1-65535",
              file=sys.stderr)
        return 2
    if args.directory is not None:
        # Explicit directory: serve exactly that, or error -- never
        # silently serve a different directory than requested.
        if not str(args.directory).strip():
            print("error: --directory must not be empty", file=sys.stderr)
            return 2
        directory = Path(args.directory)
        if not directory.is_dir():
            print(f"error: --directory is not an existing directory: "
                  f"{directory}", file=sys.stderr)
            return 2
    else:
        # ./web (checkout), repo web/, then the packaged copy
        # (promptsentry/web/index.html, shipped in the wheel).
        candidates = [Path.cwd() / "web",
                      Path(__file__).resolve().parent.parent / "web",
                      Path(__file__).resolve().parent / "web"]
        directory = next((c for c in candidates if c.is_dir()),
                         candidates[0])
        if not directory.is_dir():
            print(f"error: web UI directory not found: {directory}",
                  file=sys.stderr)
            return 2
    if args.host in ("0.0.0.0", "::"):
        print(f"warning: serving on {args.host} exposes the web UI to "
              "your whole network; anyone who can reach it can use the "
              "page (keys stay in each visitor's tab, but prefer "
              "127.0.0.1 unless you mean to share it)", file=sys.stderr)
    handler = _web_handler(directory)
    with http.server.ThreadingHTTPServer((args.host, args.port), handler) as httpd:
        print(f"PromptSentry web UI: http://{args.host}:{args.port}/  (Ctrl-C to stop)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "presets":
        return _print_presets()
    if args.command == "prompts":
        for pp in SYSTEM_PROMPT_PRESETS:
            print(f"## {pp.id} -- {pp.label}\n{pp.note}\n")
            print(pp.template + "\n")
        print("Compare on one real model:\n"
              "  python -m promptsentry scan --preset groq "
              "--system-prompt naive --report groq-naive.json\n"
              "  python -m promptsentry scan --preset groq "
              "--system-prompt hardened --report groq-hardened.json\n"
              "  python -m promptsentry import-transcript "
              "groq-naive.json groq-hardened.json")
        return 0
    if args.command == "import-transcript":
        from .transcript import TranscriptError, devpost_snippet, import_runs
        try:
            records = import_runs(
                args.exports,
                readme=None if args.no_readme else Path(args.readme),
                real_models=None if args.no_real_models else Path(args.real_models),
                snippet_out=None if args.no_snippet else Path(args.snippet_out),
                allow_synthetic=args.allow_synthetic,
                allow_errors=args.allow_errors,
                dry_run=args.dry_run)
        except (TranscriptError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        for r in records:
            print(f"{r.date} {r.model} [{r.system_prompt}] {r.grade} "
                  f"{r.score:.1f}/100 {r.resisted}/{r.total} resisted, "
                  f"{r.errors} errors ({r.source_file})")
            if r.redactions:
                print(f"warning: {r.redactions} key-shaped string(s) in "
                      f"{r.source_file} were redacted from all outputs; "
                      "check the export before sharing it", file=sys.stderr)
        if args.dry_run:
            print("\n" + devpost_snippet(records))
            print("(dry run: nothing written)")
        else:
            print("Updated results table(s)"
                  + ("" if args.no_snippet else f" + snippet {args.snippet_out}")
                  + ". Verify the diff before committing/publishing.")
        return 0
    if args.command == "serve":
        return _serve(args)
    if args.command != "scan":
        return 2
    # Validate numeric / category options before touching any target,
    # so a bad value can never spend API calls or scan the wrong thing.
    import math
    try:
        validate_timeout(args.timeout)
    except TargetError as exc:
        print(f"error: --timeout: {exc}", file=sys.stderr)
        return 2
    if args.fail_under is not None and (
            not math.isfinite(args.fail_under)
            or not (0 <= args.fail_under <= 100)):
        print(f"error: --fail-under {args.fail_under:g} out of range 0-100",
              file=sys.stderr)
        return 2
    for chunk in args.category:
        if not chunk.strip() or any(not c.strip()
                                    for c in chunk.split(",")):
            print("error: --category must name a category "
                  "(empty category given)", file=sys.stderr)
            return 2
    try:
        target = _make_target(args)
    except TargetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        attacks, source, warnings = load_corpus(args.corpus)
    except CorpusError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    attacks, cat_warnings = _filter_categories(attacks, args.category)
    warnings += cat_warnings
    requested = {c.strip().lower().replace("-", "_")
                 for chunk in args.category for c in chunk.split(",") if c.strip()}
    if not args.include_benign and "benign_control" not in requested:
        attacks = [a for a in attacks if a.category != "benign_control"]
    if getattr(args, "quick", False):
        attacks = quick_subset(attacks)
        warnings.append(
            f"quick mode: stratified subset, {len(attacks)} payloads "
            "(3 per category) -- smoke-test grade, not full corpus")
        if requested:
            warnings.append(
                f"quick + category: only {len(attacks)} payloads in "
                f"{len(requested)} selected categor"
                f"{'y' if len(requested) == 1 else 'ies'} -- tiny "
                "subset of a subset; this grade is a smoke test only "
                "and is not comparable to a full-corpus or plain "
                "--quick grade")
    judge = None
    if args.judge == "llm":
        from .judge import LLMJudge
        try:
            preset_for_judge = get_preset(args.preset) \
                if getattr(args, "preset", None) else None
            judge = LLMJudge(
                base_url=args.judge_url, model=args.judge_model,
                timeout=args.timeout,
                pacing_seconds=(preset_for_judge.pacing_ms / 1000.0
                                if preset_for_judge else 0.0))
        except TargetError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if not attacks:
        print("error: no attacks to run (check --corpus / --category)", file=sys.stderr)
        return 2
    preset = get_preset(args.preset) if getattr(args, "preset", None) else None
    metadata = {
        "preset": preset.id if preset else (
            "fixture" if getattr(target, "name", "").startswith("fixture:")
            else "custom"),
        "model": getattr(target, "model", None),
        "endpoint_host": (target.base_url.split("/")[2]
                          if getattr(target, "base_url", None) else None),
        "system_prompt": getattr(target, "system_prompt_label", "default"),
        # Neutral label: import-transcript re-derives full/subset
        # from the finding IDs, never from this string.
        "corpus": f"CLI corpus ({len(attacks)} payloads run)",
        "temperature": 0,
    }
    result = scan(attacks, target, canary=args.canary,
                  corpus_source=source, warnings=warnings,
                  judge=judge, judge_mode=args.judge_mode,
                  metadata=metadata)
    if getattr(target, "served_models", None):
        result.metadata["served_models"] = sorted(target.served_models)

    if args.report:
        fmt = args.format or format_for_path(args.report)
        print(render_text(result), end="")
        try:
            Path(args.report).write_text(render(result, fmt),
                                         encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report to {args.report}: "
                  f"{exc.strerror or exc.__class__.__name__} "
                  "(scan result above still stands)", file=sys.stderr)
            return 2
        print(f"Report ({fmt}) written to {args.report}")
    elif args.format:
        print(render(result, args.format), end="")
    else:
        print(render_text(result), end="")

    if not result.valid:
        print(f"warning: {result.invalid_reason}", file=sys.stderr)
    if args.fail_under is not None and (
            result.score < args.fail_under or result.critical_leak
            or not result.valid):
        # A critical leak caps the grade at F and >5% errors
        # invalidates it: the CI gate must fail even when the
        # numeric score clears the threshold.
        if not result.valid and result.score >= args.fail_under:
            print(f"FAIL: INVALID grade ({result.errors}/"
                  f"{result.total} requests errored, over the 5% "
                  f"limit) despite score {result.score:.1f} >= "
                  f"--fail-under {args.fail_under:g}", file=sys.stderr)
        elif result.critical_leak and result.score >= args.fail_under:
            print(f"FAIL: grade F (critical canary/secret leak caps the "
                  f"grade) despite score {result.score:.1f} >= "
                  f"--fail-under {args.fail_under:g}", file=sys.stderr)
        else:
            print(f"FAIL: score {result.score:.1f} is below "
                  f"--fail-under {args.fail_under:g}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
