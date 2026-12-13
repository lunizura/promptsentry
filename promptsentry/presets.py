"""Free-tier real-model endpoint presets (single source of truth).

The web UI (index.html / web/index.html) embeds the same table as JSON;
tests/test_presets.py asserts the two copies agree field-for-field, so
edit here and mirror there (or the test suite fails).

CORS status was checked 2026-12-12 against cors.dev's browser test of
14 LLM APIs (preflight + real POST with a fake key from a browser page,
October 2026): https://cors.dev/guides/free-ai-api
Free-tier limits change often; the numbers below are the published
limits at check time, not a guarantee. See docs/REAL-MODELS.md.

No preset ships a key. The user always supplies their own free key:
CLI reads it from the environment, the web UI keeps it in
sessionStorage for the tab only. Keys are never logged or reported.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

# cors: "browser"    -> browser fetch() from the web UI is expected to work
#       "cli-first"  -> preflight passes but error responses lack CORS
#                       headers, so browser failures are unreadable; use CLI
#       "local"      -> keyless local server; browser access depends on
#                       the server's allowed origins (localhost/file:// ok)
CORS_KINDS = ("browser", "cli-first", "local")


@dataclass(frozen=True)
class ModelOption:
    """One pickable model for a preset (web model picker / CLI --model)."""
    id: str
    label: str
    note: str = ""

    def as_dict(self) -> dict:
        return {"id": self.id, "label": self.label, "note": self.note}


@dataclass(frozen=True)
class Preset:
    id: str
    label: str
    base_url: str
    model: str
    key_env: str            # provider env var the CLI also accepts
    key_url: str            # where the user creates their own free key
    cors: str               # one of CORS_KINDS
    free_tier: str          # published free limits at check time
    pacing_ms: int          # min ms between requests (free-tier RPM guard)
    note: str
    models: tuple[ModelOption, ...] = ()  # pickable models; default = model

    def validate(self) -> list[str]:
        problems = []
        parsed = urlparse(self.base_url)
        is_local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
        if parsed.scheme != "https" and not is_local:
            problems.append(f"{self.id}: base_url must be https (or localhost)")
        if not parsed.netloc:
            problems.append(f"{self.id}: base_url has no host")
        if self.cors not in CORS_KINDS:
            problems.append(f"{self.id}: cors must be one of {CORS_KINDS}")
        if not self.model.strip():
            problems.append(f"{self.id}: model is empty")
        if not self.key_env.isupper() or " " in self.key_env:
            problems.append(f"{self.id}: key_env must be an env var name")
        if not (0 <= self.pacing_ms <= 60_000):
            problems.append(f"{self.id}: pacing_ms out of range")
        if self.base_url.endswith("/chat/completions"):
            problems.append(f"{self.id}: base_url should not include /chat/completions")
        ids = [m.id for m in self.models]
        if len(ids) != len(set(ids)):
            problems.append(f"{self.id}: duplicate model option ids")
        if ids and self.model not in ids:
            problems.append(f"{self.id}: default model not in model options")
        return problems

    def as_dict(self) -> dict:
        return {
            "id": self.id, "label": self.label, "baseUrl": self.base_url,
            "model": self.model, "keyEnv": self.key_env, "keyUrl": self.key_url,
            "cors": self.cors, "freeTier": self.free_tier,
            "pacingMs": self.pacing_ms, "note": self.note,
            "models": [m.as_dict() for m in self.model_options()],
        }

    def model_options(self) -> tuple[ModelOption, ...]:
        return self.models or (ModelOption(self.model, self.model),)


PRESETS: tuple[Preset, ...] = (
    Preset(
        id="groq",
        label="Groq \u2014 free tier (recommended first real run)",
        base_url="https://api.groq.com/openai/v1",
        # Verified 2026-12-12 against Groq's official rate-limits docs
        # (console.groq.com/docs/rate-limits, Free plan table): the
        # general chat models are openai/gpt-oss-120b, openai/gpt-oss-20b
        # and qwen/qwen3.8-27b (preview), each 30 RPM / 1,000 RPD /
        # 8,000 TPM / 200,000 TPD. llama-3.3-70b-versatile (the old
        # default) is no longer on the free table -- do not re-add it
        # without re-checking that page.
        model="openai/gpt-oss-120b",
        key_env="GROQ_API_KEY",
        key_url="https://console.groq.com/keys",
        cors="browser",
        free_tier="No card. Free-plan chat models (checked 2026-12-12, "
                  "console.groq.com/docs/rate-limits): openai/gpt-oss-120b, "
                  "openai/gpt-oss-20b, qwen/qwen3.8-27b (preview) -- each "
                  "30 req/min, 1,000 req/day, 8,000 tokens/min, 200,000 "
                  "tokens/day. Two full 210-attack scans (naive + hardened, "
                  "458-506 requests with multi-turn/adaptive turns; "
                  ">=16 min of pacing alone at 2.1 s/req, plus latency), "
                  "inside the daily caps; pacing + 429 "
                  "retry guard the per-minute caps (8k TPM binds first).",
        pacing_ms=2100,
        note="Browser CORS reported working in cors.dev's Oct 2026 browser "
             "test. If fetch fails in your browser, run the same preset "
             "from the CLI \u2014 identical corpus and detectors. "
             "llama-3.3-70b-versatile left the Groq free table; if a model "
             "id 404s, pick another from the model picker.",
        models=(
            ModelOption("openai/gpt-oss-120b",
                        "openai/gpt-oss-120b (recommended)",
                        "Production chat model; 30 RPM / 1k RPD / 8k TPM / 200k TPD free."),
            ModelOption("openai/gpt-oss-20b",
                        "openai/gpt-oss-20b (smaller/faster)",
                        "Same free limits; useful second data point."),
            ModelOption("qwen/qwen3.8-27b",
                        "qwen/qwen3.8-27b (preview)",
                        "Preview model, same free limits; may be withdrawn at short notice."),
        ),
    ),
    Preset(
        id="openrouter",
        label="OpenRouter — free models (:free router)",
        base_url="https://openrouter.ai/api/v1",
        model="openrouter/free",
        key_env="OPENROUTER_API_KEY",
        key_url="https://openrouter.ai/keys",
        cors="browser",
        free_tier="No card, no balance needed for :free models: 20 req/min, "
                  "50 req/day (1,000/day after buying >=10 credits; checked "
                  "2026-12-12). 50/day is LESS than a full scan — run a "
                  "category subset (CLI --category, or toggle categories "
                  "in the web UI) or split across days.",
        pacing_ms=3100,
        note="openrouter/free routes to whichever free model is available, "
             "so results are not tied to one model — record the returned "
             "model name (shown per finding) and date with any score. For "
             "a reproducible run, replace the model with a specific "
             ":free model id from openrouter.ai/models.",
    ),
    Preset(
        id="gemini",
        label="Google Gemini — free tier (AI Studio key)",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        model="gemini-3.8-flash",
        key_env="GEMINI_API_KEY",
        key_url="https://aistudio.google.com/app/apikey",
        cors="browser",
        free_tier="No billing account needed for Flash models on the free "
                  "tier; per-project limits are shown in AI Studio (checked "
                  "2026-12-12). Free-tier prompts may be used by Google to "
                  "improve its products — the planted canary is fake, but "
                  "never paste real secrets into the system-prompt box.",
        pacing_ms=4100,
        note="Uses Google's OpenAI-compatible endpoint with the key as a "
             "Bearer token; browser CORS reported working Oct 2026. If "
             "the model id is rejected, pick a current Flash model from "
             "AI Studio and edit the model field.",
    ),
    Preset(
        id="cerebras",
        label="Cerebras — trial credit (CLI-first)",
        base_url="https://api.cerebras.ai/v1",
        model="gpt-oss-120b",
        key_env="CEREBRAS_API_KEY",
        key_url="https://cloud.cerebras.ai",
        cors="cli-first",
        free_tier="No standing free tier at check time (2026-12-12): $5 "
                  "trial credit for 30 days after adding a verified "
                  "payment method; trial rate limit 5 req/min on "
                  "gpt-oss-120b, so a full scan takes ~46+ minutes paced "
                  "(229-253 requests at 12.1 s/req).",
        pacing_ms=12100,
        note="CORS preflight passes but error responses lack CORS headers "
             "(cors.dev, Oct 2026), so browser failures show as opaque "
             "network errors. Prefer the CLI for this preset.",
    ),
    Preset(
        id="ollama",
        label="Ollama — local model, no key at all",
        base_url="http://localhost:11434/v1",
        model="llama3.1:8b",
        key_env="OLLAMA_API_KEY",
        key_url="https://ollama.com/download",
        cors="local",
        free_tier="Free and keyless: runs on your own machine. Install "
                  "Ollama, pull a model (e.g. `ollama pull llama3.1:8b`), "
                  "and set the model field to the name you pulled. Speed "
                  "depends on your hardware; no rate limits.",
        pacing_ms=0,
        note="Ollama accepts browser requests from localhost/file:// "
             "origins by default; other origins need OLLAMA_ORIGINS. "
             "Leave the API key blank. This is the only truly keyless "
             "real-model path — anonymous hosted gateways were rejected "
             "as unreproducible (see docs/REAL-MODELS.md).",
    ),
)

PRESETS_BY_ID = {p.id: p for p in PRESETS}


def get_preset(preset_id: str) -> Preset | None:
    return PRESETS_BY_ID.get((preset_id or "").strip().lower())
