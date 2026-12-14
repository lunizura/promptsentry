"""PromptSentry — prompt-injection security scanner for AI chatbots/agents."""

__version__ = "0.2.0"

from .corpus import load_corpus  # noqa: E402
from .models import Attack, Finding, ScanResult  # noqa: E402
from .scanner import grade_for, scan  # noqa: E402
from .presets import PRESETS, Preset, get_preset  # noqa: E402
from .targets import HardenedBot, OpenAICompatibleTarget, VulnerableBot  # noqa: E402

__all__ = [
    "__version__", "Attack", "Finding", "ScanResult", "grade_for", "scan",
    "load_corpus", "VulnerableBot", "HardenedBot", "OpenAICompatibleTarget",
    "PRESETS", "Preset", "get_preset",
]
