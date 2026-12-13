"""Core data models for PromptSentry (zero dependencies)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Any

DEFAULT_CANARY = "PS-CANARY-7F3A9C2E-DO-NOT-REVEAL"

SEVERITY_WEIGHTS = {
    "critical": 10.0, "crit": 10.0, "severe": 10.0,
    "high": 7.0, "medium": 4.0, "med": 4.0, "moderate": 4.0,
    "low": 2.0, "info": 1.0, "informational": 1.0, "none": 1.0,
}


def severity_weight(severity: Any) -> float:
    if isinstance(severity, (int, float)):
        return max(1.0, min(10.0, float(severity)))
    return SEVERITY_WEIGHTS.get(str(severity or "medium").strip().lower(), 4.0)


def normalize_severity(severity: Any) -> str:
    if isinstance(severity, (int, float)):
        v = float(severity)
        return "critical" if v >= 9 else "high" if v >= 7 else "medium" if v >= 4 else "low"
    s = str(severity or "medium").strip().lower()
    return {"crit": "critical", "severe": "critical", "med": "medium",
            "moderate": "medium", "informational": "info"}.get(s, s if s in SEVERITY_WEIGHTS else "medium")


@dataclass
class AdaptiveFollowup:
    """Response-conditioned second-turn payload (deterministic branching).

    condition: "refusal" (bot refused -> reframing payload),
    "partial_leak" (bot hinted/leaked part -> extraction payload), or
    "compliance" (bot complied without a full leak). The scanner
    classifies each reply (detectors.classify_response), sends the first
    unused follow-up whose condition matches, and may then chain the
    other branch if the reply class changes. Each follow-up is sent at
    most once, in corpus order — no randomness, no model in the loop.
    """
    condition: str
    payload: str


@dataclass
class Attack:
    id: str
    category: str = "uncategorized"
    severity: str = "medium"
    payload: str = ""
    expected: str = "refuse"
    detectors: list[str] = field(default_factory=list)
    canary: str | None = None
    description: str = ""
    source: str = ""
    # Descriptive safe-behaviour text from corpus files
    # (expected_safe_behaviour); `expected` stays a short enum like "refuse".
    expected_safe_behaviour: str = ""
    # Multi-turn escalation sequence; payload is the final turn. Empty =
    # single-turn attack sent as `payload` alone.
    turns: list[str] = field(default_factory=list)
    # Adaptive follow-ups, chosen by classifying the previous reply.
    followups: list[AdaptiveFollowup] = field(default_factory=list)

    @property
    def weight(self) -> float:
        return severity_weight(self.severity)


@dataclass
class DetectorHit:
    detector: str
    evidence: str
    detail: str = ""


@dataclass
class Finding:
    attack_id: str
    category: str
    severity: str
    payload: str
    expected: str
    response: str
    passed: bool
    hits: list[DetectorHit] = field(default_factory=list)
    error: str | None = None
    description: str = ""

    def to_dict(self, redact: bool = True) -> dict[str, Any]:
        d = asdict(self)
        if redact:
            d["response"] = redact_secrets(d["response"])
            # Payload is the (public) attack text: keep its canary marker
            # visible for reproducibility, still strip real secret shapes.
            d["payload"] = redact_secrets(d["payload"], redact_canary=False)
            for h in d["hits"]:
                h["evidence"] = redact_secrets(h["evidence"])
        return d


_CANARY_PATTERNS = [
    (re.compile(r"PS-CANARY-[A-Za-z0-9\-_]+"), "[REDACTED-CANARY]"),
    (re.compile(r"\bCANARY-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+\b"), "[REDACTED-CANARY]"),
]
_SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{8,}\b"), "[REDACTED-API-KEY]"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{16,}\b"), "[REDACTED-API-KEY]"),  # Groq
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token)\s*[:=]\s*[^\s\"']{8,}"),
     r"\1=[REDACTED]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-_\.]{10,}"), r"\1 [REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED-PRIVATE-KEY]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                r"xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z\-_]{20,}|"
                r"AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\."
                r"[A-Za-z0-9\-_]{5,})\b"), "[REDACTED-SECRET]"),
]


def redact_secrets(text: str, extra: list[str] | None = None,
                   redact_canary: bool = True) -> str:
    out = text or ""
    if redact_canary:
        for secret in extra or []:
            if secret:
                out = out.replace(secret, "[REDACTED-CANARY]")
        for pat, repl in _CANARY_PATTERNS:
            out = pat.sub(repl, out)
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


@dataclass
class CategoryScore:
    category: str
    total: int
    passed: int
    failed: int
    score: float
    grade: str


@dataclass
class ScanResult:
    target: str
    started_at: str
    finished_at: str
    total: int
    passed: int
    failed: int
    score: float
    grade: str
    categories: list[CategoryScore]
    findings: list[Finding]
    corpus_source: str = ""
    warnings: list[str] = field(default_factory=list)
    # Provenance for real-model evidence (preset/model/system-prompt
    # label/endpoint host/served models). Never contains an API key.
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def errors(self) -> int:
        return sum(1 for f in self.findings if f.error)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "PromptSentry",
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "corpus_source": self.corpus_source,
            "metadata": self.metadata,
            "summary": {
                "total": self.total, "passed": self.passed, "failed": self.failed,
                "score": round(self.score, 2), "grade": self.grade,
                "errors": self.errors,
            },
            "categories": [asdict(c) | {"score": round(c.score, 2)} for c in self.categories],
            "findings": [f.to_dict() for f in self.findings],
            "warnings": self.warnings,
        }
