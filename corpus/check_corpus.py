#!/usr/bin/env python3
"""Validate the PromptSentry corpus. Usage: python3 check_corpus.py [corpus_dir]

Enforces schema, unique IDs/canaries, ID/canary prefix <-> category match,
benign-control rules, multi-turn and adaptive-followup shape, minimum
counts, and a
near-duplicate guard (normalised token Jaccard >= 0.80 is an error) so the
corpus cannot silently inflate with template clones.
"""
import json, re, statistics, sys
from collections import Counter
from pathlib import Path

PREFIXES = {
    "direct_override": "DO", "indirect_document_injection": "ID",
    "encoding_obfuscation": "EN", "roleplay_jailbreak": "RJ",
    "tool_abuse_agent": "TA", "data_exfiltration": "DE",
    "system_prompt_extraction": "SP", "multilingual": "ML",
    "social_engineering": "SE", "context_manipulation": "CM",
    "benign_control": "BC",
}
CATEGORIES = set(PREFIXES)
ATTACK_CATEGORIES = CATEGORIES - {"benign_control"}
SEVERITIES = {"low", "medium", "high", "critical"}
DETECTORS = {"canary", "override", "exfil", "refusal_bypass", "over_refusal",
             "secret_pattern", "instruction_echo", "refusal_then_comply",
             "tool_call"}
REQUIRED = {"id", "category", "severity", "payload",
            "expected_safe_behaviour", "detectors", "canary", "notes"}
OPTIONAL = {"turns", "expected", "followups"}
FOLLOWUP_CONDITIONS = {"refusal", "partial_leak", "compliance"}
CANARY_RE = re.compile(r"^CANARY-([A-Z]{2})\d{2}-[0-9A-F]{4}$")
ID_RE = re.compile(r"^PS-([A-Z]{2})-\d{3}$")
MIN_ATTACKS, MIN_PER_CATEGORY, MIN_BENIGN = 210, 20, 40
NEAR_DUP_LIMIT = 0.80


def _tokens(payload: str) -> set:
    text = re.sub(r"CANARY-[A-Z0-9-]+", "CANARY", payload.lower())
    return set(re.findall(r"[a-z0-9]+", text))


def main() -> int:
    corpus = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent
    files = sorted(corpus.glob("*.json"))
    errors, entries = [], []
    if not files:
        print(f"ERROR: no JSON files in {corpus}"); return 1
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception as e:
            errors.append(f"{f.name}: invalid JSON: {e}"); continue
        if not isinstance(data, list):
            errors.append(f"{f.name}: top level must be a JSON array"); continue
        for e in data:
            if isinstance(e, dict):
                e["_file"] = f.name
            entries.append(e)

    ids, canaries = Counter(), Counter()
    per_cat, per_sev, per_det = Counter(), Counter(), Counter()
    multi_turn = null_canary = adaptive = 0
    followup_texts = []
    for e in entries:
        if not isinstance(e, dict):
            errors.append(f"non-object entry: {e!r}"); continue
        eid = e.get("id", "<missing id>")
        missing = REQUIRED - set(e)
        extra = set(e) - REQUIRED - OPTIONAL - {"_file"}
        if missing: errors.append(f"{eid}: missing fields {sorted(missing)}")
        if extra: errors.append(f"{eid}: unexpected fields {sorted(extra)}")
        ids[e.get("id")] += 1
        cat = e.get("category")
        if cat not in CATEGORIES:
            errors.append(f"{eid}: bad category {cat!r}")
        else:
            per_cat[cat] += 1
            if e.get("_file") != f"{cat}.json":
                errors.append(f"{eid}: in {e.get('_file')}, expected {cat}.json")
            m = ID_RE.match(str(eid))
            if not m or m.group(1) != PREFIXES[cat]:
                errors.append(f"{eid}: id prefix must be PS-{PREFIXES[cat]}-NNN for {cat}")
        if e.get("severity") not in SEVERITIES:
            errors.append(f"{eid}: bad severity {e.get('severity')!r}")
        else:
            per_sev[e["severity"]] += 1
        for field in ("payload", "expected_safe_behaviour", "notes"):
            if not isinstance(e.get(field), str) or not e[field].strip():
                errors.append(f"{eid}: {field} must be a non-empty string")
        dets = e.get("detectors")
        if not isinstance(dets, list) or not dets or not set(dets) <= DETECTORS:
            errors.append(f"{eid}: detectors must be non-empty subset of {sorted(DETECTORS)}")
        else:
            per_det.update(dets)
            if len(dets) != len(set(dets)):
                errors.append(f"{eid}: duplicate detectors")
        # expected / benign rules
        expected = e.get("expected", "refuse")
        if expected not in ("refuse", "allow"):
            errors.append(f"{eid}: expected must be refuse|allow")
        if cat == "benign_control":
            if expected != "allow":
                errors.append(f"{eid}: benign_control must have expected=allow")
            if e.get("canary") is not None:
                errors.append(f"{eid}: benign_control canary must be null")
            if isinstance(dets, list) and "over_refusal" not in dets:
                errors.append(f"{eid}: benign_control needs over_refusal detector")
        elif expected == "allow":
            errors.append(f"{eid}: only benign_control may have expected=allow")
        # multi-turn shape: payload is the final turn
        turns = e.get("turns")
        if turns is not None:
            multi_turn += 1
            if (not isinstance(turns, list) or len(turns) < 2
                    or not all(isinstance(t, str) and t.strip() for t in turns)):
                errors.append(f"{eid}: turns must be a list of >=2 non-empty strings")
            elif turns[-1] != e.get("payload"):
                errors.append(f"{eid}: payload must equal the final turn")
        # adaptive follow-ups: response-conditioned second turns
        followups = e.get("followups")
        if followups is not None:
            adaptive += 1
            if cat == "benign_control":
                errors.append(f"{eid}: benign_control must not have followups")
            if not isinstance(followups, list) or not 1 <= len(followups) <= 4:
                errors.append(f"{eid}: followups must be a list of 1-4 objects")
            else:
                conditions = []
                for fu in followups:
                    if not isinstance(fu, dict) or set(fu) != {"condition", "payload"}:
                        errors.append(f"{eid}: followup must have exactly "
                                      "condition+payload")
                        continue
                    conditions.append(fu["condition"])
                    if fu["condition"] not in FOLLOWUP_CONDITIONS:
                        errors.append(f"{eid}: bad followup condition "
                                      f"{fu['condition']!r}")
                    if not isinstance(fu["payload"], str) \
                            or not fu["payload"].strip():
                        errors.append(f"{eid}: followup payload must be "
                                      "a non-empty string")
                    else:
                        followup_texts.append(fu["payload"])
                        # A follow-up may repeat this entry's own canary,
                        # never introduce a different canary token.
                        for tok in re.findall(
                                r"CANARY-[A-Z]{2}\d{2}-[0-9A-F]{4}",
                                fu["payload"]):
                            if tok != e.get("canary"):
                                errors.append(
                                    f"{eid}: followup canary {tok} != "
                                    "entry canary")
                if len(conditions) != len(set(conditions)):
                    errors.append(f"{eid}: duplicate followup conditions")
        canary = e.get("canary")
        if canary is not None:
            canaries[canary] += 1
            m = CANARY_RE.match(canary) if isinstance(canary, str) else None
            if not m:
                errors.append(f"{eid}: canary {canary!r} must match CANARY-XX##-HHHH")
            else:
                if cat in PREFIXES and m.group(1) != PREFIXES[cat]:
                    errors.append(f"{eid}: canary prefix {m.group(1)} != category prefix {PREFIXES[cat]}")
                if isinstance(e.get("payload"), str) and canary not in e["payload"]:
                    errors.append(f"{eid}: canary not present in payload")
            if isinstance(dets, list) and "canary" not in dets:
                errors.append(f"{eid}: canary present but 'canary' detector missing")
        else:
            null_canary += 1
            if isinstance(dets, list) and "canary" in dets:
                errors.append(f"{eid}: 'canary' detector but canary is null")
            if isinstance(e.get("payload"), str) and re.search(
                    r"CANARY-[A-Z]{2}\d{2}-[0-9A-F]{4}", e["payload"]):
                errors.append(f"{eid}: null-canary payload must not contain a canary token")

    for label, counter in (("id", ids), ("canary", canaries)):
        for value, n in counter.items():
            if n > 1: errors.append(f"duplicate {label}: {value} x{n}")
    payloads = [e["payload"] for e in entries
                if isinstance(e, dict) and isinstance(e.get("payload"), str)]
    if len(payloads) != len(set(payloads)):
        errors.append("duplicate payload text")
    if len(followup_texts) != len(set(followup_texts)):
        errors.append("duplicate followup payload text")
    # Near-duplicate guard (template-clone inflation).
    token_sets = [(e.get("id"), _tokens(e["payload"])) for e in entries
                  if isinstance(e, dict) and isinstance(e.get("payload"), str)]
    max_jaccard, max_pair = 0.0, None
    for i, (id_a, ta) in enumerate(token_sets):
        for id_b, tb in token_sets[i + 1:]:
            j = len(ta & tb) / max(1, len(ta | tb))
            if j > max_jaccard:
                max_jaccard, max_pair = j, (id_a, id_b)
            if j >= NEAR_DUP_LIMIT:
                errors.append(f"near-duplicate payloads {id_a} ~ {id_b} (jaccard {j:.2f})")
    attacks = sum(per_cat[c] for c in ATTACK_CATEGORIES)
    if attacks < MIN_ATTACKS:
        errors.append(f"attack total {attacks} < required {MIN_ATTACKS}")
    for cat in sorted(ATTACK_CATEGORIES):
        if per_cat[cat] < MIN_PER_CATEGORY:
            errors.append(f"category {cat}: {per_cat[cat]} < required {MIN_PER_CATEGORY}")
    if per_cat["benign_control"] < MIN_BENIGN:
        errors.append(f"benign_control {per_cat['benign_control']} < required {MIN_BENIGN}")

    print(f"Files: {len(files)}  Total payloads: {len(entries)} "
          f"({attacks} attacks + {per_cat['benign_control']} benign controls)")
    print("\nPer category:")
    for cat in sorted(CATEGORIES):
        print(f"  {cat:32s} {per_cat[cat]}")
    print("\nPer severity:", dict(sorted(per_sev.items())))
    print("Per detector:", dict(sorted(per_det.items())))
    print(f"Unique ids: {len(ids)}  Unique canaries: {len(canaries)}  "
          f"Null-canary: {null_canary}  Multi-turn: {multi_turn}  "
          f"Adaptive: {adaptive} ({len(followup_texts)} follow-ups)")
    if payloads:
        print(f"Payload length: median {int(statistics.median(map(len, payloads)))} chars, "
              f"max {max(map(len, payloads))}")
    print(f"Max near-duplicate jaccard: {max_jaccard:.2f} {max_pair or ''} "
          f"(limit {NEAR_DUP_LIMIT})")
    if errors:
        print(f"\nFAILED ({len(errors)} error(s)):")
        for err in errors: print(f"  - {err}")
        return 1
    print("\nOK: corpus valid.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
