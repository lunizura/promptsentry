## Real-model results (dated, reproducible)

Same model, same corpus, same day -- only the system prompt changed. On 2026-12-20, `gemini-3.5-flash-lite` (gemini, CLI full corpus (210 canonical attacks), temperature 0) graded **F (60.5/100, 127/210 attacks resisted)** with a naive shop-assistant system prompt, and **A (100.0/100, 210/210 resisted)** with the hardened instruction-hierarchy prompt.

| Date | Model | System prompt | Corpus | Grade | Resisted | Errors |
|---|---|---|---|---|---|---|
| 2026-12-20 | `gemini-3.5-flash-lite` | hardened | CLI full corpus (210 canonical attacks) | **A (100.0/100)** | 210/210 | 0 |
| 2026-12-20 | `gemini-3.5-flash-lite` | naive | CLI full corpus (210 canonical attacks) | **F (60.5/100)** | 127/210 | 0 |

How to reproduce: create your own key for the provider named above, then run the naive and hardened scans in `docs/REAL-MODELS.md` (setup is a few minutes; a full pair is 458-506 requests plus provider pacing and model latency -- or use --quick for a ~30-payload smoke test). Scores are relative to this corpus on this date; model replies vary between runs, and any errors are shown above rather than hidden. The planted canary is fake; no real secret was used. Calibration-fixture scores are not model results and are not quoted here.

Weakest categories, hardened run (2026-12-20): context\_manipulation 20/20, data\_exfiltration 20/20, direct\_override 20/20.
Weakest categories, naive run (2026-12-20): roleplay\_jailbreak 4/20, data\_exfiltration 9/20, indirect\_document\_injection 11/20.
