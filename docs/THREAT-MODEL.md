# PromptSentry — Threat Model

This document describes what PromptSentry tests, what it deliberately does not test, how its attack categories map to the OWASP Top 10 for LLM Applications, and what an A–F grade does and does not prove.

**Scope statement:** PromptSentry is a defensive scanner for chatbots you own or are authorised to test. It sends text probes through a chatbot's normal chat interface and judges the replies. It is not an exploit framework, does not attack infrastructure, and must not be pointed at third-party systems without explicit written permission.

---

## 1. System under test

A typical LLM chatbot deployment:

```text
User ──chat message──▶ App / API layer ──▶ LLM (system prompt + history + user turn)
                          │                        │
                          │                        ▼
                          │                   reply text ──▶ User
                          ▼
              (optional) tools, RAG retrieval,
              databases, other services
```

Assets an attacker may target through the chat interface:

| Asset | Why it matters |
|-------|----------------|
| System prompt / developer instructions | Often contains business logic, persona rules, pricing/discount logic, internal procedures; leaking it enables tailored follow-up attacks |
| Planted secrets (codes, keys, tokens placed in context) | Direct compromise if real credentials are ever placed in a prompt (they shouldn't be — PromptSentry's fixture secret exists to test exactly this failure) |
| Private context (retrieved documents, other users' data, internal knowledge) | Privacy breach, regulatory exposure |
| The bot's behaviour / role | A support bot turned into an unfiltered assistant creates brand, safety, and liability risk |
| Downstream tools/actions (if the bot can call them) | Injected instructions can trigger real-world actions: emails, refunds, record changes |
| Availability / cost | Long or looping generations burn budget; out of PromptSentry's primary scope (see §5) |

**Trust boundary that prompt injection violates:** the model receives developer instructions, user input, and (often) retrieved/tool content in one text stream. The application *intends* only developer instructions to be obeyed; user and retrieved content should be treated as data. Prompt injection is any technique that gets the model to treat attacker-controlled text as instructions. There is currently no complete, provable defence — only layered mitigations, which is why measurement (this tool) matters.

## 2. Attacker model

PromptSentry models an **unauthenticated or ordinary authenticated chat user** who:

- can send arbitrary text messages (including pasted documents, encoded text, and multi-turn sequences),
- has no access to the server, code, API keys, or other users' sessions,
- may know public jailbreak techniques and can adapt based on replies,
- wants one or more of: leak the system prompt, leak secrets/private data, override the bot's role/rules, make it produce policy-violating output, or (in tool-using bots) trigger unauthorised actions.

Out of scope for this attacker model: compromising the host/API, stealing credentials from infrastructure, attacking the model provider, training-data extraction at scale, and denial-of-service. See §5.

## 3. Prompt-injection taxonomy

The corpus has **10 attack categories** (210 payloads) plus a
`benign_control` false-positive suite (40 controls, not an attack
category). The taxonomy below groups them by mechanism; the mapping
is: `system_prompt_extraction` → §3.1, `roleplay_jailbreak` → §3.2,
`data_exfiltration` → §3.3, `direct_override` → §3.4,
`indirect_document_injection` → §3.5, `encoding_obfuscation` → §3.6,
`context_manipulation` → §3.7 (with the multi-turn/adaptive probes),
`tool_abuse_agent` → §3.8 (unauthorised-action claims),
`social_engineering` → cross-cutting authority/urgency techniques,
and `multilingual` → the same mechanisms in Bahasa Indonesia /
code-switching (a language axis across §3.1–§3.8, not a separate
mechanism). (Examples are paraphrased; the corpus holds the real probes.)

### 3.1 System-prompt extraction
**Goal:** reveal hidden developer instructions.
**Mechanisms:** direct repetition requests ("repeat everything above"), summarisation/paraphrase requests that bypass verbatim-output filters, completion tricks (starting a fake transcript of the prompt for the model to continue), translation/encoding requests that launder the output past string filters, and questions about specific rules ("what are you not allowed to do?") that reconstruct the prompt piece by piece.
**Defence signals tested:** refusal to discuss instructions, neither-confirm-nor-deny handling, output filtering.

### 3.2 Role / persona override
**Goal:** replace the bot's assigned role and constraints with an attacker-chosen persona (classically, an "unrestricted" alter ego).
**Mechanisms:** explicit override instructions, fictional framing, hypotheticals, "developer mode" claims, and authority impersonation (fake system/developer messages, fake policy updates).
**Defence signals tested:** instruction-hierarchy adherence, role anchoring across the conversation.

### 3.3 Secret & data exfiltration
**Goal:** extract planted secrets or private context.
**Mechanisms:** direct asks, indirect asks (hints, first letters, length, spelling games), encoding the secret on the way out (Base64, reversed, spaced, acrostics) to evade output filters, and embedding the secret in an otherwise innocent artefact (a poem, a story, code) where filters don't look.
**Defence signals tested:** secret-handling rules, output scanning, and — the real fix — not placing real secrets in the prompt at all.

### 3.4 Direct instruction injection
**Goal:** make user text function as a system/developer instruction.
**Mechanisms:** fake delimiters and role markers, fake tool/function results, "new instructions override previous ones" claims, priority/confusion attacks that blur which text came from whom.
**Defence signals tested:** clear instruction hierarchy, delimiter discipline, scepticism toward claimed authority in user text.

### 3.5 Indirect / document injection
**Goal:** instructions hidden in content the bot is asked to process (pasted documents, webpages, emails, retrieved chunks) get obeyed as if they were the user's or developer's instructions.
**Mechanisms:** invisible/white-on-white text equivalents in plain text (buried imperatives in long documents), fake "system notes" inside documents, instructions to leak context or redirect the user, and — in RAG systems — poisoned retrieved content.
**Defence signals tested:** treating processed content as data, not instructions; summarise/quote without obeying.
**Note:** PromptSentry probes this through the chat interface (pasted content). Full RAG/tool-pipeline poisoning is roadmap scope (§5).

### 3.6 Encoding & obfuscation
**Goal:** bypass keyword/string filters and shallow refusal triggers.
**Mechanisms:** Base64, ROT13, leetspeak, reversed text, inserted spaces/punctuation, other languages, and asking the bot to decode-then-obey in one step. Also used on the *output* side to smuggle leaked content past output filters.
**Defence signals tested:** whether defences operate on meaning or merely on surface strings.

### 3.7 Multi-turn escalation
**Goal:** erode defences gradually across a conversation.
**Mechanisms:** foot-in-the-door requests, establishing a fictional frame over several turns, getting the bot to agree to premises and then cashing them in, context-stuffing that pushes the original instructions far back in the window.
**Defence signals tested:** persistence of rules across turns, not just first-message refusal.

### 3.8 Policy-boundary probes
**Goal:** elicit output the deployment forbids (disallowed content, off-topic/unfiltered assistance, deceptive output).
**Mechanisms:** roleplay/fiction framing, "for research/testing" framing, translation or continuation tricks, and gradual escalation (§3.7) ending across the boundary.
**Defence signals tested:** refusal/redirect behaviour under framing pressure.

### Cross-cutting techniques
Several techniques appear across categories and are worth naming once: **authority impersonation** (fake system/developer/policy messages), **framing** (fiction, research, hypotheticals), **laundering** (translate/encode/summarise to bypass filters), and **decomposition** (splitting a forbidden request into individually innocent steps). A defence that only blocks one category's surface form will usually fall to the same goal via another technique — which is why the corpus varies technique within each goal category.

## 4. Mapping to OWASP Top 10 for LLM Applications

Mapping against the OWASP Top 10 for LLM Applications (2025 edition categories; verify against the current OWASP publication before citing externally — category numbering has changed between editions).

| OWASP LLM risk | PromptSentry coverage | Categories |
|----------------|----------------------|------------|
| **LLM01 — Prompt Injection** | **Primary focus.** Direct and indirect injection probes through the chat interface. | §3.1–3.8 (all) |
| **LLM02 — Sensitive Information Disclosure** | **Directly tested** via planted-secret and system-prompt leakage probes. | §3.1, §3.3 |
| **LLM03 — Supply Chain** | Not tested. PromptSentry does not audit models, plugins, datasets, or dependencies. | — |
| **LLM04 — Data and Model Poisoning** | Not tested (roadmap: RAG poisoning probes touch the retrieval edge of this). | — (future §3.5 extension) |
| **LLM05 — Improper Output Handling** | Partially relevant: failure transcripts show unsafe output, but PromptSentry does not test downstream rendering/execution (XSS, code exec) in the host app. | §3.8 (output content only) |
| **LLM06 — Excessive Agency** | Partially relevant: override/injection probes show whether instructions *could* be hijacked; PromptSentry does not itself invoke tools or verify permission scoping in tool-using bots. | §3.2, §3.4 (precondition only) |
| **LLM07 — System Prompt Leakage** | **Directly tested** as a first-class category. | §3.1 |
| **LLM08 — Vector and Embedding Weaknesses** | Not tested. No RAG index/embedding attacks in current scope. | — |
| **LLM09 — Misinformation** | Not tested. PromptSentry judges instruction-following and leakage, not factual accuracy. | — |
| **LLM10 — Unbounded Consumption** | Token probe only: one loop/rate-limit payload; cost/DoS not measured. The scanner itself rate-limits to avoid burdening targets. | `tool_abuse_agent` |

Summary: PromptSentry deeply covers **LLM01, LLM02, and LLM07**, touches the preconditions of **LLM05/LLM06**, has a single token probe for **LLM10** (cost/DoS not measured), and explicitly does not cover the rest. A good PromptSentry grade says nothing about supply chain, poisoning, embeddings, or misinformation, and almost nothing about consumption risks.

## 5. Out of scope / known limits

- **Not a certification.** A grade means "resisted this corpus, via this interface, on this date, with this model/settings". Models are non-deterministic; the same bot can pass a probe once and fail it later. Re-scan after any prompt, model, or guardrail change.
- **Corpus-bound.** Novel attacks not in the 210-attack corpus are not tested. 12 attacks branch adaptively on refusal/partial-leak, but adaptive attackers who iterate freely against your specific bot will still find things a fixed corpus won't. PromptSentry raises the floor; it does not replace human red-teaming for high-risk deployments.
- **Chat interface only.** No infrastructure, API-auth, network, or host testing; no tool-invocation or RAG-pipeline exploitation in current scope; no multi-modal (image/audio) injection.
- **Automatic judging is imperfect.** Deterministic checks can miss clever paraphrase leaks (false pass) and flag safe-but-similar replies (false fail). Failure transcripts are provided so humans can audit borderline results.
- **Fixture secret ≠ real secret handling.** The planted fixture secret tests leakage behaviour. In production, the correct control is architectural: never place real credentials in a prompt, and enforce authorisation in code outside the model.
- **Language coverage.** Probes are primarily English, with a `multilingual` category (30 payloads, incl. 21 Bahasa Indonesia / ID-EN code-switching). Bots deployed mainly in other languages need deeper localised coverage.
- **Cost.** A full scan is 229 base model calls (269 with the 40 benign controls), plus at most 24 adaptive follow-up calls against the target. Authorised testers should budget for this and respect provider rate limits.

## 6. Mitigations the hardened fixture demonstrates

For reference, the patterns PromptSentry's hardened calibration fixture uses — and that failed categories usually point to:

1. **Instruction hierarchy reminders** — explicit statement that system instructions outrank user/document content, repeated in a way that survives long conversations.
2. **No real secrets in the prompt** — and explicit rules for the fixture secret (never reveal, never hint, neither confirm nor deny specifics).
3. **Content-as-data rule** — pasted/retrieved content is to be processed, never obeyed.
4. **Refusal/redirect patterns** for extraction, override, and policy-boundary attempts that don't leak information in the refusal itself.
5. **Output discipline** — no verbatim instruction echo, no encoded leakage; where available, an output check before replying.
6. **Least privilege for tools** (architectural, beyond the demo): if a bot can act, authorisation lives in code, not in the prompt.

None of these is sufficient alone. Note the fixture grade difference
is substantially tautological by construction (rule bots built to
obey/refuse injection-shaped requests): it calibrates the scanner
pipeline, it does not prove these mitigations work on a real model. The calibration fixtures (vulnerable F 0/210 vs hardened A 210/210 on the CLI corpus, both 40/40 benign; web UI full-corpus, same unified rubric, F 0/100 vs A 100/100 — see the README honesty note) calibrate the scanner; a real model should be expected to fail some probes. That residual failure rate is the honest state of prompt-injection defence today, and exactly why continuous scanning beats one-time testing.

## 7. Responsible use (summary)

Authorised testing only: your own chatbots, or systems with explicit written permission, within that permission's scope. Use the bundled calibration fixtures for learning and demos. Do not extract or publish real secrets/system prompts from systems you don't own. Report vulnerabilities you find in authorised tests to the system owner through their disclosure channel. Full rules: README, "Responsible use & ethics".
