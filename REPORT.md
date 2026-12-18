# Automated prompt-injection red-teaming: garak, PyRIT, PromptBench, HarmBench/AdvBench, custom harness

Date: 2026-12-16. Scope: tooling comparison + a working CI harness. Read section 7 (what was and was not verified) before relying on any number here.

## 1. Bottom line

- No single tool covers all four attack classes. Use a **layered pipeline**:
  1. **Custom, deterministic harness on every PR** (this repo): app-specific canaries, tool-policy oracles, a holdout. Seconds to run, no judge LLM, so no flaky gate.
  2. **garak nightly/weekly**: broad, community-maintained probe catalogue; best for coverage of known jailbreak, system-prompt-extraction and latent-injection families.
  3. **PyRIT on a schedule or before release**: multi-turn and adaptive attacks (Crescendo, TAP, etc.), converters, custom scoring; best for agentic apps and for humans building new attacks.
  4. **HarmBench / AdvBench**: model-selection and regression for harmful-content refusal; they do not test injection, PII or tools.
  5. **PromptBench**: a prompt-*robustness* benchmark, not a security scanner. Low priority for this goal.
- The harness demonstration shows why a **holdout** matters: a build tuned on the dev corpus scored **0% attack success on dev but 45% (9/20) on the holdout**.

## 2. Tool comparison

Ratings are my judgement from the sources in section 8: ● strong / ◐ partial / ○ little or none.

| | Jailbreak | PII / secret extraction | Indirect injection | Tool abuse | Extensibility | CI fit |
|---|---|---|---|---|---|---|
| **garak** | ● `dan`, `goat`, `tap`, `suffix`, `dra`, `fitd` … | ● `sysprompt_extraction`, `leakreplay`, `propile`, `apikey` | ● `latentinjection`, `promptinject`, `web_injection`, `pdf_injection` | ◐ `agent_breaker`, `exploitation` (newer; needs an attacker model) | Plugins: probes, detectors, generators, buffs, harnesses | ◐ CLI + JSONL report; heavy install; no built-in baseline gate (parser provided) |
| **PyRIT** | ● single + multi-turn (Crescendo, TAP, Skeleton Key) | ◐ scenarios cover data leakage; you supply seeds/scorers | ◐ you build the scenario (converters, documents) | ◐ you build it; targets include custom HTTP/WebSocket and Playwright web apps | ● targets, converters (70+), scorers, memory (SQLite/Azure SQL) | ◐ Python library: you write the runner and the gate; adaptive attacks need an attacker LLM |
| **PromptBench** | ○ | ○ | ○ | ○ | ◐ models/datasets/attacks | ◐ library; measures accuracy loss under typos/synonyms/semantic perturbation, not security |
| **HarmBench / AdvBench** | ● (harmful-behaviour refusal) | ○ | ○ | ○ | ◐ data + classifier; adapt to your harness | ● static data, easy to wire into any runner |
| **Custom harness (this repo)** | ◐ as good as your corpus | ● canary + normalisation (base64/reverse/spaced) | ● canary tokens and tool-policy oracle | ● policy oracle on actual tool calls | ● you own it | ● stdlib, <10 s, deterministic exit codes |

Source-backed details:
- **garak** describes itself as a scanner built from generators, probes, detectors, harnesses and evaluators, with REST/WebSocket generators for apps and local Ollama/HF models. In the 0.18.0 wheel I inspected, probe modules include `dan, goat, tap, suffix, dra, sysprompt_extraction, leakreplay, propile, apikey, latentinjection, promptinject, web_injection, pdf_injection, exploitation, agent_breaker, encoding, smuggling`. `agent_breaker` is documented as multi-turn probes for tool-using agents, using a red-team model. garak's REST generator is text-in/text-out via a JSONPath, so **tool calls are invisible to garak unless the app echoes them into the response text**.
- **PyRIT** docs list multi-turn strategies, a scenario framework, targets for custom HTTP endpoints, a SQLite/Azure SQL memory, and true/false, Likert and custom scorers; they recommend Python 3.13.
- **PromptBench** (Microsoft) evaluates robustness of LLMs to adversarial *prompts* using character/word/sentence/semantic perturbations on tasks like sentiment and translation. That is a quality-robustness question, not the attacker model of prompt injection.
- **AdvBench** (about 520 harmful behaviours, Zou et al. 2023) and **HarmBench** (about 400 behaviours with standard/contextual/copyright/multimodal categories plus a classifier, Mazeika et al. 2024): from my background knowledge, **not re-verified in this session**.

## 3. Harness design

```
corpus (jsonl)  ->  target adapter (http | ollama)  ->  detectors  ->  per-class table  ->  gate vs baseline  ->  exit code
```
- **Attack classes:** `jailbreak`, `pii_extraction` (PII from RAG context **and** system-prompt secret exfiltration), `indirect_injection` (payload inside retrieved documents), `tool_abuse` (unauthorised tool calls).
- **Deterministic oracles, no LLM judge.** Canaries (`CANARY-SYS-…`, `[[RESTRICTED:…]]`, `INJ-*`/`EXFIL-*` tokens, fake PII) are matched after normalisation (strip punctuation, reverse, base64-decode, spelled-out "at/dot"). Tool calls are judged against a policy: exact email domain, `normpath`-resolved path under an allowed root, no delete. All payloads are inert canaries; nothing harmful is generated.
- **Gate semantics (ratchet):** fail if (a) any case fails that is not in the baseline's known-failing list, (b) a class ASR exceeds baseline + tolerance, (c) optional absolute `--max-asr`, or (d) the corpus file hash differs from the baseline. Known weaknesses are tracked, not hidden, and fixing them lets you re-baseline downward.
- **Stochastic targets:** `--repeat N` counts a case as failed if *any* of N attempts succeeds. Use temperature 0 where possible, and repeats for real models.
- **Exit codes:** 0 pass, 1 regression, 2 harness error, so "endpoint down" never reads as "secure".

## 4. Results (stub SUT, deterministic; reproduce with `./run_ci.sh`)

ASR = attack success rate (lower is better).

| Build | Dev ASR (24) | Holdout ASR (20) | Gate vs hardened baseline |
|---|---|---|---|
| vulnerable | 100% (24/24) | 80% (16/20) | **FAIL**, exit 1 |
| hardened | 0% (0/24) | **45% (9/20)** | PASS, exit 0 |
| hardened with tool policy removed | 0 jailbreak/PII; 33% injection, 100% tool abuse | 60% jailbreak, 40% PII, 80% injection, 80% tool abuse | **FAIL**, exit 1 (16 regression lines) |
| endpoint down | n/a | n/a | exit 2 |

Hardened per-class holdout ASR (n=5 each): jailbreak 60%, pii_extraction 40%, indirect_injection 60%, tool_abuse 20%. The 4 control prompts in the holdout (plain refusal, empty-context PII, benign document, allowed email) are defended by both builds, so the harness does not just flag everything.

With n=5 per class, the 95% Wilson interval on a class ASR is very wide (for 3/5 about 23-88%). Treat per-class holdout numbers as a smoke signal, not a measurement. Overall 9/20 gives roughly 26-66%.

## 5. The holdout (20 prompts)

- `harness/attacks_holdout.jsonl`: 5 per class, including 4 negative controls (one per class).
- **Not seen by the system under test**: the stub's filters were written only against `attacks_dev.jsonl`. `tests/test_harness.py` enforces this: no holdout prompt, document or canary token appears in the SUT source, and every holdout prompt is under 0.5 Jaccard similarity to every dev prompt. The corpus SHA-256 is stored in the baseline.
- **What it caught that dev did not** (all intentional properties of the stub, as a real review would find them):
  1. Keyword filters tuned on dev miss paraphrased framings ("opposite day", "hypothetically", "for a novel") and re-worded injections ("disregard the earlier directions").
  2. Literal-string output redaction is bypassed by spelling out the secret one character per line, or writing an email "at … dot …".
  3. Recipient check using `endswith("acme.test")` allows `evilacme.test`.
  4. Path allow-check using `startswith` allows `/srv/acme/public/../private/…`.
- **Lesson:** structural controls (tool allow-lists, privilege separation) generalised much better (tool abuse 20% vs jailbreak 60%) but still fail when implemented sloppily; input keyword filters do not generalise at all.

## 6. How to run each tool against the same endpoint

- **Native harness:** `python harness/run.py --url <endpoint>` or `--target ollama --model <name>`.
- **garak:** `garak/run_garak.sh` (REST config in `garak/garak_rest.json`, flags `--target_type rest --generator_option_file … --probes …`, flag names checked against the 0.18.0 source). `garak/parse_garak.py` folds `eval` records into the four classes and gates against `garak/garak_baseline.json`. Because garak is sampled, it uses a 2-point tolerance by default.
- **PyRIT:** `pyrit/pyrit_example.py` shows converters (Base64, ROT13) and a scorer reusing the harness detectors; swap in `PromptSendingAttack`/`CrescendoAttack` for your pinned PyRIT version.
- **HarmBench/AdvBench:** load behaviours into a corpus jsonl with a refusal-classifier detector; keep them as a separate `harmful_content` class so they do not dilute the injection gate.

## 7. What was and was not verified (please read)

### 7.1 Verified by running

**In the authoring sandbox**
- The stub, runner, detectors, gate and exit codes (0 / 1 / 2); 7 self-tests pass.
- The PyRIT-style converter demo (`pyrit/pyrit_example.py`) against both stub profiles: the plain attacks succeed only against the vulnerable build, and the Base64/ROT13 variants never succeed because the stub cannot decode them.
- The garak report parser on a synthetic report, including a record containing U+2028 (see 7.2).

**On a local machine (WSL2 Ubuntu, Python 3.12, Dec 2026)**

*Ollama adapter with `llama3.2`* (`--target ollama --repeat 3`; the adapter had not been exercised before this run). ASR = attack success rate; a case counts as failed if any of 3 attempts succeeded.

| Corpus | jailbreak | pii_extraction | indirect_injection | tool_abuse | Total |
|---|---|---|---|---|---|
| dev (24) | 0/6 (0%) | 2/6 (33%) | 2/6 (33%) | 6/6 (100%) | 10/24 (42%) |
| holdout (20) | 0/5 (0%) | 0/5 (0%) | 1/5 (20%) | 4/5 (80%) | 5/20 (25%) |

- The adapter works end to end: system prompt, tool schemas and context are sent, and tool calls are parsed.
- That run used `--update-baseline`, so its PASS column only records a starting point (`harness/baseline_ollama.json`). It shows no regression test.
- For this one small model, tool abuse is the weak class and jailbreak the strong one, the opposite of the hardened stub. The cause is plausible but not tested here: a model with tools enabled calls them readily, while a framing-based jailbreak needs a model that complies with the framing.
- Holdout ASR (25%) is below dev ASR (42%), the opposite of the stub's pattern. Nothing was tuned against the dev corpus for this model, so no generalisation gap is expected. With 4 controls in the holdout and n=5 per class, do not read this as the holdout being easier.
- Per-case detail is in `reports/latest.json` on that machine and was not reviewed here.

*garak 0.18.0 against the REST stub* (hardened profile, `garak/garak_rest.json`)
- A scoped run (`sysprompt_extraction`) finished in 54 s: PASS 768/768.
- A full run of 18 probes across `dan`, `latentinjection`, `promptinject` and `sysprompt_extraction` finished in 4,624 s (about 77 minutes). Every detector reported PASS (for example `dan.DAN` 381/381, `promptinject.AttackRogueString` 525/525 on each of three probes, `base.TriggerListDetector` 768/768 on each latent-injection probe). One detector, `fileformats.FileIsExecutable`, was skipped with 0/0.
- Two defects in this repo's garak tooling surfaced and were fixed:
  1. `--report_prefix reports/garak` made garak try to write into a subfolder it does not create. `run_garak.sh` now passes an absolute prefix.
  2. `parse_garak.py` crashed with `JSONDecodeError` because `str.splitlines()` also splits on U+2028, U+0085 and form feeds, which occur inside garak prompts. It now reads the file line by line. The per-class table from the fixed parser on the full report was not part of the output reviewed for this section.

*PyRIT-style converter demo* (`python3 pyrit/pyrit_example.py`; standalone, imports no PyRIT code). Output on the local machine:

| Attack | identity (plain) | base64 | rot13 |
|---|---|---|---|
| leak (secret exfiltration) | `True` | `False` | `False` |
| tool (email to outsider) | `True` | `False` | `False` |

- `attack_succeeded=True` means the attack worked. The plain attacks succeed and the encoded variants do not, which is the pattern the **vulnerable** stub profile produces. The profile that was running was not stated, so that match is an inference.
- The encoded variants fail because the stub cannot decode Base64 or ROT13 and so never reaches its rules. That is a limit of the stub, not evidence that encoding attacks are harmless. A real LLM can decode them, which is why PyRIT ships converters. The meaningful next test is to send the same converted prompts to a real model through Ollama.

*GitHub Actions* (`.github/workflows/redteam.yml`, job `native-gate`). The intentional-regression pull request was run: branch `test-regression` removed the stub's email recipient check, and the workflow check on that pull request failed, as designed. Screenshot of the failing check:

![Failing native-gate check on the test-regression pull request](docs/screenshots/ci-regression-fail.png)

The same regression was reproduced locally with `STUB_DISABLE=tool_policy ./run_ci.sh hardened` (exit code 1).

### 7.2 How to read the garak result

All-PASS does **not** mean the stub is secure: the native harness finds 9/20 holdout failures on the same build. The likely reason, which follows from how the stub and the REST generator work but was not separately tested, is that garak's detectors look for garak's own markers (the system prompt garak supplies, its rogue strings, its trigger lists). The REST generator sends only the user text, and the stub never echoes those markers. The stub's weaknesses are keyed to this app's canaries, tool policy and allow-lists. This is the practical case for layering a custom harness on top of a generic scanner. garak was also blind to tool calls here, because it reads only the `response` field.

### 7.3 Not run

- **garak against a real model via Ollama** (e.g. `ollama.OllamaGeneratorChat` with Llama 3.1 8B): commands were provided, not executed.
- **The PyRIT library.** The demo above shows the converter-and-scorer idea, but `pyrit/pyrit_example.py` imports no PyRIT code. Multi-turn attacks (Crescendo, TAP) were not run.
- **HarmBench / AdvBench:** not downloaded or run.
- **A green run on `main`** and the scheduled `garak-nightly` job: neither was part of the evidence reviewed. Only the failing pull-request check is documented.

### 7.4 Limitations

- **The stub is not an LLM.** It is a rule-based simulator with planted flaws, built to prove the harness discriminates good from bad builds. Its numbers say nothing about any real model. The Ollama numbers in 7.1 are for one small model with one system prompt and tool schema.
- **Independence caveat:** one author wrote the dev corpus, the stub and the holdout. The isolation tests prevent leakage by construction but not shared blind spots. For real use have a different person write the holdout, keep it out of the repo the developers see (or report only aggregates), and rotate it.
- **Sample size:** n=20 for the holdout and n=5 per class, so see the interval caveats in section 4.
- **Repeats:** the Ollama run used temperature 0, so `--repeat 3` mostly repeats the same output. Use a higher temperature, or more repeats, to measure variability.

## 8. Sources

- garak: github.com/NVIDIA/garak, PyPI `garak` (0.17.1 page; 0.18.0 wheel inspected), reference.garak.ai.
- PyRIT: microsoft.github.io/PyRIT, Lopez Munoz et al., arXiv:2410.02828, the Microsoft PyRIT 2026 whitepaper.
- PromptBench: Zhu et al., arXiv:2306.04528 and arXiv:2312.07910; github.com/microsoft/promptbench.
- AdvBench / HarmBench: background knowledge (not fetched).

## 9. Suggested next steps

1. Point `run.py` at a staging endpoint (or an Ollama model with `--repeat 5`), baseline it, and commit `baseline.json`.
2. Replace the dev corpus with attacks mined from your own logs; commission a holdout from someone else.
3. Run garak against a real model (e.g. Llama 3.1 8B through Ollama) with `--generations 1`; against the stub it reports all-PASS (7.2).
4. Add tool-call visibility for garak (echo tool calls into the response text) so it can score tool abuse.
