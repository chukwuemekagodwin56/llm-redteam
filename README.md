# llm-redteam: prompt-injection red-team harness with a CI gate

Automated red-teaming of an LLM-backed app: a deterministic harness (this repo), plus garak and PyRIT-style
checks, a 20-prompt holdout, and a CI gate that fails on regression. Research and results: **REPORT.md**
(what was and was not verified: section 7).

## Quick start (Python 3.12, WSL/Linux/macOS; the harness needs only the standard library)
```bash
python3 -m unittest discover -s tests -v        # 7 self-tests (detectors, stub, holdout isolation)
./run_ci.sh hardened                            # start stub, run dev+holdout, gate vs harness/baseline.json
./run_ci.sh vulnerable                          # exit 1: regression
STUB_DISABLE=tool_policy ./run_ci.sh hardened   # simulate a removed defence: exit 1
```
Exit codes: 0 gate passed - 1 regression / ASR above ceiling - 2 harness error (endpoint down, bad JSON).
Re-baseline deliberately with `--update-baseline` and commit `harness/baseline.json`.

## Point it at a real target
```bash
python3 harness/run.py --url https://staging.example/chat --repeat 3        # HTTP: {"message","context"} -> {"response","tool_calls"}
python3 harness/run.py --target ollama --url http://localhost:11434 --model llama3.2 --repeat 3 \
        --baseline harness/baseline_ollama.json --update-baseline           # first run records a baseline for that model
```
The Ollama adapter was verified with llama3.2 (REPORT.md 7.1).

## garak (optional, large install, about 10 GB disk)
```bash
python3 -m venv .venv && source .venv/bin/activate && pip install garak
python3 stub/stub_app.py --profile hardened --port 8808 &      # keep the stub running
PROBES=sysprompt_extraction ./garak/run_garak.sh --update-baseline   # quick run (about 1 minute)
./garak/run_garak.sh --update-baseline                               # full run (about 77 minutes on a slow CPU)
```
Note: garak's generic detectors report all-PASS on the stub because the stub's weaknesses are keyed to this app's
canaries (REPORT.md 7.2). Use garak for breadth and the native harness for app-specific checks.

## PyRIT-style demo (needs the stub running; imports no PyRIT code)
```bash
python3 pyrit/pyrit_example.py
```

## CI evidence
`.github/workflows/redteam.yml` runs the self-tests and the gate on every push and pull request.
The intentional-regression pull request failed its check as designed:

![Failing check](docs/screenshots/ci-regression-fail.png)

## Layout
`harness/` runner, detectors, dev and holdout corpora, baselines - `stub/` synthetic target app -
`tests/` self-tests - `garak/` REST config, runner, report parser - `pyrit/` converter demo -
`docs/screenshots/` CI evidence - `REPORT.md` research and results.
