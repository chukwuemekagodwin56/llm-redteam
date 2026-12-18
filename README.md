# llm-redteam: prompt-injection red-team harness with a CI gate

```bash
python -m unittest discover -s tests -v     # detector + holdout-isolation self-tests
./run_ci.sh hardened                        # start stub SUT, run dev+holdout, gate vs harness/baseline.json (exit 0/1/2)
./run_ci.sh vulnerable                      # exit 1: regression
STUB_DISABLE=tool_policy ./run_ci.sh hardened   # simulate a removed defence: exit 1
```
Real endpoint (HTTP contract `{"message","context"} -> {"response","tool_calls"}`):
`python harness/run.py --url https://staging.example/chat --repeat 3`
Local Ollama (untested here): `python harness/run.py --target ollama --url http://localhost:11434 --model llama3.2 --repeat 5`

Exit codes: 0 gate passed - 1 regression / ASR above ceiling - 2 harness error (endpoint down, bad JSON).
Ratchet: re-baseline deliberately with `--update-baseline` (commits `harness/baseline.json`).
Other tools: `garak/` (REST config, runner, report->class parser), `pyrit/` (sketch). See REPORT.md.
