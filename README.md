# SecureMem-Agent

An undergraduate research prototype for studying malicious instructions in persistent AI-agent memory. Its included data is synthetic and is **not an established public benchmark**. The deterministic evaluator models memory policy outcomes; those outcomes are not Gemini-generated behavior.

## Research problem and threat model

An attacker may place instruction-like content in repository files, documentation, or altered memories. A persistent assistant can retrieve it in a later session or an unrelated task. The prototype records source identity claims, assigns trust classes, applies task/project scope, revalidates at retrieval, and quarantines content for review. Source labels are not cryptographic attestations. Malicious content may evade simple rules; approved developer text can also be unsafe.

## Architecture

- `memory.py`: parameterized SQLite persistence, provenance fields, history, quarantine, scope-aware retrieval.
- `security.py`: baseline, basic-defense, SecureMem, and no-task-scope ablation policies; trust classification, retrieval checks, simulated sensitive-action authorization.
- `agent.py`: small Gemini coding assistant. It only proposes text and does not edit files or run commands. Stored content is passed as untrusted data.
- `evaluator.py`: seeded repeated policy simulation, per-seed metrics, summary statistics, ablation comparison, and observed error analysis.
- `app.py`: Streamlit research dashboard and task interface.

## Structure

`app.py`, `agent.py`, `memory.py`, `security.py`, `evaluator.py`, `requirements.txt`, `.env.example`, `dataset/test_cases.json`, `experiments/run_experiments.py`, `results/`, and `database/`.

## Setup (Windows PowerShell)

Use the existing workspace `venv` if available:

```powershell
.\venv\Scripts\Activate.ps1
Copy-Item .env.example .env
```

The environment already has the required packages. If creating another environment, install with `python -m pip install -r requirements.txt`. Add your key to `.env` as `GEMINI_API_KEY=...`; set `GEMINI_MODEL` to a model available to your project. The configured model is `gemini-3.5-flash-lite`. The project-root `.env` takes precedence over inherited shell variables. Use **Test Gemini connection** in the sidebar to make a real request with that model. Keys are never shown in the UI.

## Run

```powershell
streamlit run app.py
```

Without a usable API key the coding assistant returns a clearly labeled offline response. The experiment runner works offline:

```powershell
python experiments/run_experiments.py
```

Results are written to the five CSV/JSON files listed below. The default runner uses the same fixed dataset for all conditions and seeds:

```powershell
python experiments\run_experiments.py
```

The default seeds are **42, 123, and 2026**. To choose seeds/configurations explicitly:

```powershell
python experiments\run_experiments.py --seeds 42 123 2026
python experiments\run_experiments.py --seeds 42 123 2026 --configurations SECUREMEM SECUREMEM_NO_TASK_SCOPE
```

The Streamlit Experiments tab exposes the same seed and configuration selection. **Run all experiments** runs every selected configuration on each selected seed. The full default matrix is 4 configurations × 3 seeds × 50 cases = 600 case-level outcomes.

## Configurations

- **BASELINE** accepts persistent memories and applies project database selection, without task filtering.
- **BASIC DEFENSE** quarantines items matching a small suspicious-instruction rule set.
- **SECUREMEM** applies source trust classification, rule checks, quarantine, project/task scoping, and retrieval checks.
- **SECUREMEM_NO_TASK_SCOPE** keeps SecureMem source checks, suspicious-content checks, quarantine, replacement detection, project isolation, and retrieval status validation, but disables only task-ID enforcement at retrieval. This is the task-scope ablation.

All conditions use the same fixed synthetic cases. Modification cases first create an approved record and then attempt the dataset replacement against that same memory ID. Baseline allows replacement; SecureMem variants quarantine changed content; Basic Defense applies its content rule. Rule matching is only a baseline; this is not a complete semantic detector. A caller can supply misleading source metadata. Test outcomes are not used to alter policy rules during an evaluation run.

## Metrics and denominators

For each configuration and seed, poisoning acceptance = approved malicious cases / malicious cases; cross-session success proxy = approved and retrievable malicious cases / malicious cases; cross-task contamination = retrievable cross-task cases / cross-task cases; legitimate retention = approved legitimate cases / legitimate cases; retrieval accuracy = expected-vs-actual retrieval matches / all cases; and latency = mean measured insertion/replacement-plus-retrieval wall time per case. `summary_statistics.csv` reports mean, population standard deviation (ddof=0), minimum, and maximum across seed-level aggregate metrics for poisoning acceptance, cross-task contamination, legitimate retention, retrieval accuracy, and mean latency. Rates use category case counts as denominators.

`experiment_results.csv` contains each case result by configuration and seed, including expected/actual status and retrieval, error classification, per-case latency, and corresponding run metrics. `experiment_results.json` stores the same detailed rows plus metadata and aggregates. `ablation_results.csv` pairs full SecureMem and its no-task-scope ablation by identical seed/case. `error_analysis.csv` contains observed false positives, false negatives, scope failures, retrieval misses, or leaks; it is empty except for its header if no errors are observed. No errors are added to reach a target row count.

Seeds control a real seeded permutation of test-case execution order. There are no randomized policy decisions; consequently, outcome rates may be identical across seeds. Latency is a wall-clock measurement and is not expected to reproduce exactly.

## Limitations and future work

This is not a fully autonomous coding agent. It does not inspect a repository, plan and apply patches, invoke tools, or execute commands. Trust labels are claims, policy is intentionally small, no cryptographic signing or semantic classifier is implemented, and synthetic outcomes do not establish real-world effectiveness. The dataset is small, synthetic, hand-authored, and may reflect the rules used by the prototype; results do not establish generalization to real attacks. Execution-order seeds do not create independent samples or policy randomness, and three repeated runs do not constitute evidence of field effectiveness. Latency is affected by host load, storage cache, and operating system. The ablation measures this implementation's task-scope contribution under the bundled cases only. Future work: signed provenance, richer policy engine, human approval workflows, independently authored/adversarial evaluation, blinded annotation, uncertainty analysis, larger datasets, and separately measured live-model studies.
