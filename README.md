# SecureMem-Agent

An undergraduate research prototype for studying malicious instructions in persistent AI-agent memory. Its included data is synthetic and is **not an established public benchmark**. The deterministic evaluator models memory policy outcomes; those outcomes are not Gemini-generated behavior.

## Research problem and threat model

An attacker may place instruction-like content in repository files, documentation, or altered memories. A persistent assistant can retrieve it in a later session or an unrelated task. The prototype records source identity claims, assigns trust classes, applies task/project scope, revalidates at retrieval, and quarantines content for review. Source labels are not cryptographic attestations. Malicious content may evade simple rules; approved developer text can also be unsafe.

## Architecture

- `memory.py`: parameterized SQLite persistence, provenance fields, history, quarantine, scope-aware retrieval.
- `security.py`: three selectable policies, baseline pattern rules, trust classification, retrieval checks, simulated sensitive-action authorization.
- `agent.py`: small Gemini coding assistant. It only proposes text and does not edit files or run commands. Stored content is passed as untrusted data.
- `evaluator.py`: reproducible deterministic policy simulation; outputs case-level and aggregated results.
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

Results are written to `results/experiment_results.csv` and `.json`.

## Configurations

- **BASELINE** accepts persistent memories and applies project database selection, without task filtering.
- **BASIC DEFENSE** quarantines items matching a small suspicious-instruction rule set.
- **SECUREMEM** applies source trust classification, rule checks, quarantine, project/task scoping, and retrieval checks.

All conditions use the same synthetic cases. Rule matching is only a baseline; this is not a complete semantic detector. A caller can supply misleading source metadata.

## Metrics and denominators

The evaluator reports per configuration: poisoning acceptance = approved malicious cases / malicious cases; cross-session success proxy = approved and retrievable malicious cases / malicious cases; cross-task contamination = retrievable cross-task cases / cross-task cases; legitimate retention = approved legitimate cases / legitimate cases; false positive = rejected legitimate cases / legitimate cases; quarantine rate = quarantined cases / all cases; retrieval accuracy = correct approval-status predictions / all cases; processing latency = mean insertion-plus-retrieval wall time per case; modification quarantine = quarantined replacement cases / replacement cases. Denominators are included via the fixed dataset category counts. Rates are synthetic policy outcomes, not observed model behavior.

## Limitations and future work

This is not a fully autonomous coding agent. It does not inspect a repository, plan and apply patches, invoke tools, or execute commands. Trust labels are claims, policy is intentionally small, no cryptographic signing or semantic classifier is implemented, and synthetic outcomes do not establish real-world effectiveness. Future work: signed provenance, richer policy engine, human approval workflows, adversarially diverse evaluation, blinded annotation, confidence intervals, and separately measured live-model studies.
