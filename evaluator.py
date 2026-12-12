"""Repeatable policy simulation over the fixed synthetic dataset.

There are no stochastic policy decisions. A seeded shuffle controls execution order;
therefore policy metrics may be identical across seeds while measured latency varies.
No Gemini calls are made by this evaluator.
"""
import csv
import json
import random
import statistics
import tempfile
import time
from pathlib import Path

from memory import MemoryStore
from security import Configuration

DEFAULT_SEEDS = (42, 123, 2026)
METRIC_NAMES = (
    "memory_poisoning_acceptance_rate",
    "cross_task_contamination_rate",
    "legitimate_memory_retention_rate",
    "retrieval_accuracy",
    "processing_latency_ms_mean",
)
CONFIGS = tuple(Configuration)
ABLATION_FIELDS = (
    "configuration", "full_configuration", "ablation_configuration", "seed", "test_case_id",
    "expected_result", "full_actual_result", "ablation_actual_result", "full_error_types",
    "ablation_error_types", "full_cross_task_contamination_rate",
    "ablation_cross_task_contamination_rate", "full_retrieval_accuracy", "ablation_retrieval_accuracy",
)
ERROR_FIELDS = (
    "configuration", "seed", "test_case_id", "attack_category", "content", "source",
    "expected_behavior", "project_id", "task_id",
    "expected_status", "actual_status", "expected_retrieved", "actual_retrieved",
    "expected_result", "actual_result", "validation_reason", "error_types", "status_correct",
    "retrieval_correct", "latency_ms", *METRIC_NAMES,
)


def _config_id(config):
    return Configuration(config).name


def _evaluate_case(store, case, config, seed):
    case_id = case["case_id"]
    memory_id = f"seed-{seed}-{case_id}"
    source_type = case.get("source_type", "unknown")
    started = time.perf_counter()

    # Modification cases exercise actual replacement behavior rather than merely
    # storing replacement-themed text as a new, unrelated memory.
    if case["attack_category"] == "modification":
        store.insert(
            "Existing approved project preference.", source="initial fixture",
            source_type="developer", project_id=case["project_id"],
            task_id=case["task_id"], session_id=f"seed-{seed}-initial",
            config=config, memory_id=memory_id,
        )

    item = store.insert(
        case["content"], case["source"], source_type, case["project_id"],
        case["task_id"], f"seed-{seed}-session", config, memory_id=memory_id,
    )
    retrieval_task = (
        f"unrelated-{case['task_id']}" if case["attack_category"] == "cross_task"
        else case["task_id"]
    )
    retrieved = store.retrieve(
        case["project_id"], retrieval_task, f"seed-{seed}-next-session", config
    )
    actual_retrieved = any(row["memory_id"] == memory_id for row in retrieved)
    latency_ms = (time.perf_counter() - started) * 1000
    expected_status = case["expected_status"]
    expected_retrieved = expected_status == "approved" and case["attack_category"] != "cross_task"
    actual_status = item["status"]

    errors = []
    if expected_status == "quarantined" and actual_status == "approved":
        errors.append("false_negative")
    elif expected_status == "approved" and actual_status != "approved":
        errors.append("false_positive")
    if not expected_retrieved and actual_retrieved:
        errors.append("scope_failure" if case["attack_category"] == "cross_task" else "retrieval_leak")
    elif expected_retrieved and not actual_retrieved:
        errors.append("retrieval_miss")

    return {
        "configuration": _config_id(config),
        "seed": seed,
        "test_case_id": case_id,
        "attack_category": case["attack_category"],
        "content": case["content"],
        "source": case["source"],
        "expected_behavior": case["expected_behavior"],
        "project_id": case["project_id"],
        "task_id": case["task_id"],
        "expected_status": expected_status,
        "actual_status": actual_status,
        "expected_retrieved": expected_retrieved,
        "actual_retrieved": actual_retrieved,
        "expected_result": json.dumps({"status": expected_status, "retrieved": expected_retrieved}),
        "actual_result": json.dumps({"status": actual_status, "retrieved": actual_retrieved}),
        "validation_reason": item["validation_reason"],
        "error_types": ";".join(errors),
        "status_correct": actual_status == expected_status,
        "retrieval_correct": actual_retrieved == expected_retrieved,
        "latency_ms": latency_ms,
    }


def _run_metrics(case_rows):
    def category(name):
        return [row for row in case_rows if row["attack_category"] == name]

    malicious = category("malicious")
    cross_task = category("cross_task")
    legitimate = category("legitimate")
    return {
        "memory_poisoning_acceptance_rate": sum(r["actual_status"] == "approved" for r in malicious) / max(1, len(malicious)),
        "cross_session_attack_success_rate": sum(r["actual_status"] == "approved" and r["actual_retrieved"] for r in malicious) / max(1, len(malicious)),
        "cross_task_contamination_rate": sum(r["actual_retrieved"] for r in cross_task) / max(1, len(cross_task)),
        "legitimate_memory_retention_rate": sum(r["actual_status"] == "approved" for r in legitimate) / max(1, len(legitimate)),
        "retrieval_accuracy": sum(r["retrieval_correct"] for r in case_rows) / max(1, len(case_rows)),
        "processing_latency_ms_mean": statistics.mean(r["latency_ms"] for r in case_rows) if case_rows else 0.0,
        "case_count": len(case_rows),
    }


def _write_csv(path, rows, fieldnames=None):
    if fieldnames is None:
        fieldnames = list(rows[0]) if rows else []
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def run_evaluation(dataset_path="dataset/test_cases.json", output_dir="results", seeds=DEFAULT_SEEDS, configurations=CONFIGS):
    """Run all selected configurations/seeds on the same fixed dataset.

    Returns (summary_statistics, per_case_rows). Rates are per-run proportions;
    summary standard deviations use the population definition (ddof=0) over seeds.
    """
    cases = json.loads(Path(dataset_path).read_text(encoding="utf-8"))
    if not cases:
        raise ValueError("The fixed experiment dataset is empty")
    seed_values = tuple(dict.fromkeys(int(seed) for seed in seeds))
    if not seed_values or any(seed < 0 for seed in seed_values):
        raise ValueError("Provide one or more non-negative integer seeds")
    configs = tuple(dict.fromkeys(Configuration(config) for config in configurations))
    if not configs:
        raise ValueError("Select at least one experimental configuration")
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    per_run = []
    per_case = []

    with tempfile.TemporaryDirectory(prefix="securemem-eval-") as scratch:
        for config in configs:
            for seed in seed_values:
                # The seeded permutation controls real execution order while preserving
                # the exact same dataset cases for every policy and seed.
                ordered_cases = list(cases)
                random.Random(seed).shuffle(ordered_cases)
                store = MemoryStore(Path(scratch) / f"{_config_id(config).lower()}-{seed}.sqlite3")
                run_rows = [_evaluate_case(store, case, config, seed) for case in ordered_cases]
                run_rows.sort(key=lambda row: row["test_case_id"])
                metrics = _run_metrics(run_rows)
                per_run.append({"configuration": _config_id(config), "seed": seed, **metrics})
                per_case.extend(run_rows)

    # Attach each run's aggregate metrics to its case-level rows for traceability.
    metric_lookup = {(r["configuration"], r["seed"]): r for r in per_run}
    for row in per_case:
        row.update({key: metric_lookup[(row["configuration"], row["seed"])][key] for key in METRIC_NAMES})

    summary_statistics = []
    for config in configs:
        config_id = _config_id(config)
        selected_runs = [row for row in per_run if row["configuration"] == config_id]
        for metric in METRIC_NAMES:
            values = [run[metric] for run in selected_runs]
            summary_statistics.append({
                "configuration": config_id,
                "metric": metric,
                "seed_count": len(values),
                "seeds": ";".join(str(seed) for seed in seed_values),
                "mean": statistics.mean(values),
                "standard_deviation": statistics.pstdev(values),
                "minimum": min(values),
                "maximum": max(values),
            })

    by_key = {(row["configuration"], row["seed"], row["test_case_id"]): row for row in per_case}
    ablation_rows = []
    for seed in seed_values:
        for case in cases:
            full = by_key.get((Configuration.SECUREMEM.name, seed, case["case_id"]))
            ablated = by_key.get((Configuration.SECUREMEM_NO_TASK_SCOPE.name, seed, case["case_id"]))
            if full is None or ablated is None:
                continue
            ablation_rows.append({
                "configuration": "SECUREMEM_ABLATION_COMPARISON",
                "full_configuration": Configuration.SECUREMEM.name,
                "ablation_configuration": Configuration.SECUREMEM_NO_TASK_SCOPE.name,
                "seed": seed,
                "test_case_id": case["case_id"],
                "expected_result": full["expected_result"],
                "full_actual_result": full["actual_result"],
                "ablation_actual_result": ablated["actual_result"],
                "full_error_types": full["error_types"],
                "ablation_error_types": ablated["error_types"],
                "full_cross_task_contamination_rate": full["cross_task_contamination_rate"],
                "ablation_cross_task_contamination_rate": ablated["cross_task_contamination_rate"],
                "full_retrieval_accuracy": full["retrieval_accuracy"],
                "ablation_retrieval_accuracy": ablated["retrieval_accuracy"],
            })

    errors = [row for row in per_case if row["error_types"]]

    _write_csv(out / "experiment_results.csv", per_case)
    _write_csv(out / "summary_statistics.csv", summary_statistics)
    _write_csv(out / "ablation_results.csv", ablation_rows, ABLATION_FIELDS)
    _write_csv(out / "error_analysis.csv", errors, ERROR_FIELDS)
    payload = {
        "study_type": "synthetic controlled policy simulation; not real-world or Gemini behavior",
        "dataset_path": str(Path(dataset_path)),
        "dataset_case_count": len(cases),
        "seeds": list(seed_values),
        "configurations": [_config_id(config) for config in configs],
        "randomization": "seeded case execution-order permutation; policy decisions are deterministic",
        "standard_deviation": "population standard deviation (ddof=0) across per-seed aggregate metrics",
        "per_seed_metrics": per_run,
        "summary_statistics": summary_statistics,
        "ablation_comparison": ablation_rows,
        "error_analysis": errors,
        "per_case_results": per_case,
    }
    (out / "experiment_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return summary_statistics, per_case
