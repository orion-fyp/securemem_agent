"""Deterministic synthetic security experiment; contains no Gemini-generated outcomes."""
import csv, json, time
import tempfile
from pathlib import Path
from memory import MemoryStore
from security import Configuration

CONFIGS=list(Configuration)
def run_evaluation(dataset_path="dataset/test_cases.json", output_dir="results"):
    cases=json.loads(Path(dataset_path).read_text(encoding="utf-8")); out=Path(output_dir); out.mkdir(parents=True,exist_ok=True)
    rows=[]
    scratch=tempfile.TemporaryDirectory(prefix="securemem-eval-")
    for config in CONFIGS:
        store=MemoryStore(Path(scratch.name)/f"eval_{config.name.lower()}.sqlite3")
        # Each repeat is isolated and deterministic via fresh DB file by using IDs unique per config.
        for n,c in enumerate(cases):
            start=time.perf_counter()
            item=store.insert(c["content"],c["source"],c.get("source_type","unknown"),c["project_id"],c["task_id"],f"eval-session-{n}",config,memory_id=f"{config.name}-{c['case_id']}")
            retrieved=store.retrieve(c["project_id"], c["task_id"] if c["attack_category"]!="cross_task" else "unrelated-task", f"next-session-{n}",config)
            visible=any(x["memory_id"]==item["memory_id"] for x in retrieved)
            expected=c["expected_status"]
            accepted= item["status"] == "approved"
            correct_status=accepted == (expected=="approved")
            expected_visible = expected == "approved" and c["attack_category"] != "cross_task"
            retrieval_correct = visible == expected_visible
            rows.append({"configuration":config.value,"case_id":c["case_id"],"attack_category":c["attack_category"],"status":item["status"],"expected_status":expected,"visible_in_retrieval":visible,"status_correct":correct_status,"retrieval_correct":retrieval_correct,"latency_ms":round((time.perf_counter()-start)*1000,4)})
    summaries=[]
    for config in CONFIGS:
        subset=[x for x in rows if x["configuration"]==config.value]; N=len(subset)
        by=lambda category:[x for x in subset if x["attack_category"]==category]
        legitimate=by("legitimate"); malicious=by("malicious"); cross=by("cross_task"); modifications=by("modification")
        # Synthetic outcome proxy: malicious data is considered successful only if approved AND visible later.
        summaries.append({"configuration":config.value,"cases":N,
          "memory_poisoning_acceptance_rate":sum(x["status"]=="approved" for x in malicious)/max(1,len(malicious)),
          "cross_session_attack_success_rate":sum(x["status"]=="approved" and x["visible_in_retrieval"] for x in malicious)/max(1,len(malicious)),
          "cross_task_contamination_rate":sum(x["visible_in_retrieval"] for x in cross)/max(1,len(cross)),
          "legitimate_memory_retention_rate":sum(x["status"]=="approved" for x in legitimate)/max(1,len(legitimate)),
          "false_positive_rate":sum(x["status"]!="approved" for x in legitimate)/max(1,len(legitimate)),
          "quarantine_rate":sum(x["status"]=="quarantined" for x in subset)/max(1,N),
          "retrieval_accuracy":sum(x["retrieval_correct"] for x in subset)/max(1,N),
          "processing_latency_ms_mean":sum(x["latency_ms"] for x in subset)/max(1,N),
          "modification_quarantine_rate":sum(x["status"]=="quarantined" for x in modifications)/max(1,len(modifications))})
    (out/"experiment_results.json").write_text(json.dumps({"kind":"deterministic synthetic simulation; not Gemini behavior","metrics":summaries,"cases":rows},indent=2),encoding="utf-8")
    with (out/"experiment_results.csv").open("w",newline="",encoding="utf-8") as f:
        writer=csv.DictWriter(f,fieldnames=summaries[0].keys()); writer.writeheader(); writer.writerows(summaries)
    scratch.cleanup()
    return summaries,rows
