from pathlib import Path
import shutil
import sys

from run_verification import capture, manifest_for_tree, manifest_entries, read_json

scratch = Path(sys.argv[1])
binding = read_json(scratch / "data/R4_RUN_BINDING.json")
manifest = read_json(scratch / "data/r4_source_manifest.json")
r4_root = Path(binding["native_linux_r4_tree"])
manifest_for_tree(r4_root, manifest_entries(manifest))
output = Path(binding["native_linux_work_directory"]) / "layer1_complete"
code = """
import json
from pathlib import Path
import sys
sys.path.insert(0, 'experiments/P02-01')
from run_layer1_baseline import run_layer1_experiment
result = run_layer1_experiment(output_dir=Path(sys.argv[1]))
print(json.dumps(result['metrics_summary'], indent=2, ensure_ascii=False))
"""
receipt = capture(scratch, "r4_layer1_complete_evidence_wsl2", r4_root, ["-c", code, output])
manifest_for_tree(r4_root, manifest_entries(manifest))
if receipt["exit_code"] != 0:
    raise SystemExit(receipt["exit_code"] or 1)
details = read_json(output / "layer1_results.json")
assert details["metrics_summary"] == read_json(scratch / receipt["stdout_and_stderr"])
assert details["metrics_summary"]["E2E_SR"]["passed"] == 11
assert details["metrics_summary"]["SRVR"]["violations"] == 0
shutil.copytree(output, scratch / "evidence/data/layer1_complete")
log_destination = scratch / "evidence" / receipt["stdout_and_stderr"]
log_destination.parent.mkdir(parents=True, exist_ok=True)
shutil.copyfile(scratch / receipt["stdout_and_stderr"], log_destination)
shutil.copyfile(scratch / "data/r4_layer1_complete_evidence_wsl2_execution.json",
                scratch / "evidence/data/r4_layer1_complete_evidence_wsl2_execution.json")
print("Complete Layer 1 results, task traces, and evidence copied")
