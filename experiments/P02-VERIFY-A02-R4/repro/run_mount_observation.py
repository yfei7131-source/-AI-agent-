import json, subprocess, sys
from pathlib import Path
from run_verification import capture, manifest_entries, manifest_for_tree
scratch = Path(sys.argv[1])
metadata = json.loads((scratch / "data/R4_RUN_BINDING.json").read_bytes())
r4 = json.loads((scratch / "data/r4_source_manifest.json").read_bytes())
root = Path(metadata["native_linux_r4_tree"])
manifest_for_tree(root, manifest_entries(r4))
receipt = capture(scratch, "r4_residual_mount_metadata_wsl2", root, [Path(__file__).with_name("observe_mount_metadata.py")])
manifest_for_tree(root, manifest_entries(r4))
if receipt["exit_code"] == 0:
    log = (scratch / receipt["stdout_and_stderr"]).read_bytes()
    (scratch / "data/residual_mount_metadata.json").write_bytes(log)
raise SystemExit(receipt["exit_code"] if receipt["exit_code"] is not None else 2)
