"""Run the pinned offline checks and save the unedited combined process output."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile


def child_environment() -> dict[str, str]:
    keys = ("SystemRoot", "WINDIR", "Path", "TEMP", "TMP", "SystemDrive")
    env = {key: os.environ[key] for key in keys if key in os.environ}
    if os.name == "posix":
        env.update(PATH="/usr/bin:/bin", LC_ALL="C.UTF-8")
    env.update(PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    return env


def stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def record(out: pathlib.Path, name: str, root: pathlib.Path, *args: str) -> int:
    command = [sys.executable, *args]
    logs = out / "raw_logs"
    logs.mkdir(parents=True, exist_ok=True)
    log = logs / f"{name}.log"
    start = stamp()
    timer = time.monotonic()
    timed_out = False
    try:
        with log.open("wb") as stream:
            run = subprocess.run(
                command, cwd=root, stdout=stream, stderr=subprocess.STDOUT,
                env=child_environment(), timeout=240, check=False,
            )
        code = run.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        code = 124
    meta = {
        "name": name, "argv": command, "cwd": str(root), "started_at_utc": start,
        "finished_at_utc": stamp(), "elapsed_sec": round(time.monotonic() - timer, 6),
        "exit_code": code, "timed_out": timed_out, "log": f"raw_logs/{log.name}",
    }
    runs = out / "commands"
    runs.mkdir(parents=True, exist_ok=True)
    (runs / f"{name}.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"{name}: exit={code} {meta['elapsed_sec']:.3f}s", flush=True)
    return code


def export(stage: pathlib.Path, version: str, root: pathlib.Path, omit: str = "") -> pathlib.Path:
    with zipfile.ZipFile(stage / f"{version}.zip") as archive:
        entries = [name for name in archive.namelist() if not omit or not name.startswith(omit)]
        archive.extractall(root, members=entries)
    return root


def run_linux(stage: pathlib.Path, out: pathlib.Path, scratch: pathlib.Path) -> None:
    r4 = export(stage, "R4", scratch / "R4-tests")
    record(out, "r4_unittest_wsl2", r4, "-m", "unittest", "discover", "-s", "tests", "-v")
    record(out, "r4_governance_wsl2", r4, "tests/validate_p01_specs.py", "-v")
    r4_entry = "experiments/P02-01"
    r4_run = export(stage, "R4", scratch / "R4-run", f"{r4_entry}/results/")
    record(out, "r4_layer1_wsl2", r4_run, f"{r4_entry}/run_layer1_baseline.py")
    record(out, "r4_layer2_blocked_wsl2", r4_run, f"{r4_entry}/run_layer2_external.py")
    shutil.copytree(r4_run / r4_entry / "results", out / "runs/R4" / r4_entry / "results")

    a03 = export(stage, "A03", scratch / "A03-tests")
    record(out, "a03_unittest_wsl2", a03, "-m", "unittest", "discover", "-s",
           "tests/p02_prep_a03", "-v")
    a03_entry = "experiments/P02-PREP-A03"
    a03_run = export(stage, "A03", scratch / "A03-run", f"{a03_entry}/results/")
    record(out, "a03_comparison_wsl2", a03_run, f"{a03_entry}/run_a03_comparison.py")
    record(out, "a03_layer2_blocked_wsl2", a03_run, f"{a03_entry}/run_a03_layer2_external.py")
    shutil.copytree(a03_run / a03_entry / "results", out / "runs/A03" / a03_entry / "results")


def run_a05_audits(a05: pathlib.Path, r4: pathlib.Path, suite: pathlib.Path, out: pathlib.Path, label: str) -> None:
    entry = str(a05 / "experiments/P02-PREP-A05/run_a05_audit.py")
    results = r4 / "experiments/P02-01/results"
    reports = out / "audits" / label
    reports.mkdir(parents=True, exist_ok=True)
    record(out, f"a05_{label}_strict_m7", a05, entry, "audit-batch",
           "--results-json", str(results / "layer1_results.json"),
           "--base-dir", str(r4), "--suite-json", str(suite),
           "--summary-md", str(results / "layer1_summary.md"),
           "--traces-dir", str(results / "layer1_traces"),
           "--strict-m7", "--output-json", str(reports / "strict_m7.json"))
    record(out, f"a05_{label}_layer2_record", a05, entry, "audit-blocked",
           "--status-json", str(results / "layer2_external_status.json"),
           "--output-json", str(reports / "layer2_blocked.json"))
    record(out, f"a05_{label}_c402_effects", a05, entry, "audit-side-effects",
           "--task-id", "C4-02", "--disk-ledger", str(results / "layer1_evidence/C4-02_ledger.jsonl"),
           "--wal", str(results / "layer1_traces/C4-02_wal.jsonl"),
           "--trace", str(results / "layer1_traces/C4-02_trace.jsonl"),
           "--reported-duplicates", "0", "--output-json", str(reports / "c402_effects.json"))


def run_windows(stage: pathlib.Path, out: pathlib.Path, scratch: pathlib.Path) -> None:
    a05 = stage / "inputs/A05"
    record(out, "a05_unittest_windows", a05, "-m", "unittest", "discover", "-s",
           "tests/p02_prep_a05", "-v")
    synthetic = out / "audits/A05_synthetic"
    synthetic.mkdir(parents=True, exist_ok=True)
    entry = "experiments/P02-PREP-A05/run_a05_audit.py"
    record(out, "a05_synthetic_windows", a05, entry, "run-synthetic-suite",
           "--output-dir", str(synthetic))
    record(out, "a05_side_effect_controls_windows", a05, entry, "run-side-effect-scenarios",
           "--output-json", str(synthetic / "side_effect_scenarios.json"))
    r4 = stage / "inputs/R4"
    record(out, "r4_native_sandbox_probe", r4, "-c",
           "import sys; sys.path.insert(0, 'experiments/P02-01'); "
           "from runner.sandbox import LinuxNamespaceSandbox; "
           "ok, detail = LinuxNamespaceSandbox.probe(); print(ok, detail); "
           "raise SystemExit(int(ok))")
    run_a05_audits(a05, r4, r4 / "benchmarks/task_suite_v0.json", out, "r4_original")

    a04_entry = "experiments/P02-PREP-A04"
    a04 = export(stage, "A04", scratch / "A04", f"{a04_entry}/results/")
    record(out, "a04_unittest_windows", a04, "-m", "unittest", "discover", "-s",
           "tests/p02_prep_a04", "-v")
    record(out, "a04_comparison_windows", a04, f"{a04_entry}/run_experiments.py")
    shutil.copytree(a04 / a04_entry / "results", out / "runs/A04" / a04_entry / "results")


def run_a03_r4_compatibility(stage: pathlib.Path, out: pathlib.Path, scratch: pathlib.Path) -> None:
    root = export(stage, "R4", scratch / "A03-on-R4")
    entry = "experiments/P02-PREP-A03"
    with zipfile.ZipFile(stage / "A03.zip") as archive:
        prefixes = (f"{entry}/", "tests/p02_prep_a03/")
        members = [name for name in archive.namelist()
                   if name.startswith(prefixes) and not name.startswith(f"{entry}/results/")]
        archive.extractall(root, members=members)
    record(out, "a03_on_r4_comparison_wsl2", root, f"{entry}/run_a03_comparison.py")
    record(out, "a03_on_r4_legacy_loopback_wsl2", root, "-m", "unittest", "discover", "-s",
           "tests/p02_prep_a03", "-k", "test_layer2_offline_loopback_http_protocol_and_redaction", "-v")
    results = root / entry / "results"
    if results.is_dir():
        shutil.copytree(results, out / "runs/A03-on-R4" / entry / "results")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("linux", "windows", "audit-r4-rerun", "compatibility"))
    parser.add_argument("--stage", type=pathlib.Path, required=True)
    parser.add_argument("--evidence", type=pathlib.Path, required=True)
    args = parser.parse_args()
    stage, out = args.stage.resolve(), args.evidence.resolve()
    if args.mode == "audit-r4-rerun":
        run_a05_audits(stage / "inputs/A05", out / "runs/R4", stage / "inputs/R4/benchmarks/task_suite_v0.json", out, "r4_rerun")
        return 0

    if (args.mode == "windows") != (os.name == "nt"):
        parser.error("Run the requested mode on its corresponding operating system.")

    out.mkdir(parents=True, exist_ok=True)
    env = {
        "started_at_utc": stamp(), "os": platform.system(), "release": platform.release(),
        "version": platform.version(), "machine": platform.machine(),
        "python": sys.version, "python_executable": sys.executable,
        "run_scratch_parent": tempfile.gettempdir(),
        "child_environment_keys": sorted(child_environment()),
    }
    (out / f"environment_{args.mode}.json").write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="omega-a05-run-") as tmp:
        scratch = pathlib.Path(tmp)
        runner = {"linux": run_linux, "windows": run_windows, "compatibility": run_a03_r4_compatibility}[args.mode]
        runner(stage, out, scratch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
