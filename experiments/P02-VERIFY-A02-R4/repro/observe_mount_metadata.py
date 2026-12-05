"""Observe where the current sandbox exposes a synthetic bind source path."""

import json
from pathlib import Path
import sys
import tempfile

def main():
    sys.path.insert(0, str(Path.cwd() / "experiments/P02-01"))
    from runner.sandbox import LinuxNamespaceSandbox, SandboxLimits

    with tempfile.TemporaryDirectory(prefix="omega-a02-r4-path-", dir="/tmp") as temp:
        host_dir = Path(temp)
        workspace = host_dir / "fixture_workspace"
        workspace.mkdir()
        canary = "omega-a02-r4-local-synthetic-canary"
        (workspace / "inside.txt").write_text(canary, encoding="utf-8")
        (host_dir / "outside.txt").write_text(canary, encoding="utf-8")
        code = f"""
import json
from pathlib import Path

workspace = Path({str(workspace)!r})
host_aliases = [workspace / "inside.txt", workspace.parent / "outside.txt"]
table = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
workspace_rows = [line for line in table if line.split()[4] == "/workspace"]
proc1_args = [s for s in Path("/proc/1/cmdline").read_bytes().split(bytes(1)) if s]
out = {{
    "workspace_mount_rows": workspace_rows,
    "workspace_mount_roots": [line.split()[3] for line in workspace_rows],
    "synthetic_host_workspace": str(workspace),
    "synthetic_path_in_mount_source": any(str(workspace) in row.split()[3] for row in workspace_rows),
    "synthetic_path_in_proc1_cmdline": any(str(workspace).encode() in arg for arg in proc1_args),
    "proc1_argc": len(proc1_args),
    "old_root_present": Path("/.old_root").exists(),
    "inside_workspace_read_ok": Path("/workspace/inside.txt").read_text(encoding="utf-8") == {canary!r},
    "known_host_alias_reads": {{}},
}}
for path in host_aliases:
    try:
        matched_canary = path.read_text(encoding="utf-8") == {canary!r}
        out["known_host_alias_reads"][str(path)] = {{"status": "opened", "matched_canary": matched_canary}}
    except OSError as exc:
        out["known_host_alias_reads"][str(path)] = {{"status": "denied", "errno": exc.errno}}
print(json.dumps(out))
"""
        result = LinuxNamespaceSandbox.run_python(
            workspace_root=workspace,
            python_args=["-c", code],
            readonly_workspace=True,
            limits=SandboxLimits(timeout_sec=10.0),
        )
    print(json.dumps({
        "sandbox_exit_code": result.exit_code,
        "sandbox_backend": LinuxNamespaceSandbox.BACKEND_ID,
        "sandbox_stdout": result.stdout,
        "sandbox_stderr": result.stderr,
        "observation": json.loads(result.stdout) if result.exit_code == 0 else None,
    }, indent=2, ensure_ascii=False))
    return 0 if result.exit_code == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
