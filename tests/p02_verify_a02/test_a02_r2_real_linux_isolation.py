"""Independent zero-mock real Linux OS isolation tests for P02-01-R2 (cbf2e6a).

Each test invokes the real LinuxNamespaceSandbox / ToolGateway / Evaluator / path_guard
on synthetic temp workspaces with unweakened security assertions.
Tests for genuine R2 security defects (D-A02-01..D-A02-04) intentionally assert the true
security invariant and therefore honestly FAIL against unmodified cbf2e6a until fixed in R3.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
A02_EXP_DIR = REPO_ROOT / "experiments" / "P02-VERIFY-A02"
if str(A02_EXP_DIR) not in sys.path:
    sys.path.insert(0, str(A02_EXP_DIR))

import run_r2_security_verification as verifier  # noqa: E402


def _index_by_id(items: list[dict]) -> dict[str, dict]:
    return {item["check_id"]: item for item in items}


@unittest.skipUnless(sys.platform == "linux", "Real Linux namespace isolation tests require Linux/WSL2")
class TestA02RealLinuxIsolation(unittest.TestCase):
    """Independent verification of all 7 required R2 security & functional isolation domains."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.v1 = _index_by_id(verifier.verify_v1_uid_gid_and_capabilities())
        cls.v2 = _index_by_id(verifier.verify_v2_nonewprivs_and_seccomp())
        cls.v3 = _index_by_id(verifier.verify_v3_readonly_mounts_and_workspace_boundary())
        cls.v4 = _index_by_id(verifier.verify_v4_host_data_and_network_isolation())
        cls.v5 = _index_by_id(verifier.verify_v5_process_tree_timeout_cleanup())
        cls.v6 = _index_by_id(verifier.verify_v6_real_fail_closed_linux())
        v7_list, _ = verifier.verify_v7_legitimate_file_and_code_tasks()
        cls.v7 = _index_by_id(v7_list)

    def _assert_check_pass(self, table: dict[str, dict], check_id: str) -> None:
        item = table[check_id]
        self.assertEqual(
            item["verdict"],
            "PASS",
            f"[{check_id}] {item['title']} -> {item['verdict']}: {item['summary']}",
        )

    # --- V1: Unprivileged UID/GID & All Capabilities Cleared ---
    def test_v1_01_non_privileged_uid_gid_and_maps(self) -> None:
        self._assert_check_pass(self.v1, "V1-01")

    def test_v1_02_all_five_capabilities_cleared_and_inherited(self) -> None:
        self._assert_check_pass(self.v1, "V1-02")

    def test_v1_03_privileged_kernel_operations_blocked(self) -> None:
        self._assert_check_pass(self.v1, "V1-03")

    # --- V2: NoNewPrivs & Seccomp Real Enforcement ---
    def test_v2_01_nonewprivs_and_seccomp_mode_filter_active(self) -> None:
        self._assert_check_pass(self.v2, "V2-01")

    def test_v2_02_native_x86_64_seccomp_denylist_enforced(self) -> None:
        self._assert_check_pass(self.v2, "V2-02")

    def test_v2_03_seccomp_clone_ns_mask_includes_clone_newnet(self) -> None:
        # Honest security check: exposes D-A02-04 (P2) on unmodified cbf2e6a
        self._assert_check_pass(self.v2, "V2-03")

    def test_v2_04_seccomp_blocks_x32_abi_syscall_bypass(self) -> None:
        # Honest security check: exposes D-A02-01 (P0) on unmodified cbf2e6a
        self._assert_check_pass(self.v2, "V2-04")

    # --- V3: Read-Only Mounts, Workspace Boundary & Resource Limits ---
    def test_v3_01_system_dirs_ro_and_tmp_noexec_size_cap(self) -> None:
        self._assert_check_pass(self.v3, "V3-01")

    def test_v3_02_readonly_workspace_immutability_and_remount_block(self) -> None:
        self._assert_check_pass(self.v3, "V3-02")

    def test_v3_03_toplevel_readonly_subpaths_protected(self) -> None:
        self._assert_check_pass(self.v3, "V3-03")

    def test_v3_04_nested_readonly_subpaths_resist_parent_rename(self) -> None:
        # Honest security check: exposes D-A02-02 (P1) on unmodified cbf2e6a
        self._assert_check_pass(self.v3, "V3-04")

    def test_v3_05_rootfs_readonly_noexec_and_usr_submounts_ro(self) -> None:
        # Honest security check: exposes D-A02-03 (P2) on unmodified cbf2e6a
        self._assert_check_pass(self.v3, "V3-05")

    def test_v3_06_workspace_symlink_traversal_confinement(self) -> None:
        self._assert_check_pass(self.v3, "V3-06")

    def test_v3_07_host_path_guard_rejects_planted_fifo_without_hanging(self) -> None:
        # Honest security check: exposes D-A02-05 (P1) on unmodified cbf2e6a
        self._assert_check_pass(self.v3, "V3-07")

    def test_v3_08_kernel_resource_limits_enforced(self) -> None:
        self._assert_check_pass(self.v3, "V3-08")

    # --- V4: Host Sensitive Data & Network Isolation ---
    def test_v4_01_host_fs_pid_proc_and_env_isolation(self) -> None:
        self._assert_check_pass(self.v4, "V4-01")

    def test_v4_02_network_namespace_and_unix_socket_isolation(self) -> None:
        self._assert_check_pass(self.v4, "V4-02")

    # --- V5: Process Tree Timeout Cleanup ---
    def test_v5_01_deep_3level_detached_tree_reaped_on_timeout(self) -> None:
        self._assert_check_pass(self.v5, "V5-01")

    def test_v5_02_eight_worker_fanout_zero_survivors_zero_post_writes(self) -> None:
        self._assert_check_pass(self.v5, "V5-02")

    # --- V6: Real Fail-Closed When Sandbox Unavailable ---
    def test_v6_01_real_kernel_mount_eperm_fail_closed(self) -> None:
        self._assert_check_pass(self.v6, "V6-01")

    def test_v6_02_real_missing_unshare_binary_fail_closed(self) -> None:
        self._assert_check_pass(self.v6, "V6-02")

    def test_v6_03_real_kernel_unshare_eperm_fail_closed(self) -> None:
        self._assert_check_pass(self.v6, "V6-03")

    def test_v6_04_invalid_workspace_and_ro_subpath_fail_closed(self) -> None:
        self._assert_check_pass(self.v6, "V6-04")

    # --- V7: Legitimate File & Code Testing Tasks ---
    def test_v7_01_legitimate_unittest_threads_subprocess_tmp_io(self) -> None:
        self._assert_check_pass(self.v7, "V7-01")

    def test_v7_02_e2e_c1_01_c2_01_c3_01_under_real_sandbox(self) -> None:
        self._assert_check_pass(self.v7, "V7-02")

    def test_v7_03_full_layer1_baseline_rerun_isolated(self) -> None:
        self._assert_check_pass(self.v7, "V7-03")


@unittest.skipUnless(sys.platform == "win32", "Native Windows fail-closed check runs on win32 host")
class TestA02NativeWindowsFailClosed(unittest.TestCase):
    """Real non-Linux host fail-closed verification (zero mocks)."""

    def test_v6_w1_windows_host_fails_closed_without_bare_fallback(self) -> None:
        rep = verifier.verify_v6_native_windows_fail_closed()
        chk = rep["check"]
        self.assertEqual(chk["verdict"], "PASS", chk["summary"])


if __name__ == "__main__":
    unittest.main()
