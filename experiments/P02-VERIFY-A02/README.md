# PROJECT Ω-Agent｜P02-VERIFY-A02 独立真实 Linux 安全隔离复验实验

本目录为执行窗口 **`OMEGA-AGENT-A02-安全与可靠性`** 新增的独立复验实验目录，针对固定被测提交 `cbf2e6ad759843178705f3df33ee7db43cfbf410`（`P02-01-R2`）开展真实 Linux 命名空间沙箱隔离复验。

## 严格边界
- **零修改 R2 源码**：不修改 `experiments/P02-01/`、`tests/test_p02_*.py`、`tests/validate_p01_specs.py`、`src/`、`benchmarks/` 或任何共享治理文档。
- **零 mock 替代真实 OS 隔离**：严禁篡改 `LinuxNamespaceSandbox._probe_cache` 或绕过真实内核隔离机制。
- **合成数据与受控临时目录**：全部文件、哨兵密钥、测试工程均在 `tempfile.TemporaryDirectory` 中生成并在退出后清理，不触碰宿主真实敏感目录。
- **如实裁定**：逐项输出真实 `PASS`、`FAIL` 或 `BLOCKED` 结论及原始内核证据。

## 复现命令

### 1. 在 WSL2 (`Ubuntu-24.04`) 运行 A02 独立真实安全隔离复验脚本（覆盖 V1–V7）
```bash
cd /mnt/d/OMEGA_AGENT_WORKTREES/A02
/usr/bin/python3 experiments/P02-VERIFY-A02/run_r2_security_verification.py \
  --output-dir experiments/P02-VERIFY-A02/results
```

### 2. 在原生 Windows 宿主运行非 Linux Fail-Closed 实测
```powershell
cd D:\OMEGA_AGENT_WORKTREES\A02
python experiments/P02-VERIFY-A02/run_r2_security_verification.py `
  --windows-fail-closed `
  --output-dir experiments/P02-VERIFY-A02/results
```

### 3. 在 WSL2 运行 A02 独立单元测试套件（含不放宽断言的真实缺陷暴露用例）
```bash
cd /mnt/d/OMEGA_AGENT_WORKTREES/A02
/usr/bin/python3 -m unittest discover -s tests/p02_verify_a02 -v
```

### 4. 在未新增 A02 目录的纯净 R2 提交 `cbf2e6ad759843178705f3df33ee7db43cfbf410` 复跑原 40 项测试与 14 项治理校验
```bash
TMP_R2=$(mktemp -d /tmp/omega_r2_clean_XXXXXX)
git -C /mnt/d/PROJECT_OMEGA_AGENT archive cbf2e6ad759843178705f3df33ee7db43cfbf410 | tar -x -C "$TMP_R2"
cd "$TMP_R2"
/usr/bin/python3 -m unittest discover -s tests -v
/usr/bin/python3 -m unittest tests/validate_p01_specs.py -v
rm -rf "$TMP_R2"
```
