# 真实环境与复现

## 实际环境

| 用途 | 记录 |
|---|---|
| 主机 | Windows 11 专业版，build 26200，x86-64，Intel Core 5 210H（8 核、12 线程），PowerShell 7.6.9，Git for Windows 2.56.0.windows.4 |
| WSL2 | Ubuntu 24.04.5 LTS，Linux 6.18.58.1-microsoft-standard-WSL2，Python 3.12.3，临时运行树在 Linux `/tmp` |
| Windows 测试 | CPython 3.12.16，由 `uv python find 3.12` 选取。A04 冻结记录环境为 Windows Python 3.14.6 |
| R4 沙箱 | `linux_unshare_pivot_root_uid65534_cap0_seccomp_net_pid_rlimit`，实测 `os_sandbox_verified=true`。Windows 原生探测报告 Linux namespaces required 并关闭 |
| 模型、网络及依赖 | Python 标准库。确定性适配器调用本地夹具。真实模型实验的测试子进程使用最小环境，两项状态均为 BLOCKED。离线协议仅使用当前主机回环 |

逐组命令保存于 `evidence/commands/`，带 UTC 时间、退出码和进程耗时。各 `evidence/raw_logs/*.log` 保存合并 stdout、stderr。A03-on-R4 对照执行退出码为 0，候选门禁失败留在原始结果。Windows Python 选择器异常、A05 补充审计首轮和最终结果另存。 [主机环境](evidence/host_environment.json) · [WSL2 核验](evidence/raw_logs/platform_wsl2.log)

## Git 固定输入与只读导出

以下命令从 A05 交付 worktree 根目录执行。运行树从固定 Git 归档复制到隔离临时目录，通过 Linux `/tmp` 使用 POSIX 文件语义。日志与实验产物写入独立证据目录。

```powershell
$repo = (Get-Location).Path
$code = Join-Path $repo 'experiments/P02-IC01-A05'
$pinsPath = Join-Path $repo 'research/P02-IC01-A05/INPUT_VERSIONS.json'
$pins = Get-Content -LiteralPath $pinsPath -Raw | ConvertFrom-Json -AsHashtable
$stage = Join-Path $env:TEMP ('omega-a05-repro-' + [IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path (Join-Path $stage 'inputs'),(Join-Path $stage 'evidence') | Out-Null
$pythonExe = uv python find 3.12
foreach ($item in $pins.inputs.GetEnumerator()) {
    $name = $item.Key
    $commit = $item.Value.sha
    $archive = Join-Path $stage "$name.zip"
    $destination = Join-Path $stage "inputs/$name"
    git -C $repo archive --format=zip --output=$archive $commit
    if ($LASTEXITCODE -ne 0) { throw "Git archive failed for $name" }
    & $pythonExe -m zipfile -e $archive $destination
    if ($LASTEXITCODE -ne 0) { throw "Extraction failed for $name" }
    Get-ChildItem -LiteralPath $destination -File -Force -Recurse |
        ForEach-Object { $_.IsReadOnly = $true }
}
& $pythonExe "$code/delivery_bundle.py" verify-inputs --repo $repo --stage $stage --pins $pinsPath --output "$stage/evidence/input_verification.json"
Copy-Item -LiteralPath "$code/run_checks.py" -Destination "$stage/run_checks.py"
```

若新克隆的本地库缺某个固定 Git 对象，先用 `git fetch origin` 取得报告列出的源分支对象。只读输入导出目录用于 A05 审计。执行副本由 `run_checks.py` 创建并隔离。

## 独立运行与原始记录

```powershell
$env:WSL_UTF8 = '1'
$stageLong = Join-Path (Join-Path $env:LOCALAPPDATA 'Temp') (Split-Path -Leaf $stage)
$linuxStage = wsl -d Ubuntu-24.04 -e wslpath -u -a $stageLong
wsl -d Ubuntu-24.04 -e python3 "$linuxStage/run_checks.py" linux --stage $linuxStage --evidence "$linuxStage/evidence"
& $pythonExe "$code/run_checks.py" windows --stage $stage --evidence "$stage/evidence"
& $pythonExe "$code/run_checks.py" audit-r4-rerun --stage $stage --evidence "$stage/evidence"
wsl -d Ubuntu-24.04 -e python3 "$linuxStage/run_checks.py" compatibility --stage $linuxStage --evidence "$linuxStage/evidence"
& $pythonExe -B "$code/review_evidence.py" $stage --output "$stage/evidence/independent_review.json"
```

R4 的真实入口为 `python3 experiments/P02-01/run_layer1_baseline.py`、`python3 -m unittest discover -s tests -v`、`python3 tests/validate_p01_specs.py -v`。A03 和 A04 使用其自身实验入口与专用 tests 子目录。原 A05 CLI 的三个入口为 `audit-batch --strict-m7`、`audit-blocked` 和 `audit-side-effects`，完整参数可在 `run_checks.py` 和命令回执中核查。每个 runner 启动的命令使用隔离环境。

## ZIP 校验与离线还原

解压交付 ZIP 后，`FILE_INDEX.json` 的 `logical_to_stored` 将来源内原路径映射到实际存储条目。R4 的 83 个源码和证据文件全部直接存储。以下命令可以还原所选固定树，所有路径内容按 Git blob 校验。将 `$extracted` 与 `$destination` 设置为实际解压目录和空目标目录。

```powershell
$pythonExe = uv python find 3.12
& $pythonExe "$extracted/experiments/P02-IC01-A05/delivery_bundle.py" restore --extracted $extracted --version A03 --destination $destination
Get-FileHash -Algorithm SHA256 -LiteralPath 'D:/OMEGA_AGENT_DELIVERY/OMEGA_AGENT_P02_IC01_A05.zip'
```

`DELIVERY_COMMIT_RECEIPT.json` 含远端回读的最终 SHA，与阶段证据同包。交付器以 ZIP CRC、解压文件集合、`SHA256SUMS.txt` 和全部 Git blob 做回读验证。校验清单包含 `FILE_INDEX.json`，校验清单自身由 CRC 和压缩包外部 SHA-256 覆盖。
