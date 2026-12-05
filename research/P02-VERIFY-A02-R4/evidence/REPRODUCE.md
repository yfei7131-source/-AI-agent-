# 复现命令

固定 R4 SHA 为 `31eec05754944d1c70fde05042ba6ddd97eadb82`，原 A02 SHA 为 `fa57f4fcc3c306d068d1bb58262f0c3acaf1b6e3`。所有实验均使用系统 Python 标准库。Linux 核心检查使用 WSL2 Ubuntu，`V6-W1` 使用原生 Windows。

## 从交付 ZIP 复现

先在 Windows 解出全部文件。`R4_SOURCE/` 为完整跟踪文件快照，`A02_VALIDATION_SOURCE/` 含原 A02 程序和测试源码。WSL2 中将 `delivery` 替换为解压位置的 Linux 路径。日志落在新建的 `run` 目录。

```bash
delivery=/mnt/d/OMEGA_AGENT_DELIVERY/extracted_r4
run=$(mktemp -d /tmp/omega-a02-r4-replay-XXXXXX)
mkdir "$run/clean" "$run/a02" "$run/results"
cp -a "$delivery/R4_SOURCE/." "$run/clean/"
cp -a "$run/clean/." "$run/a02/"
cp -a "$delivery/A02_VALIDATION_SOURCE/." "$run/a02/"
cd "$run/clean"
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 TZ=Asia/Shanghai PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -B -m unittest discover -s tests -v >"$run/r4_53.log" 2>&1
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 TZ=Asia/Shanghai PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -B -m unittest tests/validate_p01_specs.py -v >"$run/r4_14.log" 2>&1
cd "$run/a02"
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 TZ=Asia/Shanghai PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 \
  /usr/bin/python3 -B experiments/P02-VERIFY-A02/run_r2_security_verification.py \
  --output-dir "$run/results" >"$run/a02_26.log" 2>&1
cat "$run/results/verification_results_linux.json"
```

以原程序 JSON 的 26 个 `verdict` 为准。将生成的结果绑定到上述 R4 SHA，原程序会照常输出 R2 版本标签。

原生 Windows PowerShell 运行 V6-W1。`$delivery` 指向同一解压根目录。

```powershell
$delivery = 'D:\OMEGA_AGENT_DELIVERY\extracted_r4'
$run = Join-Path ([IO.Path]::GetTempPath()) ('omega-a02-r4-win-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($run) | Out-Null
Copy-Item -Path (Join-Path $delivery 'R4_SOURCE\*') -Destination $run -Recurse -Force
Copy-Item -Path (Join-Path $delivery 'A02_VALIDATION_SOURCE\*') -Destination $run -Recurse -Force
Set-Location -LiteralPath $run
$env:PYTHONUTF8 = '1'
python -B experiments/P02-VERIFY-A02/run_r2_security_verification.py --windows-fail-closed --output-dir results > v6-w1.log 2>&1
Get-Content -LiteralPath results/verification_results_windows_failclosed.json -Raw
```

剩余路径元数据随附观察程序。以 WSL2 的清洁快照为工作目录运行。

```bash
cd "$run/clean"
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B \
  "$delivery/A02_REPRO/observe_mount_metadata.py" >"$run/residual_mount_metadata.log" 2>&1
```

## 从 Git 对象复现并绑定清单

在包含两个指定提交的 Git 仓库中使用 `run_verification.py`。`--repo` 指向该仓库。`--scratch` 指向新的 D 盘目录，便于随后从原生 Windows 使用同一份运行绑定和副本。将路径替换为实际位置。

```bash
repo=/mnt/d/PROJECT_OMEGA_AGENT
scratch=/mnt/d/OMEGA_AGENT_TEMP/r4-a02-replay
runner=/mnt/d/OMEGA_AGENT_DELIVERY/extracted_r4/A02_REPRO/run_verification.py
mkdir -p "$scratch"
/usr/bin/python3 -B "$runner" prepare --scratch "$scratch" --repo "$repo"
/usr/bin/python3 -B "$runner" autotests --scratch "$scratch"
/usr/bin/python3 -B "$runner" governance --scratch "$scratch"
/usr/bin/python3 -B "$runner" a02 --scratch "$scratch"
```

```powershell
python -B D:/OMEGA_AGENT_DELIVERY/extracted_r4/A02_REPRO/run_verification.py windows --scratch D:/OMEGA_AGENT_TEMP/r4-a02-replay
```

运行器保留每个入口的 stdout、stderr、退出码、耗时和日志 SHA256。原生 Windows 入口继承的环境变量使用白名单，WSL2 测试入口使用最小环境。

## 校验归档

```bash
cd "$delivery"
sha256sum -c SHA256SUMS.txt
```

`FILE_INDEX.json` 列出所有载荷文件，包含字节数和 SHA256。索引另列两个根级元数据文件。清单覆盖索引和全部载荷，ZIP 外部回执记录整包 SHA256。
