# ProcessLens G1 Windows 管理员实机验证脚本（需通过 UAC 提权运行）。
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File demo\scripts\run_g1_elevated.ps1
# 或在提权 PowerShell 中直接执行本脚本。
# 输出目录：%TEMP%\pl_g1_run（结果 JSON/日志写入此目录）。

$ErrorActionPreference = "Continue"
# 脚本位于 demo/scripts，仓库根目录为上两级
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root

$outDir = Join-Path $env:TEMP "pl_g1_run"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$lab = Join-Path $root "target\release\pl-lab.exe"
if (-not (Test-Path $lab)) {
    Write-Error "未找到 $lab，请先执行 cargo build --release --workspace"
    exit 1
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"elevated=$admin" | Out-File (Join-Path $outDir "elevated.txt") -Encoding utf8
if (-not $admin) {
    Write-Error "需要管理员权限运行本脚本"
    exit 1
}

# 1) ETW 通道冒烟（5 秒，落 ETL 便于复核）
& $lab etw-smoke --duration-sec 5 --etl (Join-Path $outDir "smoke.etl") 2>&1 |
    Out-File (Join-Path $outDir "smoke.log") -Encoding utf8
"smoke_exit=$LASTEXITCODE" | Out-File (Join-Path $outDir "smoke.exit") -Encoding utf8

# 2) FileObject→path 映射准确率（20 秒，2 线程真值负载）
& $lab map-accuracy --duration-sec 20 --threads 2 2>&1 |
    Out-File (Join-Path $outDir "map.log") -Encoding utf8
"map_exit=$LASTEXITCODE" | Out-File (Join-Path $outDir "map.exit") -Encoding utf8

# 3) 用户态过滤性能压测（60 秒，含 loopback TCP；长时 10–30 分钟留 G2）
& $lab perf --duration-sec 60 --threads 2 2>&1 |
    Out-File (Join-Path $outDir "perf.log") -Encoding utf8
"perf_exit=$LASTEXITCODE" | Out-File (Join-Path $outDir "perf.exit") -Encoding utf8

Write-Output "完成，结果位于 $outDir"
