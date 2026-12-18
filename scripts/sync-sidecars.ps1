#requires -Version 7.0
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$targetDir = if ([string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    'D:\.cargo-target\anchor-vault'
} else {
    $env:CARGO_TARGET_DIR
}
if ($targetDir -match '[^\x00-\x7F]') {
    throw "CARGO_TARGET_DIR 必须是纯 ASCII 路径，当前为: $targetDir"
}
$env:CARGO_TARGET_DIR = $targetDir

$strawberryPerl = 'C:\Strawberry\perl\bin\perl.exe'
if (Test-Path -LiteralPath $strawberryPerl -PathType Leaf) {
    $env:PERL = $strawberryPerl
    $perlDir = Split-Path -Parent $strawberryPerl
    if (($env:PATH -split ';') -notcontains $perlDir) {
        $env:PATH = "$perlDir;$env:PATH"
    }
}

$hostLine = (& rustc -vV | Select-String -Pattern '^host: ').Line
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($hostLine)) {
    throw '无法通过 rustc -vV 读取宿主目标三元组'
}
$hostTriple = $hostLine -replace '^host:\s*', ''
if ($hostTriple -ne 'x86_64-pc-windows-msvc') {
    throw "发行侧车同步仅支持 x86_64-pc-windows-msvc，当前宿主: $hostTriple"
}

$sidecars = @(
    [pscustomobject]@{
        Package = 'mail-bridge'
        Bin = 'mail-bridge'
        Built = 'mail-bridge.exe'
        RelativeDest = 'src-tauri/binaries/mail-bridge-x86_64-pc-windows-msvc.exe'
        Feature = $null
    },
    [pscustomobject]@{
        Package = 'anchor-vault'
        Bin = 'anchor-mcp-bridge'
        Built = 'anchor-mcp-bridge.exe'
        RelativeDest = 'src-tauri/binaries/anchor-mcp-bridge-x86_64-pc-windows-msvc.exe'
        Feature = 'sidecar-build'
    }
)

Write-Host '[1/3] 编译 release 侧车并同步至 src-tauri/binaries ...'
foreach ($sidecar in $sidecars) {
    # 从 src-tauri 目录调用以自动读取 BUILDING.md 固定的 .cargo/config.toml（ASCII target 与链接告警抑制）。
    Push-Location -LiteralPath (Join-Path $repoRoot 'src-tauri')
    try {
        $cargoArgs = @('build', '--release', '-p', $sidecar.Package, '--bin', $sidecar.Bin)
        if (-not [string]::IsNullOrWhiteSpace($sidecar.Feature)) {
            $cargoArgs += @('--features', $sidecar.Feature)
        }
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release -p $($sidecar.Package) --bin $($sidecar.Bin) 失败，退出码 $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }

    $builtPath = Join-Path $targetDir (Join-Path 'release' $sidecar.Built)
    if (-not (Test-Path -LiteralPath $builtPath -PathType Leaf)) {
        throw "未找到 release 构建产物: $builtPath"
    }
    $builtSize = (Get-Item -LiteralPath $builtPath).Length
    if ($builtSize -le 0) {
        throw "release 构建产物为空: $builtPath"
    }

    $destPath = Join-Path $repoRoot ($sidecar.RelativeDest -replace '/', [IO.Path]::DirectorySeparatorChar)
    $destDir = Split-Path -Parent $destPath
    New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    Copy-Item -LiteralPath $builtPath -Destination $destPath -Force
    $destSize = (Get-Item -LiteralPath $destPath).Length
    if ($destSize -le 0) {
        throw "同步后的侧车为空: $destPath"
    }
    Write-Host "      - $($sidecar.RelativeDest): $destSize bytes (OK)"
}

Write-Host '[2/3] 发行强门禁：--help 功能符号 / 非空 / 未被 Git 追踪 ...'
$bridgeDest = Join-Path $repoRoot 'src-tauri/binaries/anchor-mcp-bridge-x86_64-pc-windows-msvc.exe'
$helpOutput = @(& $bridgeDest --help 2>&1 | ForEach-Object { "$_" })
$helpExit = $LASTEXITCODE
if ($helpExit -ne 0) {
    throw "anchor-mcp-bridge --help 失败，退出码 $helpExit"
}
$helpText = $helpOutput -join "`n"
$requiredFlags = @('--inject-env', '--coding-guard', '--scan', '--doctor')
$missingFlags = @($requiredFlags | Where-Object { -not $helpText.Contains($_) })
if ($missingFlags.Count -gt 0) {
    throw "anchor-mcp-bridge --help 缺少发行门禁标识: $($missingFlags -join ', ')"
}
Write-Host "      - --help 退出码 0；命中全部符号: $($requiredFlags -join ', ')"

foreach ($sidecar in $sidecars) {
    $destPath = Join-Path $repoRoot ($sidecar.RelativeDest -replace '/', [IO.Path]::DirectorySeparatorChar)
    $size = (Get-Item -LiteralPath $destPath).Length
    if ($size -le 0) {
        throw "侧车文件为空: $($sidecar.RelativeDest)"
    }
    $tracked = @(& git -C $repoRoot ls-files -- $sidecar.RelativeDest)
    if ($LASTEXITCODE -ne 0) {
        throw "git ls-files 失败: $($sidecar.RelativeDest)"
    }
    if (($tracked -join '').Trim().Length -gt 0) {
        throw "发行门禁失败：$($sidecar.RelativeDest) 被 Git 追踪"
    }
    Write-Host "      - $($sidecar.RelativeDest): non-empty ($size B), git-untracked (OK)"
}

Write-Host '[3/3] 发行强门禁：browser-bridge 6 个运行态文件齐备且总字节 < 30720 ...'
$bridgeRoot = Join-Path $repoRoot 'packages/browser-bridge'
$runtimeFiles = @(
    'manifest.json',
    'popup.html',
    'popup.js',
    'src/background.js',
    'src/content.js',
    'src/protocol.js'
)
[long]$totalRuntimeBytes = 0
foreach ($relativeFile in $runtimeFiles) {
    $filePath = Join-Path $bridgeRoot ($relativeFile -replace '/', [IO.Path]::DirectorySeparatorChar)
    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        throw "browser-bridge 运行态文件缺失: $relativeFile"
    }
    $fileSize = (Get-Item -LiteralPath $filePath).Length
    $totalRuntimeBytes += $fileSize
    Write-Host "      - $relativeFile`: $fileSize B"
}
if ($totalRuntimeBytes -ge 30720) {
    throw "browser-bridge 运行态总体积越界: $totalRuntimeBytes B (必须 < 30720 B)"
}
Write-Host "      - runtime total: $totalRuntimeBytes B < 30720 B (OK)"

Write-Host 'PASS: 侧车 release 同步与发行硬门禁全部通过。'
