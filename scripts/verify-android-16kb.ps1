#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Android 16KB ELF 内存页对齐门禁（WO-R6-01A）。

.DESCRIPTION
    1. 自动发现 Android NDK（优先 $env:ANDROID_NDK_HOME，回退 $env:ANDROID_SDK_ROOT\ndk\* 最新版）；
    2. 以 NDK clang 作为 aarch64-linux-android 链接器交叉编译 anchor-mobile-ffi；
    3. 调用 llvm-readelf -l 解析 libanchor_mobile_ffi.so 的全部 PT_LOAD 段，
       硬断言每个 LOAD 段 Align >= 0x4000 (16384)，否则非零退出。
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail-Gate([string]$Message) {
    Write-Host "FAIL: $Message"
    exit 1
}

function Get-NdkSortVersion([string]$Path) {
    $name = Split-Path -Leaf $Path
    $m = [regex]::Match($name, '^(\d+(?:\.\d+)+)')
    if ($m.Success) {
        try { return [version]$m.Groups[1].Value } catch { return [version]'0.0.0' }
    }
    $mLegacy = [regex]::Match($name, '^android-ndk-r(\d+)([a-z]?)')
    if ($mLegacy.Success) {
        $major = [int]$mLegacy.Groups[1].Value
        $minor = 0
        if ($mLegacy.Groups[2].Value) {
            $minor = [int][char]$mLegacy.Groups[2].Value.ToLowerInvariant() - [int][char]'a' + 1
        }
        return [version]"$major.$minor.0"
    }
    return [version]'0.0.0'
}

function Resolve-AndroidNdk {
    if ($env:ANDROID_NDK_HOME -and (Test-Path -LiteralPath $env:ANDROID_NDK_HOME -PathType Container)) {
        return (Resolve-Path -LiteralPath $env:ANDROID_NDK_HOME).Path
    }

    $sdkRoots = @()
    foreach ($candidate in @($env:ANDROID_SDK_ROOT, $env:ANDROID_HOME)) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Container)) {
            $sdkRoots += (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    $sdkRoots = $sdkRoots | Select-Object -Unique

    $ndkCandidates = @()
    foreach ($sdk in $sdkRoots) {
        $ndkDir = Join-Path $sdk 'ndk'
        if (Test-Path -LiteralPath $ndkDir -PathType Container) {
            Get-ChildItem -LiteralPath $ndkDir -Directory | ForEach-Object {
                $ndkCandidates += $_.FullName
            }
        }
    }
    if ($ndkCandidates.Count -eq 0) {
        return $null
    }
    return ($ndkCandidates | Sort-Object { Get-NdkSortVersion $_ } -Descending | Select-Object -First 1)
}

function Resolve-ToolchainBin([string]$NdkRoot) {
    $prebuilt = Join-Path $NdkRoot 'toolchains' | Join-Path -ChildPath 'llvm' | Join-Path -ChildPath 'prebuilt'
    if (-not (Test-Path -LiteralPath $prebuilt -PathType Container)) {
        return $null
    }
    foreach ($hostName in @('windows-x86_64', 'linux-x86_64', 'darwin-x86_64')) {
        $bin = Join-Path (Join-Path $prebuilt $hostName) 'bin'
        if (Test-Path -LiteralPath $bin -PathType Container) {
            return $bin
        }
    }
    return $null
}

$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Push-Location -LiteralPath $repoRoot
try {
    $ndkRoot = Resolve-AndroidNdk
    if (-not $ndkRoot) {
        Fail-Gate '未发现 Android NDK：请设置 ANDROID_NDK_HOME 或 ANDROID_SDK_ROOT\ndk\*。'
    }
    $binDir = Resolve-ToolchainBin $ndkRoot
    if (-not $binDir) {
        Fail-Gate "NDK 目录缺少 LLVM 工具链 prebuilt bin：$ndkRoot"
    }

    $isWindowsHost = ($env:OS -eq 'Windows_NT')
    $clangCandidates = Get-ChildItem -LiteralPath $binDir -File | Where-Object {
        $_.Name -match '^aarch64-linux-android(\d+)-clang(\.cmd|\.exe|\.bat)?$'
    } | Sort-Object {
        [int]([regex]::Match($_.Name, '^aarch64-linux-android(\d+)-clang').Groups[1].Value)
    }
    if (-not $clangCandidates -or $clangCandidates.Count -eq 0) {
        Fail-Gate "NDK bin 下未找到 aarch64-linux-android*-clang：$binDir"
    }
    if ($isWindowsHost) {
        $clang = $clangCandidates | Where-Object { $_.Extension -ieq '.cmd' } | Select-Object -First 1
        if (-not $clang) {
            $clang = $clangCandidates | Where-Object { $_.Extension -ieq '.exe' } | Select-Object -First 1
        }
    } else {
        $clang = $clangCandidates | Where-Object { $_.Extension -eq '' } | Select-Object -First 1
    }
    if (-not $clang) {
        $clang = $clangCandidates | Select-Object -First 1
    }

    $readelfCandidates = Get-ChildItem -LiteralPath $binDir -File | Where-Object {
        $_.Name -match '^llvm-readelf(\.exe)?$'
    }
    $readelf = if ($isWindowsHost) {
        $readelfCandidates | Where-Object { $_.Extension -ieq '.exe' } | Select-Object -First 1
    } else {
        $readelfCandidates | Where-Object { $_.Extension -eq '' } | Select-Object -First 1
    }
    if (-not $readelf) {
        Fail-Gate "NDK bin 下未找到 llvm-readelf：$binDir"
    }

    $arCandidates = Get-ChildItem -LiteralPath $binDir -File | Where-Object {
        $_.Name -match '^llvm-ar(\.exe)?$'
    }
    $llvmAr = if ($isWindowsHost) {
        $arCandidates | Where-Object { $_.Extension -ieq '.exe' } | Select-Object -First 1
    } else {
        $arCandidates | Where-Object { $_.Extension -eq '' } | Select-Object -First 1
    }

    Write-Host "==> NDK: $ndkRoot"
    Write-Host "==> linker: $($clang.FullName)"
    Write-Host "==> readelf: $($readelf.FullName)"

    $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $clang.FullName
    $env:CC_aarch64_linux_android = $clang.FullName
    if ($llvmAr) {
        $env:AR_aarch64_linux_android = $llvmAr.FullName
    }

    Write-Host '==> cargo build -p anchor-mobile-ffi --target aarch64-linux-android --release'
    & cargo build -p anchor-mobile-ffi --target aarch64-linux-android --release
    $cargoExit = $LASTEXITCODE
    if ($cargoExit -ne 0) {
        Write-Host "FAIL: cargo build exited with code $cargoExit"
        exit $cargoExit
    }

    $targetDir = $env:CARGO_TARGET_DIR
    if ([string]::IsNullOrWhiteSpace($targetDir)) {
        $targetDir = Join-Path $repoRoot 'target'
    } elseif (-not [System.IO.Path]::IsPathRooted($targetDir)) {
        $targetDir = Join-Path $repoRoot $targetDir
    }
    $soPath = Join-Path $targetDir 'aarch64-linux-android' | Join-Path -ChildPath 'release' | Join-Path -ChildPath 'libanchor_mobile_ffi.so'
    if (-not (Test-Path -LiteralPath $soPath -PathType Leaf)) {
        Fail-Gate "未找到编译产物：$soPath"
    }

    Write-Host "==> llvm-readelf -l $soPath"
    $readelfLines = & $readelf.FullName -l $soPath 2>&1
    $readelfExit = $LASTEXITCODE
    $readelfLines | ForEach-Object { Write-Host ([string]$_) }
    if ($readelfExit -ne 0) {
        Write-Host "FAIL: llvm-readelf exited with code $readelfExit"
        exit $readelfExit
    }

    $loadCount = 0
    $failed = $false
    foreach ($line in $readelfLines) {
        $text = [string]$line
        if ($text -match '^\s*LOAD\b') {
            $tokens = @($text.Trim() -split '\s+')
            $alignToken = $tokens[$tokens.Count - 1]
            if ($alignToken -notmatch '^0x[0-9a-fA-F]+$') {
                Fail-Gate "无法解析 LOAD 段 Align 字段：$($text.Trim())"
            }
            $align = [Convert]::ToUInt64($alignToken.Substring(2), 16)
            $loadCount += 1
            $ok = $align -ge 0x4000
            $status = if ($ok) { 'PASS >= 0x4000 (16384)' } else { 'FAIL < 0x4000 (16384)' }
            Write-Host ("LOAD[{0}] Align=0x{1:X} ({1} bytes) {2}" -f $loadCount, $align, $status)
            if (-not $ok) {
                $failed = $true
            }
        }
    }

    if ($loadCount -eq 0) {
        Fail-Gate "未在 llvm-readelf -l 输出中发现任何 LOAD 段：$soPath"
    }
    if ($failed) {
        Fail-Gate "存在 Align < 0x4000 (16384) 的 LOAD 段，Android 16KB 门禁未通过。"
    }
    Write-Host "PASS: all $loadCount LOAD segments aligned >= 0x4000 (16384 bytes)."
    exit 0
}
finally {
    Pop-Location
}
