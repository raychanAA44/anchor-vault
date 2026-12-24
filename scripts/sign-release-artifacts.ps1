<#
.SYNOPSIS
  Anchor Vault release artifact signing & offline verification (SHA256SUMS + GPG .asc).

.DESCRIPTION
  WO-GA2-T04 supply-chain signing & verification helper:
  1. Sign mode (default): writes SHA256SUMS.txt and detached ASCII-armored .asc signatures
     for every artifact and for SHA256SUMS.txt via gpg.
  2. Verify mode (-VerifyOnly): verifies SHA256SUMS.txt.asc, recomputes SHA-256 for every
     listed artifact, and verifies each artifact .asc signature; any mismatch exits non-zero.
  3. Self-test mode (-SelfTest): creates an isolated temporary GNUPGHOME (never touches user
     ~/.gnupg), generates an ephemeral Ed25519 signing key, signs sample files, verifies PASS,
     flips 1 byte and asserts verification FAILS, then cleans up.
#>
[CmdletBinding()]
param(
  [string[]]$ArtifactPaths = @(),
  [string]$OutDir = '',
  [string]$KeyId = '',
  [string]$GpgHome = '',
  [string]$GpgExe = '',
  [switch]$VerifyOnly,
  [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

function Resolve-GpgBinary([string]$Explicit) {
  if (-not [string]::IsNullOrWhiteSpace($Explicit)) {
    if (-not (Test-Path -LiteralPath $Explicit)) {
      throw "Specified gpg executable not found: $Explicit"
    }
    return $Explicit
  }
  $cmd = Get-Command gpg -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $fallback = 'C:\Program Files\Git\usr\bin\gpg.exe'
  if (Test-Path -LiteralPath $fallback) { return $fallback }
  throw 'gpg executable not found; install GnuPG or pass -GpgExe.'
}

function Convert-GpgPath([string]$GpgBin, [string]$WinPath) {
  if ([string]::IsNullOrWhiteSpace($WinPath)) { return $WinPath }
  # MSYS2 / Git-for-Windows gpg expects POSIX /drive/... paths for --homedir and file args.
  if ($GpgBin -match '(?i)\\Git\\usr\\bin\\gpg\.exe$' -and $WinPath -match '^([a-zA-Z]):\\(.*)$') {
    $drive = $Matches[1].ToLowerInvariant()
    $rest = $Matches[2].Replace('\', '/')
    return "/$drive/$rest"
  }
  return $WinPath
}

function Invoke-Gpg([string]$GpgBin, [string]$HomeDir, [string[]]$GpgArgs) {
  $allArgs = @()
  if (-not [string]::IsNullOrWhiteSpace($HomeDir)) {
    $allArgs += @('--homedir', (Convert-GpgPath -GpgBin $GpgBin -WinPath $HomeDir))
  }
  $allArgs += $GpgArgs
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  $out = & $GpgBin @allArgs 2>&1
  $code = $LASTEXITCODE
  $ErrorActionPreference = $prevEap
  return @{ ExitCode = $code; Output = ($out -join "`n") }
}

function Invoke-SignArtifacts {
  param(
    [string]$GpgBin,
    [string]$HomeDir,
    [string[]]$Files,
    [string]$TargetDir,
    [string]$SigningKeyId
  )
  if (-not $Files -or $Files.Count -eq 0) {
    throw 'Sign mode requires at least one path in -ArtifactPaths.'
  }
  if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    $TargetDir = Split-Path -Parent (Resolve-Path -LiteralPath $Files[0]).Path
  }
  New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

  $resolvedFiles = @()
  foreach ($f in $Files) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
      throw "Artifact not found: $f"
    }
    $resolvedFiles += (Resolve-Path -LiteralPath $f).Path
  }

  $sumsLines = @()
  foreach ($rf in $resolvedFiles) {
    $hash = (Get-FileHash -LiteralPath $rf -Algorithm SHA256).Hash.ToLowerInvariant()
    $name = Split-Path -Leaf $rf
    $sumsLines += "$hash  $name"

    $sigOut = Join-Path $TargetDir ($name + '.asc')
    $signArgs = @(
      '--batch', '--yes', '--armor', '--detach-sign',
      '--output', (Convert-GpgPath -GpgBin $GpgBin -WinPath $sigOut)
    )
    if (-not [string]::IsNullOrWhiteSpace($SigningKeyId)) {
      $signArgs += @('--local-user', $SigningKeyId)
    }
    $signArgs += (Convert-GpgPath -GpgBin $GpgBin -WinPath $rf)
    $res = Invoke-Gpg -GpgBin $GpgBin -HomeDir $HomeDir -GpgArgs $signArgs
    if ($res.ExitCode -ne 0) {
      throw "gpg sign failed for $name (exit=$($res.ExitCode)): $($res.Output)"
    }
  }

  $sumsPath = Join-Path $TargetDir 'SHA256SUMS.txt'
  $sumsContent = ($sumsLines -join "`n") + "`n"
  [System.IO.File]::WriteAllText($sumsPath, $sumsContent, (New-Object System.Text.UTF8Encoding($false)))

  $sumsSigPath = Join-Path $TargetDir 'SHA256SUMS.txt.asc'
  $sumsSignArgs = @(
    '--batch', '--yes', '--armor', '--detach-sign',
    '--output', (Convert-GpgPath -GpgBin $GpgBin -WinPath $sumsSigPath)
  )
  if (-not [string]::IsNullOrWhiteSpace($SigningKeyId)) {
    $sumsSignArgs += @('--local-user', $SigningKeyId)
  }
  $sumsSignArgs += (Convert-GpgPath -GpgBin $GpgBin -WinPath $sumsPath)
  $sumsRes = Invoke-Gpg -GpgBin $GpgBin -HomeDir $HomeDir -GpgArgs $sumsSignArgs
  if ($sumsRes.ExitCode -ne 0) {
    throw "gpg sign failed for SHA256SUMS.txt (exit=$($sumsRes.ExitCode)): $($sumsRes.Output)"
  }

  Write-Output ("SIGNED_ARTIFACTS={0} | SUMS={1} | SIG={2}" -f $resolvedFiles.Count, $sumsPath, $sumsSigPath)
}

function Invoke-VerifyArtifacts {
  param(
    [string]$GpgBin,
    [string]$HomeDir,
    [string]$TargetDir
  )
  if ([string]::IsNullOrWhiteSpace($TargetDir) -or (-not (Test-Path -LiteralPath $TargetDir))) {
    throw "Verify directory not found: $TargetDir"
  }
  $sumsPath = Join-Path $TargetDir 'SHA256SUMS.txt'
  $sumsSigPath = Join-Path $TargetDir 'SHA256SUMS.txt.asc'
  if (-not (Test-Path -LiteralPath $sumsPath)) { throw "Missing SHA256SUMS.txt: $sumsPath" }
  if (-not (Test-Path -LiteralPath $sumsSigPath)) { throw "Missing SHA256SUMS.txt.asc: $sumsSigPath" }

  $sumsVerify = Invoke-Gpg -GpgBin $GpgBin -HomeDir $HomeDir -GpgArgs @(
    '--batch', '--verify',
    (Convert-GpgPath -GpgBin $GpgBin -WinPath $sumsSigPath),
    (Convert-GpgPath -GpgBin $GpgBin -WinPath $sumsPath)
  )
  if ($sumsVerify.ExitCode -ne 0) {
    throw "SHA256SUMS.txt.asc PGP verify failed (exit=$($sumsVerify.ExitCode)): $($sumsVerify.Output)"
  }

  $lines = Get-Content -LiteralPath $sumsPath -Encoding UTF8 | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
  if ($lines.Count -eq 0) {
    throw 'SHA256SUMS.txt is empty'
  }

  $verifiedCount = 0
  foreach ($line in $lines) {
    if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
      throw "Malformed SHA256SUMS.txt line: $line"
    }
    $expectedHash = $Matches[1].ToLowerInvariant()
    $fileName = $Matches[2].Trim()
    $artifactFile = Join-Path $TargetDir $fileName
    $artifactSig = Join-Path $TargetDir ($fileName + '.asc')
    if (-not (Test-Path -LiteralPath $artifactFile)) {
      throw "Missing artifact referenced by SHA256SUMS: $artifactFile"
    }
    if (-not (Test-Path -LiteralPath $artifactSig)) {
      throw "Missing detached signature: $artifactSig"
    }
    $actualHash = (Get-FileHash -LiteralPath $artifactFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
      throw "SHA-256 mismatch ($fileName): expected=$expectedHash actual=$actualHash"
    }
    $sigRes = Invoke-Gpg -GpgBin $GpgBin -HomeDir $HomeDir -GpgArgs @(
      '--batch', '--verify',
      (Convert-GpgPath -GpgBin $GpgBin -WinPath $artifactSig),
      (Convert-GpgPath -GpgBin $GpgBin -WinPath $artifactFile)
    )
    if ($sigRes.ExitCode -ne 0) {
      throw "$fileName.asc PGP verify failed (exit=$($sigRes.ExitCode)): $($sigRes.Output)"
    }
    $verifiedCount++
  }

  Write-Output ("VERIFY_OK | ARTIFACTS={0} | SUMS_PGP=PASS" -f $verifiedCount)
}

$gpgBin = Resolve-GpgBinary -Explicit $GpgExe

if ($SelfTest) {
  $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("anchor-pgp-selftest-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
  $tmpGpg = Join-Path $tmpRoot 'gnupg'
  $tmpOut = Join-Path $tmpRoot 'release'
  New-Item -ItemType Directory -Force -Path $tmpGpg, $tmpOut | Out-Null
  try {
    $batchSpec = @"
%no-protection
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign
Name-Real: Anchor Vault Release SelfTest
Name-Email: selftest@anchor-vault.invalid
Expire-Date: 1d
%commit
"@
    $batchFile = Join-Path $tmpRoot 'keygen.batch'
    [System.IO.File]::WriteAllText($batchFile, $batchSpec, (New-Object System.Text.UTF8Encoding($false)))
    $gen = Invoke-Gpg -GpgBin $gpgBin -HomeDir $tmpGpg -GpgArgs @(
      '--batch', '--generate-key', (Convert-GpgPath -GpgBin $gpgBin -WinPath $batchFile)
    )
    if ($gen.ExitCode -ne 0) {
      throw "SelfTest Ed25519 keygen failed: $($gen.Output)"
    }

    $sampleA = Join-Path $tmpOut 'anchor-vault-sample.bin'
    $sampleB = Join-Path $tmpOut 'anchor-vault-manifest.txt'
    [System.IO.File]::WriteAllBytes($sampleA, [byte[]](0x41, 0x56, 0x53, 0x48, 0x02, 0x00, 0xFF, 0x10))
    [System.IO.File]::WriteAllText($sampleB, "anchor-vault release selftest payload`n", (New-Object System.Text.UTF8Encoding($false)))

    Invoke-SignArtifacts -GpgBin $gpgBin -HomeDir $tmpGpg -Files @($sampleA, $sampleB) -TargetDir $tmpOut -SigningKeyId ''
    Invoke-VerifyArtifacts -GpgBin $gpgBin -HomeDir $tmpGpg -TargetDir $tmpOut

    # Negative test: flip 1 byte of sampleA -> verification MUST fail
    $tamperedBytes = [System.IO.File]::ReadAllBytes($sampleA)
    $tamperedBytes[0] = $tamperedBytes[0] -bxor 0x01
    [System.IO.File]::WriteAllBytes($sampleA, $tamperedBytes)
    $tamperCaught = $false
    try {
      Invoke-VerifyArtifacts -GpgBin $gpgBin -HomeDir $tmpGpg -TargetDir $tmpOut | Out-Null
    } catch {
      $tamperCaught = $true
      Write-Output ("SELFTEST_TAMPER_REJECTED=True | REASON=" + $_.Exception.Message)
    }
    if (-not $tamperCaught) {
      throw 'SelfTest failed: 1-byte tamper was not rejected!'
    }
    Write-Output 'PGP_SELFTEST_PASS=True'
    exit 0
  } finally {
    $gpgconf = Get-Command gpgconf -ErrorAction SilentlyContinue
    if ($gpgconf) {
      $env:GNUPGHOME = (Convert-GpgPath -GpgBin $gpgBin -WinPath $tmpGpg)
      & $gpgconf.Source --kill all *>$null
      Remove-Item Env:GNUPGHOME -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 300
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
  }
}

if ($VerifyOnly) {
  Invoke-VerifyArtifacts -GpgBin $gpgBin -HomeDir $GpgHome -TargetDir $OutDir
  exit 0
}

Invoke-SignArtifacts -GpgBin $gpgBin -HomeDir $GpgHome -Files $ArtifactPaths -TargetDir $OutDir -SigningKeyId $KeyId
exit 0
