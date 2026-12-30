#requires -Version 7.0
<#
.SYNOPSIS
  Anchor Vault SSOT & Security Redline Parity Gate (cross-platform pwsh: Windows & Linux CI).
.DESCRIPTION
  Enforces all non-negotiable GA SSOT invariants:
  1. LATEST_SCHEMA_VERSION == 12
  2. Single-source IPC typegen check (239/239 zero drift)
  3. Exact canonical // # ALLOW_V4_NET: whitelist (11/11 across 9 files) + zero forbidden Rust net crates
  4. browser-bridge verify.mjs PASS (< 30 KiB, <= 28,494 B, 0 violations) & 4-way version parity (package.json, tauri.conf.json, src-tauri/Cargo.toml, manifest.json)
  5. Dual-end (desktop + mobile) zero `{@html`
  6. Dual-end zero unapproved `navigator.clipboard` (requires CLIPBOARD_NON_SENSITIVE_OK)
  7. Zero banned legacy/fake credential markers in desktop src/
  8. Component size caps (ViewVault <= 59392 B, IdeConsole <= 68000 B, CodingShieldPanel <= 45000 B, ViewRegister <= 22528 B)
  9. Zero orphaned lockfiles (src-tauri/Cargo.lock, package-lock.json)
  10. Active in-repo doc parity (header version, conflict-free IPC count, zero stale versions, zero deprecated models & zero Unicode checkmarks in src/AGENTS.md)
#>
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $repoRoot

try {
    Write-Output '=== Anchor Vault SSOT Parity Gate ==='

    # 1. Schema version == 12
    $migFile = Join-Path $repoRoot 'src-tauri/src/core/storage/sqlcipher/migrations.rs'
    $migText = [System.IO.File]::ReadAllText($migFile, [System.Text.UTF8Encoding]::new($false))
    if ($migText -notmatch 'pub\s+const\s+LATEST_SCHEMA_VERSION\s*:\s*i64\s*=\s*12\s*;') {
        throw 'FAIL [1/10]: LATEST_SCHEMA_VERSION is not 12 in src-tauri/src/core/storage/sqlcipher/migrations.rs'
    }
    Write-Output '[1/10] Schema version invariant (LATEST_SCHEMA_VERSION == 12): PASS'

    # 2. Single-source IPC typegen check (python3 or python)
    $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue
    if (-not $pyCmd) { $pyCmd = Get-Command python -ErrorAction SilentlyContinue }
    if (-not $pyCmd) { throw 'FAIL [2/10]: python3/python executable not found in PATH' }
    $env:PYTHONUTF8 = '1'
    & $pyCmd.Source -X utf8 (Join-Path $repoRoot 'scripts/gen_ipc_types.py') --check
    if ($LASTEXITCODE -ne 0) {
        throw "FAIL [2/10]: gen_ipc_types.py --check failed (exit=$LASTEXITCODE)"
    }
    Write-Output '[2/10] Single-source IPC typegen parity (239/239): PASS'

    # 3. Controlled network egress whitelist: exact canonical comment lines across 9 whitelisted files (11/11) + zero forbidden net crates
    $allowedNetMap = [ordered]@{
        'crates/mail-bridge/src/http.rs'              = 1
        'crates/mail-bridge/src/imap_fetcher.rs'      = 1
        'crates/mail-bridge/src/socks5.rs'            = 3
        'src-tauri/src/core/ai_provider/mod.rs'       = 1
        'src-tauri/src/core/inward_search.rs'         = 1
        'src-tauri/src/core/mcp_server/http_proxy.rs' = 1
        'src-tauri/src/core/net_probe.rs'             = 1
        'src-tauri/src/core/ollama.rs'                = 1
        'src-tauri/src/core/sync/webdav.rs'           = 1
    }
    $rsFiles = Get-ChildItem -Path $repoRoot -Recurse -File -Filter '*.rs' | Where-Object {
        $rel = $_.FullName.Substring($repoRoot.Length).Replace('\', '/')
        ($rel -notmatch '/target/') -and ($rel -notmatch '/\.worktrees/') -and ($rel -notmatch '/node_modules/')
    }
    $allowCount = 0
    $netViolations = [System.Collections.Generic.List[string]]::new()
    $seenAllowMap = @{}
    foreach ($rf in $rsFiles) {
        $rel = $rf.FullName.Substring($repoRoot.Length).Replace('\', '/').TrimStart('/')
        $content = [System.IO.File]::ReadAllText($rf.FullName, [System.Text.UTF8Encoding]::new($false))
        $rawHits = ([regex]::Matches($content, '# ALLOW_V4_NET:')).Count
        if ($rawHits -eq 0) { continue }
        $canonicalHits = ([regex]::Matches($content, '(?m)^[ \t]*//[ \t]*# ALLOW_V4_NET:[ \t]*[a-z0-9_]+[ \t]*\r?$')).Count
        if ($rawHits -ne $canonicalHits) {
            $netViolations.Add("${rel}:non_canonical_marker(raw=$rawHits,canonical=$canonicalHits)")
        }
        if (-not $allowedNetMap.Contains($rel)) {
            $netViolations.Add("${rel}:unwhitelisted_file(count=$rawHits)")
        } else {
            $seenAllowMap[$rel] = $canonicalHits
            $allowCount += $canonicalHits
        }
    }
    foreach ($kv in $allowedNetMap.GetEnumerator()) {
        $actual = if ($seenAllowMap.ContainsKey($kv.Key)) { $seenAllowMap[$kv.Key] } else { 0 }
        if ($actual -ne $kv.Value) {
            $netViolations.Add("$($kv.Key):expected($($kv.Value))!=actual($actual)")
        }
    }
    $cargoManifests = @('Cargo.toml', 'src-tauri/Cargo.toml') + (
        Get-ChildItem -Path (Join-Path $repoRoot 'crates') -Recurse -File -Filter 'Cargo.toml' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName.Substring($repoRoot.Length).Replace('\', '/').TrimStart('/') }
    )
    foreach ($cm in $cargoManifests) {
        $cmPath = Join-Path $repoRoot $cm
        if (-not (Test-Path -LiteralPath $cmPath -PathType Leaf)) { continue }
        $cmText = [System.IO.File]::ReadAllText($cmPath, [System.Text.UTF8Encoding]::new($false))
        $badDeps = [regex]::Matches($cmText, '(?m)^[ \t]*(reqwest|hyper|ureq|surf|tokio|tokio-tungstenite)[ \t]*=')
        foreach ($bd in $badDeps) {
            $netViolations.Add("${cm}:forbidden_net_crate($($bd.Groups[1].Value))")
        }
    }
    if (($allowCount -ne 11) -or ($netViolations.Count -gt 0)) {
        throw ("FAIL [3/10]: Controlled network egress audit failed (count=$allowCount): " + ($netViolations -join ', '))
    }
    Write-Output "[3/10] Controlled network egress audit (11/11 canonical markers across 9 whitelisted files, 0 forbidden net crates): PASS"

    # 4. browser-bridge verify.mjs + 4-way version parity
    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    if (-not $nodeCmd) { throw 'FAIL [4/10]: node executable not found in PATH' }
    & $nodeCmd.Source (Join-Path $repoRoot 'packages/browser-bridge/scripts/verify.mjs')
    if ($LASTEXITCODE -ne 0) {
        throw "FAIL [4/10]: browser-bridge verify.mjs failed (exit=$LASTEXITCODE)"
    }
    $pkgVer = (Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'package.json') | ConvertFrom-Json).version
    $tauriVer = (Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'src-tauri/tauri.conf.json') | ConvertFrom-Json).version
    $extVer = (Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'packages/browser-bridge/manifest.json') | ConvertFrom-Json).version
    $cargoToml = Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'src-tauri/Cargo.toml')
    $cargoVerMatch = [regex]::Match($cargoToml, '(?m)^version\s*=\s*"([^"]+)"')
    $cargoVer = if ($cargoVerMatch.Success) { $cargoVerMatch.Groups[1].Value } else { '<missing>' }
    if (($pkgVer -ne $tauriVer) -or ($pkgVer -ne $extVer) -or ($pkgVer -ne $cargoVer)) {
        throw "FAIL [4/10]: Version drift detected: package.json=$pkgVer tauri.conf.json=$tauriVer src-tauri/Cargo.toml=$cargoVer manifest.json=$extVer"
    }
    Write-Output "[4/10] browser-bridge gate & 4-way version parity ($pkgVer): PASS"

    # 5, 6, 7. Dual-end {@html, navigator.clipboard whitelist, banned desktop markers
    $frontRoots = @(
        (Join-Path $repoRoot 'src'),
        (Join-Path $repoRoot 'apps/mobile/src')
    )
    $badHtml = [System.Collections.Generic.List[string]]::new()
    $badClip = [System.Collections.Generic.List[string]]::new()
    $okClipCount = 0
    $badMarkers = [System.Collections.Generic.List[string]]::new()
    $opsNoteMarker = [string]::new([char[]]@(0x8FD0, 0x7EF4, 0x5907, 0x6CE8))
    $bannedDesktop = @('Pass#2026!9a', 'deriveAccountTotp', 'hmac_${', $opsNoteMarker)
    $bannedComponentCards = @('Mercury Visa', 'Brex Corporate MC', 'Brex MC', 'Wise Business', 'Wise Biz')

    foreach ($rootDir in $frontRoots) {
        $isDesktop = ($rootDir -eq $frontRoots[0])
        $srcFiles = Get-ChildItem -Path $rootDir -Recurse -File | Where-Object {
            $_.Extension -in @('.ts', '.svelte', '.js')
        }
        foreach ($sf in $srcFiles) {
            $rel = $sf.FullName.Substring($repoRoot.Length + 1).Replace('\', '/')
            $lines = [System.IO.File]::ReadAllLines($sf.FullName, [System.Text.UTF8Encoding]::new($false))
            for ($i = 0; $i -lt $lines.Length; $i++) {
                $line = $lines[$i]
                $ln = $i + 1
                if (($line.Contains('{@html')) -and ($sf.Name -ne 'wifiQr.ts')) {
                    $badHtml.Add("${rel}:$ln")
                }
                if ($line.Contains('navigator.clipboard')) {
                    $prev = if ($i -ge 1) { $lines[$i - 1] } else { '' }
                    if ($line.Contains('CLIPBOARD_NON_SENSITIVE_OK') -or $prev.Contains('CLIPBOARD_NON_SENSITIVE_OK')) {
                        $okClipCount += 1
                    } else {
                        $badClip.Add("${rel}:$ln")
                    }
                }
                if ($isDesktop) {
                    foreach ($bm in $bannedDesktop) {
                        if ($line.Contains($bm)) {
                            $badMarkers.Add("${rel}:${ln} ($bm)")
                        }
                    }
                    if ($rel.StartsWith('src/lib/components/')) {
                        foreach ($bc in $bannedComponentCards) {
                            if ($line.Contains($bc)) {
                                $badMarkers.Add("${rel}:${ln} (fake-card:$bc)")
                            }
                        }
                    }
                }
            }
        }
    }

    if ($badHtml.Count -gt 0) {
        throw ("FAIL [5/10]: Forbidden {@html found: " + ($badHtml -join ', '))
    }
    Write-Output '[5/10] Dual-end zero {@html check (desktop + mobile): PASS'

    if ($badClip.Count -gt 0) {
        throw ("FAIL [6/10]: Unapproved navigator.clipboard usage: " + ($badClip -join ', '))
    }
    Write-Output "[6/10] Dual-end clipboard gate (0 unapproved, $okClipCount whitelisted): PASS"

    if ($badMarkers.Count -gt 0) {
        throw ("FAIL [7/10]: Banned legacy/fake markers found: " + ($badMarkers -join ', '))
    }
    Write-Output '[7/10] Zero banned legacy/fake credential markers in src/: PASS'

    # 8. Guarded component size caps
    $sizeCaps = @(
        @{ Path = 'src/lib/components/ViewVault.svelte'; Cap = 59392 },
        @{ Path = 'src/lib/components/IdeConsole.svelte'; Cap = 68000 },
        @{ Path = 'src/lib/components/mcp/CodingShieldPanel.svelte'; Cap = 45000 },
        @{ Path = 'src/lib/components/ViewRegister.svelte'; Cap = 22528 }
    )
    $sizeSummary = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $sizeCaps) {
        $fp = Join-Path $repoRoot $entry.Path
        if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
            throw "FAIL [8/10]: Missing guarded file $($entry.Path)"
        }
        $sz = (Get-Item -LiteralPath $fp).Length
        if ($sz -gt $entry.Cap) {
            throw "FAIL [8/10]: $($entry.Path) size $sz B exceeds cap $($entry.Cap) B"
        }
        $sizeSummary.Add("$(Split-Path -Leaf $fp)=${sz}B/<=$($entry.Cap)B")
    }
    Write-Output ("[8/10] Guarded component size caps (" + ($sizeSummary -join ', ') + "): PASS")

    # 9. Orphaned lockfiles forbidden
    foreach ($orphan in @('src-tauri/Cargo.lock', 'package-lock.json')) {
        if (Test-Path -LiteralPath (Join-Path $repoRoot $orphan)) {
            throw "FAIL [9/10]: Orphaned lockfile must not exist: $orphan"
        }
    }
    Write-Output '[9/10] Zero orphaned lockfiles (root Cargo.lock + pnpm-lock.yaml only): PASS'

    # 10. Active in-repo documentation parity & zero deprecated model tokens (cross-platform, repo-local only)
    $libRs = Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'src-tauri/src/lib.rs')
    $handlerMatch = [regex]::Match($libRs, 'tauri::generate_handler!\s*\[([\s\S]*?)\]')
    if (-not $handlerMatch.Success) {
        throw 'FAIL [10/10]: Could not locate tauri::generate_handler! in src-tauri/src/lib.rs'
    }
    $ipcCount = ([regex]::Matches($handlerMatch.Groups[1].Value, '\bvault_[a-z0-9_]+\b')).Count
    $activeDocs = @('AGENTS.md', 'CLAUDE.md', 'src/AGENTS.md', 'README.md', 'SECURITY.md')
    $bannedModels = @('oc/hy4-flash-free', 'oc/muse-spark', 'oc/deepseek-v4.1-flash', 'oc/beam-free', 'kwsa/')
    $docErrors = [System.Collections.Generic.List[string]]::new()
    foreach ($relDoc in $activeDocs) {
        $docPath = Join-Path $repoRoot $relDoc
        if (-not (Test-Path -LiteralPath $docPath -PathType Leaf)) {
            $docErrors.Add("missing:$relDoc")
            continue
        }
        $docText = [System.IO.File]::ReadAllText($docPath, [System.Text.UTF8Encoding]::new($false))
        $headerText = (($docText -split "`r?`n") | Select-Object -First 10) -join "`n"
        if ($headerText -notmatch [regex]::Escape($pkgVer)) {
            $docErrors.Add("${relDoc}:header_missing_ver($pkgVer)")
        }
        if ($docText -notmatch "(?<!,)\b$ipcCount\b") {
            $docErrors.Add("${relDoc}:missing_ipc($ipcCount)")
        }
        # Reject conflicting stale product versions (2.0.x .. 2.5.x) in active in-repo docs
        $staleVers = [regex]::Matches($docText, '(?<!\d)v?2\.[0-5]\.\d+(?:-rc\d+)?\b')
        foreach ($sv in $staleVers) {
            $docErrors.Add("${relDoc}:stale_ver($($sv.Value))")
        }
        # Reject conflicting IPC counts (e.g. 234/234, 235 IPC, 212 条 vault_* IPC)
        $ipcMatches = [regex]::Matches($docText, '(?<!,)\b(\d{3})(?:/\1)?\s*(?:`?\s*条\s*`?vault_\*`?\s*)?`?\s*IPC\b')
        foreach ($im in $ipcMatches) {
            $foundIpc = [int]$im.Groups[1].Value
            if ($foundIpc -ne $ipcCount) {
                $docErrors.Add("${relDoc}:conflicting_ipc($foundIpc!=$ipcCount)")
            }
        }
        $ratioIpcMatches = [regex]::Matches($docText, '(?<!,)\b(2[0-9]{2})/\1\b')
        foreach ($rm in $ratioIpcMatches) {
            $foundIpc = [int]$rm.Groups[1].Value
            if ($foundIpc -ne $ipcCount) {
                $docErrors.Add("${relDoc}:conflicting_ipc_ratio($foundIpc!=$ipcCount)")
            }
        }
        foreach ($bm in $bannedModels) {
            if ($docText.Contains($bm)) {
                $docErrors.Add("${relDoc}:banned_model($bm)")
            }
        }
        if (($relDoc -eq 'src/AGENTS.md') -and $docText.Contains([char]0x2713)) {
            $docErrors.Add("${relDoc}:banned_unicode_checkmark")
        }
    }
    if ($docErrors.Count -gt 0) {
        throw ('FAIL [10/10]: Active in-repo doc parity failed: ' + ($docErrors -join ', '))
    }
    Write-Output "[10/10] Active in-repo doc parity (5/5 docs header v$pkgVer, conflict-free $ipcCount IPC, 0 stale versions/models): PASS"
    Write-Output 'SSOT_PARITY_GATE=PASS'
    exit 0
} finally {
    Pop-Location
}
