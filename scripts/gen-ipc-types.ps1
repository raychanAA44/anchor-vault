param(
    [switch]$Check
)

$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$generator = Join-Path $scriptDir 'gen_ipc_types.py'
if (-not (Test-Path -LiteralPath $generator)) {
    Write-Error "IPC type generator not found: $generator"
    exit 1
}

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Error 'python executable not found in PATH (required by scripts/gen_ipc_types.py)'
    exit 1
}

$genArgs = @('-X', 'utf8', $generator)
if ($Check) {
    $genArgs += '--check'
}

& $python.Source @genArgs
exit $LASTEXITCODE
