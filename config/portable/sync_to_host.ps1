<#
.SYNOPSIS
    Sync Anchor Vault (moneymoney) portable agent/role templates to this host.
#>
[CmdletBinding()]
param(
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$WorkspaceRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$AgentsSrc     = Join-Path $WorkspaceRoot 'config\roles\oca'
$RolesSrc      = Join-Path $WorkspaceRoot 'config\roles'

$UserProfileDir = $env:USERPROFILE
$ConfigTargetDir = if ($UserProfileDir) { Join-Path $UserProfileDir '.config\opencode' } else { $null }
$AgentsTargetDir = if ($ConfigTargetDir) { Join-Path $ConfigTargetDir 'agents' } else { $null }
$RolesTargetDir  = if ($ConfigTargetDir) { Join-Path $ConfigTargetDir 'roles' } else { $null }

$agents = @(Get-ChildItem -LiteralPath $AgentsSrc -Filter '*.md' -Force)
$roles  = @(Get-ChildItem -LiteralPath $RolesSrc  -Filter '*.md' -Force)

Write-Host "Anchor Vault (moneymoney) portable sync"
Write-Host ("  workspace : {0}" -f $WorkspaceRoot)
Write-Host ("  agents    : {0} ({1} item(s)) -> {2}" -f $AgentsSrc, $agents.Count, $AgentsTargetDir)
Write-Host ("  roles     : {0} ({1} item(s)) -> {2}" -f $RolesSrc, $roles.Count, $RolesTargetDir)

if ($DryRun) {
    Write-Host 'DryRun OK: sources verified, no host path touched.'
    exit 0
}

if (-not $UserProfileDir) { throw 'USERPROFILE is not set.' }
New-Item -ItemType Directory -Path $AgentsTargetDir -Force | Out-Null
New-Item -ItemType Directory -Path $RolesTargetDir -Force | Out-Null
$agents | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $AgentsTargetDir -Force }
$roles  | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $RolesTargetDir  -Force }
Write-Host 'Sync completed.'
