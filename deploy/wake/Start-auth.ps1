[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Config,
    [Parameter(Mandatory=$true)][string]$DeploymentRoot,
    [Parameter(Mandatory=$true)][string]$SourceRoot,
    [string]$Python = 'python',
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$runner = Join-Path $SourceRoot 'SoulSeedOS/scripts/wake-deployment/launch.py'
if (-not (Test-Path -LiteralPath $runner -PathType Leaf)) { throw 'Pinned SoulSeedOS deployment launcher is required.' }
$launchArgs = @($runner, '--service', 'auth', '--config', $Config, '--root', $DeploymentRoot, '--source-root', $SourceRoot)
if ($CheckOnly) { $launchArgs += '--check' }
& $Python @launchArgs
exit $LASTEXITCODE
