[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [Parameter(Mandatory=$true)][string]$Bind,
    [Parameter(Mandatory=$true)][string]$StoreUri,
    [Parameter(Mandatory=$true)][string]$UserFile,
    [Parameter(Mandatory=$true)][string]$PasswordFile
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) { throw 'Installed SurrealDB executable required.' }
if ([IO.Path]::GetFileNameWithoutExtension($Executable) -ne 'surreal') { throw 'Expected SurrealDB executable.' }
if ($Bind -notmatch '^127\.0\.0\.1:[0-9]+$') { throw 'Explicit loopback database address required.' }
if ($StoreUri -notmatch '^(surrealkv|rocksdb):') { throw 'Explicit persistent store URI required; memory fallback is not supported.' }
foreach ($file in @($UserFile, $PasswordFile)) {
    $resolved = (Resolve-Path -LiteralPath $file).Path
    $parent = [IO.Directory]::GetParent($resolved)
    while ($null -ne $parent) {
        if (Test-Path -LiteralPath (Join-Path $parent.FullName '.git')) { throw 'Database credentials must stay outside Git.' }
        $parent = $parent.Parent
    }
}
$oldUser = $env:SURREAL_USER
$oldPass = $env:SURREAL_PASS
try {
    $env:SURREAL_USER = (Get-Content -LiteralPath $UserFile -Raw).Trim()
    $env:SURREAL_PASS = (Get-Content -LiteralPath $PasswordFile -Raw).Trim()
    if (-not $env:SURREAL_USER -or -not $env:SURREAL_PASS) { throw 'Empty database credentials.' }
    # Version and storage migration are operator responsibilities. No upgrade or reset.
    & $Executable start --bind $Bind $StoreUri
    exit $LASTEXITCODE
} finally {
    $env:SURREAL_USER = $oldUser
    $env:SURREAL_PASS = $oldPass
}
