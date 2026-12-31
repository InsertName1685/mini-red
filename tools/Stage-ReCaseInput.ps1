[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')]
    [string]$CaseName,

    [Parameter(Mandatory = $true)]
    [string]$Source,

    [string]$Destination = 'analysis\input'
)

$ErrorActionPreference = 'Stop'
$workbench = Split-Path -Parent $PSScriptRoot
$caseRoot = Join-Path $workbench (Join-Path 'cases' $CaseName)
$manifestPath = Join-Path $caseRoot 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "Case manifest not found: $manifestPath"
}
$resolvedSource = (Resolve-Path -LiteralPath $Source -ErrorAction Stop).Path
$item = Get-Item -LiteralPath $resolvedSource -Force
$destinationRoot = Join-Path $caseRoot $Destination
[void](New-Item -ItemType Directory -Path $destinationRoot -Force)

$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$expected = @{}
foreach ($artifact in $manifest.artifacts) {
    if ($artifact.kind -eq 'directory' -and $artifact.path -ieq $resolvedSource) {
        foreach ($file in $artifact.files) {
            $expected[$file.path.ToLowerInvariant()] = $file.sha256.ToLowerInvariant()
        }
    }
    elseif ($artifact.kind -eq 'file' -and $artifact.path -ieq $resolvedSource) {
        $expected[$artifact.name.ToLowerInvariant()] = $artifact.sha256.ToLowerInvariant()
    }
}

if ($item.PSIsContainer) {
    $root = $item.FullName.TrimEnd('\')
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | Sort-Object FullName)
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($root.Length).TrimStart('\')
        $target = Join-Path $destinationRoot $relative
        [void](New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force)
        Copy-Item -LiteralPath $file.FullName -Destination $target -Force
        $hash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
        $key = $relative.ToLowerInvariant()
        if ($expected.ContainsKey($key) -and $expected[$key] -ne $hash) {
            throw "Hash mismatch after staging: $relative"
        }
        Write-Output "Staged $relative -> $target"
    }
}
else {
    $target = Join-Path $destinationRoot $item.Name
    Copy-Item -LiteralPath $item.FullName -Destination $target -Force
    $hash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    $key = $item.Name.ToLowerInvariant()
    if ($expected.ContainsKey($key) -and $expected[$key] -ne $hash) {
        throw "Hash mismatch after staging: $($item.Name)"
    }
    Write-Output "Staged $($item.Name) -> $target"
}

Write-Output "Case input staged under: $destinationRoot"
