[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')]
    [string]$Name,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Artifact,

    [string]$Question = ''
)

$ErrorActionPreference = 'Stop'
$workbench = Split-Path -Parent $PSScriptRoot
$caseRoot = Join-Path $workbench (Join-Path 'cases' $Name)

if (Test-Path -LiteralPath $caseRoot) {
    throw "Case already exists; refusing to overwrite: $caseRoot"
}

# Resolve and hash before creating the case. No target is launched or modified.
$artifacts = @()
foreach ($requested in $Artifact) {
    $resolved = Resolve-Path -LiteralPath $requested -ErrorAction Stop
    $item = Get-Item -LiteralPath $resolved.Path -Force
    if ($item.PSIsContainer) {
        $root = $item.FullName.TrimEnd('\')
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | Sort-Object FullName)
        $rows = @()
        foreach ($file in $files) {
            $relative = $file.FullName.Substring($root.Length).TrimStart('\')
            $hash = Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256
            $rows += [ordered]@{
                path = $relative
                length = [int64]$file.Length
                sha256 = $hash.Hash.ToLowerInvariant()
            }
        }
        $artifacts += [ordered]@{
            kind = 'directory'
            path = $root
            fileCount = $rows.Count
            files = $rows
        }
    }
    else {
        $hash = Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256
        $artifacts += [ordered]@{
            kind = 'file'
            path = $item.FullName
            name = $item.Name
            length = [int64]$item.Length
            sha256 = $hash.Hash.ToLowerInvariant()
        }
    }
}

$directories = @('input', 'analysis', 'captures', 'notes', 'evidence', 'reports', 'projects', 'patches', 'research', 'vm', 'memory')
foreach ($directory in $directories) {
    [void](New-Item -ItemType Directory -Path (Join-Path $caseRoot $directory) -Force)
}

$manifest = [ordered]@{
    schema = 1
    case = $Name
    createdUtc = (Get-Date).ToUniversalTime().ToString('o')
    question = $Question
    artifacts = $artifacts
}
$json = $manifest | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText((Join-Path $caseRoot 'manifest.json'), $json, [Text.UTF8Encoding]::new($false))

$questionText = "# Questions`r`n`r`n$Question`r`n`r`n## Authorization and scope`r`n`r`n- Target owner / authorization:`r`n- Allowed static operations:`r`n- Allowed runtime operations:`r`n- Network/account restrictions:`r`n"
[IO.File]::WriteAllText((Join-Path $caseRoot 'notes\questions.md'), $questionText, [Text.UTF8Encoding]::new($false))
Copy-Item -LiteralPath (Join-Path $workbench 'templates\findings\README.md') -Destination (Join-Path $caseRoot 'notes\findings.md')
Copy-Item -LiteralPath (Join-Path $workbench 'templates\coding\spec.md') -Destination (Join-Path $caseRoot 'notes\implementation-spec.md')
Copy-Item -LiteralPath (Join-Path $workbench 'templates\coding\patch-manifest.json') -Destination (Join-Path $caseRoot 'patches\patch-manifest.json')
Copy-Item -LiteralPath (Join-Path $workbench 'templates\reports\anti-cheat-report.md') -Destination (Join-Path $caseRoot 'reports\anti-cheat-report.md')
Copy-Item -LiteralPath (Join-Path $workbench 'templates\research\README.md') -Destination (Join-Path $caseRoot 'research\README.md')
Copy-Item -LiteralPath (Join-Path $workbench 'templates\vm\target.json') -Destination (Join-Path $caseRoot 'vm\target.json')
Copy-Item -LiteralPath (Join-Path $workbench 'templates\vm\run.json') -Destination (Join-Path $caseRoot 'vm\run.json')
Copy-Item -LiteralPath (Join-Path $workbench 'templates\experiments\README.md') -Destination (Join-Path $caseRoot 'notes\experiment.md')
Copy-Item -LiteralPath (Join-Path $workbench 'templates\memory\README.md') -Destination (Join-Path $caseRoot 'memory\README.md')

$memoryTool = Join-Path $workbench 'tools\re_memory.py'
$memoryOutput = & python $memoryTool --case $caseRoot init --question $Question --actor 'case-initializer' 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "Case memory initialization failed: $memoryOutput"
}

Write-Output "Created case: $caseRoot"
Write-Output "Artifacts hashed: $($artifacts.Count)"
Write-Output 'No target was executed or copied.'
