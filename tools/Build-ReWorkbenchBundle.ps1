[CmdletBinding()]
param(
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$workbench = Split-Path -Parent $PSScriptRoot
$version = (Get-Content -LiteralPath (Join-Path $workbench 'VERSION') -Raw).Trim()
if ($version -notmatch '^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$') {
    throw "Invalid VERSION value: $version"
}
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $workbench 'dist' }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    [void](New-Item -ItemType Directory -Path $OutputDirectory -Force)
}

$releaseName = "mini-red-$version"
$stage = Join-Path $OutputDirectory $releaseName
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }

[void](New-Item -ItemType Directory -Path $stage -Force)

$directories = @('.omp', 'docs', 'templates', 'tools', 'config', 'evals', 'packaging', 'knowledge', 'patches')
foreach ($directory in $directories) {
    Copy-Item -LiteralPath (Join-Path $workbench $directory) -Destination (Join-Path $stage $directory) -Recurse
}
$files = @('AGENTS.md', 'README.md', 'VERSION', '.gitignore', 'requirements.txt', 'LICENSE')
foreach ($file in $files) {
    Copy-Item -LiteralPath (Join-Path $workbench $file) -Destination (Join-Path $stage $file)
}
$generatedIndex = Join-Path $stage 'knowledge\index.sqlite'
if (Test-Path -LiteralPath $generatedIndex) { Remove-Item -LiteralPath $generatedIndex -Force }
foreach ($pattern in @('expansion-*.jsonl', '*.log', '*.pid')) {
    Get-ChildItem -LiteralPath (Join-Path $stage 'knowledge') -Filter $pattern -File -ErrorAction SilentlyContinue | Remove-Item -Force
}
$pythonCache = Join-Path $stage 'tools\__pycache__'
if (Test-Path -LiteralPath $pythonCache) { Remove-Item -LiteralPath $pythonCache -Recurse -Force }

# The same release is also a plugin root: root skills/agents/rules plus package.json.
Copy-Item -LiteralPath (Join-Path $workbench '.omp\skills') -Destination (Join-Path $stage 'skills') -Recurse
Copy-Item -LiteralPath (Join-Path $workbench '.omp\agents') -Destination (Join-Path $stage 'agents') -Recurse
[void](New-Item -ItemType Directory -Path (Join-Path $stage 'rules') -Force)
$ruleBody = Get-Content -LiteralPath (Join-Path $workbench '.omp\RULES.md') -Raw
$ruleText = "---`r`nname: re-workbench`r`ndescription: Reverse-engineering evidence, experiment, and coding invariants`r`nalwaysApply: true`r`n---`r`n`r`n" + $ruleBody
[IO.File]::WriteAllText((Join-Path $stage 'rules\re-workbench.md'), $ruleText, [Text.UTF8Encoding]::new($false))

$manifest = Get-Content -LiteralPath (Join-Path $workbench 'packaging\package.json') -Raw | ConvertFrom-Json
$manifest.version = $version
$manifestJson = $manifest | ConvertTo-Json -Depth 10
[IO.File]::WriteAllText((Join-Path $stage 'package.json'), $manifestJson, [Text.UTF8Encoding]::new($false))

# Local profile files, *.local.json configs, and secrets are never part of a release.
foreach ($localFile in @('.omp\mcp.json', '.omp\config.local.yml', '.env', '.env.local')) {
    $localPath = Join-Path $stage $localFile
    if (Test-Path -LiteralPath $localPath) { Remove-Item -LiteralPath $localPath -Force }
}
Get-ChildItem -LiteralPath $stage -Recurse -Filter '*.local.json' -File -ErrorAction SilentlyContinue | Remove-Item -Force

function Assert-ReleaseEntryClean([string]$RelPath) {
    $p = $RelPath.Replace('\', '/')
    $leaf = Split-Path -Leaf $p
    $bad = (
        $p -eq '.env' -or $p -eq '.env.local' -or
        $p -eq '.omp/mcp.json' -or $p -eq '.omp/config.local.yml' -or
        $p.EndsWith('.local.json') -or
        $p.StartsWith('cases/') -or $p.StartsWith('lab/') -or $p.StartsWith('third_party/') -or
        $leaf -match '\.(dmp|vhdx|avhdx|vmrs)$' -or
        $leaf -like 'guest-credential*'
    )
    if ($bad) { throw "Forbidden machine-local/secret path in release: $p" }
}
foreach ($stagedFile in (Get-ChildItem -LiteralPath $stage -Recurse -File)) {
    $rel = $stagedFile.FullName.Substring($stage.Length + 1)
    Assert-ReleaseEntryClean $rel
}

# Validate the metadata that OMP will discover, before producing an archive.
$metadataFiles = @()
$metadataFiles += Get-ChildItem -LiteralPath (Join-Path $stage 'skills') -Recurse -Filter 'SKILL.md' -File
$metadataFiles += Get-ChildItem -LiteralPath (Join-Path $stage 'agents') -Filter '*.md' -File
foreach ($file in $metadataFiles) {
    $text = Get-Content -LiteralPath $file.FullName -Raw
    if ($text -notmatch '(?s)^---\s*\r?\n.*?\r?\n---\s*\r?\n') {
        throw "Missing frontmatter: $($file.FullName)"
    }
    $frontmatter = [regex]::Match($text, '(?s)^---\s*\r?\n(.*?)\r?\n---').Groups[1].Value
    if ($frontmatter -notmatch '(?m)^name:\s*\S+' -or $frontmatter -notmatch '(?m)^description:\s*\S+') {
        throw "Frontmatter needs name and description: $($file.FullName)"
    }
}
foreach ($jsonFile in (Get-ChildItem -LiteralPath (Join-Path $stage 'config') -Filter '*.json' -File)) {
    [void](Get-Content -LiteralPath $jsonFile.FullName -Raw | ConvertFrom-Json)
}
[void](Get-Content -LiteralPath (Join-Path $stage 'package.json') -Raw | ConvertFrom-Json)
if (-not (Test-Path -LiteralPath (Join-Path $stage 'skills\anti-cheat-report\references\report-template.md'))) {
    throw 'Anti-cheat report reference template is missing.'
}
if (-not (Test-Path -LiteralPath (Join-Path $stage 'skills\investigate-binary\references\protection-and-unpacking.md'))) {
    throw 'Binary protection/unpacking reference is missing.'
}
if (-not (Test-Path -LiteralPath (Join-Path $stage 'skills\investigate-binary\references\unpacker-contract.md'))) {
    throw 'Binary unpacker contract is missing.'
}
foreach ($required in @('skills\online-research\SKILL.md', 'skills\re-knowledge\SKILL.md', 'knowledge\README.md', 'knowledge\entries.jsonl', 'tools\ReKnowledge.py', 'tools\Test-ReKnowledge.py', 'tools\RePeTriage.py', 'tools\Stage-ReCaseInput.ps1', 'docs\ONLINE-RESEARCH.md', 'docs\VM-MCP.md', 'docs\HYPERV-SETUP.md', 'docs\MULTI-AGENT.md', 'templates\vm\target.json', 'tools\Invoke-ReResearch.ps1', 'tools\Test-ReMcp.py', 'tools\Test-ReHyperV.ps1', 'config\mcp.windbg-hyperv.dotnet.example.json', 'docs\VM-EXECUTION.md', 'docs\TESTED-WORKFLOW.md', 'templates\vm\run.json', 'templates\experiments\README.md', 'tools\Test-ReWorkflow.py', 'tools\Invoke-ReIdaHeadless.py', 'tools\ida_headless_export.py', 'tools\x64dbg-smoke.txt', 'config\mcp.idalib.example.json', 'config\mcp.x64dbg-local.example.json', 'tools\re_memory.py', 'tools\re_memory_mcp.py', 'tools\Test-ReMemory.py', 'tools\Enable-ReHyperV.ps1', 'tools\New-ReHyperVLab.ps1', 'tools\New-ReAnswerIso.py', 'tools\Inspect-ReIso.ps1', 'tools\Wait-ReHyperVGuest.ps1', 'tools\Start-ReHyperVMcp.ps1', 'tools\Test-ReHyperVGuest.py', 'tools\Test-ReVmGuest.py', 'tools\Configure-ReVmware.ps1', 'tools\Invoke-ReMcp.py', 'tools\requirements-lab.txt', 'config\mcp.hyperv-console-local.example.json', 'docs\MEMORY.md', 'templates\memory\README.md', 'config\mcp.case-memory.example.json', 'tools\Invoke-ReGuest.py', 'tools\re_vm_lock.py', 'tools\Test-ReVmLock.py', 'tools\Test-ReMcpTimeout.py', 'tools\Merge-ReKnowledge.py', 'docs\LIVE-LAB-RELIABILITY.md', 'tools\ReIdaTargeted.py', 'tools\ida_targeted_export.py', 'tools\ReMinidumpScan.py')) {
    if (-not (Test-Path -LiteralPath (Join-Path $stage $required))) {
        throw "Required research/VM package file is missing: $required"
    }
}

$zip = Join-Path $OutputDirectory "mini-red-$version.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stage, $zip, [IO.Compression.CompressionLevel]::Optimal, $true)

# Verify actual ZIP entry names after creation (never trust the stage directory alone).
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    foreach ($entry in $archive.Entries) {
        $name = $entry.FullName.Replace('\', '/')
        $prefix = "$releaseName/"
        if (-not $name.StartsWith($prefix)) { throw "Unexpected top-level archive entry: $name" }
        Assert-ReleaseEntryClean $name.Substring($prefix.Length)
    }
} finally {
    $archive.Dispose()
}

$sha = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$sumPath = Join-Path $OutputDirectory 'SHA256SUMS.txt'
[IO.File]::WriteAllText($sumPath, "$sha  $(Split-Path -Leaf $zip)`r`n", [Text.UTF8Encoding]::new($false))

Write-Output "Release/plugin folder: $stage"
Write-Output "Plugin archive:        $zip"
Write-Output "SHA-256:              $sha"
