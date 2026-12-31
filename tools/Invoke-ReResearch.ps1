[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')]
    [string]$CaseName,

    [Parameter(Mandatory = $true)]
    [ValidateSet('search', 'scrape', 'developer', 'research')]
    [string]$Mode,

    [string]$Query,
    [string]$Url,
    [ValidateRange(1, 20)]
    [int]$Limit = 5,
    [string]$FirecrawlCommand = 'npx'
)

$ErrorActionPreference = 'Stop'
if ($Mode -eq 'scrape') {
    if ([string]::IsNullOrWhiteSpace($Url)) { throw '-Url is required for scrape mode.' }
}
elseif ([string]::IsNullOrWhiteSpace($Query)) {
    throw "-Query is required for $Mode mode."
}

$workbench = Split-Path -Parent $PSScriptRoot
$caseRoot = Join-Path $workbench (Join-Path 'cases' $CaseName)
if (-not (Test-Path -LiteralPath $caseRoot -PathType Container)) {
    throw "Case does not exist; initialize it first: $caseRoot"
}
$researchRoot = Join-Path $caseRoot 'research'
[void](New-Item -ItemType Directory -Path $researchRoot -Force)

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$id = "$stamp-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
$outputPath = Join-Path $researchRoot "$id.md"
$manifestPath = Join-Path $researchRoot "$id.json"
$cliArgs = @('-y', 'firecrawl-cli@latest')
switch ($Mode) {
    'search' { $cliArgs += @('search', $Query, '--limit', [string]$Limit) }
    'scrape' { $cliArgs += @('scrape', $Url, '--only-main-content') }
    'developer' { $cliArgs += @('developer', $Query, '--limit', [string]$Limit) }
    'research' { $cliArgs += @('research', 'search-papers', $Query, '--k', [string]$Limit) }
}

# Firecrawl writes informational Scrape IDs to stderr. Windows PowerShell 5.1
# turns redirected native stderr into ErrorRecords; do not let that abort a
# successful scrape while ErrorActionPreference is Stop for the rest of the script.
$previousErrorActionPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $raw = & $FirecrawlCommand @cliArgs 2>&1 | Out-String
    $exitCode = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $previousErrorActionPreference
}
if ($null -eq $exitCode) { $exitCode = 0 }
[IO.File]::WriteAllText($outputPath, $raw, [Text.UTF8Encoding]::new($false))
$hash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash.ToLowerInvariant()
$record = [ordered]@{
    schema = 1
    id = $id
    case = $CaseName
    createdUtc = (Get-Date).ToUniversalTime().ToString('o')
    tool = 'firecrawl-cli'
    package = 'firecrawl-cli@latest'
    mode = $Mode
    query = $Query
    url = $Url
    limit = $Limit
    exitCode = $exitCode
    output = $outputPath
    sha256 = $hash
}
$json = $record | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($manifestPath, $json, [Text.UTF8Encoding]::new($false))
if ($exitCode -ne 0) {
    throw "Firecrawl failed with exit code $exitCode. Output and manifest retained: $outputPath"
}
Write-Output "Research snapshot: $outputPath"
Write-Output "Research manifest: $manifestPath"
Write-Output "SHA-256: $hash"
