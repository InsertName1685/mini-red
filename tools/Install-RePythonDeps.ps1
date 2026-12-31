[CmdletBinding()]
param(
    [string]$VenvPath = '',
    [switch]$SystemPython,
    [switch]$IncludeDev,
    [switch]$SkipHypervMcp
)

$ErrorActionPreference = 'Stop'
$workbench = Split-Path -Parent $PSScriptRoot
if (-not $VenvPath) { $VenvPath = Join-Path $workbench '.venv' }

if ($SystemPython) {
    $py = (Get-Command python.exe -ErrorAction Stop).Source
} else {
    $py = Join-Path $VenvPath 'Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $py -PathType Leaf)) {
        $basePy = (Get-Command python.exe -ErrorAction Stop).Source
        Write-Output "Creating virtual environment: $VenvPath"
        & $basePy -m venv $VenvPath
        if ($LASTEXITCODE -ne 0) { throw "python -m venv failed with exit code $LASTEXITCODE" }
    }
}

& $py -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip self-upgrade failed" }

$req = Join-Path $workbench 'requirements.txt'
if (-not (Test-Path -LiteralPath $req -PathType Leaf)) { throw "Missing requirements.txt: $req" }
& $py -m pip install -r $req
if ($LASTEXITCODE -ne 0) { throw "pip install -r requirements.txt failed" }

if (-not $SkipHypervMcp) {
    $localSrc = Join-Path $workbench 'third_party\hyperv-console-mcp\pyproject.toml'
    if (Test-Path -LiteralPath $localSrc -PathType Leaf) {
        $pkgDir = Split-Path -Parent $localSrc
        & $py -m pip install -e $pkgDir
        if ($LASTEXITCODE -ne 0) { throw "pip install -e hyperv-console-mcp failed" }
        if ($IncludeDev) { & $py -m pip install 'pytest>=8,<10' }
    } else {
        Write-Output 'third_party/hyperv-console-mcp not present (release bundle): installing hyperv-console-mcp from PyPI into environment.'
        & $py -m pip install 'hyperv-console-mcp'
        if ($LASTEXITCODE -ne 0) { throw "pip install hyperv-console-mcp from PyPI failed" }
        # Apply the checkpoint timeout patch directly to site-packages (strip a/src/ via -p2).
        $sitePkgs = & $py -c "import site; print(next(p for p in site.getsitepackages() if __import__('os').path.isdir(__import__('os').path.join(p, 'hyperv_console_mcp'))))"
        $sitePkgs = $sitePkgs.Trim()
        & $py (Join-Path $PSScriptRoot 'Apply-ReHypervPatch.py') --target $sitePkgs
        if ($LASTEXITCODE -ne 0) { throw 'Failed to apply Hyper-V checkpoint patch to site-packages' }
    }

    # For editable source installs, also ensure patch state is applied & verified idempotently.
    if (Test-Path -LiteralPath $localSrc -PathType Leaf) {
        & $py (Join-Path $PSScriptRoot 'Apply-ReHypervPatch.py') --target (Split-Path -Parent $localSrc)
        if ($LASTEXITCODE -ne 0) { throw 'Failed to apply/verify Hyper-V checkpoint patch on source tree' }
    }
}

Write-Output 'Python dependencies installed. Note: IDA Python modules (idaapi/idc) come from IDA itself; external Python cannot import them unless IDADIR/PYTHONPATH are set for idalib.'
