$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

$Cli = Get-Command cloud-drift-diff -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $Cli) {
    $VenvCli = Join-Path $RepoRoot ".venv\Scripts\cloud-drift-diff.exe"
    if (Test-Path $VenvCli) {
        $Cli = $VenvCli
    } else {
        Write-Error "cloud-drift-diff not found in PATH or $VenvCli"
        exit 1
    }
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cloud-drift-diff-demo-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    Push-Location $TmpDir
    & $Cli init-sample --out-dir .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Cli diff --baseline baseline.json --live live.json --md drift-report.md --patch patch.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`nGenerated files in ${TmpDir}:"
    Get-ChildItem $TmpDir | Format-Table Name, Length
    Write-Host "`nPreview of drift-report.md:"
    Get-Content (Join-Path $TmpDir "drift-report.md") -TotalCount 25
}
finally {
    Pop-Location -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
