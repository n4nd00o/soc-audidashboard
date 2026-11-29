# Smoke run of every Windows plugin's REAL collectors on this machine, without the fixture hooks:
# each plugin must exit 0 and print one valid contract JSON document. Findings are not judged (they
# depend on the machine); this proves the Windows-only cmdlets and registry reads still work.
#   powershell.exe -NoProfile -File plugins/tests/windows/smoke-real.ps1
param([string]$Plugin = '', [string]$Engine = '')

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$pluginsDir = Split-Path -Parent (Split-Path -Parent $here)
. (Join-Path $here 'contract.ps1')
$driver = Join-Path $here 'invoke-plugin.ps1'
if (-not $Engine) { $Engine = (Get-Process -Id $PID).Path }
$failures = 0
$total = 0

# The hooks must be absent: a real run is the whole point.
Remove-Item Env:AUDIDASH_FIXTURE_MODE -ErrorAction SilentlyContinue
Remove-Item Env:AUDIDASH_FIXTURE_DATA -ErrorAction SilentlyContinue

$scripts = Get-ChildItem -Directory -LiteralPath $pluginsDir -Filter 'windows-*' |
    Where-Object { -not $Plugin -or $_.Name -eq $Plugin }
foreach ($dir in $scripts) {
    $total++
    $script = Join-Path $dir.FullName 'run.ps1'
    $output = & $Engine -NoProfile -NonInteractive -File $driver -Script $script 2>&1
    $exit = $LASTEXITCODE
    $problems = @()
    if ($exit -ne 0) { $problems += "exit code $exit" }
    $document = $null
    try { $document = ($output | Out-String) | ConvertFrom-Json } catch { $problems += "stdout is not one JSON document: $output" }
    if ($document) { $problems += Test-Contract $document }
    if ($problems.Count -gt 0) {
        $failures++
        Write-Host "FAIL $($dir.Name)"
        $problems | ForEach-Object { Write-Host "     $_" }
    }
    else {
        $count = @($document.findings).Count
        Write-Host "ok   $($dir.Name) ($count finding(s), $(@($document.warnings).Count) warning(s))"
    }
}
Write-Host "$($total - $failures)/$total real smoke runs produced a valid contract document"
if ($failures -gt 0 -or $total -eq 0) { exit 1 }
