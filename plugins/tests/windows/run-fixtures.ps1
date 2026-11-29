# Runs every Windows plugin against the recorded data in plugins/tests/fixtures/windows and checks
# the JSON contract and the expected findings. Pester-free; works on Windows PowerShell 5.1 and 7.
#   pwsh -NoProfile -File plugins/tests/windows/run-fixtures.ps1
param([string]$Plugin = '')

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$pluginsDir = Split-Path -Parent (Split-Path -Parent $here)
$fixturesDir = Join-Path (Join-Path (Join-Path $pluginsDir 'tests') 'fixtures') 'windows'
$driver = Join-Path $here 'invoke-plugin.ps1'
$engine = (Get-Process -Id $PID).Path
$severities = @('info', 'low', 'medium', 'high', 'critical')
$failures = 0
$total = 0

function Test-Contract {
    param($Document)
    $errors = @()
    foreach ($name in @('findings', 'warnings')) {
        if (-not ($Document.PSObject.Properties.Name -contains $name)) { $errors += "missing '$name'" }
    }
    foreach ($finding in @($Document.findings)) {
        foreach ($field in @('id', 'title', 'severity', 'category', 'target', 'evidence', 'recommendation', 'references')) {
            if (-not ($finding.PSObject.Properties.Name -contains $field)) { $errors += "finding without '$field'" }
        }
        if ($finding.id -notmatch '^[A-Z0-9][A-Z0-9_-]{1,63}$') { $errors += "bad id '$($finding.id)'" }
        if ($severities -notcontains $finding.severity) { $errors += "bad severity '$($finding.severity)'" }
        if (-not $finding.title -or $finding.title.Length -gt 200) { $errors += "bad title in $($finding.id)" }
        if (@($finding.references).Count -eq 0) { $errors += "no references in $($finding.id)" }
    }
    return $errors
}

$pluginDirs = Get-ChildItem -Directory -LiteralPath $fixturesDir | Where-Object { -not $Plugin -or $_.Name -eq $Plugin }
foreach ($dir in $pluginDirs) {
    $script = Join-Path (Join-Path $pluginsDir $dir.Name) 'run.ps1'
    foreach ($case in Get-ChildItem -LiteralPath $dir.FullName -Filter '*.json') {
        $total++
        $label = "$($dir.Name)/$($case.BaseName)"
        $expect = (Get-Content -Raw -Encoding UTF8 -LiteralPath $case.FullName | ConvertFrom-Json).expect
        $env:AUDIDASH_FIXTURE_MODE = '1'
        $env:AUDIDASH_FIXTURE_DATA = $case.FullName
        try {
            $output = & $engine -NoProfile -NonInteractive -File $driver -Script $script 2>&1
            $exit = $LASTEXITCODE
        }
        finally {
            Remove-Item Env:AUDIDASH_FIXTURE_DATA -ErrorAction SilentlyContinue
            Remove-Item Env:AUDIDASH_FIXTURE_MODE -ErrorAction SilentlyContinue
        }
        $problems = @()
        if ($exit -ne 0) { $problems += "exit code $exit" }
        $document = $null
        try { $document = ($output | Out-String) | ConvertFrom-Json } catch { $problems += "stdout is not one JSON document: $output" }
        if ($document) {
            $problems += Test-Contract $document
            $ids = @(@($document.findings) | ForEach-Object { $_.id } | Sort-Object)
            $wanted = @($expect.ids | Sort-Object)
            if (($ids -join ',') -ne ($wanted -join ',')) { $problems += "ids [$($ids -join ',')] expected [$($wanted -join ',')]" }
            foreach ($property in $expect.severities.PSObject.Properties) {
                $actual = @(@($document.findings) | Where-Object { $_.id -eq $property.Name } | ForEach-Object { $_.severity })
                if ($actual -notcontains $property.Value) { $problems += "$($property.Name) severity [$($actual -join ',')] expected $($property.Value)" }
            }
            if (@($document.warnings).Count -ne [int]$expect.warnings) { $problems += "warnings $(@($document.warnings).Count) expected $($expect.warnings)" }
        }
        if ($problems.Count -gt 0) {
            $failures++
            Write-Host "FAIL $label"
            $problems | ForEach-Object { Write-Host "     $_" }
        }
        else {
            Write-Host "ok   $label"
        }
    }
}
Write-Host "$($total - $failures)/$total fixture cases passed"
if ($failures -gt 0) { exit 1 }
