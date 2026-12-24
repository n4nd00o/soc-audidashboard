param([string]$PayloadJson)
# ---- audidash PowerShell SDK: identical in every PowerShell plugin (a test enforces it) ----
# Output contract: ONE JSON document written with Write-Output. The scripts only read system
# state. Windows-only cmdlets live in small Get-*Data functions; the decisions are in Test-*
# functions that work on plain objects, so they run on recorded fixtures (AUDIDASH_FIXTURE_DATA,
# a test hook honoured only together with AUDIDASH_FIXTURE_MODE=1, which only the test harnesses set).
$null = $PayloadJson
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:AdFindings = New-Object System.Collections.Generic.List[object]
$script:AdWarnings = New-Object System.Collections.Generic.List[string]

function Limit-Text {
    param([string]$Text, [int]$Max)
    if ($Text.Length -gt $Max) { return $Text.Substring(0, $Max) }
    return $Text
}

function Add-Finding {
    param(
        [string]$Id, [string]$Severity, [string]$Title, [string]$Evidence, [string]$Recommendation,
        [string[]]$References, [string]$ItemKey = '', [string]$Category = 'misconfiguration'
    )
    $finding = [ordered]@{
        id = $Id
        title = (Limit-Text $Title 190)
        severity = $Severity
        category = $Category
        target = 'remote'
        evidence = (Limit-Text $Evidence 1500)
        recommendation = (Limit-Text $Recommendation 600)
        references = @($References | ForEach-Object { Limit-Text $_ 190 })
    }
    if ($ItemKey) { $finding['item_key'] = Limit-Text $ItemKey 200 }
    $script:AdFindings.Add($finding)
}

function Add-Partial {
    param([string]$Id, [string]$What, [string[]]$References)
    Add-Finding -Id $Id -Severity 'info' -Category 'compliance' `
        -Title "Verificação parcial (sem privilégio): $What" `
        -Evidence 'The plugin ran without administrator rights, so part of the checks was skipped or is based on partial data.' `
        -Recommendation 'Use uma conta administradora local para a verificação completa.' `
        -References $References
}

function Add-Warning {
    param([string]$Text)
    $script:AdWarnings.Add((Limit-Text $Text 190))
}

function Write-Result {
    $result = [ordered]@{
        findings = @($script:AdFindings.ToArray())
        warnings = @($script:AdWarnings.ToArray())
    }
    Write-Output ($result | ConvertTo-Json -Depth 8 -Compress)
}

function Get-FixtureData {
    if ($env:AUDIDASH_FIXTURE_MODE -eq '1' -and $env:AUDIDASH_FIXTURE_DATA) {
        $document = Get-Content -Raw -Encoding UTF8 -LiteralPath $env:AUDIDASH_FIXTURE_DATA | ConvertFrom-Json
        return $document.data
    }
    return $null
}

function Invoke-Plugin {
    param([scriptblock]$Collect, [scriptblock]$Check)
    try {
        $data = & $Collect
        & $Check $data
    }
    catch {
        Add-Warning ('The check could not run: ' + $_.Exception.Message)
    }
    Write-Result
}
# ---- end of the PowerShell SDK ----

# windows-pending-updates: updates waiting to be installed (Windows Update Agent search).
# Read-only: it only searches; nothing is downloaded or installed.
$Refs = @(
    'CIS Microsoft Windows Benchmark 18.10.92 (Windows Update)',
    'ISO27002:2022 8.8'
)
$StaleDays = 90
$MaxTitles = 10

function Get-PendingUpdateData {
    $fixture = Get-FixtureData
    if ($null -ne $fixture) { return $fixture }
    try {
        $searcher = (New-Object -ComObject 'Microsoft.Update.Session').CreateUpdateSearcher()
        $found = $searcher.Search('IsInstalled=0 and IsHidden=0')
        return [pscustomobject]@{
            Source = 'wua'
            Updates = @($found.Updates | ForEach-Object {
                [pscustomobject]@{ Title = [string]$_.Title; Severity = [string]$_.MsrcSeverity }
            })
            LastHotfixDate = $null
        }
    }
    catch {
        # The Windows Update Agent API is refused in remote (PSRP) sessions: use the hotfix history.
        $latest = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending |
            Select-Object -First 1
        $date = if ($latest) { $latest.InstalledOn.ToString('yyyy-MM-dd') } else { $null }
        return [pscustomobject]@{ Source = 'hotfix'; Updates = @(); LastHotfixDate = $date }
    }
}

function Test-PendingUpdates {
    param($Data)
    if ([string]$Data.Source -eq 'hotfix') {
        Add-Finding -Id 'WIN-UPD-PARTIAL-CHECK' -Severity 'info' -Category 'compliance' `
            -Title 'Verificação parcial: API do Windows Update indisponível nesta sessão; usado o histórico de hotfixes' `
            -Evidence 'The Windows Update Agent search was refused or failed in this session, so pending updates were not counted; only the Get-HotFix (QFE) history was read.' `
            -Recommendation 'Execute o plugin com uma conta administradora local ou verifique o Windows Update diretamente no host.' -References $Refs
        $now = if ($Data.PSObject.Properties.Name -contains 'Now') { [datetime]$Data.Now } else { Get-Date }
        if ($Data.LastHotfixDate) {
            $age = [int]($now - [datetime]$Data.LastHotfixDate).TotalDays
            if ($age -gt $StaleDays) {
                Add-Finding -Id 'WIN-UPD-STALE' -Severity 'low' -Category 'vulnerability' -Title 'Nenhuma atualização instalada há mais de 90 dias' `
                    -Evidence "Latest installed hotfix (Get-HotFix/QFE): $($Data.LastHotfixDate) ($age days ago). QFE omits cumulative updates, so the real patch level may be newer; this is a partial indicator only." `
                    -Recommendation 'Aplique as atualizações cumulativas mensais do Windows.' -References $Refs
            }
        }
        else {
            Add-Warning 'No installed hotfix history was returned by the target.'
        }
        return
    }
    $updates = @($Data.Updates)
    $important = @($updates | Where-Object { @('Critical', 'Important') -contains [string]$_.Severity })
    if ($important.Count -gt 0) {
        $titles = ($important | Select-Object -First $MaxTitles | ForEach-Object { [string]$_.Title }) -join '; '
        Add-Finding -Id 'WIN-UPD-SECURITY' -Severity 'medium' -Category 'vulnerability' -Title 'Há atualizações críticas ou importantes pendentes' `
            -Evidence "$($important.Count) critical/important update(s) pending: $titles" `
            -Recommendation 'Instale as atualizações pendentes na janela de manutenção.' -References $Refs
    }
    $other = $updates.Count - $important.Count
    if ($other -gt 0) {
        Add-Finding -Id 'WIN-UPD-PENDING' -Severity 'low' -Category 'vulnerability' -Title 'Há atualizações pendentes' `
            -Evidence "$other other update(s) pending." `
            -Recommendation 'Mantenha o Windows atualizado.' -References $Refs
    }
}

Invoke-Plugin -Collect { Get-PendingUpdateData } -Check { param($Data) Test-PendingUpdates $Data }
