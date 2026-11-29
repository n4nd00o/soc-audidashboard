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

# windows-defender-firewall: Windows Defender Firewall profiles (CIS 9, 18.9).
$Refs = @(
    'CIS Microsoft Windows Benchmark 9 (Windows Defender Firewall with Advanced Security)',
    'ISO27002:2022 8.20',
    'ISO27002:2022 8.22'
)

function Get-FirewallProfileData {
    $fixture = Get-FixtureData
    if ($null -ne $fixture) { return $fixture }
    [pscustomobject]@{
        Profiles = @(Get-NetFirewallProfile | ForEach-Object {
            [pscustomobject]@{
                Name = [string]$_.Name
                Enabled = [string]$_.Enabled
                DefaultInboundAction = [string]$_.DefaultInboundAction
            }
        })
    }
}

function Test-FirewallProfiles {
    param($Data)
    $profiles = @($Data.Profiles)
    if ($profiles.Count -eq 0) {
        Add-Warning 'No firewall profile was returned by the target.'
        return
    }
    foreach ($profile in $profiles) {
        $name = [string]$profile.Name
        if ([string]$profile.Enabled -ne 'True') {
            $severity = if ($name -eq 'Public') { 'high' } else { 'medium' }
            Add-Finding -Id 'WIN-FW-PROFILE-DISABLED' -Severity $severity -Title 'Perfil do Firewall do Windows desativado' `
                -Evidence "Profile $name is not enabled (state: $($profile.Enabled))." `
                -Recommendation 'Ative o Firewall do Windows Defender em todos os perfis.' -References $Refs -ItemKey $name
        }
        if ([string]$profile.DefaultInboundAction -eq 'Allow') {
            Add-Finding -Id 'WIN-FW-INBOUND-ALLOW' -Severity 'medium' -Title 'Perfil do firewall permite conexões de entrada por padrão' `
                -Evidence "Profile $name default inbound action is Allow." `
                -Recommendation 'Defina a ação de entrada padrão como Bloquear.' -References $Refs -ItemKey $name
        }
    }
}

Invoke-Plugin -Collect { Get-FirewallProfileData } -Check { param($Data) Test-FirewallProfiles $Data }
