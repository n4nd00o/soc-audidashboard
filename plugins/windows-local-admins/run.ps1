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

# windows-local-admins: members of the local Administrators group (S-1-5-32-544).
$Refs = @(
    'CIS Microsoft Windows Benchmark 2.2 (User Rights Assignment)',
    'ISO27002:2022 5.18',
    'ISO27002:2022 8.2'
)
$MaxAdministrators = 4
# Everyone, Authenticated Users, BUILTIN\Users, ANONYMOUS LOGON, and the "Domain Users" RID.
$BroadSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-7')

function Get-LocalAdminData {
    $fixture = Get-FixtureData
    if ($null -ne $fixture) { return $fixture }
    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544')
    [pscustomobject]@{
        Members = @($members | ForEach-Object {
            [pscustomobject]@{
                Name = [string]$_.Name
                Sid = [string]$_.SID.Value
                Class = [string]$_.ObjectClass
                Source = [string]$_.PrincipalSource
            }
        })
    }
}

function Test-LocalAdmins {
    param($Data)
    $members = @($Data.Members)
    foreach ($member in $members) {
        $broad = ($BroadSids -contains [string]$member.Sid) -or ([string]$member.Sid -match '-513$')
        if ($broad) {
            Add-Finding -Id 'WIN-ADM-BROAD-GROUP' -Severity 'high' -Title 'Grupo amplo é administrador local' `
                -Evidence "Broad principal in Administrators: $($member.Name) ($($member.Sid))." `
                -Recommendation 'Remova grupos amplos do grupo Administradores.' -References $Refs -ItemKey ([string]$member.Sid)
        }
    }
    if ($members.Count -gt $MaxAdministrators) {
        Add-Finding -Id 'WIN-ADM-TOO-MANY' -Severity 'low' -Title 'Muitos membros no grupo Administradores local' `
            -Evidence "$($members.Count) members (more than $MaxAdministrators)." `
            -Recommendation 'Aplique o princípio do menor privilégio e remova administradores desnecessários.' -References $Refs
    }
    if ($members.Count -gt 0) {
        $names = ($members | ForEach-Object { [string]$_.Name }) -join ', '
        Add-Finding -Id 'WIN-ADM-MEMBERS' -Severity 'info' -Category 'compliance' -Title 'Membros do grupo Administradores local' `
            -Evidence "Members ($($members.Count)): $names" -Recommendation 'Revise periodicamente a lista de administradores.' -References $Refs
    }
}

Invoke-Plugin -Collect { Get-LocalAdminData } -Check { param($Data) Test-LocalAdmins $Data }
