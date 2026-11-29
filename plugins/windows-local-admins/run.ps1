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
# Everyone, Authenticated Users, BUILTIN\Users, ANONYMOUS LOGON; plus "Domain Users" (RID 513) of a domain.
$BroadSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-7')
$DomainUsersSidPattern = '^S-1-5-21-\d+-\d+-\d+-513$'

# Members of `net localgroup <group>`: the lines between the dashed separator and the final status
# line. Both the labels and the status text are localized, so the parse never reads their wording.
function ConvertFrom-NetLocalGroup {
    param([string[]]$Lines)
    $trimmed = @($Lines | ForEach-Object { ([string]$_).Trim() })
    $separator = -1
    $last = -1
    for ($i = 0; $i -lt $trimmed.Count; $i++) {
        if ($separator -lt 0 -and $trimmed[$i] -match '^-{5,}$') { $separator = $i }
        if ($trimmed[$i] -ne '') { $last = $i }
    }
    if ($separator -lt 0 -or $last -le $separator) { throw 'Unexpected output of net localgroup.' }
    $names = @()
    for ($i = $separator + 1; $i -lt $last; $i++) {
        if ($trimmed[$i] -ne '') { $names += $trimmed[$i] }
    }
    return $names
}

function Resolve-AccountSid {
    param([string]$Name)
    try {
        $account = New-Object System.Security.Principal.NTAccount($Name)
        return $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        return ''
    }
}

# Get-LocalGroupMember throws on Windows PowerShell 5.1 when a member is an orphaned SID; then the
# members come from `net localgroup`, with the SIDs resolved here (orphans are printed as raw SIDs).
function Get-LocalAdminData {
    $fixture = Get-FixtureData
    if ($null -ne $fixture) { return $fixture }
    try {
        $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544')
    }
    catch {
        $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $groupName = ($sid.Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
        $lines = @(net localgroup $groupName 2>$null | ForEach-Object { [string]$_ })
        $names = @(ConvertFrom-NetLocalGroup $lines)
        $resolved = @($names | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_; Sid = (Resolve-AccountSid ([string]$_)) }
        })
        return [pscustomobject]@{ Members = $null; NetLocalGroup = $lines; NetSids = $resolved }
    }
    [pscustomobject]@{
        Members = @($members | ForEach-Object {
            [pscustomobject]@{
                Name = [string]$_.Name
                Sid = [string]$_.SID.Value
                Class = [string]$_.ObjectClass
                Source = [string]$_.PrincipalSource
            }
        })
        NetLocalGroup = $null
        NetSids = $null
    }
}

function Get-AdminMember {
    param($Data)
    if ($null -ne $Data.Members) { return @($Data.Members) }
    $lookup = @{}
    foreach ($entry in @($Data.NetSids)) {
        if ($null -ne $entry) { $lookup[[string]$entry.Name] = [string]$entry.Sid }
    }
    $members = @()
    foreach ($name in @(ConvertFrom-NetLocalGroup @($Data.NetLocalGroup))) {
        $sid = ''
        if ($name -match '^S-1-\d+(-\d+)+$') { $sid = $name }
        elseif ($lookup.ContainsKey($name)) { $sid = $lookup[$name] }
        $members += [pscustomobject]@{ Name = $name; Sid = $sid; Class = 'Unknown'; Source = 'net localgroup' }
    }
    return $members
}

function Test-LocalAdmins {
    param($Data)
    $members = @(Get-AdminMember $Data)
    foreach ($member in $members) {
        $broad = ($BroadSids -contains [string]$member.Sid) -or ([string]$member.Sid -match $DomainUsersSidPattern)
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
        $via = if ($null -eq $Data.Members) { ' (read with net localgroup: Get-LocalGroupMember failed)' } else { '' }
        Add-Finding -Id 'WIN-ADM-MEMBERS' -Severity 'info' -Category 'compliance' -Title 'Membros do grupo Administradores local' `
            -Evidence "Members ($($members.Count)): $names$via" -Recommendation 'Revise periodicamente a lista de administradores.' -References $Refs
    }
}

Invoke-Plugin -Collect { Get-LocalAdminData } -Check { param($Data) Test-LocalAdmins $Data }
