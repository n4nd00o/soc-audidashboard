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

# windows-smbv1-rdp-nla: SMBv1 server, SMB signing and Remote Desktop / NLA (CIS 18.3, 18.10).
$Refs = @(
    'CIS Microsoft Windows Benchmark 18.3 (MS Security Guide)',
    'CIS Microsoft Windows Benchmark 18.10.57 (Remote Desktop Services)',
    'ISO27002:2022 8.9',
    'ISO27002:2022 8.20'
)

function Get-RegistryValue {
    param([string]$Path, [string]$Name)
    # A missing key or value is "not configured", never an error that discards the other results;
    # a key this account may not read is remembered, because its value is unknown.
    $problem = $null
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue -ErrorVariable problem
    foreach ($entry in @($problem)) {
        if ($entry.Exception -is [System.Security.SecurityException] -or $entry.Exception -is [System.UnauthorizedAccessException]) {
            $script:RegistryDenied = $true
        }
    }
    if ($null -eq $item) { return $null }
    return $item.$Name
}

function Get-SmbRdpData {
    $fixture = Get-FixtureData
    if ($null -ne $fixture) { return $fixture }
    $smb1 = $null
    $signing = $null
    $smbError = ''
    try {
        $smb = Get-SmbServerConfiguration
        $smb1 = [bool]$smb.EnableSMB1Protocol
        $signing = [bool]$smb.RequireSecuritySignature
    }
    catch {
        $smbError = 'Get-SmbServerConfiguration is not available to this account'
    }
    $terminalServer = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdpTcp = "$terminalServer\WinStations\RDP-Tcp"
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $script:RegistryDenied = $false
    $data = [pscustomobject]@{
        Smb1Enabled = $smb1
        SmbSigningRequired = $signing
        SmbError = $smbError
        RdpDenyLocal = (Get-RegistryValue $terminalServer 'fDenyTSConnections')
        RdpDenyPolicy = (Get-RegistryValue $policy 'fDenyTSConnections')
        NlaLocal = (Get-RegistryValue $rdpTcp 'UserAuthentication')
        NlaPolicy = (Get-RegistryValue $policy 'UserAuthentication')
        LayerLocal = (Get-RegistryValue $rdpTcp 'SecurityLayer')
        LayerPolicy = (Get-RegistryValue $policy 'SecurityLayer')
        RdpError = ''
    }
    if ($script:RegistryDenied) { $data.RdpError = 'The Remote Desktop registry keys cannot be read by this account' }
    $data
}

# The GPO value (Terminal Services policy key) overrides the local one; a missing value falls back
# to the Windows default: RDP off, NLA not required, security layer "negotiate".
function Resolve-RdpSetting {
    param($PolicyValue, $LocalValue, [int]$Default)
    if ($null -ne $PolicyValue) { return [pscustomobject]@{ Value = [int]$PolicyValue; Source = 'group policy' } }
    if ($null -ne $LocalValue) { return [pscustomobject]@{ Value = [int]$LocalValue; Source = 'local registry' } }
    return [pscustomobject]@{ Value = $Default; Source = 'not set (default)' }
}

function Test-SmbRdp {
    param($Data)
    if ([string]$Data.SmbError) {
        Add-Partial -Id 'WIN-SMB-PARTIAL-CHECK' -What 'configuração do servidor SMB ilegível' -References $Refs
    }
    else {
        if ($Data.Smb1Enabled -eq $true) {
            Add-Finding -Id 'WIN-SMB1-ENABLED' -Severity 'high' -Title 'Servidor SMBv1 habilitado' `
                -Evidence 'EnableSMB1Protocol is True.' -Recommendation 'Desabilite o SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false.' -References $Refs
        }
        if ($Data.SmbSigningRequired -eq $false) {
            Add-Finding -Id 'WIN-SMB-SIGNING-NOT-REQUIRED' -Severity 'low' -Title 'Assinatura SMB não é obrigatória' `
                -Evidence 'RequireSecuritySignature is False.' -Recommendation 'Exija a assinatura SMB no servidor.' -References $Refs
        }
    }
    if ([string]$Data.RdpError) {
        Add-Partial -Id 'WIN-RDP-PARTIAL-CHECK' -What 'configuração da Área de Trabalho Remota ilegível' -References $Refs
        return
    }
    $deny = Resolve-RdpSetting $Data.RdpDenyPolicy $Data.RdpDenyLocal 1
    $nla = Resolve-RdpSetting $Data.NlaPolicy $Data.NlaLocal 0
    $layer = Resolve-RdpSetting $Data.LayerPolicy $Data.LayerLocal 1
    if ($deny.Value -eq 0) {
        if ($nla.Value -ne 1) {
            Add-Finding -Id 'WIN-RDP-NO-NLA' -Severity 'high' -Title 'Área de Trabalho Remota sem NLA' `
                -Evidence "RDP is enabled and UserAuthentication is $($nla.Value) from $($nla.Source) (Network Level Authentication not required)." `
                -Recommendation 'Exija autenticação em nível de rede (NLA) para o RDP.' -References $Refs
        }
        if ($layer.Value -eq 0) {
            Add-Finding -Id 'WIN-RDP-WEAK-SECURITY-LAYER' -Severity 'medium' -Title 'RDP usa a camada de segurança RDP nativa' `
                -Evidence "SecurityLayer is 0 from $($layer.Source) (native RDP encryption)." -Recommendation 'Exija TLS (SecurityLayer 2) para o RDP.' -References $Refs
        }
        if ($nla.Value -eq 1) {
            Add-Finding -Id 'WIN-RDP-ENABLED' -Severity 'info' -Category 'compliance' -Title 'Área de Trabalho Remota habilitada com NLA' `
                -Evidence "RDP is enabled; NLA required ($($nla.Source)); security layer $($layer.Value) ($($layer.Source))." `
                -Recommendation 'Restrinja a porta 3389 por firewall e VPN.' -References $Refs
        }
    }
}

Invoke-Plugin -Collect { Get-SmbRdpData } -Check { param($Data) Test-SmbRdp $Data }
