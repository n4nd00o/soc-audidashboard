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

# windows-password-lockout-policy: local password and account lockout policy (CIS 1.1 / 1.2).
$Refs = @(
    'CIS Microsoft Windows Benchmark 1.1 (Password Policy)',
    'CIS Microsoft Windows Benchmark 1.2 (Account Lockout Policy)',
    'ISO27002:2022 5.17',
    'ISO27002:2022 8.5'
)

$ExpectedNetAccountsLines = 9
$LocalScope = ' (local policy from net accounts; on a domain member the effective domain GPO may differ)'
# `net accounts` prints its lines in a fixed order in every language, so the values are read by
# position (the labels are localized). Non-numeric values mean "never" / "none" / "unlimited".
function Get-PasswordPolicyData {
    $fixture = Get-FixtureData
    if ($null -ne $fixture) { return $fixture }
    [pscustomobject]@{ NetAccounts = @(net accounts 2>$null | ForEach-Object { [string]$_ }) }
}

function ConvertFrom-NetAccounts {
    param([string[]]$Lines)
    $values = @($Lines | Where-Object { $_ -match ':' } | ForEach-Object { ($_ -split ':')[-1].Trim() })
    # Sanity check of the shape: net accounts prints exactly 9 "label: value" lines (force logoff, min/max
    # age, min length, history, lockout threshold/duration/window, computer role) and the minimum length is
    # always a number. Anything else is not guessed at.
    if ($values.Count -ne $ExpectedNetAccountsLines -or $values[3] -notmatch '^\d+$') { return $null }
    $number = {
        param([string]$Text, [int]$NotNumeric)
        $parsed = 0
        if ([int]::TryParse($Text, [ref]$parsed)) { return $parsed }
        return $NotNumeric
    }
    [pscustomobject]@{
        MinPasswordLength = & $number $values[3] 0
        MaxPasswordAgeDays = & $number $values[2] 0
        PasswordHistoryLength = & $number $values[4] 0
        LockoutThreshold = & $number $values[5] 0
        LockoutDurationMinutes = & $number $values[6] -1
        LockoutObservationMinutes = & $number $values[7] -1
    }
}

function Test-PasswordPolicy {
    param($Raw)
    $Data = ConvertFrom-NetAccounts @($Raw.NetAccounts)
    if ($null -eq $Data) {
        Add-Warning 'net accounts printed an unexpected output; the password policy was not evaluated.'
        Add-Finding -Id 'WIN-PWD-PARTIAL-CHECK' -Severity 'info' -Category 'compliance' `
            -Title 'Verificação parcial: saída inesperada de net accounts' `
            -Evidence "net accounts did not print the expected $ExpectedNetAccountsLines policy lines (access denied, truncated or changed output), so no value was guessed." `
            -Recommendation 'Execute net accounts na máquina de destino e verifique o acesso e o formato da saída.' -References $Refs
        return
    }
    $length = [int]$Data.MinPasswordLength
    if ($length -lt 8) {
        Add-Finding -Id 'WIN-PWD-MIN-LENGTH' -Severity 'medium' -Title 'Tamanho mínimo de senha abaixo de 8 caracteres' `
            -Evidence "Minimum password length is $length.$LocalScope" -Recommendation 'Defina o tamanho mínimo da senha em 14 caracteres ou mais.' -References $Refs
    }
    elseif ($length -lt 14) {
        Add-Finding -Id 'WIN-PWD-MIN-LENGTH' -Severity 'low' -Title 'Tamanho mínimo de senha abaixo de 14 caracteres' `
            -Evidence "Minimum password length is $length.$LocalScope" -Recommendation 'Defina o tamanho mínimo da senha em 14 caracteres ou mais.' -References $Refs
    }
    $age = [int]$Data.MaxPasswordAgeDays
    if ($age -eq 0 -or $age -gt 365) {
        $shown = if ($age -eq 0) { 'never expires' } else { "$age days" }
        Add-Finding -Id 'WIN-PWD-MAX-AGE' -Severity 'low' -Title 'Validade máxima da senha ausente ou acima de 365 dias' `
            -Evidence "Maximum password age: $shown.$LocalScope" -Recommendation 'Defina a validade máxima entre 1 e 365 dias.' -References $Refs
    }
    $history = [int]$Data.PasswordHistoryLength
    if ($history -lt 24) {
        Add-Finding -Id 'WIN-PWD-HISTORY' -Severity 'low' -Title 'Histórico de senhas abaixo de 24' `
            -Evidence "Password history length is $history.$LocalScope" -Recommendation 'Lembre as últimas 24 senhas ou mais.' -References $Refs
    }
    $threshold = [int]$Data.LockoutThreshold
    if ($threshold -eq 0) {
        Add-Finding -Id 'WIN-LOCKOUT-DISABLED' -Severity 'medium' -Title 'Bloqueio de conta por tentativas inválidas desativado' `
            -Evidence ('Account lockout threshold is 0 (never locks).' + $LocalScope) -Recommendation 'Defina o limite de bloqueio entre 1 e 5 tentativas.' -References $Refs
    }
    elseif ($threshold -gt 10) {
        Add-Finding -Id 'WIN-LOCKOUT-THRESHOLD' -Severity 'low' -Title 'Limite de bloqueio de conta acima de 10 tentativas' `
            -Evidence "Account lockout threshold is $threshold.$LocalScope" -Recommendation 'Defina o limite de bloqueio entre 1 e 5 tentativas.' -References $Refs
    }
    if ($threshold -gt 0) {
        $duration = [int]$Data.LockoutDurationMinutes
        $window = [int]$Data.LockoutObservationMinutes
        if ($duration -ge 0 -and $duration -lt 15) {
            Add-Finding -Id 'WIN-LOCKOUT-DURATION' -Severity 'low' -Title 'Duração do bloqueio de conta abaixo de 15 minutos' `
                -Evidence "Lockout duration is $duration minutes.$LocalScope" -Recommendation 'Defina a duração do bloqueio em 15 minutos ou mais.' -References $Refs
        }
        if ($window -ge 0 -and $window -lt 15) {
            Add-Finding -Id 'WIN-LOCKOUT-WINDOW' -Severity 'low' -Title 'Janela de redefinição do bloqueio abaixo de 15 minutos' `
                -Evidence "Lockout observation window is $window minutes.$LocalScope" -Recommendation 'Defina a janela de redefinição em 15 minutos ou mais.' -References $Refs
        }
    }
}

Invoke-Plugin -Collect { Get-PasswordPolicyData } -Check { param($Data) Test-PasswordPolicy $Data }
