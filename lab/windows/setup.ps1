# Runs inside Windows Sandbox at its sign-in: turns that disposable Windows into a WinRM target.
# Everything here disappears when the window is closed. Never run it on a real computer.
$ErrorActionPreference = 'Stop'
$out = 'C:\lab\out'

function Write-Status([hashtable] $data) {
    $temp = Join-Path $out 'target.tmp'
    [IO.File]::WriteAllText($temp, ($data | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
    Move-Item -Force $temp (Join-Path $out 'target.json')
}

try {
    if ($env:USERNAME -ne 'WDAGUtilityAccount') { throw 'this script is only for Windows Sandbox' }

    # A person of this target, made up now: 24 random bytes, plus one of each kind the policy asks.
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = 'Aa1-' + [Convert]::ToBase64String($bytes).Replace('+', 'x').Replace('/', 'y')
    $user = 'auditor'
    New-LocalUser -Name $user -Password (ConvertTo-SecureString $password -AsPlainText -Force) `
        -AccountNeverExpires | Out-Null
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    Add-LocalGroupMember -Group $admins -Member $user

    $address = $null
    foreach ($attempt in 1..60) {
        $address = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
            Select-Object -First 1 -ExpandProperty IPAddress
        if ($address) { break }
        Start-Sleep -Seconds 1
    }
    if (-not $address) { throw 'no network address' }

    Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
    Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
    # A local administrator signing in from the network gets its full rights only with this.
    New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
        -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null

    # HTTPS only, with a certificate for exactly this address.
    $cert = New-SelfSignedCertificate -Subject 'CN=AudiDashboard lab Windows' `
        -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy NonExportable `
        -NotAfter (Get-Date).AddDays(2) `
        -TextExtension @("2.5.29.17={text}IPAddress=$address", '2.5.29.37={text}1.3.6.1.5.5.7.3.1')
    Get-ChildItem WSMan:\localhost\Listener | Remove-Item -Recurse -Force
    New-Item WSMan:\localhost\Listener -Transport HTTPS -Address * `
        -CertificateThumbPrint $cert.Thumbprint -Force | Out-Null
    New-NetFirewallRule -DisplayName 'AudiDashboard lab WinRM HTTPS' -Direction Inbound `
        -Protocol TCP -LocalPort 5986 -Action Allow | Out-Null

    $body = [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks').Replace("`r`n", "`n")
    $pem = "-----BEGIN CERTIFICATE-----`n$body`n-----END CERTIFICATE-----`n"
    Write-Status @{ ready = $true; address = $address; user = $user; password = $password; certificate = $pem }
}
catch {
    Write-Status @{ ready = $false; error = "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
}
