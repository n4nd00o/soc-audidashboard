# Shared by run-fixtures.ps1 and smoke-real.ps1: checks one parsed plugin output against the contract.
$script:ContractSeverities = @('info', 'low', 'medium', 'high', 'critical')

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
        if ($script:ContractSeverities -notcontains $finding.severity) { $errors += "bad severity '$($finding.severity)'" }
        if (-not $finding.title -or $finding.title.Length -gt 200) { $errors += "bad title in $($finding.id)" }
        if (@($finding.references).Count -eq 0) { $errors += "no references in $($finding.id)" }
    }
    return $errors
}
