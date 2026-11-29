param([Parameter(Mandatory = $true)][string]$Script)
# Runs a plugin script the way PSRP does: the script TEXT becomes a script block that receives
# -PayloadJson as a parameter (never concatenated into the text). Used by run-fixtures.ps1.
$text = [System.IO.File]::ReadAllText($Script, (New-Object System.Text.UTF8Encoding($false)))
& ([scriptblock]::Create($text)) -PayloadJson '{"target":"fixture","credentials":{}}'
