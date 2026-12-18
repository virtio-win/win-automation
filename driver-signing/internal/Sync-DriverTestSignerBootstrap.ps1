#Requires -Version 5.1
# Keep the distributed win-bootstrap.ps1 self-contained. Use -Check in tests.
[CmdletBinding()]
param([switch] $Check)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$path = Join-Path $repositoryRoot 'win-bootstrap/win-bootstrap.ps1'
$original = [System.IO.File]::ReadAllText($path)
$newline = if ($original.Contains("`r`n")) { "`r`n" } else { "`n" }
$begin = '# BEGIN GENERATED DRIVER TEST CERTIFICATE HELPERS'
$end = '# END GENERATED DRIVER TEST CERTIFICATE HELPERS'
# Accept both LF and CRLF without changing the rest of the bootstrap script.
$pattern = [regex]::new('(?ms)^' + [regex]::Escape($begin) + '\r?\n.*?^' + [regex]::Escape($end) + '(?=\r?$)')
$regions = $pattern.Matches($original)
if ($regions.Count -ne 1) { throw 'Expected one generated certificate helper region.' }
$parts = foreach ($name in @('DriverTestCertificate.Common.ps1', 'DriverTestCertificate.Public.ps1')) {
    [regex]::Replace([System.IO.File]::ReadAllText((Join-Path $PSScriptRoot $name)).TrimEnd(), '\r?\n', $newline)
}
$region = $regions[0]
$replacement = $begin + $newline + ($parts -join ($newline + $newline)) + $newline + $end
if ($region.Value -ceq $replacement) { return }
if ($Check) { throw 'Embedded driver test certificate helpers are stale. Run Sync-DriverTestSignerBootstrap.ps1.' }
$updated = $original.Substring(0, $region.Index) + $replacement + $original.Substring($region.Index + $region.Length)
[System.IO.File]::WriteAllText($path, $updated, [System.Text.UTF8Encoding]::new($false))
