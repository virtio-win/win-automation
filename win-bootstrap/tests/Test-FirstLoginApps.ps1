# Isolated regression checks for first-login scheduling of scope:user apps.
# Run with Windows PowerShell 5.1 (the engine's target):
#   powershell.exe -NoProfile -File win-bootstrap/tests/Test-FirstLoginApps.ps1
# The selection and skip-reason statements are extracted from the real engine
# and run against a synthetic app list; no scheduled tasks are registered.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path (Split-Path $PSScriptRoot) 'win-bootstrap.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw ($errors -join "`n") }

function Get-AssignmentStatement($Name) {
    $found = @($ast.EndBlock.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $node.Left.VariablePath.UserPath -eq $Name
    }, $true))
    if ($found.Count -ne 1) { throw "Expected exactly one '$Name' assignment in the engine." }
    $found[0]
}

$selectionStatement = Get-AssignmentStatement 'userScopeAppsForLogin'
$skipStatement = Get-AssignmentStatement 'firstLoginSkip'
if ($selectionStatement.Extent.Text -notlike '$userScopeAppsForLogin = if ($appsDisabled)*') {
    throw 'The first-login app selection must be gated directly on $appsDisabled.'
}
# Probe each extracted statement by appending its variable as pipeline output
# and invoking the scriptblock, rather than dot-sourcing and reading the
# variable back (an empty pipeline assigns $null in Windows PowerShell).
$selectionProbe = [scriptblock]::Create($selectionStatement.Extent.Text + "`n" + '$userScopeAppsForLogin')

function Get-ConfigValue ($Map, $Path, $Default) {
    $node = $Map
    foreach ($key in $Path) {
        if ($null -eq $node) { return $Default }
        $node = $node[$key]
    }
    if ($null -eq $node) { $Default } else { $node }
}

$apps = @(
    @{ id = 'Vendor.MachineApp' },
    @{ id = 'Vendor.UserApp'; scope = 'user' },
    @{ id = 'Vendor.DisabledUserApp'; scope = 'user'; disabled = $true },
    @{ id = 'Vendor.UserAppWithShortcut'; scope = 'user'; desktop_shortcut = $true }
)
$localUsersDisabled = $false
$userDisabled = $false
$completeSetupOnFirstLogin = $true

$appsDisabled = $true
$captured = & $selectionProbe
# Windows PowerShell unwraps an empty array into zero pipeline objects, so the
# whole-list disabled selection is captured as $null. The engine's skip chain
# fires before the selection is consumed, so that result is intentional.
if ($null -ne $captured -and @($captured).Count -ne 0) {
    throw 'A whole-list apps.disabled must yield an empty user-scope selection.'
}
# Run the selection and skip statements in one child scope, mirroring the
# engine's loop-iteration order; the skip chain reads $userScopeAppsForLogin
# from the selection that just ran.
$skipProbe = [scriptblock]::Create($selectionStatement.Extent.Text + "`n" + $skipStatement.Extent.Text + "`n" + '$firstLoginSkip')
$capturedSkip = & $skipProbe
if ($capturedSkip -ne "'apps.disabled' is set to true") {
    throw "Whole-list disabled must report the apps.disabled skip reason, got '$capturedSkip'."
}

$appsDisabled = $false
$captured = & $selectionProbe
$selected = @($captured)
if ($selected.Count -ne 2 -or
    $selected[0].Id -ne 'Vendor.UserApp' -or $selected[0].DesktopShortcut -ne $false -or
    $selected[1].Id -ne 'Vendor.UserAppWithShortcut' -or $selected[1].DesktopShortcut -ne $true) {
    throw 'Without apps.disabled the selection must keep enabled scope:user apps unchanged.'
}
$skipProbe = [scriptblock]::Create($selectionStatement.Extent.Text + "`n" + $skipStatement.Extent.Text + "`n" + '$firstLoginSkip')
$capturedSkip = & $skipProbe
if ($null -ne $capturedSkip) {
    throw "An enabled app list with user-scope apps must not skip, got '$capturedSkip'."
}

# Enabled with exactly one user-scope app: pipeline unrolling makes the
# selection a bare app object rather than an array. The skip probe must let
# @($userScopeAppsForLogin).Count see one item and fall through without a
# skip under Set-StrictMode -Version Latest.
$apps = @(
    @{ id = 'Vendor.MachineApp' },
    @{ id = 'Vendor.OnlyUserApp'; scope = 'user'; desktop_shortcut = $true }
)
$appsDisabled = $false
$captured = & $selectionProbe
if ($captured -is [array] -or $captured -isnot [pscustomobject] -or
    $captured.Id -ne 'Vendor.OnlyUserApp' -or $captured.DesktopShortcut -ne $true) {
    throw 'Exactly one enabled user-scope app must yield that single app object, not an array.'
}
$skipProbe = [scriptblock]::Create($selectionStatement.Extent.Text + "`n" + $skipStatement.Extent.Text + "`n" + '$firstLoginSkip')
$capturedSkip = & $skipProbe
if ($null -ne $capturedSkip) {
    throw "Exactly one enabled user-scope app must not skip, got '$capturedSkip'."
}

# Enabled but with only machine-scope or per-app-disabled entries: the
# selection's empty @() result unrolls to $null in Windows PowerShell. The
# skip chain must stay null-safe under Set-StrictMode and report the
# "no 'scope: user' apps configured" reason instead of crashing.
$apps = @(
    @{ id = 'Vendor.MachineApp' },
    @{ id = 'Vendor.DisabledUserApp'; scope = 'user'; disabled = $true }
)
$appsDisabled = $false
$captured = & $selectionProbe
if ($null -ne $captured -and @($captured).Count -ne 0) {
    throw 'An enabled app list without user-scope apps must yield an empty selection.'
}
$skipProbe = [scriptblock]::Create($selectionStatement.Extent.Text + "`n" + $skipStatement.Extent.Text + "`n" + '$firstLoginSkip')
$capturedSkip = & $skipProbe
if ($capturedSkip -ne "no 'scope: user' apps configured") {
    throw "Enabled with no user-scope apps must report the no-user-apps skip reason, got '$capturedSkip'."
}

Write-Output 'First-login app scheduling regression checks passed.'
