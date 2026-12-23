# Isolated regression checks for first-login scheduling of scope:user apps.
# Run with pwsh -NoProfile -File win-bootstrap/tests/Test-FirstLoginApps.ps1.
# The selection and skip-reason statements are extracted from the real engine
# and run against a synthetic app list; no scheduled tasks are registered.
$ErrorActionPreference = 'Stop'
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
$selectionStep = [scriptblock]::Create($selectionStatement.Extent.Text)
$skipStep = [scriptblock]::Create($skipStatement.Extent.Text)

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
. $selectionStep
if ($null -eq $userScopeAppsForLogin -or @($userScopeAppsForLogin).Count -ne 0) {
    throw 'A whole-list apps.disabled must yield an empty user-scope selection.'
}
. $skipStep
if ($firstLoginSkip -ne "'apps.disabled' is set to true") {
    throw "Whole-list disabled must report the apps.disabled skip reason, got '$firstLoginSkip'."
}

$appsDisabled = $false
. $selectionStep
$selected = @($userScopeAppsForLogin)
if ($selected.Count -ne 2 -or
    $selected[0].Id -ne 'Vendor.UserApp' -or $selected[0].DesktopShortcut -ne $false -or
    $selected[1].Id -ne 'Vendor.UserAppWithShortcut' -or $selected[1].DesktopShortcut -ne $true) {
    throw 'Without apps.disabled the selection must keep enabled scope:user apps unchanged.'
}
. $skipStep
if ($null -ne $firstLoginSkip) {
    throw "An enabled app list with user-scope apps must not skip, got '$firstLoginSkip'."
}

Write-Output 'First-login app scheduling regression checks passed.'