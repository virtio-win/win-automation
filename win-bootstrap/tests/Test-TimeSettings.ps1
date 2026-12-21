# Isolated regression checks for the standalone engine's optional time steps.
# Run with pwsh -NoProfile -File win-bootstrap/tests/Test-TimeSettings.ps1.
$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path $PSScriptRoot) 'win-bootstrap.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw ($errors -join "`n") }

# Run the real YAML parser and preflight without executing the bootstrap
# entry point or loading the engine's step actions.
& {
    foreach ($statement in $ast.EndBlock.Statements) {
        if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst] -or
            ($statement -is [System.Management.Automation.Language.AssignmentStatementAst] -and
             $statement.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
             $statement.Left.VariablePath.UserPath -like 'script:Valid*')) {
            . ([scriptblock]::Create($statement.Extent.Text))
        }
    }
    foreach ($text in @('', '   ', "# comment only`n# another comment")) {
        $config = ConvertFrom-BootstrapYaml -Text $text
        if ($null -ne $config -or (Test-BootstrapConfig -Config $config).Count -ne 0) {
            throw 'Empty or comment-only bootstrap YAML must pass preflight.'
        }
    }
    $valid = ConvertFrom-BootstrapYaml -Text "time_zone: UTC`nrtc_clock: utc"
    if ((Test-BootstrapConfig -Config $valid).Count -ne 0) { throw 'Valid time options must pass preflight.' }
    $invalid = ConvertFrom-BootstrapYaml -Text "time_zone: Not a real zone`nrtc_clock: true"
    $problems = Test-BootstrapConfig -Config $invalid
    if ($problems.Count -ne 2 -or $problems[0] -notlike 'time_zone *' -or $problems[1] -notlike 'rtc_clock *') {
        throw 'Preflight must reject each invalid option when it is present.'
    }
}

function Get-ExecutableBootstrapSteps($root) {
    $root.EndBlock.FindAll({
        param($node)
        if ($node -isnot [System.Management.Automation.Language.CommandAst] -or
            $node.GetCommandName() -ne 'Invoke-Step') { return $false }
        for ($parent = $node.Parent; $null -ne $parent; $parent = $parent.Parent) {
            if ($parent -is [System.Management.Automation.Language.FunctionDefinitionAst]) { return $false }
            if ($parent -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
                # Skip callbacks passed as arguments or assigned for later
                # use, but include script blocks directly invoked with & or .
                $caller = $parent.Parent
                if ($caller -isnot [System.Management.Automation.Language.CommandAst] -or
                    $caller.InvocationOperator -notin @('Ampersand', 'Dot') -or
                    $caller.CommandElements[0] -ne $parent) { return $false }
            }
        }
        return $true
    }, $true) | Sort-Object { $_.Extent.StartOffset }
}

$fixture = [System.Management.Automation.Language.Parser]::ParseInput(@'
function Deferred { Invoke-Step -Tag 'not_invoked' }
Register-Callback { Invoke-Step -Tag 'callback' }
if ($configured) { foreach ($item in $items) { Invoke-Step -Tag 'local_users' } }
& { Invoke-Step -Tag 'direct_invocation' }
Invoke-Step -Tag 'time_zone'
'@, [ref]$null, [ref]$null)
$fixtureSteps = @(Get-ExecutableBootstrapSteps $fixture)
if ($fixtureSteps.Count -ne 3 -or $fixtureSteps[0].Extent.Text -notlike "*-Tag 'local_users'" -or
    $fixtureSteps[1].Extent.Text -notlike "*-Tag 'direct_invocation'") {
    throw 'The ordering check must include executable branches and exclude deferred code.'
}

$steps = @(Get-ExecutableBootstrapSteps $ast)
if ($steps.Count -eq 0 -or $steps[0].Extent.Text -notlike "*-Tag 'time_zone'*") {
    throw 'The time zone must precede every executable provisioning step, including conditional local users.'
}
$timeStatements = @($ast.EndBlock.Statements | Where-Object {
    ($_.Extent.Text -like 'Invoke-Step *' -and $_.Extent.Text -match "-Tag '(time_zone|rtc_clock)'") -or
    ($_.Name -in @('Test-BootstrapTimeZone', 'Test-BootstrapRtcClock')) -or
    ($_.Left.VariablePath.UserPath -in @('desiredTimeZone', 'timeZoneSkip', 'desiredRtcClock', 'rtcClockSkip'))
})
if ($timeStatements.Count -ne 8) { throw 'Time settings statements are unavailable.' }
$testSteps = [scriptblock]::Create(($timeStatements.Extent.Text -join "`n"))

function Get-ConfigValue ($Map, $Keys) { $Map[$Keys[0]] }
function Get-TimeZone { [pscustomobject]@{ Id = $script:zone } }
function Set-TimeZone ($Id) { $script:zoneWrites++; $script:zone = $Id }
function Get-Item ($LiteralPath) {
    if ($LiteralPath -ne 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation') { throw 'Unexpected registry path' }
    $key = [pscustomobject]@{}
    $key | Add-Member ScriptMethod GetValueNames { if ($null -ne $script:rtc) { 'RealTimeIsUniversal' } }
    $key | Add-Member ScriptMethod GetValueKind { $script:rtcKind }
    $key | Add-Member ScriptMethod GetValue { $script:rtc }
    $key | Add-Member ScriptMethod Dispose {}
    $key
}
function New-ItemProperty ($LiteralPath, $Name, $PropertyType, $Value, [switch]$Force) {
    if ($LiteralPath -ne 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -or
        $Name -ne 'RealTimeIsUniversal' -or $PropertyType -ne 'DWord') { throw 'Unexpected registry write' }
    $script:rtcWrites++
    $script:rtc = $Value
    $script:rtcKind = [Microsoft.Win32.RegistryValueKind]::DWord
}
function Invoke-Step ($Name, $SkipReason, $Tag, [scriptblock]$Verify, [scriptblock]$Action) {
    if ($SkipReason) { return }
    if ($script:verifyMode) {
        $result = & $Verify
        $script:observations[$Tag] = $result.Ok
    } else { & $Action }
}
function Invoke-Fixture ($Config, [switch]$NoReboot) { & $testSteps }

$script:zone = 'UTC'
$script:rtc = $null
$script:zoneWrites = $script:rtcWrites = 0
$script:verifyMode = $false
Invoke-Fixture @{}
if ($script:zoneWrites -or $script:rtcWrites) { throw 'Omitted keys must not write anything.' }

$desired = @{time_zone = 'Central Europe Standard Time'; rtc_clock = 'utc'}
$script:verifyMode = $true
$script:observations = @{}
Invoke-Fixture $desired
if ($script:observations.Count -ne 2 -or $script:observations['time_zone'] -ne $false -or
    $script:observations['rtc_clock'] -ne $false -or $script:zoneWrites -or $script:rtcWrites) { throw 'Verify must observe both mismatches without writes.' }

$script:verifyMode = $false
$refused = $false
try { Invoke-Fixture @{rtc_clock = 'utc'} } catch { $refused = $_.Exception.Message -like '*requires -NoReboot*' }
if (-not $refused -or $script:rtcWrites) { throw 'RTC changes must require -NoReboot.' }
Invoke-Fixture $desired -NoReboot -WarningAction SilentlyContinue
Invoke-Fixture $desired -NoReboot
if ($script:zoneWrites -ne 1 -or $script:rtcWrites -ne 1 -or $script:rtc -ne 1) { throw 'Apply must read back each setting and be idempotent.' }

Invoke-Fixture @{rtc_clock = 'localtime'} -NoReboot
if ($script:rtcWrites -ne 2 -or $script:rtc -ne 0 -or $script:zoneWrites -ne 1) { throw 'RTC rollback must not change the time zone.' }
Write-Output 'Time settings regression checks passed.'
