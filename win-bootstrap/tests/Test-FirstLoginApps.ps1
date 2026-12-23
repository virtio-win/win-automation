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

function Get-InvokeStepCommand($NamePattern) {
    $found = @($ast.EndBlock.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq 'Invoke-Step' -and
        $node.Extent.Text -match $NamePattern
    }, $true))
    if ($found.Count -ne 1) { throw "Expected exactly one Invoke-Step matching '$NamePattern' in the engine." }
    $found[0]
}

function Get-FunctionDefinitionAst($Name) {
    $found = @($ast.EndBlock.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq $Name
    }, $true))
    if ($found.Count -ne 1) { throw "Expected exactly one function '$Name' in the engine." }
    $found[0]
}

function Get-CommandAstNamed($Root, $Name) {
    @($Root.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq $Name
    }, $true))
}

function Get-FunctionAssignmentStatement($FunctionAst, $Name) {
    $found = @($FunctionAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $node.Left.VariablePath.UserPath -eq $Name
    }, $true))
    if ($found.Count -ne 1) { throw "Expected exactly one '$Name' assignment in $($FunctionAst.Name)." }
    $found[0]
}

function Get-StepArgument($Command, [string]$ParameterName) {
    $elements = @($Command.CommandElements)
    for ($i = 0; $i -lt $elements.Count; $i++) {
        $element = $elements[$i]
        if ($element -is [System.Management.Automation.Language.CommandParameterAst] -and
            $element.ParameterName -eq $ParameterName) {
            if ($i + 1 -ge $elements.Count) { return $null }
            return $elements[$i + 1]
        }
    }
    return $null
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
    # Mirrors the engine's Get-ConfigValue, including preserving 0/1-element
    # arrays so the platforms predicate can read .Count under StrictMode.
    $current = $Map
    $resolved = $true
    foreach ($segment in $Path) {
        if ($current -isnot [System.Collections.IDictionary] -or -not $current.Contains($segment)) {
            $resolved = $false
            break
        }
        $current = $current[$segment]
    }
    if (-not $resolved -or $null -eq $current) {
        $current = $Default
    }
    if ($current -is [array]) {
        return , $current
    }
    return $current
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
# Fixed architecture for the platform-filter probes; the engine resolves the
# real value from $env:PROCESSOR_ARCHITECTURE at runtime.
$Arch = 'x64'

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

# Platform filtering mirrors the machine-level install step: a user-scope app
# whose platforms exclude the current architecture must not be scheduled into
# the first-login task, while matching or unrestricted apps stay.
$apps = @(
    @{ id = 'Vendor.UserAppArmOnly'; scope = 'user'; platforms = @('arm64') },
    @{ id = 'Vendor.UserAppX64'; scope = 'user'; platforms = @('x64') },
    @{ id = 'Vendor.UserAppAnyArch'; scope = 'user' }
)
$appsDisabled = $false
$captured = & $selectionProbe
$selected = @($captured)
if ($selected.Count -ne 2 -or
    $selected[0].Id -ne 'Vendor.UserAppX64' -or
    $selected[1].Id -ne 'Vendor.UserAppAnyArch') {
    throw 'The first-login selection must exclude apps whose platforms do not include $Arch.'
}

# When every user-scope app is excluded by platforms, the selection is empty
# and the skip chain reports the no-user-apps reason.
$apps = @(
    @{ id = 'Vendor.UserAppArmOnly'; scope = 'user'; platforms = @('arm64') }
)
$captured = & $selectionProbe
if ($null -ne $captured -and @($captured).Count -ne 0) {
    throw 'An app excluded by platforms must yield an empty selection.'
}
$skipProbe = [scriptblock]::Create($selectionStatement.Extent.Text + "`n" + $skipStatement.Extent.Text + "`n" + '$firstLoginSkip')
$capturedSkip = & $skipProbe
if ($capturedSkip -ne "no 'scope: user' apps configured") {
    throw "A platform-excluded user-scope app must report the no-user-apps skip reason, got '$capturedSkip'."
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

# ---------------------------------------------------------------------------
# Stale first-login task cleanup when apps.disabled is set after an earlier run
# ---------------------------------------------------------------------------
$cleanupStep = Get-InvokeStepCommand 'Clean up stale first-login setup'
$cleanupSkipAst = Get-StepArgument $cleanupStep 'SkipReason'
$cleanupVerifyAst = Get-StepArgument $cleanupStep 'Verify'
$cleanupActionAst = Get-StepArgument $cleanupStep 'Action'
if (-not $cleanupSkipAst -or -not $cleanupVerifyAst -or -not $cleanupActionAst) {
    throw 'The stale first-login cleanup step must define SkipReason, Verify, and Action blocks.'
}
# The pin lives in a function so the regression probes below can exercise the
# pin itself, not only the engine's current skip expression.
function Assert-CleanupSkipPurity($SkipAst) {
    # Allowlist purity pin: Invoke-Step evaluates the skip expression even under
    # -Verify, before its VerifyMode guard, so the skip may only invoke read-only
    # commands. Control flow, string returns, and variable references are fine;
    # every CommandAst must be one of these. Dynamic invocation is reported as a
    # synthetic name so it cannot slip past the allowlist. The read-only contract
    # also excludes assignments and increment/decrement operators, which mutate
    # state without appearing as commands.
    $cleanupSkipCommands = @($SkipAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst]
    }, $true) | ForEach-Object {
        $commandName = $_.GetCommandName()
        if ([string]::IsNullOrEmpty($commandName)) { '<dynamic command>' } else { $commandName }
    } | Sort-Object -Unique)
    $allowedCleanupSkipCommands = @('Get-ScheduledTask', 'Test-Path')
    $unexpectedCleanupSkipCommands = @($cleanupSkipCommands | Where-Object { $allowedCleanupSkipCommands -notcontains $_ })
    if ($unexpectedCleanupSkipCommands.Count -ne 0) {
        throw "The cleanup skip expression must stay read-only because Invoke-Step evaluates it even during -Verify; allowed commands are $($allowedCleanupSkipCommands -join ', '), but found: $($unexpectedCleanupSkipCommands -join ', ')."
    }
    # CommandAst allowlisting cannot see .NET method invocations: [IO.File]::Delete()
    # and $task.Unregister() are InvokeMemberExpressionAst nodes, not commands, so
    # they would bypass the allowlist above. Reject them outright.
    $cleanupSkipMemberCalls = @($SkipAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]
    }, $true) | ForEach-Object { $_.Extent.Text })
    if ($cleanupSkipMemberCalls.Count -ne 0) {
        throw "The cleanup skip expression must stay read-only because Invoke-Step evaluates it even during -Verify; .NET method invocations are not allowed, but found: $($cleanupSkipMemberCalls -join ', ')."
    }
    # Redirections are a third bypass: `1 > file` is a FileRedirectionAst rather
    # than a CommandAst or InvokeMemberExpressionAst. The read-only contract covers
    # redirections too, so reject any such node.
    $cleanupSkipRedirections = @($SkipAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FileRedirectionAst]
    }, $true) | ForEach-Object { $_.Extent.Text })
    if ($cleanupSkipRedirections.Count -ne 0) {
        throw "The cleanup skip expression must stay read-only because Invoke-Step evaluates it even during -Verify; file redirections are not allowed, but found: $($cleanupSkipRedirections -join ', ')."
    }
    # Assignments are a fourth bypass: `$env:X = '1'` and `$global:X = 1` are
    # AssignmentStatementAst nodes, not commands, so the allowlist cannot see
    # them. The read-only contract excludes assignments too, so reject any such
    # node.
    $cleanupSkipAssignments = @($SkipAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst]
    }, $true) | ForEach-Object { $_.Extent.Text })
    if ($cleanupSkipAssignments.Count -ne 0) {
        throw "The cleanup skip expression must stay read-only because Invoke-Step evaluates it even during -Verify; assignments are not allowed, but found: $($cleanupSkipAssignments -join ', ')."
    }
    # Increment/decrement is a fifth bypass: `$script:X++` is a
    # UnaryExpressionAst, not an AssignmentStatementAst, so the assignment check
    # cannot see it. Reject only the four mutating token kinds; other unary
    # operators such as -not are read-only and must keep passing. PowerShell 5.1
    # has no dedicated prefix token kinds: the generic PlusPlus and MinusMinus
    # kinds cover the prefix forms too.
    $cleanupSkipMutations = @($SkipAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.UnaryExpressionAst] -and
        $node.TokenKind -in @(
            [System.Management.Automation.Language.TokenKind]::PlusPlus,
            [System.Management.Automation.Language.TokenKind]::PostfixPlusPlus,
            [System.Management.Automation.Language.TokenKind]::MinusMinus,
            [System.Management.Automation.Language.TokenKind]::PostfixMinusMinus
        )
    }, $true) | ForEach-Object { $_.Extent.Text })
    if ($cleanupSkipMutations.Count -ne 0) {
        throw "The cleanup skip expression must stay read-only because Invoke-Step evaluates it even during -Verify; increment/decrement operators are not allowed, but found: $($cleanupSkipMutations -join ', ')."
    }
}

# Regression cases for the pin itself, not the engine: the real skip uses -not
# and must pass, while synthetic skips with a scoped assignment or an increment
# must fail even though neither contains a CommandAst.
function ConvertTo-ScriptBlockAst($Text) {
    $parseTokens = $null
    $parseErrors = $null
    $parsed = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$parseTokens, [ref]$parseErrors)
    if ($parseErrors) { throw ($parseErrors -join "`n") }
    $parsed
}
function Get-CleanupSkipPurityError($SkipAst) {
    try {
        Assert-CleanupSkipPurity $SkipAst
    } catch {
        return $_.Exception.Message
    }
    return $null
}
$cleanupSkipPurityError = Get-CleanupSkipPurityError $cleanupSkipAst
if ($null -ne $cleanupSkipPurityError) {
    throw "The real cleanup skip expression must satisfy the read-only pin: $cleanupSkipPurityError"
}
$assignmentSkipAst = ConvertTo-ScriptBlockAst '{ $env:WIN_BOOTSTRAP_PURITY_PROBE = "1"; return $null }'
$assignmentSkipError = Get-CleanupSkipPurityError $assignmentSkipAst
if ($assignmentSkipError -notlike '*assignments are not allowed*') {
    throw 'The cleanup skip purity pin must reject a scoped assignment.'
}
$incrementSkipAst = ConvertTo-ScriptBlockAst '{ $script:WIN_BOOTSTRAP_PURITY_PROBE++; return $null }'
$incrementSkipError = Get-CleanupSkipPurityError $incrementSkipAst
if ($incrementSkipError -notlike '*increment/decrement operators are not allowed*') {
    throw 'The cleanup skip purity pin must reject an increment expression.'
}
$prefixIncrementSkipAst = ConvertTo-ScriptBlockAst '{ ++$script:WIN_BOOTSTRAP_PURITY_PROBE; return $null }'
$prefixIncrementSkipError = Get-CleanupSkipPurityError $prefixIncrementSkipAst
if ($prefixIncrementSkipError -notlike '*increment/decrement operators are not allowed*') {
    throw 'The cleanup skip purity pin must reject a prefix increment expression.'
}
if ($cleanupActionAst.Extent.Text -notmatch 'Unregister-ScheduledTask' -or
    $cleanupActionAst.Extent.Text -notmatch 'Remove-Item') {
    throw 'The cleanup action must unregister the stale task and remove its generated script.'
}
function ConvertTo-StepProbeText($ScriptBlockAst) {
    # A script block literal's extent is exactly '{ body }'. Strip the
    # delimiters so [scriptblock]::Create executes the body statements
    # instead of evaluating a nested script block literal. (.Body is not
    # used: under Set-StrictMode -Version Latest, Windows PowerShell 5.1
    # cannot read that property through the adapted AST object.)
    $text = $ScriptBlockAst.Extent.Text.Trim()
    if ($text.StartsWith('{') -and $text.EndsWith('}')) {
        $text = $text.Substring(1, $text.Length - 2)
    }
    return $text
}

$cleanupSkipProbe = [scriptblock]::Create((ConvertTo-StepProbeText $cleanupSkipAst))
$cleanupVerifyProbe = [scriptblock]::Create((ConvertTo-StepProbeText $cleanupVerifyAst))
$cleanupActionProbe = [scriptblock]::Create((ConvertTo-StepProbeText $cleanupActionAst))

# Reuse the engine's own first-login artifact helper so the probes verify the
# real composition rather than a test-local guess. Both the registration
# function and the cleanup step must reference the shared helper; otherwise a
# Register-side rename could silently leave the cleanup on stale paths.
$artifactHelperAst = Get-FunctionDefinitionAst 'Get-FirstLoginArtifact'
$artifactHelperProbe = [scriptblock]::Create($artifactHelperAst.Extent.Text)
. $artifactHelperProbe
$artifactProbe = Get-FirstLoginArtifact -UserName 'alice'
$expectedTaskName = 'win-bootstrap-first-login-alice'
$expectedBaseDir = 'C:\ProgramData\win-bootstrap'
$expectedScriptPath = Join-Path $expectedBaseDir 'first-login-alice.ps1'
$expectedLogPath = Join-Path $expectedBaseDir 'first-login-alice.log'
$expectedMarkerPath = Join-Path $expectedBaseDir 'first-login-alice.done'
if ($artifactProbe.TaskName -ne $expectedTaskName -or
    $artifactProbe.BaseDirectory -ne $expectedBaseDir -or
    $artifactProbe.ScriptPath -ne $expectedScriptPath -or
    $artifactProbe.LogPath -ne $expectedLogPath -or
    $artifactProbe.MarkerPath -ne $expectedMarkerPath) {
    throw 'Get-FirstLoginArtifact must preserve the first-login task/script/log/marker composition.'
}

# The scheduling step's Verify block must use the same helper. An inline
# task-name composition there would keep reporting NOT APPLIED after a helper
# rename even though registration and cleanup moved to the shared source.
$schedulingStep = Get-InvokeStepCommand "Schedule first-login setup for local user '"
$schedulingVerifyAst = Get-StepArgument $schedulingStep 'Verify'
if (-not $schedulingVerifyAst) {
    throw 'The first-login scheduling step must define a Verify block.'
}
if (@(Get-CommandAstNamed $schedulingVerifyAst 'Get-FirstLoginArtifact').Count -ne 1) {
    throw 'The first-login scheduling verify block must obtain its task name from Get-FirstLoginArtifact.'
}
# Execute the Verify body against controlled helper/task/marker values. The
# helper's TaskName deliberately differs from BaseDirectory and MarkerPath, so
# a future switch to either property is caught by the captured task argument.
$schedulingVerifyProbe = [scriptblock]::Create(@'
function Get-FirstLoginArtifact {
    param([string]$UserName)
    $script:SchedulingVerifyHelperCalls++
    [pscustomobject]@{
        TaskName      = 'probe-task-name'
        BaseDirectory = 'C:\probe-base-directory'
        MarkerPath    = 'C:\probe-marker-path'
    }
}
function Get-ScheduledTask {
    [CmdletBinding()]
    param([string]$TaskName)
    $script:SchedulingVerifyTaskName = $TaskName
    if ($script:SchedulingVerifyTaskExists) {
        [pscustomobject]@{ TaskName = $TaskName }
    }
}
function Test-Path {
    [CmdletBinding()]
    param([string]$LiteralPath)
    $script:SchedulingVerifyMarkerPath = $LiteralPath
    $script:SchedulingVerifyMarkerExists
}
$userName = 'alice'
'@ + "`n" + (ConvertTo-StepProbeText $schedulingVerifyAst))
$script:SchedulingVerifyHelperCalls = 0
$script:SchedulingVerifyTaskName = $null
$script:SchedulingVerifyMarkerPath = $null
$script:SchedulingVerifyTaskExists = $false
$script:SchedulingVerifyMarkerExists = $false
$schedulingVerifyResult = & $schedulingVerifyProbe
if ($script:SchedulingVerifyHelperCalls -ne 1) {
    throw 'The first-login scheduling verify block must call Get-FirstLoginArtifact exactly once.'
}
if ($script:SchedulingVerifyTaskName -ne 'probe-task-name') {
    throw "The scheduling verify must pass the helper's TaskName to Get-ScheduledTask, not BaseDirectory or MarkerPath; got '$($script:SchedulingVerifyTaskName)'."
}
if ($script:SchedulingVerifyMarkerPath -ne 'C:\probe-marker-path') {
    throw "The scheduling verify must test the helper's MarkerPath for completion; got '$($script:SchedulingVerifyMarkerPath)'."
}
if ($schedulingVerifyResult.Ok -or $schedulingVerifyResult.Detail -ne "task 'probe-task-name' does not exist yet") {
    throw 'The scheduling verify must report the not-yet-applied state when neither task nor completion marker exists.'
}
$script:SchedulingVerifyMarkerExists = $true
$schedulingCompletedResult = & $schedulingVerifyProbe
if (-not $schedulingCompletedResult.Ok -or $schedulingCompletedResult.Detail -ne "first-login setup for 'alice' already completed") {
    throw 'The scheduling verify must treat the completion marker as a successfully completed first-login setup.'
}
$script:SchedulingVerifyMarkerExists = $false
$script:SchedulingVerifyTaskExists = $true
$schedulingTaskResult = & $schedulingVerifyProbe
if (-not $schedulingTaskResult.Ok -or $schedulingTaskResult.Detail -ne "task 'probe-task-name' is already scheduled") {
    throw 'The scheduling verify must preserve the task-scheduled result when the completion marker is absent.'
}

$registerFunctionAst = Get-FunctionDefinitionAst 'Register-FirstLoginTask'
if (@(Get-CommandAstNamed $registerFunctionAst 'Get-FirstLoginArtifact').Count -ne 1) {
    throw 'Register-FirstLoginTask must obtain its task/script/marker paths from Get-FirstLoginArtifact.'
}
# Execute the registration's own composition assignments so a Register-side
# change to any task/script/log/marker value is caught, not just removal of the
# helper call.
$registerCompositionProbe = [scriptblock]::Create(
    (Get-FunctionAssignmentStatement $registerFunctionAst 'artifact').Extent.Text + "`n" +
    (Get-FunctionAssignmentStatement $registerFunctionAst 'taskName').Extent.Text + "`n" +
    (Get-FunctionAssignmentStatement $registerFunctionAst 'baseDir').Extent.Text + "`n" +
    (Get-FunctionAssignmentStatement $registerFunctionAst 'scriptPath').Extent.Text + "`n" +
    (Get-FunctionAssignmentStatement $registerFunctionAst 'logPath').Extent.Text + "`n" +
    (Get-FunctionAssignmentStatement $registerFunctionAst 'markerPath').Extent.Text + "`n" +
    '[pscustomobject]@{ TaskName = $taskName; BaseDirectory = $baseDir; ScriptPath = $scriptPath; LogPath = $logPath; MarkerPath = $markerPath }'
)
$UserName = 'alice'
$registerComposition = & $registerCompositionProbe
if ($registerComposition.TaskName -ne $expectedTaskName -or
    $registerComposition.BaseDirectory -ne $expectedBaseDir -or
    $registerComposition.ScriptPath -ne $expectedScriptPath -or
    $registerComposition.LogPath -ne $expectedLogPath -or
    $registerComposition.MarkerPath -ne $expectedMarkerPath) {
    throw 'Register-FirstLoginTask must derive its task/script/log/marker paths from Get-FirstLoginArtifact.'
}
$cleanupArtifactAssignment = Get-AssignmentStatement 'firstLoginArtifact'
if (@(Get-CommandAstNamed $cleanupArtifactAssignment 'Get-FirstLoginArtifact').Count -ne 1) {
    throw 'The stale first-login cleanup must obtain its task/script/marker paths from Get-FirstLoginArtifact.'
}

$cleanupFixtureProbe = [scriptblock]::Create(
    $cleanupArtifactAssignment.Extent.Text + "`n" +
    (Get-AssignmentStatement 'firstLoginTaskName').Extent.Text + "`n" +
    (Get-AssignmentStatement 'firstLoginScriptPath').Extent.Text + "`n" +
    (Get-AssignmentStatement 'firstLoginMarkerPath').Extent.Text
)
$userName = 'alice'
. $cleanupFixtureProbe
if ($firstLoginTaskName -ne $expectedTaskName -or
    $firstLoginScriptPath -ne $expectedScriptPath -or
    $firstLoginMarkerPath -ne $expectedMarkerPath) {
    throw 'The cleanup step must mirror Register-FirstLoginTask task/script/marker composition.'
}
$script:ExpectedMarkerPath = $firstLoginMarkerPath

# Mock every mutating/environment-dependent command used by the extracted
# blocks; no real scheduled task or file is touched.
$script:CleanupCalls = [System.Collections.Generic.List[object]]::new()
$script:TaskExists = $false
$script:MarkerExists = $false
$script:UnregisterFails = $false

function Get-ScheduledTask {
    [CmdletBinding()]
    param([string]$TaskName)
    if ($script:TaskExists) {
        [pscustomobject]@{ TaskName = $TaskName; State = 'Ready' }
    } else {
        $null
    }
}

function Test-Path {
    [CmdletBinding()]
    param([string]$Path)
    if ($Path -eq $script:ExpectedMarkerPath) { return $script:MarkerExists }
    return $false
}

function Unregister-ScheduledTask {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$TaskName)
    $script:CleanupCalls.Add([pscustomobject]@{ Command = 'Unregister-ScheduledTask'; TaskName = $TaskName })
    if ($script:UnregisterFails) {
        # Simulate a cmdlet non-terminating error. The action's
        # -ErrorAction Stop escalates this Write-Error at the call site.
        # A literal `throw` here would be terminating regardless of the
        # caller's -ErrorAction and would not distinguish Stop from the old
        # SilentlyContinue behavior.
        Write-Error 'Simulated Unregister-ScheduledTask failure.'
    }
}

function Remove-Item {
    [CmdletBinding()]
    param([string]$Path, [switch]$Force)
    $script:CleanupCalls.Add([pscustomobject]@{ Command = 'Remove-Item'; Path = $Path })
}

# (a) appsDisabled + task exists + marker absent: cleanup runs with the
# expected task name and generated script path.
$appsDisabled = $true
$script:TaskExists = $true
$script:MarkerExists = $false
$script:CleanupCalls.Clear()
$cleanupReason = & $cleanupSkipProbe
if ($null -ne $cleanupReason) {
    throw "An incomplete stale first-login task must not be skipped, got '$cleanupReason'."
}
$cleanupMessages = @(& $cleanupActionProbe *>&1 | ForEach-Object { $_.ToString() })
$unregisterCalls = @($script:CleanupCalls | Where-Object { $_.Command -eq 'Unregister-ScheduledTask' })
$removeCalls = @($script:CleanupCalls | Where-Object { $_.Command -eq 'Remove-Item' })
if ($unregisterCalls.Count -ne 1 -or $unregisterCalls[0].TaskName -ne $expectedTaskName) {
    throw 'The cleanup action must unregister the stale first-login task with the expected name.'
}
if ($removeCalls.Count -ne 1 -or $removeCalls[0].Path -ne $expectedScriptPath) {
    throw 'The cleanup action must remove the generated first-login script with the expected path.'
}
$expectedCleanupMessage = "Removed stale first-login task '$expectedTaskName' and script '$expectedScriptPath'."
if ($cleanupMessages -notcontains $expectedCleanupMessage) {
    throw 'The cleanup action must report the successful stale task and script removal.'
}

# (b) marker present: the completed task is a harmless no-op, so the step
# skips and the action must not mutate anything even if invoked directly.
$script:TaskExists = $true
$script:MarkerExists = $true
$script:CleanupCalls.Clear()
$cleanupReason = & $cleanupSkipProbe
if (-not $cleanupReason) {
    throw 'A completed first-login task must be skipped.'
}
& $cleanupActionProbe
if ($script:CleanupCalls.Count -ne 0) {
    throw 'The cleanup action must not mutate a completed first-login task.'
}

# (c) task absent: nothing to clean up.
$script:TaskExists = $false
$script:MarkerExists = $false
$script:CleanupCalls.Clear()
$cleanupReason = & $cleanupSkipProbe
if (-not $cleanupReason) {
    throw 'A missing first-login task must be skipped.'
}
& $cleanupActionProbe
if ($script:CleanupCalls.Count -ne 0) {
    throw 'The cleanup action must not mutate when the first-login task is absent.'
}

# (d) apps.disabled not set: the scheduling step owns the task, cleanup skips.
$appsDisabled = $false
$script:TaskExists = $true
$script:MarkerExists = $false
$script:CleanupCalls.Clear()
$cleanupReason = & $cleanupSkipProbe
if (-not $cleanupReason) {
    throw 'Cleanup must be skipped when apps.disabled is not set.'
}
& $cleanupActionProbe
if ($script:CleanupCalls.Count -ne 0) {
    throw 'The cleanup action must not mutate when apps.disabled is not set.'
}

# (e) unregister failure: the action must surface the error and stop before
# removing the generated script.
$appsDisabled = $true
$script:TaskExists = $true
$script:MarkerExists = $false
$script:CleanupCalls.Clear()
$script:UnregisterFails = $true
$cleanupFailure = $null
try {
    & $cleanupActionProbe
}
catch {
    $cleanupFailure = $_
}
finally {
    $script:UnregisterFails = $false
}
if ($null -eq $cleanupFailure) {
    throw 'A failed stale-task unregister must surface from the cleanup action.'
}
if ($cleanupFailure.Exception.Message -notlike '*Simulated Unregister-ScheduledTask failure*') {
    throw "The cleanup action surfaced an unexpected error: $cleanupFailure"
}
$unregisterCalls = @($script:CleanupCalls | Where-Object { $_.Command -eq 'Unregister-ScheduledTask' })
$removeCalls = @($script:CleanupCalls | Where-Object { $_.Command -eq 'Remove-Item' })
if ($unregisterCalls.Count -ne 1 -or $unregisterCalls[0].TaskName -ne $expectedTaskName) {
    throw 'The failing cleanup probe must attempt the expected stale-task unregister once.'
}
if ($removeCalls.Count -ne 0) {
    throw 'A failed unregister must leave the generated first-login script in place.'
}

# The verify block is read-only and reports the stale task's existence/state.
$appsDisabled = $true
$script:TaskExists = $true
$script:MarkerExists = $false
$script:CleanupCalls.Clear()
$verifyResult = & $cleanupVerifyProbe
if (-not $verifyResult -or
    $verifyResult.Detail -notmatch [regex]::Escape($expectedTaskName) -or
    $verifyResult.Detail -notmatch 'Ready') {
    throw 'The cleanup verify block must report the stale task and its state.'
}
if ($script:CleanupCalls.Count -ne 0) {
    throw 'The cleanup verify block must stay read-only.'
}

Write-Output 'First-login app scheduling regression checks passed.'
