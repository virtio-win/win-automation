# Isolated regression checks for the standalone engine's time_sync step.
# Run with pwsh -NoProfile -File win-bootstrap/tests/Test-TimeSync.ps1.
# Everything the step touches - the W32Time service, its registry parameters
# and w32tm.exe - is mocked, so the file runs on any PowerShell host.
$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path $PSScriptRoot) 'win-bootstrap.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw ($errors -join "`n") }

# Extract the real Get-TimeSyncState/Wait-TimeSyncPeer functions and the
# time_sync step call and run them against mocked cmdlets, the same way
# Test-TimeSettings.ps1 exercises the time_zone and rtc_clock steps.
$timeSyncStatements = @($ast.EndBlock.Statements | Where-Object {
    ($_.Extent.Text -like 'Invoke-Step *' -and $_.Extent.Text -match "-Tag 'time_sync'") -or
    ($_.Name -in @('Get-TimeSyncState', 'Wait-TimeSyncPeer')) -or
    ($_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $_.Left.VariablePath.UserPath -in @('timeSyncPeers', 'timeSyncSkip'))
})
if ($timeSyncStatements.Count -ne 5) { throw 'Time sync statements are unavailable.' }
$timeSyncSteps = [scriptblock]::Create(($timeSyncStatements.Extent.Text -join "`n"))

$script:peer = 'ntp.corp.example'
$script:peerList = "$($script:peer),0x8"

function Reset-TimeSyncFixture {
    # Windows 11 out of the box: W32Time is trigger-start (Manual start type)
    # and falls back to Local CMOS Clock with the stock time.windows.com setup.
    $script:fixture = @{
        Status = 'Stopped'
        StartType = 'Manual'
        Type = 'NT5DS'
        NtpServer = 'time.windows.com,0x9'
        SourcePolls = 0
        # /query /source answers with the configured peer only after this many
        # polls, to model a first sync that is still in flight after a reboot.
        SourceConvergeAfter = 0
        # Failure-injection knobs for the negative scenarios; the defaults
        # keep the happy-path mocks succeeding.
        SetServiceThrows = $false
        ResyncExitCode = 0
        Mutations = @()
        W32tmCalls = @()
        Skipped = $false
    }
    # Mirrors the engine's $script:StepResults so the negative scenarios can
    # assert how Invoke-Step records a failed action.
    $script:stepResults = @()
}

function Get-ConfigValue ($Map, $Path, $Default) {
    $node = $Map
    foreach ($key in $Path) {
        if ($null -eq $node) { return $Default }
        $node = $node[$key]
    }
    if ($null -eq $node) { $Default } else { $node }
}

function Get-Service {
    param([string]$Name, $ErrorAction)
    if ($Name -ne 'w32time') { throw "Unexpected service '$Name'." }
    [pscustomobject]@{ Name = $Name; Status = $script:fixture.Status; StartType = $script:fixture.StartType }
}

function Set-Service {
    param([string]$Name, [string]$StartupType, $ErrorAction)
    if ($Name -ne 'w32time' -or $StartupType -ne 'Automatic') { throw 'Unexpected Set-Service call.' }
    # Models a machine whose W32Time service object is missing: the start-type
    # pin fails before it mutates anything.
    if ($script:fixture.SetServiceThrows) { throw "Cannot find any service with service name 'w32time'." }
    $script:fixture.Mutations += "set-startup:$Name=$StartupType"
    $script:fixture.StartType = $StartupType
}

function Restart-Service {
    param([string]$Name, [switch]$Force, $ErrorAction)
    $script:fixture.Mutations += "restart:$Name"
}

function Start-Service {
    param([string]$Name, $ErrorAction)
    $script:fixture.Mutations += "start:$Name"
    $script:fixture.Status = 'Running'
}

function Get-ItemProperty {
    param([string]$LiteralPath, $ErrorAction)
    if ($LiteralPath -ne 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters') { throw 'Unexpected registry path.' }
    [pscustomobject]@{ Type = $script:fixture.Type; NtpServer = $script:fixture.NtpServer }
}

function Start-Sleep { param([int]$Seconds) }

function w32tm.exe {
    param([Parameter(ValueFromRemainingArguments = $true)] [string[]]$Arguments)
    $invocation = $Arguments -join ' '
    $script:fixture.W32tmCalls += $invocation
    $global:LASTEXITCODE = 0
    if ($invocation -like '/config *') {
        $script:fixture.Mutations += 'w32tm:config'
        $script:fixture.Type = 'NTP'
        $script:fixture.NtpServer = $script:peerList
        return @('The command completed successfully.')
    }
    if ($invocation -eq '/query /source') {
        $script:fixture.SourcePolls++
        if ($script:fixture.SourcePolls -gt $script:fixture.SourceConvergeAfter) { return @($script:peerList) }
        return @('Local CMOS Clock')
    }
    if ($invocation -eq '/query /status') { return @('Stratum: 3 (Secondary reference).') }
    if ($invocation -eq '/resync /rediscover') {
        $script:fixture.Mutations += 'w32tm:resync'
        $global:LASTEXITCODE = $script:fixture.ResyncExitCode
        if ($script:fixture.ResyncExitCode -ne 0) {
            return @('The computer did not resync because no time data was available.')
        }
        return @('The command completed successfully.')
    }
    throw "Unexpected w32tm invocation: $invocation"
}

function Invoke-Step ($Name, $SkipReason, $Tag, [scriptblock]$Verify, [scriptblock]$Action) {
    if ($SkipReason) { $script:fixture.Skipped = $true; return }
    if ($script:verifyMode) {
        $script:verifyResult = & $Verify
    }
    else {
        # Mirrors the engine: an action error is caught and recorded as a
        # FAILED step result (Step/Status/Detail) instead of propagating.
        try {
            & $Action
            $script:stepResults += [pscustomobject]@{ Step = $Name; Status = 'OK'; Detail = '' }
        }
        catch {
            $script:stepResults += [pscustomobject]@{ Step = $Name; Status = 'FAILED'; Detail = $_.Exception.Message }
        }
    }
}

# & runs the extracted scriptblock in a child scope of this function, which
# is how its free $Config reference resolves to the parameter passed in here.
function Invoke-Fixture ($Config) { & $timeSyncSteps }

$config = @{ time_sync = @{ peers = @($script:peer) } }

# 1) No configured peers: the step must not touch W32Time at all.
Reset-TimeSyncFixture
$script:verifyMode = $false
Invoke-Fixture @{}
if (-not $script:fixture.Skipped -or $script:fixture.Mutations.Count -or $script:fixture.W32tmCalls.Count) {
    throw 'A machine without time_sync.peers must not touch W32Time.'
}

# 2) Fresh machine: apply must pin the automatic start type before it
#    configures, starts and resyncs the service.
Reset-TimeSyncFixture
Invoke-Fixture $config
if ($script:fixture.StartType -ne 'Automatic' -or $script:fixture.Status -ne 'Running' -or
    $script:fixture.Type -ne 'NTP' -or $script:fixture.NtpServer -ne $script:peerList) {
    throw 'Apply must configure and start W32Time.'
}
if ($script:fixture.Mutations.Count -ne 4 -or
    $script:fixture.Mutations[0] -ne 'set-startup:w32time=Automatic' -or
    $script:fixture.Mutations[1] -ne 'w32tm:config' -or
    $script:fixture.Mutations[2] -ne 'start:w32time' -or
    $script:fixture.Mutations[3] -ne 'w32tm:resync') {
    throw 'Apply must set the automatic start type before configuring, starting and resyncing W32Time.'
}
$configCall = @($script:fixture.W32tmCalls | Where-Object { $_ -like '/config *' })
if ($configCall.Count -ne 1 -or $configCall[0] -notlike "/config /manualpeerlist:$($script:peerList) *") {
    throw 'Apply must send the configured peers to w32tm /config.'
}
if ($script:stepResults.Count -ne 1 -or $script:stepResults[0].Status -ne 'OK') {
    throw 'Apply must record exactly one successful time_sync step.'
}

# 3) Trigger-start machine whose sync is otherwise already correct: apply
#    must still converge the start type without reconfiguring or resyncing.
Reset-TimeSyncFixture
$script:fixture.Status = 'Running'
$script:fixture.Type = 'NTP'
$script:fixture.NtpServer = $script:peerList
Invoke-Fixture $config
if ($script:fixture.Mutations.Count -ne 1 -or
    $script:fixture.Mutations[0] -ne 'set-startup:w32time=Automatic' -or
    $script:fixture.StartType -ne 'Automatic' -or
    @($script:fixture.W32tmCalls | Where-Object { $_ -notlike '/query *' }).Count) {
    throw 'Apply must converge the start type on an already-synced machine without touching its configuration.'
}
if ($script:stepResults.Count -ne 1 -or $script:stepResults[0].Status -ne 'OK') {
    throw 'An already-synced apply must record exactly one successful time_sync step.'
}

# 4) Idempotency: re-running apply with the start type already Automatic
#    must neither fail nor churn the configuration.
Reset-TimeSyncFixture
$script:fixture.Status = 'Running'
$script:fixture.Type = 'NTP'
$script:fixture.NtpServer = $script:peerList
$script:fixture.StartType = 'Automatic'
Invoke-Fixture $config
Invoke-Fixture $config
if ($script:fixture.Mutations.Count -ne 2 -or
    $script:fixture.StartType -ne 'Automatic' -or
    @($script:fixture.W32tmCalls | Where-Object { $_ -notlike '/query *' }).Count) {
    throw 'Re-applying on an automatic, synced machine must stay a harmless no-op.'
}
if ($script:stepResults.Count -ne 2 -or
    $script:stepResults[0].Status -ne 'OK' -or
    $script:stepResults[1].Status -ne 'OK') {
    throw 'Each idempotent apply must record one successful time_sync step.'
}

# 5) Verify must stay read-only: it only polls through the transient
#    not-yet-selected states until the peer is chosen.
Reset-TimeSyncFixture
$script:fixture.Status = 'Running'
$script:fixture.Type = 'NTP'
$script:fixture.NtpServer = $script:peerList
$script:fixture.SourceConvergeAfter = 2
$script:verifyMode = $true
$script:verifyResult = $null
Invoke-Fixture $config
if ($null -eq $script:verifyResult -or -not $script:verifyResult.Ok -or
    $script:fixture.Mutations.Count -or
    $script:fixture.StartType -ne 'Manual' -or
    @($script:fixture.W32tmCalls | Where-Object { $_ -notlike '/query *' }).Count) {
    throw 'Verify must converge the transient peer selection without mutating anything.'
}
if ($script:fixture.W32tmCalls.Count -ne 6) {
    throw 'Verify must poll source and status only until the peer is selected.'
}

# 6) Negative: a failing start-type pin (e.g. the W32Time service object is
#    missing) must abort the step as FAILED, recorded the way the engine
#    records step errors, before any peer configuration or resync happens.
Reset-TimeSyncFixture
$script:verifyMode = $false
$script:fixture.SetServiceThrows = $true
Invoke-Fixture $config
if ($script:stepResults.Count -ne 1 -or
    $script:stepResults[0].Step -ne 'Synchronize Windows Time with configured NTP peers' -or
    $script:stepResults[0].Status -ne 'FAILED' -or
    $script:stepResults[0].Detail -ne "Cannot find any service with service name 'w32time'.") {
    throw 'A failing start-type pin must be recorded as a step failure.'
}
if ($script:fixture.Mutations.Count -or $script:fixture.W32tmCalls.Count -or
    $script:fixture.StartType -ne 'Manual') {
    throw 'A failing start-type pin must abort the step before touching W32Time.'
}

# 7) Negative: a failing /resync must abort the step as FAILED with the
#    resync error before the 5x1s peer-poll loop runs. No /query call can
#    appear: the pre-config state check returns early on the registry
#    mismatch, and the poll loop is only reached after a successful resync.
Reset-TimeSyncFixture
$script:verifyMode = $false
$script:fixture.ResyncExitCode = 1
Invoke-Fixture $config
if ($script:stepResults.Count -ne 1 -or
    $script:stepResults[0].Status -ne 'FAILED' -or
    $script:stepResults[0].Detail -ne
    'W32Time resync failed: The computer did not resync because no time data was available.') {
    throw 'A failing resync must be recorded as a step failure.'
}
if ($script:fixture.Mutations.Count -ne 4 -or
    $script:fixture.Mutations[3] -ne 'w32tm:resync' -or
    @($script:fixture.W32tmCalls | Where-Object { $_ -like '/query *' }).Count) {
    throw 'A failing resync must abort the step before polling for peer selection.'
}

Write-Output 'Time sync regression checks passed.'
