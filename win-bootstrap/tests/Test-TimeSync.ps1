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
    ($_.Left.VariablePath.UserPath -in @('timeSyncPeers', 'timeSyncSkip'))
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
        Mutations = @()
        W32tmCalls = @()
        Skipped = $false
    }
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
        & $Action
    }
}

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

Write-Output 'Time sync regression checks passed.'
