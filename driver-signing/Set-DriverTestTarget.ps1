<#
.SYNOPSIS
Prepares public driver test trust or configures TESTSIGNING on a debug VM.
.DESCRIPTION
Standalone script. Use elevated PowerShell for changes on the approved debug VM.
Public trust installation, removal, and TestSigning are separate actions. No private key is
accepted and no restart is initiated.
.PARAMETER CertificateFile
The public DER .cer to trust in Root and TrustedPublisher.
.PARAMETER Scope
DebugTarget (default) trusts the signer for the local machine. Developer
trusts it only for the current user. Only applies to public trust actions.
.PARAMETER RemovePublicTrust
Remove only public trust recorded by the lab tools. Select by thumbprint or
choose from the list. Does not remove keys, files, or Windows boot settings.
.PARAMETER Thumbprint
Optional exact selector for removal of managed public trust.
.PARAMETER ExpectedThumbprint
Optional pin. Without it, confirm the displayed certificate interactively.
.PARAMETER ExpectedComputerName
Optional local computer name check for certificate import.
.PARAMETER TestSigning
Set TESTSIGNING On or Off for the current Windows boot entry, or use Status
to read that entry and Secure Boot without writing. A change takes effect
after a separately approved restart.
.EXAMPLE
.\Set-DriverTestTarget.ps1 -CertificateFile .\driver-test.cer -WhatIf
.EXAMPLE
.\Set-DriverTestTarget.ps1 -TestSigning On -WhatIf
.EXAMPLE
.\Set-DriverTestTarget.ps1 -TestSigning Status
.EXAMPLE
.\Set-DriverTestTarget.ps1 -RemovePublicTrust -WhatIf
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'InstallCertificate')]
    [ValidateNotNullOrEmpty()] [string] $CertificateFile,

    [Parameter(ParameterSetName = 'InstallCertificate')]
    [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $ExpectedThumbprint,

    [Parameter(ParameterSetName = 'InstallCertificate')]
    [Parameter(ParameterSetName = 'RemoveTrust')]
    [ValidateSet('Developer', 'DebugTarget')] [string] $Scope = 'DebugTarget',

    [Parameter(ParameterSetName = 'InstallCertificate')]
    [ValidateNotNullOrEmpty()] [string] $ExpectedComputerName,

    [Parameter(Mandatory = $true, ParameterSetName = 'RemoveTrust')]
    [switch] $RemovePublicTrust,

    [Parameter(ParameterSetName = 'RemoveTrust')]
    [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $Thumbprint,

    [Parameter(Mandatory = $true, ParameterSetName = 'TestSigning')]
    [ValidateSet('On', 'Off', 'Status')] [string] $TestSigning
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Public certificate validation and trust are local to this script so it can
# be copied to a debug VM without any other script files.
function Assert-DriverTestCertificate {
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [string] $ExpectedThumbprint,
        [switch] $AllowOutsideValidity
    )

    if ($ExpectedThumbprint -and $Certificate.Thumbprint -ine $ExpectedThumbprint) {
        throw 'Certificate thumbprint does not match the expected test identity.'
    }
    $now = [DateTime]::UtcNow
    # Removal may retire an expired identity. Signing and trust import may not.
    if (-not $AllowOutsideValidity -and
        ($now -lt $Certificate.NotBefore.ToUniversalTime() -or $now -ge $Certificate.NotAfter.ToUniversalTime())) {
        throw 'The test certificate is not currently valid.'
    }
    if ([Convert]::ToBase64String($Certificate.SubjectName.RawData) -cne
        [Convert]::ToBase64String($Certificate.IssuerName.RawData)) {
        throw 'Only a standalone, self-issued lab test certificate is supported by this installer.'
    }
    $ca = @($Certificate.Extensions | Where-Object {
        $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] -and
        $_.CertificateAuthority
    })
    $signingEku = @($Certificate.Extensions | Where-Object {
        $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]
    } | ForEach-Object { $_.EnhancedKeyUsages } | Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.3' })
    if ($ca.Count -ne 0 -or $signingEku.Count -eq 0) {
        throw 'A non-CA lab test certificate with the Code Signing EKU is required.'
    }
}

function Confirm-DriverTestCertificateChoice {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
          [string] $Action, [string] $Target)
    $choices = [System.Management.Automation.Host.ChoiceDescription[]] @(
        [System.Management.Automation.Host.ChoiceDescription]::new('&Yes', 'Use this certificate.'),
        [System.Management.Automation.Host.ChoiceDescription]::new('&No', 'Cancel without making changes.')
    )
    $detail = "$Action on $([Environment]::MachineName): $Target`nSubject: $($Certificate.Subject)`nThumbprint: $($Certificate.Thumbprint)`nExpires: $($Certificate.NotAfter.ToString('yyyy-MM-dd'))"
    return $Host.UI.PromptForChoice('Confirm lab test certificate', $detail, $choices, 1) -eq 0
}

function ConvertTo-DriverTestPublicCertificate {
    param(
        [Parameter(Mandatory = $true)] [byte[]] $Bytes,
        [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $ExpectedThumbprint
    )

    if ($Bytes.Length -gt 65536) { throw 'The public DER certificate exceeds 64 KiB.' }
    try { $type = [System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($Bytes) }
    catch { throw 'The input is not a supported public DER certificate.' }
    if ($type -ne [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert) {
        throw 'Only one public DER certificate is supported; private key containers are refused.'
    }
    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Bytes)
    try {
        if ($certificate.HasPrivateKey -or [Convert]::ToBase64String($certificate.RawData) -cne
            [Convert]::ToBase64String($Bytes)) {
            throw 'Only one public DER certificate is supported.'
        }
        Assert-DriverTestCertificate -Certificate $certificate -ExpectedThumbprint $ExpectedThumbprint
        return $certificate
    } catch {
        $certificate.Dispose()
        throw
    }
}

function Get-DriverTestPublicCertificateDigest {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha256.ComputeHash($Certificate.RawData)).Replace('-', '') }
    finally { $sha256.Dispose() }
}

function Get-DriverTestTrustMarker {
    param([string] $Location, [string] $StoreName, [string] $Digest)
    return "virtio-win DriverTestSigner v1:${Location}:${StoreName}:$Digest"
}

function Get-ExactDriverTestCertificate {
    param($Store, $Certificate)
    $encoded = [Convert]::ToBase64String($Certificate.RawData)
    foreach ($item in $Store.Certificates) {
        if ($item.Thumbprint -ieq $Certificate.Thumbprint -and
            [Convert]::ToBase64String($item.RawData) -ceq $encoded) { $item }
    }
}

function New-DriverTestTrustStore {
    param([string] $StoreName, [System.Security.Cryptography.X509Certificates.StoreLocation] $Location)
    [System.Security.Cryptography.X509Certificates.X509Store]::new($StoreName, $Location)
}

function Open-ExistingDriverTestTrustStore {
    param($Store)
    $flags = [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor
        [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    try { $Store.Open($flags); return $true }
    catch {
        if ($_.Exception.GetBaseException().HResult.ToString('X8') -notin @('80070002', '80092004')) { throw }
        return $false
    }
}

function Invoke-WithDriverTestTrustLock {
    param([System.Security.Cryptography.X509Certificates.StoreLocation] $Location, [scriptblock] $Action)
    $security = [Security.AccessControl.MutexSecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    if ($Location -eq 'LocalMachine') {
        $ids = @('S-1-5-18', 'S-1-5-32-544') # SYSTEM and built-in Administrators
        $name = 'Global\VirtioWin.DriverTestSignerTrust.v1.Machine'
    } else {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $ids = @($identity.User.Value) } finally { $identity.Dispose() }
        $name = "Global\VirtioWin.DriverTestSignerTrust.v1.$($ids[0])"
    }
    foreach ($sid in $ids) {
        $security.AddAccessRule([Security.AccessControl.MutexAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            [Security.AccessControl.MutexRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow))
    }
    $created = $false
    $mutex = if ($PSVersionTable.PSEdition -eq 'Core') {
        [Threading.MutexAcl]::Create($false, $name, [ref]$created, $security)
    } else { [Threading.Mutex]::new($false, $name, [ref]$created, $security) }
    $held = $false
    try {
        try { $held = $mutex.WaitOne(15000) }
        catch [Threading.AbandonedMutexException] {
            $held = $true
            throw 'An earlier managed trust operation was interrupted. Inspect both stores before retrying.'
        }
        if (-not $held) { throw 'Another managed trust operation is active; no changes were made.' }
        & $Action
    } finally {
        if ($held) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Add-NewMarkedDriverTestCertificate {
    param($Store, [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate, [string] $Marker)
    if (-not ('VirtioWin.DriverTestCertificateStore' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace VirtioWin {
    public static class DriverTestCertificateStore {
        [DllImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr cert, uint disposition, IntPtr result);
    }
}
'@
    }
    $copy = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate.RawData)
    try {
        # FriendlyName is a store property, not part of the DER. Import it
        # with the new entry; a raw .cer import does not carry ownership.
        $copy.FriendlyName = $Marker
        # CERT_STORE_ADD_NEW (1) refuses to replace a concurrently added entry.
        if (-not [VirtioWin.DriverTestCertificateStore]::CertAddCertificateContextToStore(
                $Store.StoreHandle, $copy.Handle, 1, [IntPtr]::Zero)) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
    } finally { $copy.Dispose() }
}

function Invoke-DriverTestPublicTrust {
    param(
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.StoreLocation] $Location,
        [switch] $Install
    )

    if ($Certificate.HasPrivateKey) { throw 'Private keys must not be used by the trust installer.' }
    $stores = @('TrustedPublisher', 'Root')
    if (-not $Install) {
        $missing = @(foreach ($name in $stores) {
            $store = New-DriverTestTrustStore -StoreName $name -Location $Location
            try {
                if (-not (Open-ExistingDriverTestTrustStore $store) -or
                    @(Get-ExactDriverTestCertificate $store $Certificate).Count -eq 0) { $name }
            } finally { $store.Close() }
        })
        return [pscustomobject]@{ RequiredStores = $stores; MissingStores = $missing;
            AddedStores = @(); Verified = $missing.Count -eq 0 }
    }

    Invoke-WithDriverTestTrustLock -Location $Location -Action {
        $added = @()
        foreach ($name in $stores) {
            $marker = Get-DriverTestTrustMarker $Location $name (Get-DriverTestPublicCertificateDigest $Certificate)
            $store = New-DriverTestTrustStore -StoreName $name -Location $Location
            try {
                if ((Open-ExistingDriverTestTrustStore $store) -and
                    @(Get-ExactDriverTestCertificate $store $Certificate).Count -gt 0) { continue }
                $store.Close()
                $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                if (@(Get-ExactDriverTestCertificate $store $Certificate).Count -gt 0) { continue }
                Add-NewMarkedDriverTestCertificate -Store $store -Certificate $Certificate -Marker $marker
                try {
                    $matches = @(Get-ExactDriverTestCertificate $store $Certificate)
                    if ($matches.Count -ne 1 -or $matches[0].HasPrivateKey -or $matches[0].FriendlyName -cne $marker) {
                        throw 'Managed marker is missing or incorrect.'
                    }
                } catch {
                    # Only roll back the exact public entry after ADD_NEW succeeded.
                    try {
                        $matches = @(Get-ExactDriverTestCertificate $store $Certificate)
                        if ($matches.Count -eq 1 -and -not $matches[0].HasPrivateKey) { $store.Remove($matches[0]) }
                        if (@(Get-ExactDriverTestCertificate $store $Certificate).Count -gt 0) {
                            throw 'New trust entry remains present.'
                        }
                    } catch {
                        throw 'Managed marker verification and rollback failed.'
                    }
                    throw 'Managed marker could not be verified; the new trust entry is absent.'
                }
                $added += $name
            } catch {
                throw "Could not install or verify trust in $Location\$name ($($Certificate.Thumbprint)). Inspect both stores before retrying. $($_.Exception.Message)"
            } finally { $store.Close() }
        }
        # Verify both stores again while managed writers remain serialized.
        $final = Invoke-DriverTestPublicTrust -Certificate $Certificate -Location $Location
        $final.AddedStores = $added
        $final
    }
}

function Get-TestSigningConfiguredState {
    param([Parameter(Mandatory = $true)] [string] $BcdOutput)

    $entries = @([regex]::Matches($BcdOutput, '(?im)^[ \t]*testsigning\b[^\r\n]*'))
    if ($entries.Count -eq 0) { return 'absent' }
    if ($entries.Count -eq 1) {
        if ($entries[0].Value -match '^\s*testsigning[ \t]+yes[ \t]*$') { return 'on' }
        if ($entries[0].Value -match '^\s*testsigning[ \t]+no[ \t]*$') { return 'off' }
    }
    throw 'The TESTSIGNING value is ambiguous or unsupported. Check the BCD entry manually.'
}

function Get-ManagedDriverTestPublicTrust {
    param([Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.StoreLocation] $Location)

    foreach ($name in @('TrustedPublisher', 'Root')) {
        $store = New-DriverTestTrustStore -StoreName $name -Location $Location
        try {
            if (-not (Open-ExistingDriverTestTrustStore $store)) { continue }
            foreach ($certificate in $store.Certificates) {
                if ($certificate.HasPrivateKey -or $certificate.FriendlyName -cnotlike 'virtio-win DriverTestSigner v1:*') { continue }
                $thumbprint = $certificate.Thumbprint.ToUpperInvariant()
                $digest = Get-DriverTestPublicCertificateDigest $certificate
                if ($certificate.FriendlyName -cne (Get-DriverTestTrustMarker $Location $name $digest)) { continue }
                [pscustomobject]@{
                    Thumbprint = $thumbprint
                    Digest = $digest
                    Subject = $certificate.Subject
                    NotAfter = $certificate.NotAfter
                    Store = $name
                }
            }
        } finally { $store.Close() }
    }
}

function Group-ManagedDriverTestPublicTrust {
    param([AllowEmptyCollection()] [object[]] $Entries)
    foreach ($group in ($Entries | Group-Object -Property Thumbprint, Digest)) {
        $first = $group.Group[0]
        [pscustomobject]@{
            Thumbprint = $first.Thumbprint
            Digest = $first.Digest
            Subject = $first.Subject
            NotAfter = $first.NotAfter
            Stores = @($group.Group.Store | Sort-Object -Unique)
        }
    }
}

function Remove-ManagedDriverTestPublicTrust {
    param(
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.StoreLocation] $Location,
        [Parameter(Mandatory = $true)] [ValidateSet('TrustedPublisher', 'Root')] [string] $StoreName,
        [Parameter(Mandatory = $true)] [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $Thumbprint,
        [Parameter(Mandatory = $true)] [ValidatePattern('\A[0-9A-F]{64}\z')] [string] $Digest
    )

    Invoke-WithDriverTestTrustLock -Location $Location -Action {
        $store = New-DriverTestTrustStore -StoreName $StoreName -Location $Location
        try {
            $writeExisting = [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor
                [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
            $store.Open($writeExisting)
            $matches = @($store.Certificates | Where-Object { $_.Thumbprint -ieq $Thumbprint })
            if ($matches.Count -ne 1 -or $matches[0].HasPrivateKey -or
                (Get-DriverTestPublicCertificateDigest $matches[0]) -cne $Digest -or
                $matches[0].FriendlyName -cne (Get-DriverTestTrustMarker $Location $StoreName $Digest)) {
                throw "The exact managed public certificate could not be identified in $Location\$StoreName. Nothing was removed from that store."
            }
            $store.Remove($matches[0])
            if (@($store.Certificates | Where-Object { $_.Thumbprint -ieq $Thumbprint }).Count -gt 0) {
                throw "Removal was issued but absence in $Location\$StoreName was not verified. Inspect the store before retrying."
            }
        } finally { $store.Close() }
    }
}

function Invoke-TargetPublicTrust {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [string] $CertificateFile,
        [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $ExpectedThumbprint,
        [Parameter(Mandatory = $true)] [ValidateSet('Developer', 'DebugTarget')] [string] $Scope,
        [string] $ExpectedComputerName
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    if ($env:OS -ne 'Windows_NT') { throw 'The public test certificate must be installed on Windows.' }
    $computer = [Environment]::MachineName
    if ($ExpectedComputerName -and $ExpectedComputerName -ine $computer) {
        throw 'ExpectedComputerName does not match this Windows computer.'
    }
    if ($Scope -eq 'DebugTarget') {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                throw 'DebugTarget trust requires an elevated PowerShell session on the selected debug VM.'
            }
        } finally {
            $identity.Dispose()
        }
        $location = [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
    } else {
        $location = [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
    }
    $source = Get-Item -LiteralPath $CertificateFile
    if ($source -isnot [System.IO.FileInfo] -or $source.Extension -ine '.cer' -or $source.Length -gt 65536) {
        throw 'CertificateFile must be one public DER .cer of at most 64 KiB.'
    }
    $bytes = [System.IO.File]::ReadAllBytes($source.FullName)
    $pin = @{}
    if ($ExpectedThumbprint) { $pin.ExpectedThumbprint = $ExpectedThumbprint }
    $certificate = ConvertTo-DriverTestPublicCertificate -Bytes $bytes @pin
    try {
        $thumbprint = $certificate.Thumbprint
        $target = "$computer : $location\TrustedPublisher and $location\Root ($thumbprint)"
        $result = Invoke-DriverTestPublicTrust -Certificate $certificate -Location $location
        if (-not $result.Verified) {
            # The unpinned flow has its own mandatory, default-No confirmation.
            $approved = if ($ExpectedThumbprint -or $WhatIfPreference -or $PSBoundParameters.ContainsKey('Confirm')) {
                $PSCmdlet.ShouldProcess($target, 'Trust the lab test signer')
            } else { $true }
            if ($approved -and ($ExpectedThumbprint -or (Confirm-DriverTestCertificateChoice -Certificate $certificate `
                    -Action 'Install public trust' -Target "$location\TrustedPublisher and $location\Root"))) {
                $result = Invoke-DriverTestPublicTrust -Certificate $certificate -Location $location -Install
            }
        }
        [pscustomobject]@{
            ComputerName = $computer
            Thumbprint = $thumbprint
            StoreLocation = $location.ToString()
            RequiredStores = $result.RequiredStores
            AddedStores = $result.AddedStores
            Verified = $result.Verified
        }
    } finally { $certificate.Dispose() }
}

function Get-DriverTestSecureBootState {
    $confirmError = $null
    $variableError = $null
    $registryHint = $null
    try {
        $enabled = Confirm-SecureBootUEFI -ErrorAction Stop
        if ($enabled -is [bool]) {
            return [pscustomobject]@{ State = $(if ($enabled) { 'enabled' } else { 'disabled' });
                Source = 'Confirm-SecureBootUEFI'; ConfirmError = $null; VariableError = $null; RegistryHint = $null }
        }
        $confirmError = 'unexpected_confirm_value'
    } catch { $confirmError = $_.FullyQualifiedErrorId }

    try {
        $variable = Get-SecureBootUEFI -Name SecureBoot -ErrorAction Stop
        if ($variable.Bytes -is [byte[]] -and $variable.Bytes.Length -eq 1 -and $variable.Bytes[0] -in @(0, 1)) {
            return [pscustomobject]@{ State = $(if ($variable.Bytes[0] -eq 1) { 'enabled' } else { 'disabled' });
                Source = 'UEFI:SecureBoot'; ConfirmError = $confirmError; VariableError = $null; RegistryHint = $null }
        }
        $variableError = 'unexpected_firmware_variable_value'
    } catch { $variableError = $_.FullyQualifiedErrorId }

    try {
        $value = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' `
            -Name UEFISecureBootEnabled -ErrorAction Stop
        if ($value -is [int] -and $value -in @(0, 1)) { $registryHint = $value }
    } catch { }
    # A missing variable or a registry hint cannot authorize a BCD change.
    [pscustomobject]@{ State = 'unknown'; Source = 'unverified'; ConfirmError = $confirmError;
        VariableError = $variableError; RegistryHint = $registryHint }
}

function Invoke-TargetTestSigning {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('On', 'Off', 'Status')] [string] $Mode
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    if ($env:OS -ne 'Windows_NT') { throw 'TESTSIGNING can only be configured on Windows.' }
    $computer = [Environment]::MachineName
    $requested = $Mode.ToLowerInvariant()
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Use an elevated PowerShell session on the approved debug VM.'
        }
    } finally { $identity.Dispose() }
    $bcdEdit = Join-Path ([Environment]::SystemDirectory) 'bcdedit.exe'
    if (-not (Test-Path -LiteralPath $bcdEdit -PathType Leaf)) {
        throw 'The system BCDEdit executable could not be found.'
    }
    function Read-CurrentTestSigning {
        $ErrorActionPreference = 'Continue'
        $PSNativeCommandUseErrorActionPreference = $false
        $lines = & $bcdEdit /enum '{current}' 2>&1
        $code = $LASTEXITCODE
        $text = $lines -join "`n"
        if ($code -ne 0 -or [string]::IsNullOrWhiteSpace($text)) {
            throw "The current BCD boot entry could not be read (exit $code)."
        }
        return Get-TestSigningConfiguredState -BcdOutput $text
    }
    function Set-CurrentTestSigning {
        param([Parameter(Mandatory = $true)] [ValidateSet('on', 'off')] [string] $Value)
        $ErrorActionPreference = 'Continue'
        $PSNativeCommandUseErrorActionPreference = $false
        $null = & $bcdEdit /set '{current}' testsigning $Value 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "BCDEdit returned exit $LASTEXITCODE. Inspect the current BCD entry before retrying or rebooting."
        }
    }
    $before = Read-CurrentTestSigning
    $secureBoot = $null
    if ($requested -in @('on', 'status')) { $secureBoot = Get-DriverTestSecureBootState }
    if ($requested -eq 'status') {
        return [pscustomobject]@{ ComputerName = $computer; BootEntry = '{current}';
            ConfiguredState = $before; SecureBoot = $secureBoot; Changed = $false }
    }
    $configured = $before
    $changed = $false
    if ($before -ne $requested) {
        if ($requested -eq 'on') {
            if ($secureBoot.State -ne 'disabled') {
                throw "Secure Boot is $($secureBoot.State). Enabling TESTSIGNING requires firmware evidence that it is disabled. Run -TestSigning Status for details. No BCD change was made."
            }
        }

        $target = "$computer : current boot entry (TESTSIGNING was $before)"
        if ($PSCmdlet.ShouldProcess($target, "Configure TESTSIGNING $requested for subsequent boots; do not reboot")) {
            if ((Read-CurrentTestSigning) -ne $before) {
                throw 'The BCD entry changed since the preflight. No BCD change was made.'
            }
            Set-CurrentTestSigning -Value $requested
            try { $configured = Read-CurrentTestSigning }
            catch { throw 'The BCD write was issued but verification failed. Inspect the BCD entry before retrying or rebooting.' }
            if ($configured -ne $requested) {
                throw "The BCD write was issued but TESTSIGNING $requested was not verified. Inspect the BCD entry before retrying or rebooting."
            }
            $changed = $true
        }
    }
    [pscustomobject]@{
        ComputerName = $computer
        BootEntry = '{current}'
        RequestedState = $requested
        OriginalConfiguredState = $before
        ConfiguredState = $configured
        Changed = $changed
        RestartRequiredForChange = $changed
        ActiveState = 'unverified'
        SecureBoot = $secureBoot
    }
}
function Invoke-TargetRemovePublicTrust {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('Developer', 'DebugTarget')] [string] $Scope,
        [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $Thumbprint
    )

    if ($env:OS -ne 'Windows_NT') { throw 'Public driver test trust removal requires Windows.' }
    $location = [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
    if ($Scope -eq 'DebugTarget') {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                throw 'Use elevated PowerShell to remove public trust from a debug VM.'
            }
        } finally { $identity.Dispose() }
        $location = [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
    }

    $entries = @(Get-ManagedDriverTestPublicTrust -Location $location)
    $candidates = @(Group-ManagedDriverTestPublicTrust -Entries $entries | Sort-Object Subject, Thumbprint, Digest)
    if ($Thumbprint) { $candidates = @($candidates | Where-Object { $_.Thumbprint -ieq $Thumbprint }) }
    if ($candidates.Count -eq 0) {
        Write-Host "No matching managed public test certificate in $location on $([Environment]::MachineName). No certificate was removed."
        return
    }
    if ($Thumbprint) {
        if ($candidates.Count -ne 1) { throw 'The thumbprint matches different recorded certificates; no certificate was removed.' }
        $selected = $candidates[0]
    } else {
        Write-Host "Managed public test certificates on $([Environment]::MachineName) ($location):"
        for ($i = 0; $i -lt $candidates.Count; $i++) {
            $entry = $candidates[$i]
            Write-Host ("  [{0}] {1} | {2} | expires {3:yyyy-MM-dd} | {4}" -f ($i + 1),
                $entry.Subject, $entry.Thumbprint, $entry.NotAfter, ($entry.Stores -join ', '))
        }
        $choice = Read-Host 'Choose a number, or press Enter to cancel'
        if ([string]::IsNullOrWhiteSpace($choice)) { return }
        $index = 0
        if (-not [int]::TryParse($choice, [ref] $index) -or $index -lt 1 -or $index -gt $candidates.Count) {
            Write-Warning 'Invalid selection. No certificate was removed.'
            return
        }
        $selected = $candidates[$index - 1]
    }

    $removed = @()
    $targets = ($selected.Stores | ForEach-Object { "$location\$_" }) -join ', '
    $target = "$([Environment]::MachineName) : $targets ($($selected.Thumbprint))"
    if ($PSCmdlet.ShouldProcess($target, 'Remove managed public test certificate trust')) {
        try {
            foreach ($store in $selected.Stores) {
                Remove-ManagedDriverTestPublicTrust -Location $location -StoreName $store `
                    -Thumbprint $selected.Thumbprint -Digest $selected.Digest
                $removed += $store
            }
        } catch {
            if ($removed.Count -gt 0) { Write-Warning "Already removed from: $($removed -join ', ')." }
            throw
        }
    }
    [pscustomobject]@{
        ComputerName = [Environment]::MachineName
        StoreLocation = $location.ToString()
        Thumbprint = $selected.Thumbprint
        RemovedStores = $removed
    }
}

$options = @{}
foreach ($key in @('WhatIf', 'Confirm')) {
    if ($PSBoundParameters.ContainsKey($key)) { $options[$key] = $PSBoundParameters[$key] }
}
switch ($PSCmdlet.ParameterSetName) {
    'InstallCertificate' {
        if ($ExpectedThumbprint) { $options.ExpectedThumbprint = $ExpectedThumbprint }
        if ($ExpectedComputerName) { $options.ExpectedComputerName = $ExpectedComputerName }
        Invoke-TargetPublicTrust -CertificateFile $CertificateFile -Scope $Scope @options
    }
    'RemoveTrust' {
        if (-not $RemovePublicTrust) { throw 'Removal requires -RemovePublicTrust.' }
        if ($Thumbprint) { $options.Thumbprint = $Thumbprint }
        Invoke-TargetRemovePublicTrust -Scope $Scope @options
    }
    'TestSigning' { Invoke-TargetTestSigning -Mode $TestSigning @options }
}
