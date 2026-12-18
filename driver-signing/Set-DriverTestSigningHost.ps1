<#
.SYNOPSIS
Manages the local driver test signing identity under the developer account.
.DESCRIPTION
Run as the signing user on the signing machine. No action changes public
trust, TESTSIGNING, or any other machine. Recovery files are never deleted.
.PARAMETER Action
New creates or reports the test identity. Restore imports a PFX. Remove
removes an identity from CurrentUser\My, leaving its key unless -DeleteKey.
.PARAMETER ValidityDays
New only. Lifetime for a newly issued certificate, 730 days by default.
.PARAMETER ExportExisting
New only. Export the existing identity without generating a new key.
.PARAMETER PfxFile
Required for Restore. The path to a private test identity backup.
.PARAMETER DeleteKey
Remove only. Permanently delete an eligible local software key as well.
.EXAMPLE
.\Set-DriverTestSigningHost.ps1 -Action New -ValidityDays 365
.EXAMPLE
.\Set-DriverTestSigningHost.ps1 -Action Restore -PfxFile .\driver-test.pfx
.EXAMPLE
.\Set-DriverTestSigningHost.ps1 -Action Remove -DeleteKey -WhatIf
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)] [ValidateSet('New', 'Restore', 'Remove')] [string] $Action,
    [ValidateNotNullOrEmpty()] [string] $Subject,
    [ValidateNotNullOrEmpty()] [string] $OutputDirectory,
    [ValidateRange(1, 1825)] [int] $ValidityDays,
    [securestring] $PfxPassword,
    [switch] $ExportExisting,
    [ValidateNotNullOrEmpty()] [string] $PfxFile,
    [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $ExpectedThumbprint,
    [ValidateNotNullOrEmpty()] [string] $ExpectedComputerName,
    [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $Thumbprint,
    [switch] $DeleteKey
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

function Get-DriverTestIdentityResolution {
    param([AllowEmptyCollection()] [object[]] $Matches, [switch] $ExportExisting)

    if ($Matches.Count -eq 0) {
        return [pscustomobject]@{ Status = $(if ($ExportExisting) { 'not_found' } else { 'create' }); Certificate = $null; Detail = $null }
    }
    if ($Matches.Count -gt 1) {
        return [pscustomobject]@{ Status = 'ambiguous'; Certificate = $null; Detail = $null }
    }
    $certificate = $Matches[0]
    try {
        Assert-DriverTestCertificate -Certificate $certificate
        if (-not $certificate.HasPrivateKey) { throw 'The certificate is present but has no private key. Restore the existing PFX on this developer account.' }
    } catch {
        return [pscustomobject]@{ Status = 'unusable'; Certificate = $certificate; Detail = $_.Exception.Message }
    }
    [pscustomobject]@{ Status = $(if ($ExportExisting) { 'export' } else { 'existing' }); Certificate = $certificate; Detail = $null }
}

function Get-DriverTestCertificateOutputState {
    param([Parameter(Mandatory = $true)] [string] $Directory)

    foreach ($name in @('driver-test.pfx', 'driver-test.cer')) {
        $path = Join-Path $Directory $name
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        $hash = $null
        if ($item) {
            if ($item -isnot [System.IO.FileInfo] -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                throw "Output is not a regular file: $path"
            }
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        }
        [pscustomobject]@{ Name = $name; Path = $path; Hash = $hash }
    }
}

function Publish-DriverTestCertificateOutput {
    param(
        [Parameter(Mandatory = $true)] [string] $Stage,
        [Parameter(Mandatory = $true)] [string] $Destination,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]] $Original
    )

    if ($Original.Count -eq 0) {
        # New destination: publish both files at once without replacing a directory.
        [System.IO.Directory]::Move($Stage, $Destination)
        return
    }

    # Existing destination: check both files again before publishing either.
    $current = @(Get-DriverTestCertificateOutputState -Directory $Destination)
    for ($i = 0; $i -lt $Original.Count; $i++) {
        if ($current[$i].Hash -cne $Original[$i].Hash) {
            throw "Output changed after the overwrite check: $($Original[$i].Path)."
        }
    }
    foreach ($file in $Original) {
        $source = Join-Path $Stage $file.Name
        if ($file.Hash) {
            # Keep the previous bytes in staging until both replacements succeed.
            $backup = Join-Path $Stage ($file.Name + '.previous')
            [System.IO.File]::Replace($source, $file.Path, $backup)
        } else {
            # Move without overwrite, including if a file appeared after review.
            [System.IO.File]::Move($source, $file.Path)
        }
    }
}

function Get-DriverTestPrivateRemovalCandidate {
    param([AllowEmptyCollection()] [object[]] $Certificates, [string] $Thumbprint, [string] $Subject)
    foreach ($certificate in $Certificates) {
        if ($certificate -isnot [System.Security.Cryptography.X509Certificates.X509Certificate2] -or
            -not $certificate.HasPrivateKey -or $certificate.Thumbprint -notmatch '\A[0-9A-Fa-f]{40}\z' -or
            ($Thumbprint -and $certificate.Thumbprint -ine $Thumbprint) -or
            ($Subject -and $certificate.Subject -ine $Subject)) {
            continue
        }
        try {
            Assert-DriverTestCertificate -Certificate $certificate -AllowOutsideValidity
        } catch { continue }
        $certificate
    }
}

function Get-DriverTestSoftwareKey {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    try {
        if ($rsa -isnot [System.Security.Cryptography.RSACng]) {
            throw 'Key deletion is limited to a named current-user RSA CNG software key.'
        }
        $key = $rsa.Key
        if ($key.IsMachineKey -or $key.IsEphemeral -or -not $key.KeyName -or
            $key.Provider.Provider -cne 'Microsoft Software Key Storage Provider') {
            throw 'Key deletion is limited to a named current-user RSA CNG software key.'
        }
        [pscustomobject]@{ Name = $key.KeyName; Provider = $key.Provider }
    } finally { if ($rsa) { $rsa.Dispose() } }
}

function Assert-DriverTestKeyNotShared {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [AllowEmptyCollection()] [object[]] $UserCertificates
    )
    $publicKey = [Convert]::ToBase64String($Certificate.PublicKey.EncodedKeyValue.RawData)
    $oid = $Certificate.PublicKey.Oid.Value
    $references = @($UserCertificates | Where-Object {
        $_ -is [System.Security.Cryptography.X509Certificates.X509Certificate2] -and
        $_.HasPrivateKey -and $_.PublicKey.Oid.Value -ceq $oid -and
        [Convert]::ToBase64String($_.PublicKey.EncodedKeyValue.RawData) -ceq $publicKey
    })
    if ($references.Count -ne 1 -or $references[0].Thumbprint -ine $Certificate.Thumbprint) {
        throw 'Cannot verify this key is referenced only by the selected certificate; no key was deleted.'
    }
}

function Test-DriverTestSoftwareKeyExists {
    param($Key)
    [System.Security.Cryptography.CngKey]::Exists($Key.Name, $Key.Provider)
}

function Remove-SelectedDriverTestPrivateCertificate {
    param(
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [switch] $DeleteKey
    )

    $thumbprint = $Certificate.Thumbprint
    if ($thumbprint -notmatch '\A[0-9A-Fa-f]{40}\z') { throw 'Unexpected certificate thumbprint.' }
    $path = "Cert:\CurrentUser\My\$thumbprint"
    $current = Get-Item -LiteralPath $path -ErrorAction Stop
    Assert-DriverTestCertificate -Certificate $current -ExpectedThumbprint $thumbprint -AllowOutsideValidity
    if (-not $current.HasPrivateKey -or [Convert]::ToBase64String($current.RawData) -cne
        [Convert]::ToBase64String($Certificate.RawData)) {
        throw 'The certificate changed since selection. Nothing was removed.'
    }

    if ($DeleteKey) {
        $key = Get-DriverTestSoftwareKey -Certificate $current
        $userCertificates = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser' -Recurse -ErrorAction Stop)
        Assert-DriverTestKeyNotShared -Certificate $current -UserCertificates $userCertificates
        if (-not (Test-DriverTestSoftwareKeyExists -Key $key)) {
            throw 'The named software key could not be verified before deletion. Nothing was removed.'
        }
        Remove-Item -LiteralPath $path -DeleteKey -Confirm:$false -ErrorAction Stop
    } else {
        # Without -DeleteKey the certificate provider removes only the store entry.
        Remove-Item -LiteralPath $path -Confirm:$false -ErrorAction Stop
    }
    $remaining = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' -ErrorAction Stop |
        Where-Object { $_.Thumbprint -ieq $thumbprint })
    if ($remaining.Count -ne 0) {
        throw 'Removal was issued but the certificate is still present. Inspect CurrentUser\My before retrying.'
    }
    if ($DeleteKey -and (Test-DriverTestSoftwareKeyExists -Key $key)) {
        throw 'The certificate is gone but the named software key still exists. Reconcile before further cleanup.'
    }
}

function Invoke-NewDriverTestIdentity {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [ValidateNotNullOrEmpty()] [string] $Subject = 'CN=Lab Driver Test Signing',
        [ValidateNotNullOrEmpty()] [string] $OutputDirectory,
        [ValidateRange(1, 1825)] [int] $ValidityDays = 730,
        [securestring] $PfxPassword,
        [switch] $ExportExisting
    )

    $name = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new($Subject).Name
    $subjectMatches = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' | Where-Object { $_.Subject -ieq $name })
    $resolution = Get-DriverTestIdentityResolution -Matches $subjectMatches -ExportExisting:$ExportExisting
    $certificate = $resolution.Certificate
    switch ($resolution.Status) {
        'not_found' {
            Write-Warning "No matching test certificate for '$name' in CurrentUser\My. -ExportExisting does not create a certificate."
            return
        }
        'ambiguous' {
            $thumbprints = ($subjectMatches | ForEach-Object { $_.Thumbprint }) -join ', '
            Write-Warning "More than one certificate matches '$name' in CurrentUser\My ($thumbprints). No key was created or exported; verify which identity to use."
            return
        }
        'unusable' {
            Write-Warning "Existing identity $($certificate.Thumbprint) cannot be used: $($resolution.Detail) No key was created or exported."
            return
        }
        'existing' {
            Write-Host 'Using the existing test identity. To create missing PFX/CER recovery files, rerun with -ExportExisting.'
            [pscustomobject]@{
                Status = 'existing'
                Subject = $certificate.Subject
                Thumbprint = $certificate.Thumbprint
                NotAfter = $certificate.NotAfter
                Store = 'CurrentUser\My'
                PfxPath = $null
                PublicCertificatePath = $null
            }
            return
        }
    }
    if (-not $OutputDirectory) {
        $OutputDirectory = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) 'DriverTestIdentity'
    }
    $provider = $null
    $drive = $null
    $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
        $OutputDirectory, [ref] $provider, [ref] $drive)
    if ($provider.Name -ne 'FileSystem') { throw 'Choose a protected filesystem directory.' }
    $original = @()
    if ([System.IO.Directory]::Exists($destination)) {
        $stagingParent = $destination
        $original = @(Get-DriverTestCertificateOutputState -Directory $destination)
    } else {
        $stagingParent = [System.IO.Path]::GetDirectoryName($destination)
        if (-not [System.IO.Directory]::Exists($stagingParent) -or (Test-Path -LiteralPath $destination)) {
            throw 'Choose a protected output directory or a new subdirectory under an existing protected directory.'
        }
    }
    $exportAction = if ($ExportExisting) { "Export recovery files for existing identity $($certificate.Thumbprint)" }
        else { "Create lab test identity $name and export recovery files" }
    if (-not $PSCmdlet.ShouldProcess($destination, $exportAction)) { return }

    $existing = @($original | Where-Object { $_.Hash })
    if ($existing.Count -gt 0) {
        $paths = ($existing | ForEach-Object { $_.Path }) -join "`n"
        $choices = [System.Management.Automation.Host.ChoiceDescription[]] @(
            [System.Management.Automation.Host.ChoiceDescription]::new('&Overwrite', 'Replace the listed files.'),
            [System.Management.Automation.Host.ChoiceDescription]::new('&Keep existing', 'Cancel without creating a certificate.')
        )
        if ($Host.UI.PromptForChoice('Output files exist', "The following files already exist:`n$paths`nOverwrite them?", $choices, 1) -ne 0) {
            Write-Verbose 'Existing output files were kept. No certificate was created.'
            return
        }
    }

    $password = $PfxPassword
    $prompted = $null -eq $password
    $stage = $null
    $publishing = $false
    $published = $false
    try {
        if ($prompted) { $password = Read-Host 'Password for the exported PFX backup (Enter for no password)' -AsSecureString }
        if ($password.Length -eq 0) {
            Write-Warning 'The PFX will not be protected by a password. Keep it in a private directory and never copy it to the debug VM.'
        }
        $stage = Join-Path $stagingParent ('.test-certificate-' + [Guid]::NewGuid().ToString('N'))
        $null = [System.IO.Directory]::CreateDirectory($stage)
        if (-not $ExportExisting) {
            $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject $name `
                -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 3072 `
                -HashAlgorithm SHA256 -KeyExportPolicy Exportable -NotAfter (Get-Date).AddDays($ValidityDays)
            Assert-DriverTestCertificate -Certificate $certificate
        }

        $backup = Join-Path $stage 'driver-test.pfx'
        $public = Join-Path $stage 'driver-test.cer'
        try {
            $null = Export-PfxCertificate -Cert $certificate -FilePath $backup -Password $password `
                -ChainOption EndEntityCertOnly -NoClobber
        } catch {
            if ($ExportExisting) {
                Write-Warning 'PFX export failed. If this is a non-exportable copy, recover the original PFX from the approved backup; do not replace the identity.'
            }
            throw
        }
        $null = Export-Certificate -Cert $certificate -FilePath $public -Type CERT -NoClobber
        $data = Get-PfxData -FilePath $backup -Password $password
        $leaves = @($data.EndEntityCertificates | Where-Object { $null -ne $_ })
        $others = @($data.OtherCertificates | Where-Object { $null -ne $_ })
        if ($leaves.Count -ne 1 -or $others.Count -ne 0 -or $leaves[0].Thumbprint -ine $certificate.Thumbprint) {
            throw 'The recovery PFX does not contain exactly the selected test identity.'
        }

        $publishing = $true
        Publish-DriverTestCertificateOutput -Stage $stage -Destination $destination -Original $original
        $published = $true
        [pscustomobject]@{
            Status = $(if ($ExportExisting) { 'exported_existing' } else { 'created' })
            Subject = $certificate.Subject
            Thumbprint = $certificate.Thumbprint
            NotAfter = $certificate.NotAfter
            Store = 'CurrentUser\My'
            PfxPath = Join-Path $destination 'driver-test.pfx'
            PublicCertificatePath = Join-Path $destination 'driver-test.cer'
        }
    } catch {
        if ($certificate) {
            Write-Warning "The identity $($certificate.Thumbprint) remains in CurrentUser\My. Reconcile it before retrying; do not generate a new key blindly."
        }
        throw
    } finally {
        if ($prompted -and $password) { $password.Dispose() }
        if ($stage -and [System.IO.Directory]::Exists($stage)) {
            if ($publishing -and -not $published -and $original.Count -gt 0) {
                Write-Warning "Output publication did not complete. Reconcile the destination and protected recovery staging directory before retrying: $stage"
            } else {
                try { [System.IO.Directory]::Delete($stage, $true) }
                catch { Write-Warning "Could not remove staging directory containing possible recovery files: $stage" }
            }
        }
    }
}

function Invoke-RestoreDriverTestIdentity {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [string] $PfxFile,
        [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $ExpectedThumbprint,
        [ValidateNotNullOrEmpty()] [string] $ExpectedComputerName,
        [securestring] $PfxPassword
    )

    if ($ExpectedComputerName -and $ExpectedComputerName -ine [Environment]::MachineName) {
        throw 'ExpectedComputerName does not match this developer workstation.'
    }

    if ($ExpectedThumbprint) {
        $installed = Get-Item -LiteralPath "Cert:\CurrentUser\My\$ExpectedThumbprint" -ErrorAction SilentlyContinue
        if ($installed -and $installed.HasPrivateKey) {
            Assert-DriverTestCertificate -Certificate $installed -ExpectedThumbprint $ExpectedThumbprint
            [pscustomobject]@{ Thumbprint = $installed.Thumbprint; Store = 'CurrentUser\My'; Changed = $false; HasPrivateKey = $true }
            return
        }
    }

    $source = Get-Item -LiteralPath $PfxFile
    if ($source -isnot [System.IO.FileInfo] -or $source.Extension -ine '.pfx' -or
        ($source.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'PfxFile must be an existing, regular .pfx file in a protected local directory.'
    }
    $password = $PfxPassword
    $prompted = $null -eq $password
    $lock = $null
    try {
        if ($prompted) { $password = Read-Host 'Test certificate PFX backup password (Enter if none)' -AsSecureString }
        # Deny writes/deletion to the local PFX between inspection and import.
        $lock = [System.IO.File]::Open($source.FullName, [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        $data = Get-PfxData -FilePath $source.FullName -Password $password
        $leaves = @($data.EndEntityCertificates | Where-Object { $null -ne $_ })
        $others = @($data.OtherCertificates | Where-Object { $null -ne $_ })
        if ($leaves.Count -ne 1 -or $others.Count -ne 0) {
            throw 'Expected a single-certificate lab PFX exported with EndEntityCertOnly.'
        }
        $certificate = $leaves[0]
        Assert-DriverTestCertificate -Certificate $certificate -ExpectedThumbprint $ExpectedThumbprint
        $thumbprint = $certificate.Thumbprint
        $storePath = "Cert:\CurrentUser\My\$thumbprint"
        $installed = Get-Item -LiteralPath $storePath -ErrorAction SilentlyContinue
        if ($installed -and $installed.HasPrivateKey) {
            [pscustomobject]@{ Thumbprint = $thumbprint; Store = 'CurrentUser\My'; Changed = $false; HasPrivateKey = $true }
            return
        }
        $target = "$([Environment]::MachineName) : CurrentUser\My ($thumbprint)"
        if (-not $PSCmdlet.ShouldProcess($target, 'Restore the lab test private identity')) { return }
        if (-not $ExpectedThumbprint -and -not (Confirm-DriverTestCertificateChoice -Certificate $certificate `
                -Action 'Install the private test identity' -Target 'CurrentUser\My')) { return }

        # Import as the current user; do not request an exportable working key.
        $null = Import-PfxCertificate -FilePath $source.FullName -Password $password `
            -CertStoreLocation 'Cert:\CurrentUser\My'
        $installed = Get-Item -LiteralPath $storePath
        Assert-DriverTestCertificate -Certificate $installed -ExpectedThumbprint $thumbprint
        if (-not $installed.HasPrivateKey) { throw 'The imported certificate has no private key.' }
        [pscustomobject]@{ Thumbprint = $thumbprint; Store = 'CurrentUser\My'; Changed = $true; HasPrivateKey = $true }
    } finally {
        if ($lock) { $lock.Dispose() }
        if ($prompted -and $password) { $password.Dispose() }
    }
}

function Invoke-RemoveDriverTestIdentity {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $Thumbprint,
        [ValidateNotNullOrEmpty()] [string] $Subject,
        [switch] $DeleteKey
    )

    $subjectFilter = if ($Subject) { [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new($Subject).Name }
        elseif (-not $Thumbprint) { 'CN=Lab Driver Test Signing' } else { '' }
    $certificates = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' -ErrorAction Stop)
    $candidates = @(Get-DriverTestPrivateRemovalCandidate -Certificates $certificates -Thumbprint $Thumbprint `
        -Subject $subjectFilter | Sort-Object Subject, Thumbprint)
    if ($candidates.Count -eq 0) {
        Write-Host 'No matching private test certificate in CurrentUser\My. Nothing was removed.'
        return
    }
    if ($Thumbprint) {
        if ($candidates.Count -ne 1) { throw 'The thumbprint does not select exactly one certificate. Nothing was removed.' }
        $selected = $candidates[0]
    } else {
        Write-Host "Private test certificates on $([Environment]::MachineName) (CurrentUser\My):"
        for ($i = 0; $i -lt $candidates.Count; $i++) {
            $entry = $candidates[$i]
            Write-Host ("  [{0}] {1} | {2} | expires {3:yyyy-MM-dd}" -f ($i + 1), $entry.Subject, $entry.Thumbprint, $entry.NotAfter)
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

    $target = "$([Environment]::MachineName) : CurrentUser\My ($($selected.Thumbprint))"
    $action = if ($DeleteKey) { 'Remove the test signing certificate and permanently delete its private key' }
        else { 'Remove the test signing certificate without deleting its private key' }
    if ($PSCmdlet.ShouldProcess($target, $action)) {
        Remove-SelectedDriverTestPrivateCertificate -Certificate $selected -DeleteKey:$DeleteKey
        [pscustomobject]@{
            ComputerName = [Environment]::MachineName
            Store = 'CurrentUser\My'
            Thumbprint = $selected.Thumbprint
            Removed = $true
            KeyDeletionRequested = $DeleteKey.IsPresent
            KeyDeletionVerified = $DeleteKey.IsPresent
        }
    }
}

$allowed = switch ($Action) {
    'New' { @('Subject', 'OutputDirectory', 'ValidityDays', 'PfxPassword', 'ExportExisting') }
    'Restore' { @('PfxFile', 'ExpectedThumbprint', 'ExpectedComputerName', 'PfxPassword') }
    'Remove' { @('Thumbprint', 'Subject', 'DeleteKey') }
}
$known = @('Subject', 'OutputDirectory', 'ValidityDays', 'PfxPassword', 'ExportExisting',
    'PfxFile', 'ExpectedThumbprint', 'ExpectedComputerName', 'Thumbprint', 'DeleteKey')
$options = @{}
foreach ($key in $known) {
    if (-not $PSBoundParameters.ContainsKey($key)) { continue }
    if ($key -notin $allowed) { throw "-$key is not valid with -Action $Action." }
    $options[$key] = $PSBoundParameters[$key]
}
if ($Action -eq 'Restore' -and -not $PfxFile) { throw '-Action Restore requires -PfxFile.' }
foreach ($key in @('WhatIf', 'Confirm')) {
    if ($PSBoundParameters.ContainsKey($key)) { $options[$key] = $PSBoundParameters[$key] }
}
if ($env:OS -ne 'Windows_NT') { throw 'Driver test identity management requires Windows.' }
switch ($Action) {
    'New' { Invoke-NewDriverTestIdentity @options }
    'Restore' { Invoke-RestoreDriverTestIdentity @options }
    'Remove' { Invoke-RemoveDriverTestIdentity @options }
}
