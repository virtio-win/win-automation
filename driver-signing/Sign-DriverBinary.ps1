#Requires -Version 5.1
<#
.SYNOPSIS
Signs a separate copy of one unsigned Windows test driver binary.
.DESCRIPTION
Uses a lab test certificate in Cert:\CurrentUser\My. Without an explicit
thumbprint, finds the default lab identity and asks for confirmation. Does not import
trust, change boot policy, deploy the driver, or create an INF/CAT package.
Returns a manifest after SignTool signs the copy and publication succeeds.
.PARAMETER CertificateThumbprint
Optional selector. If omitted, the unique default lab signer requires confirmation.
.EXAMPLE
.\Sign-DriverBinary.ps1 -InputFile .\example.sys -OutputFile .\signed.sys -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $InputFile,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $OutputFile,

    [ValidatePattern('\A[0-9A-Fa-f]{40}\z')]
    [string] $CertificateThumbprint,

    [string] $SignToolPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($env:OS -ne 'Windows_NT') {
    throw 'Driver binary signing requires Windows.'
}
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

$source = Get-Item -LiteralPath $InputFile
if ($source -isnot [System.IO.FileInfo] -or $source.Extension -ine '.sys') {
    throw 'InputFile must be an existing .sys file.'
}

$outputProvider = $null
$outputDrive = $null
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
    $OutputFile, [ref] $outputProvider, [ref] $outputDrive)
if ($outputProvider.Name -ne 'FileSystem' -or [System.IO.Path]::GetExtension($destination) -ine '.sys' -or
    [System.IO.Path]::GetFileName($destination).Contains(':')) {
    throw 'OutputFile must be a filesystem path ending in .sys.'
}
$parent = [System.IO.Path]::GetDirectoryName($destination)
if (-not [System.IO.Directory]::Exists($parent)) {
    throw 'The output directory must already exist.'
}
if (Test-Path -LiteralPath $destination) {
    throw 'OutputFile already exists. Signing never overwrites an existing file.'
}

if ($SignToolPath) {
    $tool = Get-Item -LiteralPath $SignToolPath
    if ($tool -isnot [System.IO.FileInfo] -or $tool.Name -ine 'signtool.exe') {
        throw 'SignToolPath must point to the Windows SDK signtool.exe.'
    }
    $signTool = $tool.FullName
} else {
    $tool = Get-Command 'signtool.exe' -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $tool) {
        throw 'signtool.exe is not on PATH. Use a Windows SDK/WDK shell or supply -SignToolPath.'
    }
    $signTool = $tool.Source
}

if ($CertificateThumbprint) {
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
} else {
    $candidates = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' | Where-Object {
        $_.Subject -ieq 'CN=Lab Driver Test Signing' -and $_.HasPrivateKey
    })
    if ($candidates.Count -ne 1) {
        throw 'No unique default lab test identity found. Use -CertificateThumbprint to select one explicitly.'
    }
    $cert = $candidates[0]
}
if (-not $cert -or -not $cert.HasPrivateKey) {
    throw 'The selected test certificate with its private key is required in Cert:\CurrentUser\My. Import the existing identity for this user; no new key will be generated.'
}
Assert-DriverTestCertificate -Certificate $cert -ExpectedThumbprint $CertificateThumbprint
$thumbprint = $cert.Thumbprint

if (-not $PSCmdlet.ShouldProcess("$destination ($thumbprint)", 'Copy and test-sign one SYS binary')) {
    return
}
if (-not $CertificateThumbprint -and -not (Confirm-DriverTestCertificateChoice -Certificate $cert `
        -Action 'Sign with this test identity' -Target $destination)) { return }

# Stage on the destination filesystem so the final non-overwriting Move does
# not publish a partial copy. The original input is never passed to SignTool.
$stagingDirectory = Join-Path $parent ('.driver-signing-' + [Guid]::NewGuid().ToString('N'))
$null = [System.IO.Directory]::CreateDirectory($stagingDirectory)
$staged = Join-Path $stagingDirectory ([System.IO.Path]::GetFileName($destination))
try {
    [System.IO.File]::Copy($source.FullName, $staged)
    $copy = Get-Item -LiteralPath $staged
    if ($copy.IsReadOnly) {
        $copy.IsReadOnly = $false
    }
    $before = Get-AuthenticodeSignature -LiteralPath $staged
    if ($before.Status -ne 'NotSigned') {
        throw "Input is already signed or cannot be established as unsigned (Authenticode status: $($before.Status))."
    }
    $inputHash = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
    & $signTool sign /s My /sha1 $thumbprint /fd SHA256 $staged | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "SignTool signing failed (exit $LASTEXITCODE). No signed output was published."
    }

    $manifest = [pscustomobject]@{
        schema_version = 3
        artifact_kind = 'test_signed_sys'
        input_name = $source.Name
        input_sha256 = $inputHash
        output_name = [System.IO.Path]::GetFileName($destination)
        output_sha256 = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash
        signing_status = 'signed'
        requested_signer_thumbprint = $thumbprint
        windows_trust = 'not_checked'
        timestamped = $false
    }
    [System.IO.File]::Move($staged, $destination)
    $manifest
} finally {
    try {
        if ([System.IO.File]::Exists($staged)) {
            [System.IO.File]::Delete($staged)
        }
        [System.IO.Directory]::Delete($stagingDirectory)
    } catch {
        Write-Warning "Could not clean up staging directory: $stagingDirectory"
    }
}
