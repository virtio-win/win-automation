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

function Test-ExactDriverTestCertificate {
    param($Store, $Certificate)
    $encoded = [Convert]::ToBase64String($Certificate.RawData)
    foreach ($item in $Store.Certificates) {
        if ($item.Thumbprint -ieq $Certificate.Thumbprint -and
            [Convert]::ToBase64String($item.RawData) -ceq $encoded) {
            return $true
        }
    }
    return $false
}

function Get-DriverTestPublicCertificateDigest {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha256.ComputeHash($Certificate.RawData)).Replace('-', '') }
    finally { $sha256.Dispose() }
}

function Open-DriverTestTrustReceiptKey {
    param(
        [ValidateSet('CurrentUser', 'LocalMachine')] [string] $Location,
        [ValidateSet('TrustedPublisher', 'Root')] [string] $StoreName,
        [switch] $Create,
        [switch] $Writable
    )
    $hive = [Microsoft.Win32.RegistryHive] $Location
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $path = "SOFTWARE\virtio-win\win-automation\DriverTestSignerTrust\$StoreName"
        if ($Create) { return $base.CreateSubKey($path) }
        return $base.OpenSubKey($path, $Writable.IsPresent)
    } finally { $base.Dispose() }
}

function New-DriverTestTrustStore {
    param([string] $StoreName, [System.Security.Cryptography.X509Certificates.StoreLocation] $Location)
    [System.Security.Cryptography.X509Certificates.X509Store]::new($StoreName, $Location)
}

function Invoke-DriverTestPublicTrust {
    param(
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.StoreLocation] $Location,
        [switch] $Install
    )

    if ($Certificate.HasPrivateKey) { throw 'Private keys must not be used by the trust installer.' }
    $stores = @('TrustedPublisher', 'Root')
    $missing = @()
    $added = @()
    $readExisting = [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor
        [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    foreach ($name in $stores) {
        $store = New-DriverTestTrustStore -StoreName $name -Location $Location
        try {
            try {
                $store.Open($readExisting)
                if (Test-ExactDriverTestCertificate $store $Certificate) { continue }
            } catch {
                # A read must not create a missing store, including in -Verify.
                if ($_.Exception.GetBaseException().HResult.ToString('X8') -notin @('80070002', '80092004')) { throw }
            } finally { $store.Close() }

            if (-not $Install) {
                $missing += $name
                continue
            }
            $receiptKey = $null
            try {
                $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                if (-not (Test-ExactDriverTestCertificate $store $Certificate)) {
                    # Pre-existing entries never gain an ownership receipt.
                    $receiptKey = Open-DriverTestTrustReceiptKey -Location $Location -StoreName $name -Create
                    if (-not $receiptKey) { throw 'Could not open the managed trust receipt store.' }
                    $store.Add($Certificate)
                    if (-not (Test-ExactDriverTestCertificate $store $Certificate)) {
                        throw 'Could not verify the exact public certificate after import.'
                    }
                    $thumbprint = $Certificate.Thumbprint.ToUpperInvariant()
                    $digest = Get-DriverTestPublicCertificateDigest $Certificate
                    $receiptKey.SetValue($thumbprint, $digest, [Microsoft.Win32.RegistryValueKind]::String)
                    if ($receiptKey.GetValue($thumbprint) -cne $digest) {
                        throw 'The certificate was imported but the ownership receipt could not be verified.'
                    }
                    $added += $name
                }
            } finally {
                if ($receiptKey) { $receiptKey.Dispose() }
                $store.Close()
            }
        } catch {
            throw "Could not verify or install trust in $Location\$name. Inspect both expected stores for the pinned thumbprint before retrying. $($_.Exception.Message)"
        }
    }
    [pscustomobject]@{
        RequiredStores = $stores
        MissingStores = $missing
        AddedStores = $added
        Verified = $missing.Count -eq 0
    }
}
