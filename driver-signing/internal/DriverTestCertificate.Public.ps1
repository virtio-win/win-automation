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
