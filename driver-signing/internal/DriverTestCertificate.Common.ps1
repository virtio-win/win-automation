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
