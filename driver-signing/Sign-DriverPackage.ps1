#Requires -Version 5.1
<#
.SYNOPSIS
Signs a staged Windows driver package into a new output directory, or verifies
an existing package through the sibling verifier.
.DESCRIPTION
Staged driver-package signing workflow. The source package is never modified:
the selected INFs and payload are copied to a unique sibling staging
directory, every .sys is embedded-signed, Inf2Cat generates the catalog(s),
the generated catalogs are validated and signed, the sibling
Test-DriverPackageSignature.ps1 verifies the staged package, and only a
signature-valid result is published with a no-replace directory move. A
schema-v1 manifest records file/tree hashes, signer identity, native
operations, and the nested verification result with local-only redaction.

-WhatIf performs the complete read-only discovery/validation and emits the
plan without staging, prompting, or mutation. -Verify delegates read-only
verification of an existing output directory to the sibling verifier. The
script is self-contained: it has no runtime dependency on maintenance helpers,
the lab, or a target VM.
.PARAMETER InputDirectory
Existing staged package directory. It must be a real directory, not a reparse
point, and is never modified.
.PARAMETER OutputDirectory
Sign: new directory to publish. It must not exist, its parent must exist, and
it may not be the input directory or live inside the input tree.
VerifyOnly: existing package directory to inspect; -PackageDirectory is its
verification-mode alias.
.PARAMETER Verify
Verify an existing package through the sibling Test-DriverPackageSignature.ps1.
No copy, signing, manifest, or package mutation is performed.
.PARAMETER ExpectedCertificateThumbprint
Optional 40-hex signer pin passed to the sibling verifier in -Verify mode.
.PARAMETER Inf
Optional INF paths relative to the package root. Without a selection the sole
root INF is used; multiple root INFs require an explicit selection.
.PARAMETER TargetOS
One or more Inf2Cat OS tokens, for example 10_X64 and Server10_X64. Elements
may be comma-separated. Only Windows 10-or-later token families are accepted.
In VerifyOnly mode the optional value selects the architecture-specific INF
sections used by the verifier.
.PARAMETER CertificateThumbprint
Exact CurrentUser\My selector, as 40 hex digits. If omitted, the unique
CN=Lab Driver Test Signing identity with a private key is selected.
.PARAMETER Inf2CatPath
Optional explicit Inf2Cat.exe. Otherwise PATH and installed WDK bin roots are
searched.
.PARAMETER SignToolPath
Optional explicit signtool.exe. Otherwise PATH and installed WDK bin roots are
searched.
.PARAMETER TimestampUrl
Optional absolute HTTP/HTTPS RFC 3161 timestamp URL. Its presence is the
opt-in to timestamping. There is no default URL.
.PARAMETER TimestampDigestAlgorithm
SHA256 (default), SHA384, or SHA512. Valid only with -TimestampUrl.
.PARAMETER Inf2CatTime
Local (default) or Utc. Local matches the upstream Inf2CatUseLocalTime=true
build convention; Utc omits /uselocaltime.
.PARAMETER PassThru
Emit the result object and return instead of terminating the host with the
documented process exit code. The object always carries exit_code.
.EXAMPLE
.\Sign-DriverPackage.ps1 -InputDirectory C:\Build\netkvm `
    -OutputDirectory C:\Signed\netkvm -TargetOS 10_X64 -WhatIf
#>
[CmdletBinding(DefaultParameterSetName = 'Sign', SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Sign')]
    [string] $InputDirectory,

    [Parameter(Mandatory = $true, ParameterSetName = 'Sign')]
    [Parameter(Mandatory = $true, ParameterSetName = 'VerifyOnly')]
    [Alias('PackageDirectory')]
    [string] $OutputDirectory,

    [Parameter(ParameterSetName = 'Sign')]
    [Parameter(ParameterSetName = 'VerifyOnly')]
    [string[]] $Inf,

    [Parameter(Mandatory = $true, ParameterSetName = 'Sign')]
    [Parameter(ParameterSetName = 'VerifyOnly')]
    [string[]] $TargetOS,

    [Parameter(ParameterSetName = 'Sign')]
    [string] $CertificateThumbprint,

    [Parameter(ParameterSetName = 'Sign')]
    [string] $Inf2CatPath,

    [Parameter(ParameterSetName = 'Sign')]
    [Parameter(ParameterSetName = 'VerifyOnly')]
    [string] $SignToolPath,

    [Parameter(ParameterSetName = 'Sign')]
    [string] $TimestampUrl,

    # Empty is the "not supplied" sentinel. The effective default is SHA256
    # whenever -TimestampUrl enables timestamping.
    [Parameter(ParameterSetName = 'Sign')]
    [string] $TimestampDigestAlgorithm = '',

    [Parameter(ParameterSetName = 'Sign')]
    [string] $Inf2CatTime = 'Local',

    [Parameter(Mandatory = $true, ParameterSetName = 'VerifyOnly')]
    [switch] $Verify,

    [Parameter(ParameterSetName = 'VerifyOnly')]
    [string] $ExpectedCertificateThumbprint,

    [Parameter(ParameterSetName = 'Sign')]
    [Parameter(ParameterSetName = 'VerifyOnly')]
    [switch] $PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$script:DriverPackageScriptVersion = '1.0.0'
$script:DriverPackageTreeHashAlgorithm = 'sha256-relative-path-length-file-sha256-v1'
$script:DriverPackageManifestName = 'driver-package-manifest.json'

function ConvertTo-DriverPackageNormalizedPath {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.Length -gt $root.Length) {
        $full = $full.TrimEnd([char[]]@('\', '/'))
    }
    return $full
}

function Test-DriverPackagePathEqual {
    param([Parameter(Mandatory = $true)] [string] $Left,
          [Parameter(Mandatory = $true)] [string] $Right)

    return [string]::Equals($Left, $Right, [System.StringComparison]::OrdinalIgnoreCase)
}

function Test-DriverPackagePathWithin {
    param([Parameter(Mandatory = $true)] [string] $Parent,
          [Parameter(Mandatory = $true)] [string] $Child)

    $separator = [System.IO.Path]::DirectorySeparatorChar
    $prefix = if ($Parent.EndsWith([string]$separator, [System.StringComparison]::Ordinal)) {
        $Parent
    } else {
        $Parent + $separator
    }
    return $Child.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Test-DriverPackagePathHasReparsePoint {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $current = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    while ($true) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $true
        }
        $parent = [System.IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrEmpty($parent) -or
            [string]::Equals($parent, $current, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $current = $parent
    }
    return $false
}

function Get-DriverPackageRelativePath {
    param([Parameter(Mandatory = $true)] [string] $Root,
          [Parameter(Mandatory = $true)] [string] $FullName)

    $rootTrimmed = $Root.TrimEnd([char[]]@('\', '/'))
    if ($FullName.Length -le $rootTrimmed.Length) {
        return ''
    }
    $relative = $FullName.Substring($rootTrimmed.Length).TrimStart([char[]]@('\', '/'))
    return ($relative -replace '\\', '/')
}

function Test-DriverPackageLegacyOsToken {
    param([Parameter(Mandatory = $true)] [string] $Token)

    # Inf2Cat's pre-Windows-10 families: NT 6.x (Vista/7/8 and Server
    # 2008/2012), the named XP/2000/2003/Vista/Server families, and the
    # equivalent legacy spellings. Windows 10+ tokens are left authoritative
    # to Inf2Cat rather than hard-coded to one WDK version.
    return ($Token -match '(?i)^(?:[678](?:_|$)|XP(?:_|$)|2000(?:_|$)|2003(?:_|$)|Vista(?:_|$)|Server2000|Server2003|Server2008|Server2012|Server8(?:_|$)|Server6_3(?:_|$)|NETServer|Longhorn)')
}

function ConvertTo-DriverPackageOsTokenList {
    param([string[]] $TargetOS)

    if ($null -eq $TargetOS -or $TargetOS.Count -eq 0) {
        throw 'TargetOS is required and must contain at least one Inf2Cat OS token.'
    }
    $tokens = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($element in $TargetOS) {
        if ($null -eq $element) {
            throw 'TargetOS contains an empty value.'
        }
        foreach ($part in ($element -split ',')) {
            $token = $part.Trim()
            if ($token.Length -eq 0) {
                throw 'TargetOS contains an empty token.'
            }
            if ($token -notmatch '^[A-Za-z0-9_]+$') {
                throw "TargetOS token '$token' is invalid. Only letters, digits, and underscore are allowed."
            }
            if (Test-DriverPackageLegacyOsToken -Token $token) {
                throw "TargetOS token '$token' is a pre-Windows-10 Inf2Cat target. Only Windows 10 and later SHA-256/catalog targets are supported."
            }
            if ($seen.ContainsKey($token)) {
                throw "TargetOS token '$token' is duplicated."
            }
            $seen[$token] = $true
            $tokens.Add($token)
        }
    }
    if ($tokens.Count -eq 0) {
        throw 'TargetOS is required and must contain at least one Inf2Cat OS token.'
    }
    return ,($tokens.ToArray())
}

function Resolve-DriverPackageInfSelection {
    param([Parameter(Mandatory = $true)] [string] $InputPath,
          [string[]] $Inf)

    $selected = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)

    if ($null -ne $Inf -and $Inf.Count -gt 0) {
        foreach ($entry in $Inf) {
            if ($null -eq $entry -or [string]::IsNullOrWhiteSpace($entry)) {
                throw 'Inf contains an empty path.'
            }
            $relative = $entry.Trim()
            if ($relative.Contains(':')) {
                throw "Inf path '$relative' must be relative and must not contain a drive or alternate data stream."
            }
            if ($relative.IndexOfAny([char[]]@('*', '?', '[')) -ge 0) {
                throw "Inf path '$relative' must not contain wildcards."
            }
            if ([System.IO.Path]::IsPathRooted($relative) -or
                $relative.StartsWith('\', [System.StringComparison]::Ordinal) -or
                $relative.StartsWith('/', [System.StringComparison]::Ordinal)) {
                throw "Inf path '$relative' must be relative to the package root."
            }
            $segments = $relative -split '[\\/]'
            if ($segments -contains '..') {
                throw "Inf path '$relative' must not contain '..'."
            }
            if ([System.IO.Path]::GetExtension($relative) -ine '.inf') {
                throw "Inf path '$relative' must name an .inf file."
            }
            $native = $relative -replace '/', '\'
            $full = [System.IO.Path]::GetFullPath((Join-Path $InputPath $native))
            if (-not (Test-DriverPackagePathWithin -Parent $InputPath -Child $full)) {
                throw "Inf path '$relative' resolves outside the input directory."
            }
            $item = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
            if ($null -eq $item -or $item.PSIsContainer) {
                throw "Inf path '$relative' does not name an existing file in the input directory."
            }
            if ((Test-DriverPackagePathHasReparsePoint -Path $full) -or
                ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Inf path '$relative' is a reparse point or resolves below one."
            }
            $canonical = [System.IO.Path]::GetFullPath($item.FullName)
            if (-not (Test-DriverPackagePathWithin -Parent $InputPath -Child $canonical)) {
                throw "Inf path '$relative' resolves outside the input directory."
            }
            $normalized = Get-DriverPackageRelativePath -Root $InputPath -FullName $canonical
            if ($seen.ContainsKey($normalized)) {
                throw "Inf path '$relative' is selected more than once."
            }
            $seen[$normalized] = $true
            $selected.Add([pscustomobject]@{
                RelativePath = $normalized
                FullName = $item.FullName
                Name = $item.Name
            })
        }
    } else {
        $rootInfs = @(Get-ChildItem -LiteralPath $InputPath -File -Force -ErrorAction Stop |
            Where-Object -FilterScript { $_.Extension -ieq '.inf' } -ErrorAction Stop)
        if ($rootInfs.Count -eq 0) {
            throw 'No root INF was found in InputDirectory. Supply -Inf to select one explicitly.'
        }
        if ($rootInfs.Count -gt 1) {
            throw 'InputDirectory contains multiple root INFs. Use -Inf to select the package INF(s) explicitly.'
        }
        $item = $rootInfs[0]
        if ((Test-DriverPackagePathHasReparsePoint -Path $item.FullName) -or
            ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Root INF '$($item.Name)' is a reparse point or resolves below one."
        }
        $selected.Add([pscustomobject]@{
            RelativePath = $item.Name
            FullName = $item.FullName
            Name = $item.Name
        })
    }
    return $selected.ToArray()
}

function Read-DriverPackageInfText {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -eq 0) {
        return ''
    }
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0x00 -and $bytes[1] -eq 0x00 -and
        $bytes[2] -eq 0xFE -and $bytes[3] -eq 0xFF) {
        return [System.Text.Encoding]::GetEncoding(12001).GetString($bytes, 4, $bytes.Length - 4)
    }
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE -and
        $bytes[2] -eq 0x00 -and $bytes[3] -eq 0x00) {
        return [System.Text.Encoding]::UTF32.GetString($bytes, 4, $bytes.Length - 4)
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and
        $bytes[2] -eq 0xBF) {
        return [System.Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
    }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        return [System.Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
    }

    # INFs without a BOM are commonly ANSI. Prefer strict UTF-8 when valid so
    # a UTF-8 file without a BOM is not misread, then fall back to the system
    # ANSI code page.
    $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
    try {
        return $strictUtf8.GetString($bytes)
    } catch {
        return [System.Text.Encoding]::Default.GetString($bytes)
    }
}

function Remove-DriverPackageInfComment {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $Line)

    $builder = [System.Text.StringBuilder]::new()
    $inQuotes = $false
    foreach ($character in $Line.ToCharArray()) {
        if ($character -eq '"') {
            $inQuotes = -not $inQuotes
            [void]$builder.Append($character)
        } elseif ($character -eq ';' -and -not $inQuotes) {
            break
        } else {
            [void]$builder.Append($character)
        }
    }
    return $builder.ToString()
}

function ConvertFrom-DriverPackageInf {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $Text,
          [System.Collections.Hashtable] $SectionNames)

    $sections = [System.Collections.Generic.List[object]]::new()
    $knownSectionNames = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $current = $null
    $buffer = ''
    $bufferLine = 0
    $lineNumber = 0
    $physicalLines = $Text -split "`r`n|`n|`r"
    foreach ($rawLine in $physicalLines) {
        $lineNumber++
        $line = (Remove-DriverPackageInfComment -Line $rawLine).Trim()
        if ($line.Length -eq 0) {
            continue
        }
        $continued = $false
        if ($line.EndsWith('\', [System.StringComparison]::Ordinal)) {
            $trailing = 0
            $index = $line.Length - 1
            while ($index -ge 0 -and $line[$index] -eq '\') {
                $trailing = $trailing + 1
                $index = $index - 1
            }
            if (($trailing % 2) -eq 1) {
                $continued = $true
                $line = $line.Substring(0, $line.Length - 1)
            }
        }
        if ($buffer.Length -eq 0) {
            $bufferLine = $lineNumber
        }
        $buffer += $line
        if ($continued) {
            continue
        }
        $logicalLine = $buffer
        $logicalNumber = $bufferLine
        $buffer = ''
        if ($logicalLine -match '^\[([^\]]+)\]$') {
            $sectionName = $Matches[1].Trim()
            $current = [pscustomobject]@{
                Name = $sectionName
                Entries = [System.Collections.Generic.List[object]]::new()
            }
            $sections.Add($current)
            $literalSection = ConvertTo-DriverPackageInfLiteralValue -Value $sectionName
            if (-not $knownSectionNames.ContainsKey($literalSection)) {
                $knownSectionNames.Add($literalSection, $true)
            }
            continue
        }
        if ($null -eq $current) {
            continue
        }
        $separator = $logicalLine.IndexOf('=')
        if ($separator -ge 0) {
            $current.Entries.Add([pscustomobject]@{
                Key = $logicalLine.Substring(0, $separator).Trim()
                Value = $logicalLine.Substring($separator + 1).Trim()
                Raw = $logicalLine
                HasEquals = $true
                Line = $logicalNumber
            })
        } else {
            $current.Entries.Add([pscustomobject]@{
                Key = $logicalLine
                Value = $null
                Raw = $logicalLine
                HasEquals = $false
                Line = $logicalNumber
            })
        }
    }
    if ($buffer.Length -gt 0 -and $null -ne $current) {
        $separator = $buffer.IndexOf('=')
        if ($separator -ge 0) {
            $current.Entries.Add([pscustomobject]@{
                Key = $buffer.Substring(0, $separator).Trim()
                Value = $buffer.Substring($separator + 1).Trim()
                Raw = $buffer
                HasEquals = $true
                Line = $bufferLine
            })
        } else {
            $current.Entries.Add([pscustomobject]@{
                Key = $buffer
                Value = $null
                Raw = $buffer
                HasEquals = $false
                Line = $bufferLine
            })
        }
    }
    if ($null -ne $SectionNames) {
        foreach ($name in $knownSectionNames.Keys) {
            if (-not $SectionNames.ContainsKey($name)) {
                $SectionNames.Add($name, $true)
            }
        }
    }
    return $sections.ToArray()
}

function Remove-DriverPackageInfQuote {
    param([AllowEmptyString()] [string] $Value)

    if ($null -eq $Value) {
        return ''
    }
    $trimmed = $Value.Trim()
    if ($trimmed.Length -ge 2 -and $trimmed[0] -eq '"' -and $trimmed[$trimmed.Length - 1] -eq '"') {
        return $trimmed.Substring(1, $trimmed.Length - 2)
    }
    return $trimmed
}

function Split-DriverPackageInfList {
    param([AllowEmptyString()] [string] $Value)

    $items = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $Value) {
        return $items.ToArray()
    }
    $builder = [System.Text.StringBuilder]::new()
    $inQuotes = $false
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '"') {
            $inQuotes = -not $inQuotes
            [void]$builder.Append($character)
        } elseif ($character -eq ',' -and -not $inQuotes) {
            $items.Add($builder.ToString().Trim())
            [void]$builder.Clear()
        } else {
            [void]$builder.Append($character)
        }
    }
    $items.Add($builder.ToString().Trim())
    return $items.ToArray()
}

function Resolve-DriverPackageInfValue {
    param([AllowEmptyString()] [string] $Value,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Strings,
          [int] $Depth = 0,
          [switch] $PreserveUnresolved)

    if ($null -eq $Value -or $Value.Length -eq 0) {
        return ''
    }
    $literalMarker = [string][char]0xE000
    $unresolvedMarker = [string][char]0xE001
    if ($Depth -gt 8) {
        if ($PreserveUnresolved) {
            return $Value.Replace('%%', $literalMarker)
        }
        return $Value.Replace('%%', '%').Replace($literalMarker, '%').Replace($unresolvedMarker, '%')
    }
    $protected = $Value.Replace('%%', $literalMarker)
    $result = [regex]::Replace($protected, '%([^%]+)%', {
        param($match)
        $name = $match.Groups[1].Value
        if ($Strings.ContainsKey($name)) {
            $replacement = [string]$Strings[$name]
            $replacement = $replacement.Replace('%%', $literalMarker)
            if ($PreserveUnresolved) {
                Resolve-DriverPackageInfValue -Value $replacement -Strings $Strings `
                    -Depth ($Depth + 1) -PreserveUnresolved
            } elseif ($replacement -match '%[^%]+%') {
                Resolve-DriverPackageInfValue -Value $replacement -Strings $Strings `
                    -Depth ($Depth + 1)
            } else {
                $replacement
            }
        } else {
            if ($PreserveUnresolved) {
                $unresolvedMarker + $name + $unresolvedMarker
            } else {
                $match.Value
            }
        }
    })
    if ($PreserveUnresolved) {
        return $result
    }
    return $result.Replace($literalMarker, '%').Replace($unresolvedMarker, '%')
}

function ConvertTo-DriverPackageInfLiteralValue {
    param([AllowEmptyString()] [string] $Value)

    if ($null -eq $Value -or $Value.Length -eq 0) {
        return ''
    }
    return $Value.Replace('%%', '%').Replace([string][char]0xE000, '%').Replace([string][char]0xE001, '%')
}

function Test-DriverPackageInfUnresolvedValue {
    param([AllowEmptyString()] [string] $Value)

    if ($null -eq $Value -or $Value.Length -eq 0) {
        return $false
    }
    if ($Value.IndexOf([string][char]0xE001, [System.StringComparison]::Ordinal) -ge 0) {
        return $true
    }
    $masked = $Value.Replace('%%', [string][char]0xE000)
    return ($masked -match '%[^%]+%')
}

function Resolve-DriverPackageInfStringValue {
    param([AllowEmptyString()] [string] $Value,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Raw,
          [int] $Depth = 0)

    if ($null -eq $Value -or $Value.Length -eq 0) {
        return ''
    }
    $literalMarker = [string][char]0xE000
    $unresolvedMarker = [string][char]0xE001
    if ($Depth -gt 8) {
        return $Value.Replace('%%', $literalMarker)
    }
    $protected = $Value.Replace('%%', $literalMarker)
    return [regex]::Replace($protected, '%([^%]+)%', {
        param($match)
        $name = $match.Groups[1].Value
        if ($Raw.ContainsKey($name)) {
            Resolve-DriverPackageInfStringValue -Value $Raw[$name] -Raw $Raw -Depth ($Depth + 1)
        } else {
            $unresolvedMarker + $name + $unresolvedMarker
        }
    })
}

function Get-DriverPackageInfStrings {
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] $Sections,
          [switch] $PreserveUnresolved)

    $raw = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $section = @($Sections | Where-Object { $_.Name -ieq 'Strings' } | Select-Object -First 1)
    if ($section.Count -gt 0) {
        foreach ($entry in $section[0].Entries) {
            if ($entry.HasEquals) {
                $raw[$entry.Key] = Remove-DriverPackageInfQuote -Value $entry.Value
            }
        }
    }
    $resolved = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($key in $raw.Keys) {
        $value = Resolve-DriverPackageInfStringValue -Value $raw[$key] -Raw $raw
        if (-not $PreserveUnresolved) {
            $value = $value.Replace([string][char]0xE000, '%').Replace([string][char]0xE001, '%')
        }
        $resolved[$key] = $value
    }
    return $resolved
}

function Test-DriverPackageInfRelativeReference {
    param([Parameter(Mandatory = $true)] [string] $Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }
    if ($Path.Contains(':')) {
        return $false
    }
    if ([System.IO.Path]::IsPathRooted($Path) -or
        $Path.StartsWith('\', [System.StringComparison]::Ordinal) -or
        $Path.StartsWith('/', [System.StringComparison]::Ordinal)) {
        return $false
    }
    $segments = $Path -split '[\\/]'
    if ($segments -contains '..') {
        return $false
    }
    return $true
}

function Get-DriverPackageInfCatalogCandidates {
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] $Sections,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Strings,
          [Parameter(Mandatory = $true)] [string] $InfRelativePath,
          [AllowEmptyCollection()] [System.Collections.Generic.List[string]] $Unresolved)

    $catalogs = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $versionSections = @($Sections | Where-Object { $_.Name -ieq 'Version' })
    foreach ($section in $versionSections) {
        foreach ($entry in $section.Entries) {
            if (-not $entry.HasEquals) {
                continue
            }
            if ($entry.Key -notmatch '(?i)^CatalogFile(?:\.[A-Za-z0-9_.]+)?$') {
                continue
            }
            $value = Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings -PreserveUnresolved
            foreach ($item in (Split-DriverPackageInfList -Value $value)) {
                $candidate = Remove-DriverPackageInfQuote -Value $item
                if ([string]::IsNullOrWhiteSpace($candidate)) {
                    continue
                }
                $literal = ConvertTo-DriverPackageInfLiteralValue -Value $candidate
                if (Test-DriverPackageInfUnresolvedValue -Value $candidate) {
                    if ($null -ne $Unresolved -and -not $Unresolved.Contains($literal)) {
                        $Unresolved.Add($literal)
                    }
                    continue
                }
                if ($literal.IndexOfAny([char[]]@('*', '?', '[')) -ge 0 -or
                    -not (Test-DriverPackageInfRelativeReference -Path $literal)) {
                    throw "CatalogFile in '$InfRelativePath' must be a relative file name without traversal, wildcards, or alternate data streams: '$literal'."
                }
                if (-not $seen.ContainsKey($literal)) {
                    $seen[$literal] = $true
                    $catalogs.Add($literal)
                }
            }
        }
    }
    return $catalogs.ToArray()
}

function Add-DriverPackageInfReference {
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Generic.List[string]] $List,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Seen,
          [AllowEmptyCollection()] [System.Collections.Generic.List[string]] $Unresolved,
          [AllowEmptyString()] [string] $Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return
    }
    $candidate = $Path.Trim()
    $isUnresolved = Test-DriverPackageInfUnresolvedValue -Value $candidate
    $literal = ConvertTo-DriverPackageInfLiteralValue -Value $candidate
    if ($isUnresolved) {
        if ($null -ne $Unresolved -and -not $Unresolved.Contains($literal)) {
            $Unresolved.Add($literal)
        }
        return
    }
    if ($Seen.ContainsKey($literal)) {
        return
    }
    $Seen[$literal] = $true
    $List.Add($literal)
}

function Get-DriverPackageInfSectionArchitectureState {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $SectionName)

    if ([string]::IsNullOrWhiteSpace($SectionName)) {
        return [pscustomobject]@{
            Architecture = ''
            Unknown = $false
            Decorated = $false
            UnrecognizedSuffix = $false
        }
    }
    $architecture = ''
    $unknown = $false
    $unrecognizedSuffix = $false
    $segments = $SectionName -split '\.'
    $isSourceDisks = $SectionName -match '(?i)^SourceDisks(?:Names|Files)(?:\.|$)'
    $decorated = $segments.Count -gt 1
    # The base section name is never an architecture source. Only decoration
    # segments after it participate in architecture resolution.
    $index = 1
    while ($index -lt $segments.Count) {
        $candidate = $segments[$index].ToLowerInvariant()
        $index = $index + 1
        if ($candidate -eq 'nt') {
            # NT alone is the architecture-neutral INF decoration.
            $architecture = ''
            $unknown = $false
            continue
        }
        $mapped = $null
        $architectureLike = $false
        switch ($candidate) {
            'amd64' { $mapped = 'amd64'; $architectureLike = $true }
            'ntamd64' { $mapped = 'amd64'; $architectureLike = $true }
            'x86' { $mapped = 'x86'; $architectureLike = $true }
            'ntx86' { $mapped = 'x86'; $architectureLike = $true }
            'arm64' { $mapped = 'arm64'; $architectureLike = $true }
            'ntarm64' { $mapped = 'arm64'; $architectureLike = $true }
            'arm' { $mapped = 'arm'; $architectureLike = $true }
            'ntarm' { $mapped = 'arm'; $architectureLike = $true }
            'ia64' { $mapped = 'ia64'; $architectureLike = $true }
            'ntia64' { $mapped = 'ia64'; $architectureLike = $true }
        }
        if (-not $architectureLike) {
            if ($candidate -match '^nt[a-z0-9]+$') {
                $architectureLike = $true
            } else {
                $otherArchitectures = @(
                    'alpha', 'alpha64', 'mips', 'mips64', 'ppc', 'ppc64',
                    'ppc64le', 'riscv', 'riscv64', 'sparc', 'sparc64',
                    'loongarch64', 's390x', 'm68k', 'sh4', 'itanium',
                    'parisc', 'hppa', 'm32r', 'blackfin', 'nios2',
                    'microblaze', 'xtensa', 'arc', 'csky', 'hexagon',
                    'openrisc', 'wasm32', 'wasm64'
                )
                if ($otherArchitectures -contains $candidate) {
                    $architectureLike = $true
                }
            }
        }
        if ($architectureLike) {
            if ($null -eq $mapped) {
                $architecture = ''
                $unknown = $true
            } else {
                $architecture = $mapped
                $unknown = $false
            }
        } elseif ($isSourceDisks) {
            # SourceDisksNames/SourceDisksFiles accept only a bare section,
            # the neutral .NT decoration, or a recognized architecture.
            $unrecognizedSuffix = $true
        }
    }
    if ($isSourceDisks -and $decorated -and $unrecognizedSuffix) {
        $architecture = ''
        $unknown = $true
    }
    return [pscustomobject]@{
        Architecture = $architecture
        Unknown = $unknown
        Decorated = $decorated
        UnrecognizedSuffix = $unrecognizedSuffix
    }
}

function Get-DriverPackageInfSectionArchitecture {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $SectionName)

    return (Get-DriverPackageInfSectionArchitectureState -SectionName $SectionName).Architecture
}

function Get-DriverPackageRequiredArchitectures {
    param([string[]] $TargetOS)

    if ($null -eq $TargetOS -or $TargetOS.Count -eq 0) {
        return $null
    }
    $set = @{}
    foreach ($token in $TargetOS) {
        foreach ($part in ($token -split ',')) {
            $trimmed = $part.Trim()
            if ($trimmed.Length -eq 0) {
                continue
            }
            $segments = $trimmed -split '_'
            $archToken = $segments[$segments.Count - 1].ToLowerInvariant()
            $architecture = ''
            switch ($archToken) {
                'x64' { $architecture = 'amd64' }
                'amd64' { $architecture = 'amd64' }
                'x86' { $architecture = 'x86' }
                'arm64' { $architecture = 'arm64' }
                'arm' { $architecture = 'arm' }
                'ia64' { $architecture = 'ia64' }
            }
            if ($architecture -eq '') {
                return $null
            }
            if (-not $set.ContainsKey($architecture)) {
                $set.Add($architecture, $true)
            }
        }
    }
    if ($set.Count -eq 0) {
        return $null
    }
    return $set
}

function Test-DriverPackageInfSectionIncluded {
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $SectionName,
        [System.Collections.Hashtable] $RequiredArchitectures,
        [switch] $IsSourceDisksSection,
        [switch] $ReportUnknownArchitecture
    )

    $state = Get-DriverPackageInfSectionArchitectureState -SectionName $SectionName
    $architecture = [string]$state.Architecture
    $architectureUnknown = [bool]$state.Unknown
    if ($IsSourceDisksSection) {
        $decorated = $SectionName -match '(?i)^SourceDisks(?:Names|Files)\.'
        if ($decorated -and $architectureUnknown) {
            if ($ReportUnknownArchitecture) {
                return [pscustomobject]@{ Include = $false; Unknown = $true }
            }
            return [pscustomobject]@{ Include = $false; Unknown = $false }
        }
    }
    if ($architectureUnknown) {
        if ($ReportUnknownArchitecture) {
            return [pscustomobject]@{ Include = $false; Unknown = $true }
        }
        return [pscustomobject]@{ Include = $false; Unknown = $false }
    }
    if ($architecture -ne '' -and $null -ne $RequiredArchitectures -and
        $RequiredArchitectures.Count -gt 0 -and
        -not $RequiredArchitectures.ContainsKey($architecture)) {
        return [pscustomobject]@{ Include = $false; Unknown = $false }
    }
    return [pscustomobject]@{ Include = $true; Unknown = $false }
}

function Resolve-DriverPackageInfSourceDiskFile {
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $GenericMap,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $ArchMap,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $Name,
        [AllowEmptyString()] [string] $Architecture
    )

    if (-not [string]::IsNullOrWhiteSpace($Architecture)) {
        if ($ArchMap.ContainsKey($Architecture)) {
            $archFiles = $ArchMap[$Architecture]
            if ($archFiles.ContainsKey($Name)) {
                return $archFiles[$Name]
            }
        }
        if ($GenericMap.ContainsKey($Name)) {
            return $GenericMap[$Name]
        }
        $archNames = @($ArchMap.Keys | Sort-Object -ErrorAction Stop)
        foreach ($archName in $archNames) {
            if ($archName -eq $Architecture) {
                continue
            }
            $archFiles = $ArchMap[$archName]
            if ($archFiles.ContainsKey($Name)) {
                return $archFiles[$Name]
            }
        }
    } else {
        $archNames = @($ArchMap.Keys | Sort-Object -ErrorAction Stop)
        foreach ($archName in $archNames) {
            $archFiles = $ArchMap[$archName]
            if ($archFiles.ContainsKey($Name)) {
                return $archFiles[$Name]
            }
        }
        if ($GenericMap.ContainsKey($Name)) {
            return $GenericMap[$Name]
        }
    }
    return $null
}

function Get-DriverPackageInfReferences {
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] $Sections,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Strings,
          [System.Collections.Hashtable] $SectionNames,
          [System.Collections.Hashtable] $RequiredArchitectures,
          [AllowEmptyCollection()] [System.Collections.Generic.List[string]] $Unresolved)

    $references = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sourceDisks = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sourceDisksByArch = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sourceDiskPaths = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sourceDiskPathsByArch = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $knownSectionNames = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -ne $SectionNames) {
        foreach ($name in $SectionNames.Keys) {
            $literal = ConvertTo-DriverPackageInfLiteralValue -Value ([string]$name)
            if (-not $knownSectionNames.ContainsKey($literal)) {
                $knownSectionNames.Add($literal, $true)
            }
        }
    }
    foreach ($section in $Sections) {
        $literal = ConvertTo-DriverPackageInfLiteralValue -Value $section.Name
        if (-not $knownSectionNames.ContainsKey($literal)) {
            $knownSectionNames.Add($literal, $true)
        }
    }

    # SourceDisksNames maps a disk id to its optional source subdirectory
    # (the fourth field: diskid = "desc"[,tagfile[,flags[,subdir]]]).
    foreach ($section in $Sections) {
        $decision = Test-DriverPackageInfSectionIncluded -SectionName $section.Name `
            -RequiredArchitectures $RequiredArchitectures -IsSourceDisksSection
        if (-not $decision.Include) {
            continue
        }
        if ($section.Name -notmatch '(?i)^SourceDisksNames(?:\.|$)') {
            continue
        }
        foreach ($entry in $section.Entries) {
            if (-not $entry.HasEquals) {
                continue
            }
            $diskId = Remove-DriverPackageInfQuote -Value (Resolve-DriverPackageInfValue -Value $entry.Key -Strings $Strings -PreserveUnresolved)
            if ([string]::IsNullOrWhiteSpace($diskId)) {
                continue
            }
            $values = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings -PreserveUnresolved))
            $diskPath = ''
            if ($values.Count -ge 4) {
                $diskPath = Remove-DriverPackageInfQuote -Value $values[3]
                $diskPath = $diskPath.TrimStart([char[]]@('\', '/'))
            }
            if ((Test-DriverPackageInfUnresolvedValue -Value $diskId) -or
                (Test-DriverPackageInfUnresolvedValue -Value $diskPath)) {
                if ($null -ne $Unresolved) {
                    foreach ($item in @($diskId, $diskPath)) {
                        if ([string]::IsNullOrWhiteSpace($item) -or
                            -not (Test-DriverPackageInfUnresolvedValue -Value $item)) {
                            continue
                        }
                        $literal = ConvertTo-DriverPackageInfLiteralValue -Value $item
                        if (-not $Unresolved.Contains($literal)) {
                            $Unresolved.Add($literal)
                        }
                    }
                }
                continue
            }
            $architecture = Get-DriverPackageInfSectionArchitecture -SectionName $section.Name
            if ($architecture -eq '') {
                if (-not $sourceDiskPaths.ContainsKey($diskId)) {
                    $sourceDiskPaths[$diskId] = $diskPath
                }
            } else {
                if (-not $sourceDiskPathsByArch.ContainsKey($architecture)) {
                    $sourceDiskPathsByArch[$architecture] = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
                }
                $archDiskPaths = $sourceDiskPathsByArch[$architecture]
                if (-not $archDiskPaths.ContainsKey($diskId)) {
                    $archDiskPaths[$diskId] = $diskPath
                }
            }
        }
    }

    # First pass: SourceDisksFiles maps package file names to their source
    # subdirectory. Decorated entries are resolved per architecture.
    foreach ($section in $Sections) {
        $decision = Test-DriverPackageInfSectionIncluded -SectionName $section.Name `
            -RequiredArchitectures $RequiredArchitectures -IsSourceDisksSection
        if (-not $decision.Include) {
            continue
        }
        if ($section.Name -notmatch '(?i)^SourceDisksFiles(?:\.|$)') {
            continue
        }
        foreach ($entry in $section.Entries) {
            if (-not $entry.HasEquals) {
                continue
            }
            $name = Remove-DriverPackageInfQuote -Value (Resolve-DriverPackageInfValue -Value $entry.Key -Strings $Strings -PreserveUnresolved)
            if ([string]::IsNullOrWhiteSpace($name)) {
                continue
            }
            $values = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings -PreserveUnresolved))
            $diskId = ''
            $subdirectory = ''
            if ($values.Count -ge 1) {
                $diskId = Remove-DriverPackageInfQuote -Value $values[0]
            }
            if ($values.Count -ge 2) {
                $subdirectory = Remove-DriverPackageInfQuote -Value $values[1]
                $subdirectory = $subdirectory.TrimStart([char[]]@('\', '/'))
            }
            if ((Test-DriverPackageInfUnresolvedValue -Value $diskId) -or
                (Test-DriverPackageInfUnresolvedValue -Value $subdirectory)) {
                if ($null -ne $Unresolved) {
                    foreach ($item in @($diskId, $subdirectory)) {
                        if ([string]::IsNullOrWhiteSpace($item) -or
                            -not (Test-DriverPackageInfUnresolvedValue -Value $item)) {
                            continue
                        }
                        $literal = ConvertTo-DriverPackageInfLiteralValue -Value $item
                        if (-not $Unresolved.Contains($literal)) {
                            $Unresolved.Add($literal)
                        }
                    }
                }
                continue
            }
            $architecture = Get-DriverPackageInfSectionArchitecture -SectionName $section.Name
            $diskPath = ''
            $diskPathFound = $false
            if ($architecture -ne '' -and $sourceDiskPathsByArch.ContainsKey($architecture)) {
                $archDiskPaths = $sourceDiskPathsByArch[$architecture]
                if ($archDiskPaths.ContainsKey($diskId)) {
                    $diskPath = $archDiskPaths[$diskId]
                    $diskPathFound = $true
                }
            }
            if (-not $diskPathFound -and $sourceDiskPaths.ContainsKey($diskId)) {
                $diskPath = $sourceDiskPaths[$diskId]
            }
            $prefix = ''
            if (-not [string]::IsNullOrWhiteSpace($diskPath)) {
                $prefix = $diskPath.TrimEnd([char[]]@('\', '/'))
            }
            if (-not [string]::IsNullOrWhiteSpace($subdirectory)) {
                $subdirectory = $subdirectory.TrimEnd([char[]]@('\', '/'))
                $prefix = if ([string]::IsNullOrWhiteSpace($prefix)) {
                    $subdirectory
                } else {
                    $prefix + '\' + $subdirectory
                }
            }
            $combined = if ([string]::IsNullOrWhiteSpace($prefix)) {
                $name
            } else {
                $prefix + '\' + $name
            }
            if ($architecture -eq '') {
                if (-not $sourceDisks.ContainsKey($name)) {
                    $sourceDisks[$name] = $combined
                }
            } else {
                if (-not $sourceDisksByArch.ContainsKey($architecture)) {
                    $sourceDisksByArch[$architecture] = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
                }
                $archFiles = $sourceDisksByArch[$architecture]
                if (-not $archFiles.ContainsKey($name)) {
                    $archFiles[$name] = $combined
                }
            }
        }
    }

    # Decorated SourceDisksFiles entries take precedence over generic entries
    # for the same file name. Add each architecture's path once.
    $decoratedNames = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($archName in @($sourceDisksByArch.Keys)) {
        $archFiles = $sourceDisksByArch[$archName]
        foreach ($name in @($archFiles.Keys)) {
            if (-not $decoratedNames.ContainsKey($name)) {
                $decoratedNames[$name] = $true
            }
            Add-DriverPackageInfReference -List $references -Seen $seen -Unresolved $Unresolved -Path $archFiles[$name]
        }
    }
    foreach ($name in @($sourceDisks.Keys)) {
        if ($decoratedNames.ContainsKey($name)) {
            continue
        }
        Add-DriverPackageInfReference -List $references -Seen $seen -Unresolved $Unresolved -Path $sourceDisks[$name]
    }

    $addCopyReference = {
        param([AllowEmptyString()] [string] $Name,
              [AllowEmptyString()] [string] $Architecture)
        $clean = Remove-DriverPackageInfQuote -Value $Name
        if ([string]::IsNullOrWhiteSpace($clean)) {
            return
        }
        $resolved = Resolve-DriverPackageInfSourceDiskFile -GenericMap $sourceDisks -ArchMap $sourceDisksByArch -Name $clean -Architecture $Architecture
        if ($null -ne $resolved) {
            $clean = $resolved
        }
        Add-DriverPackageInfReference -List $references -Seen $seen -Unresolved $Unresolved -Path $clean
    }

    # Second pass: CopyFiles directives, including @file and file-list section
    # forms. RenFiles entries are destination-side rename pairs and are skipped.
    foreach ($section in $Sections) {
        $decision = Test-DriverPackageInfSectionIncluded -SectionName $section.Name `
            -RequiredArchitectures $RequiredArchitectures
        if (-not $decision.Include) {
            continue
        }
        if ($section.Name -ieq 'Strings' -or $section.Name -ieq 'Version' -or
            $section.Name -imatch '^SourceDisks(?:Names|Files)(?:\.|$)') {
            continue
        }
        foreach ($entry in $section.Entries) {
            if (-not $entry.HasEquals -or $entry.Key -ine 'CopyFiles') {
                continue
            }
            $referenceArchitecture = Get-DriverPackageInfSectionArchitecture -SectionName $section.Name
            $items = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings -PreserveUnresolved))
            foreach ($item in $items) {
                $target = Remove-DriverPackageInfQuote -Value $item
                if ([string]::IsNullOrWhiteSpace($target)) {
                    continue
                }
                if ($target.StartsWith('@', [System.StringComparison]::Ordinal)) {
                    & $addCopyReference ($target.Substring(1)) $referenceArchitecture
                    continue
                }
                $targetLiteral = ConvertTo-DriverPackageInfLiteralValue -Value $target
                $targetSection = @($Sections | Where-Object {
                    (ConvertTo-DriverPackageInfLiteralValue -Value $_.Name) -ieq $targetLiteral
                } | Select-Object -First 1)
                if ($targetSection.Count -eq 0) {
                    # An existing-but-empty section is a valid empty file list;
                    # only a missing section is an unresolved reference.
                    if (-not $knownSectionNames.ContainsKey($targetLiteral) -and $null -ne $Unresolved) {
                        if (-not $Unresolved.Contains($targetLiteral)) {
                            $Unresolved.Add($targetLiteral)
                        }
                    }
                    continue
                }
                foreach ($line in $targetSection[0].Entries) {
                    # File-list entries are raw comma-separated names; a '=' can
                    # legally appear in a file name, so do not split key/value.
                    $fields = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $line.Raw -Strings $Strings -PreserveUnresolved))
                    if ($fields.Count -eq 0) {
                        continue
                    }
                    $source = $fields[0]
                    if ($fields.Count -ge 2) {
                        $second = Remove-DriverPackageInfQuote -Value $fields[1]
                        if (-not [string]::IsNullOrWhiteSpace($second)) {
                            $source = $second
                        }
                    }
                    & $addCopyReference $source $referenceArchitecture
                }
            }
        }
    }
    return $references.ToArray()
}

function Get-DriverPackageToolFileVersion {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $text = $item.VersionInfo.FileVersion
    if ([string]::IsNullOrWhiteSpace($text)) {
        $text = $item.VersionInfo.ProductVersion
    }
    if ($null -eq $text) {
        $text = ''
    }
    $parsed = $null
    $numeric = [regex]::Match($text, '^\d+(?:\.\d+){1,3}').Value
    if ($numeric.Length -eq 0 -or -not [version]::TryParse($numeric, [ref]$parsed)) {
        $parsed = [version]'0.0.0.0'
    }
    return [pscustomobject]@{
        Text = $text
        Version = $parsed
    }
}

function Add-DriverPackageToolCandidate {
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Generic.List[object]] $Candidates,
          [Parameter(Mandatory = $true)] [string] $Path,
          [System.Version] $Version,
          [Parameter(Mandatory = $true)] [string] $Architecture)

    if (-not [System.IO.File]::Exists($Path)) {
        return
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item -or $item.PSIsContainer) {
        return
    }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return
    }
    if ($null -eq $Version) {
        $Version = (Get-DriverPackageToolFileVersion -Path $item.FullName).Version
    }
    $Candidates.Add([pscustomobject]@{
        Path = $item.FullName
        Version = $Version
        Architecture = $Architecture
        ArchitectureRank = if ($Architecture -eq 'x64') { 0 } else { 1 }
        Discovery = 'WDK'
    })
}

function Find-DriverPackageWdkTool {
    param([Parameter(Mandatory = $true)] [string] $ExeName)

    $roots = [System.Collections.Generic.List[string]]::new()
    $programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    $programFiles = [Environment]::GetEnvironmentVariable('ProgramFiles')
    if (-not [string]::IsNullOrWhiteSpace($programFilesX86)) {
        $roots.Add((Join-Path $programFilesX86 'Windows Kits\10\bin'))
    }
    if (-not [string]::IsNullOrWhiteSpace($programFiles)) {
        $candidateRoot = Join-Path $programFiles 'Windows Kits\10\bin'
        if (-not $roots.Contains($candidateRoot)) {
            $roots.Add($candidateRoot)
        }
    }

    $candidates = [System.Collections.Generic.List[object]]::new()
    foreach ($root in $roots) {
        if (-not [System.IO.Directory]::Exists($root)) {
            continue
        }
        foreach ($architecture in @('x64', 'x86')) {
            Add-DriverPackageToolCandidate -Candidates $candidates `
                -Path (Join-Path $root ($architecture + '\' + $ExeName)) `
                -Architecture $architecture
        }
        $versionDirectories = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)
        foreach ($directory in $versionDirectories) {
            $version = $null
            if (-not [version]::TryParse($directory.Name, [ref]$version)) {
                continue
            }
            foreach ($architecture in @('x64', 'x86')) {
                Add-DriverPackageToolCandidate -Candidates $candidates `
                    -Path (Join-Path $directory.FullName ($architecture + '\' + $ExeName)) `
                    -Version $version -Architecture $architecture
            }
        }
    }

    if ($candidates.Count -eq 0) {
        return $null
    }
    $sorted = @($candidates | Sort-Object -Property `
        @{ Expression = { $_.Version }; Descending = $true }, `
        @{ Expression = { $_.ArchitectureRank }; Descending = $false }, `
        @{ Expression = { $_.Path }; Descending = $false })
    return $sorted[0]
}

function Test-DriverPackageTool {
    param([Parameter(Mandatory = $true)] [string] $Path,
          [Parameter(Mandatory = $true)] [ValidateSet('Inf2Cat', 'SignTool')] [string] $ToolName,
          [switch] $RequireTimestampSupport)

    $versionInfo = Get-DriverPackageToolFileVersion -Path $Path
    $helpText = ''
    $exitCode = -1
    $helpText = & {
        $ErrorActionPreference = 'Continue'
        if ($ToolName -eq 'SignTool') {
            & $Path 'sign' '/?' 2>&1 | Out-String
        } else {
            & $Path '/?' 2>&1 | Out-String
        }
    }
    try {
        $exitCode = $global:LASTEXITCODE
    } catch {
        $exitCode = -1
    }
    if ($null -eq $helpText) {
        $helpText = ''
    }

    $acceptedExitCodes = if ($ToolName -eq 'Inf2Cat') { @(0, 1) } else { @(0) }
    if ($acceptedExitCodes -notcontains $exitCode) {
        throw "$ToolName help probe failed for '$Path' (exit $exitCode)."
    }
    $banner = if ($ToolName -eq 'Inf2Cat') { 'Inf2Cat' } else { 'SignTool' }
    if ($helpText -notmatch ('(?i)' + [regex]::Escape($banner))) {
        throw "$ToolName help probe did not report the expected $banner banner."
    }
    if ($RequireTimestampSupport) {
        if ($ToolName -ne 'SignTool') {
            throw 'Timestamp capability can only be checked for signtool.'
        }
        if ($helpText -notmatch '(?im)^\s*/tr(\s|$)' -or $helpText -notmatch '(?im)^\s*/td(\s|$)') {
            throw 'The selected signtool.exe does not advertise the /tr and /td RFC 3161 timestamp options required by -TimestampUrl.'
        }
    }

    return [pscustomobject]@{
        Version = $versionInfo.Text
        HelpExitCode = $exitCode
    }
}

function Resolve-DriverPackageTool {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Inf2Cat', 'SignTool')]
        [Alias('Name', 'Tool')]
        [string] $ToolName,

        [Alias('Path')]
        [string] $ExplicitPath,

        [Alias('RequireTimestamp')]
        [switch] $RequireTimestampSupport
    )

    $exeName = if ($ToolName -eq 'Inf2Cat') { 'Inf2Cat.exe' } else { 'signtool.exe' }
    $candidate = $null

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $item = Get-Item -LiteralPath $ExplicitPath -Force -ErrorAction SilentlyContinue
        if ($null -eq $item -or $item.PSIsContainer -or $item.Name -ine $exeName) {
            throw "$ToolName path must point to an existing $exeName."
        }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "$ToolName path must not be a reparse point."
        }
        $candidate = [pscustomobject]@{
            Path = $item.FullName
            Discovery = 'explicit'
        }
    } else {
        $command = Get-Command $exeName -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($null -ne $command) {
            $commandPath = $command.Path
            if ([string]::IsNullOrWhiteSpace($commandPath)) {
                $commandPath = $command.Source
            }
            if (-not [string]::IsNullOrWhiteSpace($commandPath)) {
                $item = Get-Item -LiteralPath $commandPath -Force -ErrorAction SilentlyContinue
                if ($null -ne $item -and -not $item.PSIsContainer -and
                    $item.Name -ieq $exeName -and
                    ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
                    $candidate = [pscustomobject]@{
                        Path = $item.FullName
                        Discovery = 'PATH'
                    }
                }
            }
        }
        if ($null -eq $candidate) {
            $candidate = Find-DriverPackageWdkTool -ExeName $exeName
        }
        if ($null -eq $candidate) {
            throw "$exeName was not found on PATH or in the installed Windows Kits bin directories. Supply an explicit path."
        }
    }

    $validation = Test-DriverPackageTool -Path $candidate.Path -ToolName $ToolName `
        -RequireTimestampSupport:$RequireTimestampSupport
    return [pscustomobject]@{
        Name = $exeName
        Path = $candidate.Path
        Version = $validation.Version
        Discovery = $candidate.Discovery
        HelpExitCode = $validation.HelpExitCode
    }
}

function Assert-DriverPackageCertificate {
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,

        [string] $ExpectedThumbprint,

        [switch] $RequireSelfIssued
    )

    if ($ExpectedThumbprint -and $Certificate.Thumbprint -ine $ExpectedThumbprint) {
        throw 'Certificate thumbprint does not match the expected test identity.'
    }
    $now = [DateTime]::UtcNow
    if ($now -lt $Certificate.NotBefore.ToUniversalTime() -or
        $now -ge $Certificate.NotAfter.ToUniversalTime()) {
        throw 'The test certificate is not currently valid.'
    }
    if ($RequireSelfIssued -and
        ([Convert]::ToBase64String($Certificate.SubjectName.RawData) -cne
         [Convert]::ToBase64String($Certificate.IssuerName.RawData))) {
        throw 'Only a standalone, self-issued lab test certificate is supported by this installer.'
    }

    $ca = @($Certificate.Extensions | Where-Object {
        $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] -and
        $_.CertificateAuthority
    })
    $signingEku = @($Certificate.Extensions | Where-Object {
        $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]
    } | ForEach-Object { $_.EnhancedKeyUsages } | Where-Object {
        $null -ne $_ -and $_.Value -eq '1.3.6.1.5.5.7.3.3'
    })
    if ($ca.Count -ne 0 -or $signingEku.Count -eq 0) {
        throw 'A non-CA lab test certificate with the Code Signing EKU is required.'
    }

    $keyUsages = @($Certificate.Extensions | Where-Object {
        $_ -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]
    })
    $digitalSignatureUsages = @($keyUsages | Where-Object {
        ($_.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature) -ne 0
    })
    if ($keyUsages.Count -gt 0 -and $digitalSignatureUsages.Count -eq 0) {
        throw 'The test certificate Key Usage does not permit digital signatures.'
    }
}

function Resolve-DriverPackageCertificate {
    param([string] $Thumbprint)

    if (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
        $certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint" -ErrorAction SilentlyContinue
        if ($null -eq $certificate -or
            $certificate -isnot [System.Security.Cryptography.X509Certificates.X509Certificate2]) {
            throw 'The selected test certificate with its private key is required in Cert:\CurrentUser\My. Import the existing identity for this user; no new key will be generated.'
        }
        $selection = 'thumbprint'
        $expected = $Thumbprint
    } else {
        $now = [DateTime]::UtcNow
        $candidates = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' -ErrorAction Stop | Where-Object {
            $_.Subject -ieq 'CN=Lab Driver Test Signing' -and $_.HasPrivateKey -and
            $now -ge $_.NotBefore.ToUniversalTime() -and $now -lt $_.NotAfter.ToUniversalTime()
        })
        if ($candidates.Count -ne 1) {
            throw 'No unique default lab test identity found. Use -CertificateThumbprint to select one explicitly.'
        }
        $certificate = $candidates[0]
        $selection = 'default_identity'
        $expected = $null
    }

    if (-not $certificate.HasPrivateKey) {
        throw 'The selected test certificate with its private key is required in Cert:\CurrentUser\My. Import the existing identity for this user; no new key will be generated.'
    }
    Assert-DriverPackageCertificate -Certificate $certificate -ExpectedThumbprint $expected `
        -RequireSelfIssued:($selection -eq 'default_identity')

    return [pscustomobject]@{
        Certificate = $certificate
        Selection = $selection
    }
}

function Get-DriverPackageSourceSignatureHResult {
    param([Parameter(Mandatory = $true)] [string] $Path)

    if ($null -eq ('DriverPackage.Native.SourceSignature' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace DriverPackage.Native
{
    public static class SourceSignature
    {
        private static readonly Guid GenericVerifyV2 =
            new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pInfo;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        private static extern int WinVerifyTrust(
            IntPtr hWnd,
            [In] ref Guid pgActionID,
            ref WINTRUST_DATA pWVTData);

        public static int VerifyFile(string path)
        {
            WINTRUST_FILE_INFO info = new WINTRUST_FILE_INFO();
            info.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            info.pcwszFilePath = path;
            info.hFile = IntPtr.Zero;
            info.pgKnownSubject = IntPtr.Zero;

            WINTRUST_DATA data = new WINTRUST_DATA();
            data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
            data.dwUIChoice = WTD_UI_NONE;
            data.fdwRevocationChecks = WTD_REVOKE_NONE;
            data.dwUnionChoice = WTD_CHOICE_FILE;
            data.dwStateAction = WTD_STATEACTION_VERIFY;
            data.pInfo = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try
            {
                Marshal.StructureToPtr(info, data.pInfo, false);
                Guid action = GenericVerifyV2;
                int result;
                try
                {
                    result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                }
                finally
                {
                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                }
                return result;
            }
            finally
            {
                Marshal.DestroyStructure(data.pInfo, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(data.pInfo);
            }
        }
    }
}
'@
    }
    return [DriverPackage.Native.SourceSignature]::VerifyFile($Path)
}

function Assert-DriverPackageSourceFileUnsigned {
    param([Parameter(Mandatory = $true)] [string] $Path,
          [Parameter(Mandatory = $true)] [string] $Description)

    $hresult = [int](Get-DriverPackageSourceSignatureHResult -Path $Path)
    if ($hresult -ne [int]0x800B0100) {
        $hex = '0x' + $hresult.ToString('X8')
        throw "$Description must be unsigned (WinVerifyTrust file status: $hex)."
    }
}

function Confirm-DriverPackageCertificateChoice {
    param([Parameter(Mandatory = $true)]
          [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
          [Parameter(Mandatory = $true)] [string] $Action,
          [Parameter(Mandatory = $true)] [string] $Target)

    $choices = [System.Management.Automation.Host.ChoiceDescription[]] @(
        [System.Management.Automation.Host.ChoiceDescription]::new('&Yes', 'Use this certificate.'),
        [System.Management.Automation.Host.ChoiceDescription]::new('&No', 'Cancel without making changes.')
    )
    $detail = "$Action on $([Environment]::MachineName): $Target`nSubject: $($Certificate.Subject)`nThumbprint: $($Certificate.Thumbprint)`nExpires: $($Certificate.NotAfter.ToString('yyyy-MM-dd'))"
    return $Host.UI.PromptForChoice('Confirm lab test certificate', $detail, $choices, 1) -eq 0
}

function Get-DriverPackageSourceFiles {
    param([Parameter(Mandatory = $true)] [string] $InputPath)

    $items = @(Get-ChildItem -LiteralPath $InputPath -Recurse -Force -ErrorAction Stop)
    $reparsePoints = @($items | Where-Object {
        ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
    })
    if ($reparsePoints.Count -gt 0) {
        $relative = Get-DriverPackageRelativePath -Root $InputPath -FullName $reparsePoints[0].FullName
        throw "The source tree contains a reparse point, which is not supported: '$relative'."
    }
    return @($items | Where-Object { -not $_.PSIsContainer })
}

function Get-DriverPackageSourceSnapshot {
    param([Parameter(Mandatory = $true)] [string] $InputPath,
          [Parameter(Mandatory = $true)] [object[]] $Files)

    # Tree digest v1: UTF-8 without BOM, LF-terminated lines, ordinal relative
    # paths with '/' separators, each line
    # <relative-path>|<invariant-length>|<uppercase-file-sha256>.
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($file in $Files) {
        $entries.Add([pscustomobject]@{
            RelativePath = Get-DriverPackageRelativePath -Root $InputPath -FullName $file.FullName
            FullName = $file.FullName
            Length = [int64]$file.Length
        })
    }
    $paths = @($entries | ForEach-Object { $_.RelativePath })
    if ($paths.Count -gt 1) {
        [Array]::Sort($paths, [System.StringComparer]::Ordinal)
    }
    $byPath = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $entries) {
        $byPath[$entry.RelativePath] = $entry
    }

    $hashes = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
    $memory = [System.IO.MemoryStream]::new()
    $writer = $null
    try {
        $writer = [System.IO.StreamWriter]::new($memory, [System.Text.UTF8Encoding]::new($false))
        $writer.NewLine = "`n"
        foreach ($relative in $paths) {
            $entry = $byPath[$relative]
            $fileHash = (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
            $hashes[$relative] = $fileHash
            $length = $entry.Length.ToString([System.Globalization.CultureInfo]::InvariantCulture)
            $writer.WriteLine(('{0}|{1}|{2}' -f $relative, $length, $fileHash))
        }
        $writer.Flush()
        $bytes = $memory.ToArray()
    } finally {
        if ($null -ne $writer) {
            $writer.Dispose()
        } else {
            $memory.Dispose()
        }
    }

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = ([System.BitConverter]::ToString($sha256.ComputeHash($bytes))).Replace('-', '')
    } finally {
        $sha256.Dispose()
    }

    return [pscustomobject]@{
        FileCount = $paths.Count
        TreeSha256 = $digest
        TreeHashAlgorithm = $script:DriverPackageTreeHashAlgorithm
        Files = [string[]]$paths
        Hashes = $hashes
    }
}

function Get-DriverPackageObjectProperty {
    param($Object,
          [Parameter(Mandatory = $true)] [string] $Name,
          $Default = $null)

    if ($null -eq $Object) {
        return $Default
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $Default
    }
    return $property.Value
}

function ConvertTo-DriverPackageObjectArray {
    param($Value)

    if ($null -eq $Value) {
        return @()
    }
    return @($Value | Where-Object { $null -ne $_ })
}

function Select-DriverPackageRecord {
    param($Items,
          [Parameter(Mandatory = $true)] [string] $Property,
          [Parameter(Mandatory = $true)] [string] $Value)

    foreach ($item in @(ConvertTo-DriverPackageObjectArray -Value $Items)) {
        $candidate = Get-DriverPackageObjectProperty -Object $item -Name $Property -Default $null
        if ($null -ne $candidate -and [string]$candidate -eq $Value) {
            return $item
        }
    }
    return $null
}

function Add-DriverPackageBlockedResultEvidence {
    param([Parameter(Mandatory = $true)] $Result)

    $nested = [pscustomobject]@{
        verification_status = [string](Get-DriverPackageObjectProperty -Object $Result -Name 'verification_status' -Default 'unknown')
        signature_valid = [bool](Get-DriverPackageObjectProperty -Object $Result -Name 'signature_valid' -Default $false)
        policy_trust = [string](Get-DriverPackageObjectProperty -Object $Result -Name 'policy_trust' -Default 'unknown')
        exit_code = [int](Get-DriverPackageObjectProperty -Object $Result -Name 'exit_code' -Default 4)
        checks = Get-DriverPackageObjectProperty -Object $Result -Name 'checks' -Default $null
        signers = @(ConvertTo-DriverPackageObjectArray -Value (
            Get-DriverPackageObjectProperty -Object $Result -Name 'signers' -Default @()))
        signer_consistent = [bool](Get-DriverPackageObjectProperty -Object $Result -Name 'signer_consistent' -Default $false)
        expected_certificate_thumbprint = Get-DriverPackageObjectProperty -Object $Result -Name 'expected_certificate_thumbprint' -Default $null
        tools = Get-DriverPackageObjectProperty -Object $Result -Name 'tools' -Default $null
        messages = Get-DriverPackageObjectProperty -Object $Result -Name 'messages' -Default $null
        package = Get-DriverPackageObjectProperty -Object $Result -Name 'package' -Default $null
    }
    Add-Member -InputObject $Result -NotePropertyName verification `
        -NotePropertyValue $nested -Force
    return $Result
}

function New-DriverPackageStagingDirectory {
    param([Parameter(Mandatory = $true)] [string] $OutputParent)

    do {
        $leaf = '.p14s-' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
        $path = Join-Path -Path $OutputParent -ChildPath $leaf
    } while (Test-Path -LiteralPath $path -ErrorAction Stop)
    [void][System.IO.Directory]::CreateDirectory($path)
    return $path
}

function Copy-DriverPackageSelectedFile {
    param(
        [Parameter(Mandatory = $true)] [string] $InputRoot,
        [Parameter(Mandatory = $true)] [string] $StagingRoot,
        [Parameter(Mandatory = $true)] [string[]] $RelativePaths
    )

    $copied = [System.Collections.Generic.List[object]]::new()
    foreach ($relative in $RelativePaths) {
        $native = $relative -replace '/', '\'
        $source = Join-Path -Path $InputRoot -ChildPath $native
        $destination = Join-Path -Path $StagingRoot -ChildPath $native
        $destinationDirectory = Split-Path -Parent $destination
        if (-not [System.IO.Directory]::Exists($destinationDirectory)) {
            [void][System.IO.Directory]::CreateDirectory($destinationDirectory)
        }
        [System.IO.File]::Copy($source, $destination, $false)
        # File.Copy preserves the source attributes. A read-only source SYS
        # must still be writable for the subsequent embedding step in staging.
        $attributes = [System.IO.File]::GetAttributes($destination)
        $cleared = $attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly)
        [System.IO.File]::SetAttributes($destination, [System.IO.FileAttributes]$cleared)
        $copied.Add([pscustomobject]@{
            RelativePath = $relative
            Source = $source
            Destination = $destination
        })
    }
    return $copied.ToArray()
}

function Assert-DriverPackageStagedCopy {
    param([Parameter(Mandatory = $true)] [string] $StagingRoot,
          [Parameter(Mandatory = $true)] [string[]] $RelativePaths,
          [Parameter(Mandatory = $true)] [System.Collections.Hashtable] $PlannedHashes)

    $expected = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($relative in $RelativePaths) {
        if (-not $expected.ContainsKey($relative)) {
            $expected.Add($relative, $true)
        }
    }
    $actualFiles = @(Get-ChildItem -LiteralPath $StagingRoot -Recurse -File -Force -ErrorAction Stop)
    if ($actualFiles.Count -ne $expected.Count) {
        throw 'The staging directory contains an unexpected file set after the copy.'
    }
    foreach ($file in $actualFiles) {
        $relative = Get-DriverPackageRelativePath -Root $StagingRoot -FullName $file.FullName
        if (-not $expected.ContainsKey($relative)) {
            throw "The staging directory contains an unexpected file '$relative'."
        }
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
        if (-not $PlannedHashes.ContainsKey($relative) -or
            $PlannedHashes[$relative] -cne $hash) {
            throw "Staging snapshot verification failed for '$relative'."
        }
    }
}

function Assert-DriverPackageCopiedFile {
    param([Parameter(Mandatory = $true)] [object[]] $CopiedFiles,
          [Parameter(Mandatory = $true)] [System.Collections.Hashtable] $PlannedHashes)

    foreach ($entry in $CopiedFiles) {
        $destinationHash = (Get-FileHash -LiteralPath $entry.Destination -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
        if (-not $PlannedHashes.ContainsKey($entry.RelativePath) -or
            $PlannedHashes[$entry.RelativePath] -ne $destinationHash) {
            throw "Copy verification failed for '$($entry.RelativePath)'."
        }
    }
}

function Invoke-DriverPackageSignTool {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $ToolPath,
        [Parameter(Mandatory = $true)] [string] $FilePath,
        [Parameter(Mandatory = $true)] [string] $CertificateThumbprint,
        [string] $TimestampUrl,
        [string] $TimestampDigestAlgorithm
    )

    $arguments = @(
        'sign',
        '/fd', 'SHA256',
        '/s', 'My',
        '/sha1', $CertificateThumbprint
    )
    if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
        $algorithm = if ([string]::IsNullOrWhiteSpace($TimestampDigestAlgorithm)) {
            'SHA256'
        } else {
            $TimestampDigestAlgorithm
        }
        # signtool options must precede the file operand.
        $arguments += @('/tr', $TimestampUrl, '/td', $algorithm)
    }
    $arguments += $FilePath

    $outputText = ''
    $exitCode = -1
    try {
        $outputText = & {
            $ErrorActionPreference = 'Continue'
            & $ToolPath @arguments 2>&1 | Out-String
        }
        $exitCode = $LASTEXITCODE
    } catch {
        $outputText = $_.Exception.Message
        $exitCode = -1
    }
    if ($null -eq $outputText) {
        $outputText = ''
    }
    return [pscustomobject]@{
        exit_code = [int]$exitCode
        succeeded = ($exitCode -eq 0)
        arguments = [string[]]$arguments
        output = $outputText
    }
}

function Invoke-DriverPackageInf2Cat {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $ToolPath,
        [Parameter(Mandatory = $true)] [string] $StagingRoot,
        [Parameter(Mandatory = $true)] [string[]] $TargetOS,
        [ValidateSet('Local', 'Utc')] [string] $Inf2CatTime = 'Local'
    )

    $arguments = [System.Collections.Generic.List[string]]::new()
    if ($Inf2CatTime -eq 'Local') {
        $arguments.Add('/uselocaltime')
    }
    $arguments.Add(('/driver:{0}' -f $StagingRoot))
    $arguments.Add(('/os:{0}' -f ($TargetOS -join ',')))
    $argumentArray = $arguments.ToArray()

    $outputText = ''
    $exitCode = -1
    Push-Location -LiteralPath $StagingRoot -ErrorAction Stop
    try {
        $outputText = & {
            $ErrorActionPreference = 'Continue'
            & $ToolPath @argumentArray 2>&1 | Out-String
        }
        $exitCode = $LASTEXITCODE
    } catch {
        $outputText = $_.Exception.Message
        $exitCode = -1
    } finally {
        Pop-Location -ErrorAction SilentlyContinue
    }
    if ($null -eq $outputText) {
        $outputText = ''
    }
    return [pscustomobject]@{
        exit_code = [int]$exitCode
        succeeded = ($exitCode -eq 0)
        arguments = [string[]]$argumentArray
        output = $outputText
        staging_root = $StagingRoot
    }
}

function Get-DriverPackageEmbeddedSignerCertificate {
    param([Parameter(Mandatory = $true)] [string] $Path)

    try {
        return [System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($Path)
    } catch {
        return $null
    }
}

function Test-DriverPackageTimestampApplied {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    $isCatalog = [System.IO.Path]::GetExtension($Path) -ieq '.cat'
    if ($isCatalog) {
        # A signed catalog's own SignatureType/TimeStamperCertificate is the
        # catalog signature and is the correct timestamp evidence.
        if ([string]$signature.SignatureType -eq 'None') {
            return $false
        }
        return ($null -ne $signature.TimeStamperCertificate)
    }

    # Scope the timestamp to the embedded SYS signature. A catalog may cover
    # the same file and carry its own timestamp, so GAS data is only accepted
    # when it describes the same signer that CreateFromSignedFile finds in the
    # file's embedded signature.
    $embeddedSigner = Get-DriverPackageEmbeddedSignerCertificate -Path $Path
    if ($null -eq $embeddedSigner) {
        return $false
    }
    if ([string]$signature.SignatureType -ne 'Authenticode' -or
        $null -eq $signature.SignerCertificate) {
        return $false
    }
    $embeddedThumbprint = $embeddedSigner.GetCertHashString()
    $gasThumbprint = $null
    try {
        $gasThumbprint = [string]$signature.SignerCertificate.Thumbprint
    } catch {
        $gasThumbprint = $null
    }
    if ([string]::IsNullOrWhiteSpace($gasThumbprint)) {
        try {
            $gasThumbprint = [string]$signature.SignerCertificate.GetCertHashString()
        } catch {
            $gasThumbprint = $null
        }
    }
    if ([string]::IsNullOrWhiteSpace($gasThumbprint) -or
        $gasThumbprint -ine $embeddedThumbprint) {
        return $false
    }
    return ($null -ne $signature.TimeStamperCertificate)
}

function ConvertTo-DriverPackageSafeDiagnostic {
    param([AllowEmptyString()] [string] $Text,
          [string[]] $LocalRoots = @(),
          [string[]] $ToolPaths = @(),
          [string] $TimestampUrl,
          [string] $SignerSubject,
          [string] $SignerThumbprint)

    if ($null -eq $Text) {
        return ''
    }
    $safe = $Text
    foreach ($root in @($LocalRoots)) {
        if (-not [string]::IsNullOrWhiteSpace($root)) {
            $safe = $safe.Replace($root, '<local-path>')
        }
    }
    foreach ($tool in @($ToolPaths)) {
        if (-not [string]::IsNullOrWhiteSpace($tool)) {
            $safe = $safe.Replace($tool, '<tool-path>')
            $directory = Split-Path -Parent $tool
            if (-not [string]::IsNullOrWhiteSpace($directory)) {
                $safe = $safe.Replace($directory, '<tool-directory>')
            }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
        $safe = $safe.Replace($TimestampUrl, '<timestamp-url>')
    }
    if (-not [string]::IsNullOrWhiteSpace($SignerSubject)) {
        $safe = $safe.Replace($SignerSubject, '<signer-subject>')
    }
    if (-not [string]::IsNullOrWhiteSpace($SignerThumbprint)) {
        $safe = $safe.Replace($SignerThumbprint, '<signer-thumbprint>')
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $safe = $safe.Replace($env:USERPROFILE, '<user-profile>')
    }
    if (-not [string]::IsNullOrWhiteSpace($env:COMPUTERNAME)) {
        $safe = $safe.Replace($env:COMPUTERNAME, '<machine-name>')
    }
    $safe = $safe -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', ''
    $lines = @($safe -split "`r`n|`n|`r")
    if ($lines.Count -gt 20) {
        $lines = @($lines[0..19])
    }
    $safe = ($lines -join [Environment]::NewLine)
    if ($safe.Length -gt 4000) {
        $safe = $safe.Substring(0, 4000)
    }
    return $safe
}

function Assert-DriverPackageGeneratedCatalog {
    param(
        [Parameter(Mandatory = $true)] [string] $StagingRoot,
        [Parameter(Mandatory = $true)] [object[]] $CatalogPlan
    )

    $catalogItems = @(Get-ChildItem -LiteralPath $StagingRoot -Recurse -File -Force -ErrorAction Stop |
        Where-Object -FilterScript { $_.Extension -ieq '.cat' } -ErrorAction Stop)
    if ($catalogItems.Count -eq 0) {
        throw 'Inf2Cat completed but generated no catalog.'
    }
    $records = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $catalogItems) {
        $fullPath = [System.IO.Path]::GetFullPath($item.FullName)
        if (-not (Test-DriverPackagePathWithin -Parent $StagingRoot -Child $fullPath)) {
            throw 'Inf2Cat generated a catalog outside the staging root.'
        }
        if ($item.Length -le 0) {
            $relative = Get-DriverPackageRelativePath -Root $StagingRoot -FullName $item.FullName
            throw "Inf2Cat generated an empty catalog '$relative'."
        }
        $relative = Get-DriverPackageRelativePath -Root $StagingRoot -FullName $item.FullName
        $signature = Get-AuthenticodeSignature -LiteralPath $item.FullName -ErrorAction Stop
        if ($signature.Status -ne 'NotSigned') {
            throw "Generated catalog '$relative' must be unsigned before signing."
        }
        $records.Add([pscustomobject]@{
            RelativePath = $relative
            FullName = $item.FullName
        })
    }

    foreach ($plan in $CatalogPlan) {
        $infNative = ([string]$plan.inf) -replace '/', '\'
        $infFull = Join-Path -Path $StagingRoot -ChildPath $infNative
        $infDirectory = Split-Path -Parent $infFull
        $found = $false
        foreach ($candidate in @($plan.catalogs)) {
            $candidateNative = ([string]$candidate) -replace '/', '\'
            $candidateFull = [System.IO.Path]::GetFullPath(
                (Join-Path -Path $infDirectory -ChildPath $candidateNative))
            if (-not (Test-DriverPackagePathWithin -Parent $StagingRoot -Child $candidateFull)) {
                throw "Declared catalog '$candidate' for '$($plan.inf)' resolves outside the staging root."
            }
            if (Test-Path -LiteralPath $candidateFull -PathType Leaf -ErrorAction Stop) {
                $found = $true
                break
            }
        }
        if (-not $found) {
            throw "Inf2Cat did not generate a declared catalog for '$($plan.inf)'."
        }
    }

    $sorted = @($records.ToArray() | Sort-Object -Property RelativePath)
    return [pscustomobject]@{
        Catalogs = $sorted
    }
}

function Assert-DriverPackageManifestRedacted {
    param(
        [Parameter(Mandatory = $true)] [string] $Json,
        [string[]] $ForbiddenValues = @()
    )

    foreach ($value in @($ForbiddenValues)) {
        if ([string]::IsNullOrWhiteSpace($value)) {
            continue
        }
        $escaped = $value.Replace('\', '\\')
        if ($Json.IndexOf($value, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $Json.IndexOf($escaped, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw 'Manifest redaction failed: a local path, tool path, or timestamp URL was written.'
        }
    }
    if ($Json -match '(?i)\b[A-Z]:[\\/]') {
        throw 'Manifest redaction failed: an absolute drive path was written.'
    }
    if ($Json -match '(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----') {
        throw 'Manifest redaction failed: private-key material was written.'
    }
}

function New-DriverPackageManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $InputLeaf,
        [Parameter(Mandatory = $true)] $SourceSnapshot,
        [string[]] $ExcludedInfFiles = @(),
        [string[]] $ExcludedCatalogFiles = @(),
        [Parameter(Mandatory = $true)] [string[]] $TargetOS,
        [Parameter(Mandatory = $true)] [string[]] $SelectedInfFiles,
        [Parameter(Mandatory = $true)] [string[]] $CatalogFiles,
        [Parameter(Mandatory = $true)] [string[]] $SignedSysFiles,
        [Parameter(Mandatory = $true)] [string] $Inf2CatTime,
        [Parameter(Mandatory = $true)] $Certificate,
        [Parameter(Mandatory = $true)] [string] $CertificateSelection,
        [Parameter(Mandatory = $true)] $Inf2CatTool,
        [Parameter(Mandatory = $true)] $SignTool,
        [bool] $TimestampEnabled,
        [string] $TimestampDigestAlgorithm,
        [Parameter(Mandatory = $true)] [string] $StagingRoot,
        [Parameter(Mandatory = $true)] $VerificationResult,
        [Parameter(Mandatory = $true)] [object[]] $Operations,
        [Parameter(Mandatory = $true)] [object[]] $SignedFileRecords
    )

    $outputFiles = @(Get-ChildItem -LiteralPath $StagingRoot -Recurse -File -Force -ErrorAction Stop)
    $outputSnapshot = Get-DriverPackageSourceSnapshot -InputPath $StagingRoot -Files $outputFiles

    $fileEntries = [System.Collections.Generic.List[object]]::new()
    foreach ($file in $outputFiles) {
        $relative = Get-DriverPackageRelativePath -Root $StagingRoot -FullName $file.FullName
        $role = 'payload'
        if ($SelectedInfFiles -contains $relative) {
            $role = 'selected_inf'
        } elseif ($file.Extension -ieq '.sys') {
            $role = 'payload_sys'
        } elseif ($file.Extension -ieq '.cat') {
            $role = 'catalog'
        }
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
        $fileEntries.Add([pscustomobject]@{
            Path = $relative
            Length = [int64]$file.Length
            Sha256 = $hash
            Role = $role
        })
    }
    $paths = @($fileEntries | ForEach-Object { $_.Path })
    if ($paths.Count -gt 1) {
        [Array]::Sort($paths, [System.StringComparer]::Ordinal)
    }
    $byPath = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $fileEntries) {
        $byPath[$entry.Path] = $entry
    }
    $fileRecords = [System.Collections.Generic.List[object]]::new()
    foreach ($path in $paths) {
        $entry = $byPath[$path]
        $fileRecords.Add([pscustomobject]@{
            path = $entry.Path
            size = [int64]$entry.Length
            sha256 = $entry.Sha256
            role = $entry.Role
        })
    }

    $verificationStatus = [string](Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'verification_status' -Default 'unknown')
    $verificationSignatureValid = [bool](Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'signature_valid' -Default $false)
    $verificationPolicyTrust = [string](Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'policy_trust' -Default 'unknown')
    $verificationExitCode = [int](Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'exit_code' -Default 4)
    $checks = Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'checks' -Default $null
    $signersValue = Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'signers' -Default $null
    $signers = @(ConvertTo-DriverPackageObjectArray -Value $signersValue)
    $signerConsistent = [bool](Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'signer_consistent' -Default $false)
    $verificationTools = Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'tools' -Default $null
    $verificationMessages = Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'messages' -Default $null
    $verificationPackage = Get-DriverPackageObjectProperty -Object $VerificationResult -Name 'package' -Default $null

    $embeddedObservations = @(ConvertTo-DriverPackageObjectArray -Value (
        Get-DriverPackageObjectProperty -Object $checks -Name 'embedded_signatures' -Default @()))
    $catalogSignatureObservations = @(ConvertTo-DriverPackageObjectArray -Value (
        Get-DriverPackageObjectProperty -Object $checks -Name 'catalog_signatures' -Default @()))
    $authenticodeObservations = @(ConvertTo-DriverPackageObjectArray -Value (
        Get-DriverPackageObjectProperty -Object $checks -Name 'authenticode' -Default @()))
    $bindingObservations = @(ConvertTo-DriverPackageObjectArray -Value (
        Get-DriverPackageObjectProperty -Object $checks -Name 'catalog_bindings' -Default @()))
    $signToolChecks = Get-DriverPackageObjectProperty -Object $checks -Name 'signtool' -Default $null
    $kpObservations = @(ConvertTo-DriverPackageObjectArray -Value (
        Get-DriverPackageObjectProperty -Object $signToolChecks -Name 'kp' -Default @()))
    $paObservations = @(ConvertTo-DriverPackageObjectArray -Value (
        Get-DriverPackageObjectProperty -Object $signToolChecks -Name 'pa' -Default @()))

    $signatureRecords = [System.Collections.Generic.List[object]]::new()
    foreach ($signedFile in $SignedFileRecords) {
        $path = [string](Get-DriverPackageObjectProperty -Object $signedFile -Name 'path' -Default '')
        $kind = [string](Get-DriverPackageObjectProperty -Object $signedFile -Name 'kind' -Default '')
        if ([string]::IsNullOrWhiteSpace($path)) {
            continue
        }

        $wvt = $null
        if ($kind -eq 'embedded') {
            $wvt = Select-DriverPackageRecord -Items $embeddedObservations -Property 'file' -Value $path
        } else {
            $wvt = Select-DriverPackageRecord -Items $catalogSignatureObservations -Property 'catalog' -Value $path
        }
        $gas = Select-DriverPackageRecord -Items $authenticodeObservations -Property 'file' -Value $path

        $hresult = Get-DriverPackageObjectProperty -Object $wvt -Name 'hresult' -Default $null
        $classification = [string](Get-DriverPackageObjectProperty -Object $wvt -Name 'classification' -Default 'unknown')
        $authenticodeStatus = [string](Get-DriverPackageObjectProperty -Object $gas -Name 'status' -Default 'Unknown')
        $signatureType = [string](Get-DriverPackageObjectProperty -Object $gas -Name 'signature_type' -Default 'None')
        $signerSubject = [string](Get-DriverPackageObjectProperty -Object $gas -Name 'signer_subject' -Default '')
        $signerThumbprint = [string](Get-DriverPackageObjectProperty -Object $gas -Name 'signer_thumbprint' -Default '')
        $recordedTimestamp = Get-DriverPackageObjectProperty -Object $signedFile -Name 'timestamped' -Default $null
        if ($null -ne $recordedTimestamp) {
            $timestamped = [bool]$recordedTimestamp
        } else {
            $timestamped = [bool](Get-DriverPackageObjectProperty -Object $gas -Name 'timestamped' -Default $false)
        }

        $bindingCatalogs = [System.Collections.Generic.List[string]]::new()
        foreach ($binding in $bindingObservations) {
            $bindingValid = [bool](Get-DriverPackageObjectProperty -Object $binding -Name 'binding_valid' -Default $false)
            if (-not $bindingValid) {
                continue
            }
            if ($kind -eq 'embedded') {
                $bindingFile = [string](Get-DriverPackageObjectProperty -Object $binding -Name 'file' -Default '')
                $bindingCatalog = [string](Get-DriverPackageObjectProperty -Object $binding -Name 'catalog' -Default '')
                if ($bindingFile -eq $path -and
                    -not [string]::IsNullOrWhiteSpace($bindingCatalog) -and
                    -not $bindingCatalogs.Contains($bindingCatalog)) {
                    $bindingCatalogs.Add($bindingCatalog)
                }
            } else {
                $bindingCatalog = [string](Get-DriverPackageObjectProperty -Object $binding -Name 'catalog' -Default '')
                $bindingFile = [string](Get-DriverPackageObjectProperty -Object $binding -Name 'file' -Default '')
                if ($bindingCatalog -eq $path -and
                    -not [string]::IsNullOrWhiteSpace($bindingFile) -and
                    -not $bindingCatalogs.Contains($bindingFile)) {
                    $bindingCatalogs.Add($bindingFile)
                }
            }
        }

        $cryptographicValid = (@('trusted', 'untrusted') -contains $classification) -and
            (@('HashMismatch', 'NotSigned', 'NotSupportedFileFormat', 'Incompatible') -notcontains $authenticodeStatus)

        $signatureRecords.Add([pscustomobject]@{
            path = $path
            kind = $kind
            signer_subject = $signerSubject
            signer_thumbprint = $signerThumbprint
            wintrust_hresult = $hresult
            wintrust_classification = $classification
            authenticode_status = $authenticodeStatus
            signature_type = $signatureType
            cryptographic_valid = [bool]$cryptographicValid
            timestamped = [bool]$timestamped
            catalog_bindings = [string[]]$bindingCatalogs.ToArray()
        })
    }

    $operationRecords = [System.Collections.Generic.List[object]]::new()
    $sequence = 0
    foreach ($operation in $Operations) {
        $sequence++
        $target = Get-DriverPackageObjectProperty -Object $operation -Name 'target' -Default $null
        $diagnostic = Get-DriverPackageObjectProperty -Object $operation -Name 'diagnostic' -Default $null
        $operationRecords.Add([pscustomobject]@{
            sequence = $sequence
            operation = [string](Get-DriverPackageObjectProperty -Object $operation -Name 'operation' -Default '')
            tool = [string](Get-DriverPackageObjectProperty -Object $operation -Name 'tool' -Default '')
            target = if ($null -eq $target) { $null } else { [string]$target }
            exit_code = [int](Get-DriverPackageObjectProperty -Object $operation -Name 'exit_code' -Default -1)
            succeeded = [bool](Get-DriverPackageObjectProperty -Object $operation -Name 'succeeded' -Default $false)
            diagnostic = if ($null -eq $diagnostic) { $null } else { [string]$diagnostic }
        })
    }
    $sequence++
    $operationRecords.Add([pscustomobject]@{
        sequence = $sequence
        operation = 'verify_staged_package'
        tool = 'Test-DriverPackageSignature.ps1'
        target = $null
        exit_code = $verificationExitCode
        succeeded = $verificationSignatureValid
        diagnostic = $null
    })
    foreach ($observation in $kpObservations) {
        $sequence++
        $observationExit = [int](Get-DriverPackageObjectProperty -Object $observation -Name 'exit_code' -Default -1)
        $operationRecords.Add([pscustomobject]@{
            sequence = $sequence
            operation = 'signtool_verify_kp'
            tool = 'signtool.exe'
            target = [string](Get-DriverPackageObjectProperty -Object $observation -Name 'file' -Default '')
            exit_code = $observationExit
            succeeded = ($observationExit -eq 0)
            diagnostic = $null
        })
    }
    foreach ($observation in $paObservations) {
        $sequence++
        $observationExit = [int](Get-DriverPackageObjectProperty -Object $observation -Name 'exit_code' -Default -1)
        $operationRecords.Add([pscustomobject]@{
            sequence = $sequence
            operation = 'signtool_verify_pa'
            tool = 'signtool.exe'
            target = [string](Get-DriverPackageObjectProperty -Object $observation -Name 'file' -Default '')
            exit_code = $observationExit
            succeeded = ($observationExit -eq 0)
            diagnostic = $null
        })
    }

    return [pscustomobject]@{
        schema_version = 1
        artifact_kind = 'test_signed_driver_package'
        script_version = $script:DriverPackageScriptVersion
        created_utc = [DateTime]::UtcNow.ToString('o')
        exit_code = 0
        source = [pscustomobject]@{
            input_leaf = $InputLeaf
            file_count = [int]$SourceSnapshot.FileCount
            tree_sha256 = [string]$SourceSnapshot.TreeSha256
            tree_hash_algorithm = [string]$SourceSnapshot.TreeHashAlgorithm
            excluded_inf_files = [string[]]$ExcludedInfFiles
            excluded_catalog_files = [string[]]$ExcludedCatalogFiles
        }
        output = [pscustomobject]@{
            file_count = [int]$outputSnapshot.FileCount
            tree_sha256 = [string]$outputSnapshot.TreeSha256
            tree_hash_algorithm = [string]$outputSnapshot.TreeHashAlgorithm
        }
        selection = [pscustomobject]@{
            target_os = [string[]]$TargetOS
            inf_files = [string[]]$SelectedInfFiles
            catalog_files = [string[]]$CatalogFiles
            signed_sys_files = [string[]]$SignedSysFiles
            inf2cat_time = $Inf2CatTime
        }
        signer = [pscustomobject]@{
            subject = [string]$Certificate.Subject
            thumbprint = [string]$Certificate.Thumbprint
            store = 'CurrentUser\My'
            selection = $CertificateSelection
            not_before_utc = $Certificate.NotBefore.ToUniversalTime().ToString('o')
            not_after_utc = $Certificate.NotAfter.ToUniversalTime().ToString('o')
        }
        tools = [pscustomobject]@{
            inf2cat = [pscustomobject]@{
                name = [string]$Inf2CatTool.Name
                version = [string]$Inf2CatTool.Version
                discovery = [string]$Inf2CatTool.Discovery
            }
            signtool = [pscustomobject]@{
                name = [string]$SignTool.Name
                version = [string]$SignTool.Version
                discovery = [string]$SignTool.Discovery
            }
        }
        timestamp = [pscustomobject]@{
            enabled = [bool]$TimestampEnabled
            digest_algorithm = if ($TimestampEnabled) { [string]$TimestampDigestAlgorithm } else { $null }
            url_recorded = $false
        }
        files = [object[]]$fileRecords.ToArray()
        signatures = [object[]]$signatureRecords.ToArray()
        operations = [object[]]$operationRecords.ToArray()
        verification = [pscustomobject]@{
            verification_status = $verificationStatus
            signature_valid = $verificationSignatureValid
            policy_trust = $verificationPolicyTrust
            exit_code = $verificationExitCode
            checks = $checks
            signers = [object[]]$signers
            signer_consistent = $signerConsistent
            tools = $verificationTools
            messages = $verificationMessages
            package = $verificationPackage
        }
        redaction = [pscustomobject]@{
            contains_signer_identity = $true
            publication = 'redact_signer_before_publishing'
            excluded_data = [string[]]@(
                'private_keys',
                'key_containers',
                'key_providers',
                'pfx_paths',
                'passwords',
                'pins',
                'certificate_blobs',
                'certificate_serial_numbers',
                'user_names',
                'machine_names',
                'absolute_paths',
                'raw_command_lines',
                'environment_values',
                'timestamp_urls',
                'unsanitized_tool_output'
            )
        }
    }
}

function Write-DriverPackageManifest {
    param(
        [Parameter(Mandatory = $true)] $Manifest,
        [Parameter(Mandatory = $true)] [string] $StagingRoot,
        [string[]] $ForbiddenValues = @()
    )

    $json = ConvertTo-Json -InputObject $Manifest -Depth 10
    Assert-DriverPackageManifestRedacted -Json $json -ForbiddenValues $ForbiddenValues
    $path = Join-Path -Path $StagingRoot -ChildPath $script:DriverPackageManifestName
    [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
    return $path
}

# BEGIN VERIFY-ONLY HELPER
# This region is intentionally mutation-free and is pinned by the local purity
# test. It only resolves and invokes the literal sibling verifier.
function Invoke-DriverPackageVerification {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $PackageDirectory,
        [string[]] $Inf,
        [string[]] $TargetOS,
        [string] $SignToolPath,
        [string] $ExpectedCertificateThumbprint
    )

    $verifierPath = Join-Path -Path $PSScriptRoot -ChildPath 'Test-DriverPackageSignature.ps1' -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $verifierPath -PathType Leaf -ErrorAction Stop)) {
        throw 'The sibling Test-DriverPackageSignature.ps1 was not found.'
    }

    # Hashtable splatting binds by name. Optional keys are omitted entirely
    # when empty; an empty explicit -SignToolPath would be a hard verifier
    # error, and an empty -Inf/-ExpectedCertificateThumbprint is not valid.
    # Hashtable addition merges keys without member/index assignment, which
    # keeps this verify-only region inside the purity pin.
    $verifierArguments = @{
        PackageDirectory = $PackageDirectory
        PassThru = $true
        ErrorAction = 'Stop'
        WhatIf = $false
        Confirm = $false
        Verbose = $false
        Debug = $false
        WarningAction = 'Continue'
        InformationAction = 'Continue'
    }
    if ($null -ne $Inf -and $Inf.Count -gt 0) {
        $verifierArguments = $verifierArguments + @{ Inf = $Inf }
    }
    if ($null -ne $TargetOS -and $TargetOS.Count -gt 0) {
        $verifierArguments = $verifierArguments + @{ TargetOS = $TargetOS }
    }
    if (-not [string]::IsNullOrWhiteSpace($SignToolPath)) {
        $verifierArguments = $verifierArguments + @{ SignToolPath = $SignToolPath }
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedCertificateThumbprint)) {
        $verifierArguments = $verifierArguments + @{
            ExpectedCertificateThumbprint = $ExpectedCertificateThumbprint
        }
    }

    $result = & $verifierPath @verifierArguments
    return $result
}
# END VERIFY-ONLY HELPER

function Invoke-DriverPackageSign {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)] [string] $InputDirectory,
        [Parameter(Mandatory = $true)] [string] $OutputDirectory,
        [string[]] $Inf,
        [Parameter(Mandatory = $true)] [string[]] $TargetOS,
        [string] $CertificateThumbprint,
        [string] $Inf2CatPath,
        [string] $SignToolPath,
        [string] $TimestampUrl,
        [string] $TimestampDigestAlgorithm = '',
        [string] $Inf2CatTime = 'Local',
        [switch] $PassThru
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $PSNativeCommandUseErrorActionPreference = $false

    # Step 1: platform and shell contract.
    if ($env:OS -ne 'Windows_NT') {
        throw 'Driver package signing requires Windows.'
    }
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion -lt [version]'5.1') {
        throw 'Driver package signing requires Windows PowerShell 5.1.'
    }

    # Step 2: parameter validation.
    if ([string]::IsNullOrWhiteSpace($InputDirectory)) {
        throw 'InputDirectory is required.'
    }
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        throw 'OutputDirectory is required.'
    }
    $thumbprint = $null
    if (-not [string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
        if ($CertificateThumbprint -notmatch '\A[0-9A-Fa-f]{40}\z') {
            throw 'CertificateThumbprint must be exactly 40 hexadecimal digits.'
        }
        $thumbprint = $CertificateThumbprint.ToUpperInvariant()
    }

    $osTokens = ConvertTo-DriverPackageOsTokenList -TargetOS $TargetOS

    if ($Inf2CatTime -ieq 'Local') {
        $Inf2CatTime = 'Local'
    } elseif ($Inf2CatTime -ieq 'Utc') {
        $Inf2CatTime = 'Utc'
    } else {
        throw "Inf2CatTime must be Local or Utc (got '$Inf2CatTime')."
    }

    $timestampEnabled = -not [string]::IsNullOrWhiteSpace($TimestampUrl)
    $timestampAlgorithm = $null
    if ($timestampEnabled) {
        $timestampUri = $null
        if (-not [Uri]::TryCreate($TimestampUrl, [UriKind]::Absolute, [ref]$timestampUri) -or
            ($timestampUri.Scheme -ine 'http' -and $timestampUri.Scheme -ine 'https') -or
            -not [string]::IsNullOrEmpty($timestampUri.UserInfo)) {
            throw 'TimestampUrl must be an absolute HTTP/HTTPS URI without user-info.'
        }
        if ([string]::IsNullOrWhiteSpace($TimestampDigestAlgorithm)) {
            $timestampAlgorithm = 'SHA256'
        } else {
            $timestampAlgorithm = $TimestampDigestAlgorithm.ToUpperInvariant()
            if (@('SHA256', 'SHA384', 'SHA512') -notcontains $timestampAlgorithm) {
                throw "TimestampDigestAlgorithm must be SHA256, SHA384, or SHA512 (got '$TimestampDigestAlgorithm')."
            }
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($TimestampDigestAlgorithm)) {
        throw 'TimestampDigestAlgorithm is valid only together with -TimestampUrl.'
    }

    # Step 3: resolve and validate input/output paths.
    # Probe the original spelling without a trailing separator so a directory
    # symlink/junction is inspected as the link itself, not as its target.
    $inputProbe = $InputDirectory
    $inputRoot = [System.IO.Path]::GetPathRoot($inputProbe)
    if ($inputProbe.Length -gt $inputRoot.Length) {
        $inputProbe = $inputProbe.TrimEnd([char[]]@('\', '/'))
    }
    $inputItem = Get-Item -LiteralPath $inputProbe -Force -ErrorAction Stop
    if (-not $inputItem.PSIsContainer) {
        throw 'InputDirectory must be an existing directory.'
    }
    if ((Test-DriverPackagePathHasReparsePoint -Path $inputProbe) -or
        ($inputItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'InputDirectory must be a real directory, not a reparse point or a path below one.'
    }
    $resolvedInput = @(Resolve-Path -LiteralPath $InputDirectory -ErrorAction Stop)
    if ($resolvedInput.Count -ne 1 -or $resolvedInput[0].Provider.Name -ne 'FileSystem') {
        throw 'InputDirectory must resolve to one filesystem directory.'
    }
    $inputPath = ConvertTo-DriverPackageNormalizedPath -Path $resolvedInput[0].ProviderPath

    $outputProvider = $null
    $outputDrive = $null
    $outputRaw = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
        $OutputDirectory, [ref]$outputProvider, [ref]$outputDrive)
    if ($outputProvider.Name -ne 'FileSystem') {
        throw 'OutputDirectory must be a filesystem path.'
    }
    $outputPath = ConvertTo-DriverPackageNormalizedPath -Path $outputRaw

    if (Test-DriverPackagePathEqual -Left $inputPath -Right $outputPath) {
        throw 'in-place signing is intentionally unsupported; choose a new output directory.'
    }
    if (Test-DriverPackagePathWithin -Parent $inputPath -Child $outputPath) {
        throw 'OutputDirectory must not be inside InputDirectory. Choose a new output directory outside the source tree.'
    }
    $outputItem = Get-Item -LiteralPath $outputPath -Force -ErrorAction SilentlyContinue
    if ($null -ne $outputItem) {
        throw 'OutputDirectory already exists. Signing never overwrites an existing output directory.'
    }
    $outputParent = [System.IO.Path]::GetDirectoryName($outputPath)
    if ([string]::IsNullOrEmpty($outputParent) -or -not [System.IO.Directory]::Exists($outputParent)) {
        throw 'The parent directory of OutputDirectory must already exist.'
    }
    if (Test-DriverPackagePathHasReparsePoint -Path $outputParent) {
        throw 'OutputDirectory must not be under a reparse point (junction or symbolic link).'
    }
    $resolvedOutputParent = @(Resolve-Path -LiteralPath $outputParent -ErrorAction Stop)
    if ($resolvedOutputParent.Count -ne 1 -or $resolvedOutputParent[0].Provider.Name -ne 'FileSystem') {
        throw 'OutputDirectory must be a filesystem path.'
    }
    $resolvedOutputParentPath = ConvertTo-DriverPackageNormalizedPath -Path $resolvedOutputParent[0].ProviderPath
    if (Test-DriverPackagePathWithin -Parent $inputPath -Child $resolvedOutputParentPath) {
        throw 'OutputDirectory must not be inside InputDirectory. Choose a new output directory outside the source tree.'
    }

    # Step 4: resolve selected root INF(s).
    $selectedInfs = Resolve-DriverPackageInfSelection -InputPath $inputPath -Inf $Inf

    # Step 5: resolve the sibling verifier before any mutation. Signing always
    # uses the sibling public script; there is no in-script fallback verifier.
    $verifierPath = Join-Path -Path $PSScriptRoot -ChildPath 'Test-DriverPackageSignature.ps1'
    if (-not (Test-Path -LiteralPath $verifierPath -PathType Leaf -ErrorAction Stop)) {
        throw 'The sibling Test-DriverPackageSignature.ps1 is required for post-sign verification.'
    }

    # Step 6: discover and validate both WDK tools before any mutation.
    $inf2cat = Resolve-DriverPackageTool -ToolName Inf2Cat -ExplicitPath $Inf2CatPath
    $signTool = Resolve-DriverPackageTool -ToolName SignTool -ExplicitPath $SignToolPath `
        -RequireTimestampSupport:$timestampEnabled

    # Step 7: select and validate the signing identity.
    $certificateSelection = Resolve-DriverPackageCertificate -Thumbprint $thumbprint
    $certificate = $certificateSelection.Certificate

    # Step 8: enumerate source, reject reparse points, require unsigned .sys
    # files and never reuse a source catalog. This snapshot is deliberately
    # taken before the INF preflight so the bytes validated below are the
    # bytes that must later reach staging.
    $sourceFiles = @(Get-DriverPackageSourceFiles -InputPath $inputPath)
    $reservedManifest = @($sourceFiles | Where-Object {
        (Get-DriverPackageRelativePath -Root $inputPath -FullName $_.FullName) -ieq $script:DriverPackageManifestName
    })
    if ($reservedManifest.Count -gt 0) {
        throw "The source contains the reserved manifest file '$script:DriverPackageManifestName'. Remove it before signing."
    }
    $sysFiles = @($sourceFiles | Where-Object { $_.Extension -ieq '.sys' })
    if ($sysFiles.Count -eq 0) {
        throw 'The package must contain at least one .sys file.'
    }
    foreach ($sys in $sysFiles) {
        $relative = Get-DriverPackageRelativePath -Root $inputPath -FullName $sys.FullName
        Assert-DriverPackageSourceFileUnsigned -Path $sys.FullName `
            -Description "Source .sys '$relative'"
    }
    $sourceCatalogs = @($sourceFiles | Where-Object { $_.Extension -ieq '.cat' })
    foreach ($catalog in $sourceCatalogs) {
        $relative = Get-DriverPackageRelativePath -Root $inputPath -FullName $catalog.FullName
        Assert-DriverPackageSourceFileUnsigned -Path $catalog.FullName `
            -Description "Source catalog '$relative'"
    }

    # Step 8a: snapshot first. Step 8b parses the selected INFs and performs
    # the conservative missing-file preflight against this fixed state.
    $snapshot = Get-DriverPackageSourceSnapshot -InputPath $inputPath -Files $sourceFiles

    # Step 8b: conservative INF preflight and package payload requirement.
    $requiredArchitectures = Get-DriverPackageRequiredArchitectures -TargetOS $osTokens
    $catalogPlan = [System.Collections.Generic.List[object]]::new()
    foreach ($selected in $selectedInfs) {
        $text = Read-DriverPackageInfText -Path $selected.FullName
        $sectionNames = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
        $sections = @(ConvertFrom-DriverPackageInf -Text $text -SectionNames $sectionNames)
        $strings = Get-DriverPackageInfStrings -Sections $sections -PreserveUnresolved
        $unresolvedCatalogs = [System.Collections.Generic.List[string]]::new()
        $catalogs = @(Get-DriverPackageInfCatalogCandidates -Sections $sections `
            -Strings $strings -InfRelativePath $selected.RelativePath -Unresolved $unresolvedCatalogs)
        if ($catalogs.Count -eq 0 -and $unresolvedCatalogs.Count -eq 0) {
            throw "Selected INF '$($selected.RelativePath)' has no CatalogFile directive in its [Version] section."
        }
        $planCatalogs = $catalogs
        if ($planCatalogs.Count -eq 0) {
            # Unresolved CatalogFile tokens are left to Inf2Cat, matching the
            # conservative preflight contract; the placeholder is never used
            # as a filesystem path.
            $planCatalogs = @($unresolvedCatalogs)
        }
        $catalogPlan.Add([pscustomobject]@{
            inf = $selected.RelativePath
            catalogs = [string[]]$planCatalogs
        })

        $unresolvedReferences = [System.Collections.Generic.List[string]]::new()
        $references = @(Get-DriverPackageInfReferences -Sections $sections -Strings $strings `
            -SectionNames $sectionNames -RequiredArchitectures $requiredArchitectures `
            -Unresolved $unresolvedReferences)
        $infDirectory = Split-Path -Parent $selected.FullName
        foreach ($reference in $references) {
            if ($reference.IndexOfAny([char[]]@('*', '?', '[')) -ge 0) {
                # Ambiguous wildcard syntax is left to Inf2Cat.
                continue
            }
            if (-not (Test-DriverPackageInfRelativeReference -Path $reference)) {
                throw "Selected INF '$($selected.RelativePath)' contains a non-relative file reference: '$reference'."
            }
            $native = $reference -replace '/', '\'
            $referencedPath = [System.IO.Path]::GetFullPath((Join-Path $infDirectory $native))
            if (-not (Test-DriverPackagePathWithin -Parent $inputPath -Child $referencedPath)) {
                throw "Selected INF '$($selected.RelativePath)' references a file outside the input directory: '$reference'."
            }
            if (-not [System.IO.File]::Exists($referencedPath)) {
                throw "Selected INF '$($selected.RelativePath)' references a missing package file: '$reference'."
            }
        }
    }

    # The preflight above is valid only for the snapshot it started from.
    $preflightSourceFiles = @(Get-DriverPackageSourceFiles -InputPath $inputPath)
    $preflightSnapshot = Get-DriverPackageSourceSnapshot -InputPath $inputPath -Files $preflightSourceFiles
    if ($preflightSnapshot.FileCount -ne $snapshot.FileCount -or
        $preflightSnapshot.TreeSha256 -cne $snapshot.TreeSha256) {
        throw 'The source package changed while the INF preflight was running. Rebuild/re-stage the package and rerun to a new output directory; no output was published.'
    }

    # Step 10: complete plan for the unchanged source.
    $selectedFullPaths = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($selected in $selectedInfs) {
        $selectedFullPaths[$selected.FullName] = $true
    }
    $excludedInfFiles = [System.Collections.Generic.List[string]]::new()
    $excludedCatalogFiles = [System.Collections.Generic.List[string]]::new()
    $payloadFiles = [System.Collections.Generic.List[string]]::new()
    $sysToSign = [System.Collections.Generic.List[string]]::new()
    foreach ($file in $sourceFiles) {
        $relative = Get-DriverPackageRelativePath -Root $inputPath -FullName $file.FullName
        if ($file.Extension -ieq '.inf' -and -not $selectedFullPaths.ContainsKey($file.FullName)) {
            $excludedInfFiles.Add($relative)
            continue
        }
        if ($file.Extension -ieq '.cat') {
            $excludedCatalogFiles.Add($relative)
            continue
        }
        if ($selectedFullPaths.ContainsKey($file.FullName)) {
            continue
        }
        $payloadFiles.Add($relative)
        if ($file.Extension -ieq '.sys') {
            $sysToSign.Add($relative)
        }
    }
    $sortOrdinal = {
        param([string[]] $Values)
        $array = @($Values)
        if ($array.Count -gt 1) {
            [Array]::Sort($array, [System.StringComparer]::Ordinal)
        }
        return ,$array
    }
    $selectedInfFiles = @($selectedInfs | ForEach-Object { $_.RelativePath })
    $selectedInfFiles = & $sortOrdinal $selectedInfFiles
    $payloadFiles = & $sortOrdinal ($payloadFiles.ToArray())
    $sysToSign = & $sortOrdinal ($sysToSign.ToArray())
    $excludedInfFiles = & $sortOrdinal ($excludedInfFiles.ToArray())
    $excludedCatalogFiles = & $sortOrdinal ($excludedCatalogFiles.ToArray())

    $certificatePlan = [pscustomobject]@{
        subject = $certificate.Subject
        thumbprint = $certificate.Thumbprint
        store = 'CurrentUser\My'
        selection = $certificateSelection.Selection
        not_before_utc = $certificate.NotBefore.ToUniversalTime().ToString('o')
        not_after_utc = $certificate.NotAfter.ToUniversalTime().ToString('o')
    }
    $toolPlan = [pscustomobject]@{
        inf2cat = [pscustomobject]@{
            name = $inf2cat.Name
            version = $inf2cat.Version
            discovery = $inf2cat.Discovery
        }
        signtool = [pscustomobject]@{
            name = $signTool.Name
            version = $signTool.Version
            discovery = $signTool.Discovery
        }
    }
    $timestampPlan = [pscustomobject]@{
        enabled = [bool]$timestampEnabled
        digest_algorithm = if ($timestampEnabled) { $timestampAlgorithm } else { $null }
        url_recorded = $false
    }
    $sourcePlan = [pscustomobject]@{
        input_leaf = Split-Path -Leaf $inputPath
        file_count = $snapshot.FileCount
        tree_sha256 = $snapshot.TreeSha256
        tree_hash_algorithm = $snapshot.TreeHashAlgorithm
        excluded_inf_files = [string[]]$excludedInfFiles
        excluded_catalog_files = [string[]]$excludedCatalogFiles
    }
    $selectionPlan = [pscustomobject]@{
        target_os = [string[]]$osTokens
        inf_files = [string[]]$selectedInfFiles
        payload_files = [string[]]$payloadFiles
        sys_files = [string[]]$sysToSign
        catalog_candidates = [object[]]$catalogPlan.ToArray()
        inf2cat_time = $Inf2CatTime
    }
    $outputPlan = [pscustomobject]@{
        directory_leaf = Split-Path -Leaf $outputPath
        must_not_exist = $true
        parent_must_exist = $true
        staging = 'unique_sibling_directory'
        publish_mode = 'no_replace_directory_move'
    }
    $plannedOperations = @(
        'create_staging_directory',
        'copy_selected_inf_and_payload',
        'embed_sign_sys_files',
        'run_inf2cat',
        'validate_generated_catalogs',
        'sign_generated_catalogs',
        'verify_staged_package',
        'write_manifest',
        'publish_output_directory_no_replace'
    )

    $plan = [pscustomobject]@{
        schema_version = 1
        artifact_kind = 'driver_package_signing_plan'
        script_version = $script:DriverPackageScriptVersion
        mode = 'whatif_plan'
        exit_code = 0
        signing_implemented = $true
        manifest_name = $script:DriverPackageManifestName
        source = $sourcePlan
        selection = $selectionPlan
        certificate = $certificatePlan
        tools = $toolPlan
        timestamp = $timestampPlan
        output = $outputPlan
        planned_operations = [string[]]$plannedOperations
    }

    # Step 11: -WhatIf returns the plan without prompting. Normal mode follows
    # the standard confirmation order before the first mutation.
    if ($WhatIfPreference) {
        return $plan
    }
    if (-not $PSCmdlet.ShouldProcess($outputPath, 'Sign driver package')) {
        return $null
    }
    if ($certificateSelection.Selection -eq 'default_identity' -and
        -not (Confirm-DriverPackageCertificateChoice -Certificate $certificate `
            -Action 'Sign with this test identity' -Target $outputPath)) {
        return $null
    }

    # Step 12: all mutation happens in a unique sibling staging directory.
    # Recheck after confirmation too: the operator may have left the prompt
    # open while a build rewrote the source.
    $confirmedSourceFiles = @(Get-DriverPackageSourceFiles -InputPath $inputPath)
    $confirmedSnapshot = Get-DriverPackageSourceSnapshot -InputPath $inputPath -Files $confirmedSourceFiles
    if ($confirmedSnapshot.FileCount -ne $snapshot.FileCount -or
        $confirmedSnapshot.TreeSha256 -cne $snapshot.TreeSha256) {
        throw 'The source package changed after planning. Rebuild/re-stage the package and rerun to a new output directory; no output was published.'
    }
    $outputParent = [System.IO.Path]::GetDirectoryName($outputPath)
    $stagingRoot = New-DriverPackageStagingDirectory -OutputParent $outputParent
    $stagingActive = $true
    $cleanupAttempted = $false
    $retainStaging = $false
    $retainStagingReason = ''
    $failureMessage = $null
    $operations = [System.Collections.Generic.List[object]]::new()

    try {
        $copyList = @($selectedInfFiles) + @($payloadFiles)
        $copiedFiles = @(Copy-DriverPackageSelectedFile -InputRoot $inputPath `
            -StagingRoot $stagingRoot -RelativePaths $copyList)
        Assert-DriverPackageCopiedFile -CopiedFiles $copiedFiles -PlannedHashes $snapshot.Hashes
        Assert-DriverPackageStagedCopy -StagingRoot $stagingRoot `
            -RelativePaths $copyList -PlannedHashes $snapshot.Hashes

        # Step 13: embed first, catalog second. Record timestamp presence at
        # the moment each signature is created so a later catalog timestamp
        # can never be attributed to the embedded SYS signature.
        $sysTimestamped = @{}
        $catalogTimestamped = @{}
        foreach ($relative in $sysToSign) {
            $target = Join-Path -Path $stagingRoot -ChildPath ($relative -replace '/', '\')
            $signResult = Invoke-DriverPackageSignTool -ToolPath $signTool.Path `
                -FilePath $target -CertificateThumbprint $certificate.Thumbprint `
                -TimestampUrl $TimestampUrl -TimestampDigestAlgorithm $timestampAlgorithm
            $operations.Add([pscustomobject]@{
                operation = 'embed_sign_sys'
                tool = 'signtool.exe'
                target = $relative
                exit_code = [int]$signResult.exit_code
                succeeded = [bool]$signResult.succeeded
                diagnostic = $null
            })
            if (-not $signResult.succeeded) {
                $diagnostic = ConvertTo-DriverPackageSafeDiagnostic -Text ([string]$signResult.output) `
                    -LocalRoots @($inputPath, $outputPath, $stagingRoot) `
                    -ToolPaths @($signTool.Path) -TimestampUrl $TimestampUrl `
                    -SignerSubject $certificate.Subject -SignerThumbprint $certificate.Thumbprint
                throw "signtool failed to embed-sign '$relative' (exit $($signResult.exit_code)). $diagnostic"
            }
            $timestampApplied = $false
            try {
                $timestampApplied = Test-DriverPackageTimestampApplied -Path $target
            } catch {
                if ($timestampEnabled) {
                    throw
                }
                $timestampApplied = $false
            }
            $sysTimestamped[$relative] = [bool]$timestampApplied
            if ($timestampEnabled -and -not $timestampApplied) {
                throw "The requested RFC 3161 timestamp is missing from '$relative'. No output was published."
            }
        }

        $inf2catResult = Invoke-DriverPackageInf2Cat -ToolPath $inf2cat.Path `
            -StagingRoot $stagingRoot -TargetOS $osTokens -Inf2CatTime $Inf2CatTime
        $operations.Add([pscustomobject]@{
            operation = 'run_inf2cat'
            tool = 'Inf2Cat.exe'
            target = $null
            exit_code = [int]$inf2catResult.exit_code
            succeeded = [bool]$inf2catResult.succeeded
            diagnostic = $null
        })
        if (-not $inf2catResult.succeeded) {
            $diagnostic = ConvertTo-DriverPackageSafeDiagnostic -Text ([string]$inf2catResult.output) `
                -LocalRoots @($inputPath, $outputPath, $stagingRoot) `
                -ToolPaths @($inf2cat.Path) -TimestampUrl $TimestampUrl `
                -SignerSubject $certificate.Subject -SignerThumbprint $certificate.Thumbprint
            throw "Inf2Cat failed (exit $($inf2catResult.exit_code)). The staged package is incomplete or invalid; fix the build/staging directory and rerun to a new output. $diagnostic"
        }

        $catalogValidation = Assert-DriverPackageGeneratedCatalog -StagingRoot $stagingRoot `
            -CatalogPlan $catalogPlan.ToArray()
        $catalogRecords = @($catalogValidation.Catalogs)
        $catalogFiles = @($catalogRecords | ForEach-Object { $_.RelativePath })
        if ($catalogFiles.Count -gt 1) {
            [Array]::Sort($catalogFiles, [System.StringComparer]::Ordinal)
        }

        foreach ($catalog in $catalogRecords) {
            $signResult = Invoke-DriverPackageSignTool -ToolPath $signTool.Path `
                -FilePath $catalog.FullName -CertificateThumbprint $certificate.Thumbprint `
                -TimestampUrl $TimestampUrl -TimestampDigestAlgorithm $timestampAlgorithm
            $operations.Add([pscustomobject]@{
                operation = 'sign_catalog'
                tool = 'signtool.exe'
                target = $catalog.RelativePath
                exit_code = [int]$signResult.exit_code
                succeeded = [bool]$signResult.succeeded
                diagnostic = $null
            })
            if (-not $signResult.succeeded) {
                $diagnostic = ConvertTo-DriverPackageSafeDiagnostic -Text ([string]$signResult.output) `
                    -LocalRoots @($inputPath, $outputPath, $stagingRoot) `
                    -ToolPaths @($signTool.Path) -TimestampUrl $TimestampUrl `
                    -SignerSubject $certificate.Subject -SignerThumbprint $certificate.Thumbprint
                throw "signtool failed to sign catalog '$($catalog.RelativePath)' (exit $($signResult.exit_code)). $diagnostic"
            }
            $timestampApplied = $false
            try {
                $timestampApplied = Test-DriverPackageTimestampApplied -Path $catalog.FullName
            } catch {
                if ($timestampEnabled) {
                    throw
                }
                $timestampApplied = $false
            }
            $catalogTimestamped[$catalog.RelativePath] = [bool]$timestampApplied
            if ($timestampEnabled -and -not $timestampApplied) {
                throw "The requested RFC 3161 timestamp is missing from catalog '$($catalog.RelativePath)'. No output was published."
            }
        }

        $verificationResult = Invoke-DriverPackageVerification -PackageDirectory $stagingRoot `
            -Inf $selectedInfFiles -TargetOS $osTokens -SignToolPath $signTool.Path `
            -ExpectedCertificateThumbprint $certificate.Thumbprint
        if ($null -eq $verificationResult) {
            throw 'Post-sign verification failed with an operational error (exit 4). No output was published.'
        }
        $verificationStatus = [string](Get-DriverPackageObjectProperty -Object $verificationResult `
            -Name 'verification_status' -Default 'unknown')
        $signatureValid = [bool](Get-DriverPackageObjectProperty -Object $verificationResult `
            -Name 'signature_valid' -Default $false)

        # Step 14: publish only when the verifier proved signature_valid.
        # valid_untrusted and publishable incomplete results are published with
        # a warning and retain their exact nested status in the manifest.
        if (-not $signatureValid) {
            $cleanupAttempted = $true
            try {
                [System.IO.Directory]::Delete($stagingRoot, $true)
            } catch {
                throw "Post-sign verification did not establish a valid package signature. Staging was left behind at '$stagingRoot' because cleanup could not complete. Resolve the file lock and rerun to a new output directory; no retry was attempted."
            }
            $stagingActive = $false
            return (Add-DriverPackageBlockedResultEvidence -Result $verificationResult)
        }

        if ($verificationStatus -eq 'valid_untrusted') {
            Write-Warning 'The package signature is cryptographically valid, but the signing identity is not trusted by this machine. The package will be published; this is not target readiness.'
        } elseif ($verificationStatus -eq 'incomplete') {
            Write-Warning 'Post-sign verification is incomplete, but all cryptographic/binding checks completed. The package will be published with the exact nested status; this is not target readiness.'
        }

        $signedFileRecords = [System.Collections.Generic.List[object]]::new()
        foreach ($relative in $sysToSign) {
            $signedFileRecords.Add([pscustomobject]@{
                path = $relative
                kind = 'embedded'
                timestamped = [bool]$sysTimestamped[$relative]
            })
        }
        foreach ($catalog in $catalogRecords) {
            $signedFileRecords.Add([pscustomobject]@{
                path = $catalog.RelativePath
                kind = 'catalog'
                timestamped = [bool]$catalogTimestamped[$catalog.RelativePath]
            })
        }

        $manifest = New-DriverPackageManifest -InputLeaf (Split-Path -Leaf $inputPath) `
            -SourceSnapshot $snapshot -ExcludedInfFiles $excludedInfFiles `
            -ExcludedCatalogFiles $excludedCatalogFiles -TargetOS $osTokens `
            -SelectedInfFiles $selectedInfFiles -CatalogFiles $catalogFiles `
            -SignedSysFiles $sysToSign -Inf2CatTime $Inf2CatTime `
            -Certificate $certificate -CertificateSelection $certificateSelection.Selection `
            -Inf2CatTool $inf2cat -SignTool $signTool `
            -TimestampEnabled $timestampEnabled -TimestampDigestAlgorithm $timestampAlgorithm `
            -StagingRoot $stagingRoot -VerificationResult $verificationResult `
            -Operations $operations.ToArray() -SignedFileRecords $signedFileRecords.ToArray()

        $null = Write-DriverPackageManifest -Manifest $manifest -StagingRoot $stagingRoot `
            -ForbiddenValues @($inputPath, $outputPath, $stagingRoot,
                $inf2cat.Path, $signTool.Path, $TimestampUrl)

        # The source must still match the planned snapshot immediately before
        # the no-replace publish. There is no in-place or unchanged_after mode.
        $currentSourceFiles = @(Get-DriverPackageSourceFiles -InputPath $inputPath)
        $currentSnapshot = Get-DriverPackageSourceSnapshot -InputPath $inputPath -Files $currentSourceFiles
        if ($currentSnapshot.FileCount -ne $snapshot.FileCount -or
            $currentSnapshot.TreeSha256 -ne $snapshot.TreeSha256) {
            $retainStaging = $true
            $retainStagingReason = 'source_change'
            throw 'The source package changed after planning. Rebuild/re-stage the package and rerun to a new output directory; no output was published.'
        }

        # Step 15: no-replace publish, then return the manifest object.
        try {
            [System.IO.Directory]::Move($stagingRoot, $outputPath)
        } catch {
            $retainStaging = $true
            $retainStagingReason = 'publish'
            throw "The output directory could not be published without replacement. An output that appeared after planning is never overwritten. $($_.Exception.Message)"
        }
        $stagingActive = $false
        return $manifest
    } catch {
        $failureMessage = $_.Exception.Message
        if ($stagingActive -and $retainStaging) {
            if ($retainStagingReason -eq 'source_change') {
                throw "The source package changed after planning. The completed staging package was left behind at '$stagingRoot' for operator inspection; rebuild/re-stage the source and sign to a new output directory. No output was published."
            }
            throw "The output directory could not be published without replacement. The completed staging package was left behind at '$stagingRoot' for operator inspection/recovery. Resolve the lock or output collision, then move the retained directory manually or rerun to a new output; no retry was attempted. No output was published."
        }
        throw
    } finally {
        # A finally block covers every exit path, including a return that
        # bypasses the catch. Retained staging is deliberate operator
        # recovery state; all other unfinished staging is removed.
        if ($stagingActive -and -not $cleanupAttempted -and -not $retainStaging) {
            $existingStaging = Test-Path -LiteralPath $stagingRoot -ErrorAction SilentlyContinue
            if ($existingStaging) {
                try {
                    [System.IO.Directory]::Delete($stagingRoot, $true)
                    $stagingActive = $false
                } catch {
                    $detail = if ([string]::IsNullOrWhiteSpace($failureMessage)) {
                        'Sign-DriverPackage did not complete.'
                    } else {
                        $failureMessage
                    }
                    throw "$detail Staging was left behind at '$stagingRoot' because cleanup or publication could not complete. Resolve the file lock and rerun to a new output directory; no retry was attempted."
                }
            } else {
                $stagingActive = $false
            }
        }
    }
}

# Entry point. Dot-sourcing loads the functions without executing signing.
if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($PSCmdlet.ParameterSetName -eq 'VerifyOnly') {
            $verifyResult = Invoke-DriverPackageVerification -PackageDirectory $OutputDirectory `
                -Inf $Inf -TargetOS $TargetOS -SignToolPath $SignToolPath `
                -ExpectedCertificateThumbprint $ExpectedCertificateThumbprint
            if ($null -eq $verifyResult) {
                throw 'Driver package verification failed with an operational error (exit 4).'
            }
            $verifyResult
            if ($PassThru) {
                return
            }
            if ($null -ne ($verifyResult.PSObject.Properties['exit_code'])) {
                exit ([int]$verifyResult.exit_code)
            }
            exit 0
        }

        $result = Invoke-DriverPackageSign -InputDirectory $InputDirectory `
            -OutputDirectory $OutputDirectory -Inf $Inf -TargetOS $TargetOS `
            -CertificateThumbprint $CertificateThumbprint -Inf2CatPath $Inf2CatPath `
            -SignToolPath $SignToolPath -TimestampUrl $TimestampUrl `
            -TimestampDigestAlgorithm $TimestampDigestAlgorithm -Inf2CatTime $Inf2CatTime `
            -PassThru:$PassThru
        if ($null -ne $result) {
            $result
        }
        if ($PassThru) {
            return
        }
        if ($null -ne $result -and
            $null -ne ($result.PSObject.Properties['exit_code'])) {
            exit ([int]$result.exit_code)
        }
        exit 0
    } catch {
        [Console]::Error.WriteLine("Sign-DriverPackage: $($_.Exception.Message)")
        if ($PassThru) {
            # In-process callers must receive a terminating error so their
            # own cleanup runs. Standalone invocation keeps exit 4.
            throw
        }
        exit 4
    }
}
