#Requires -Version 5.1
<#
.SYNOPSIS
Verifies a signed Windows driver package without modifying it.
.DESCRIPTION
Read-only verifier for the driver-package signing workflow. It resolves the
selected INFs, their declared catalogs and the required package files; checks
catalog membership/binding and embedded signatures with one pinned
WinVerifyTrust helper; records Get-AuthenticodeSignature as a secondary
observation; and records signtool verify /kp and /pa exit codes without parsing
localized tool output.

The script is self-contained: it has no runtime dependency on internal
maintenance helpers, the lab, a target VM, or Sign-DriverPackage.ps1. It never
changes the package, certificate stores, trust stores, or boot configuration.
.PARAMETER PackageDirectory
Existing signed package directory to inspect.
.PARAMETER Inf
Optional INF paths relative to the package root. The default is every root
*.inf file.
.PARAMETER TargetOS
Optional Inf2Cat OS tokens used to select architecture-specific INF sections.
Unknown architecture suffixes are reported as incomplete rather than silently
ignored.
.PARAMETER SignToolPath
Optional explicit signtool.exe. An explicitly supplied path must be valid. If
omitted and discovery finds nothing, policy trust is reported as not_checked
and the result is incomplete rather than successful.
.PARAMETER ExpectedCertificateThumbprint
Optional 40-hex signer pin. Every payload/catalog signer must match it and each
other.
.PARAMETER Verify
Interface-symmetry switch. Verification is already the default, so it changes
no behavior and never enables a mutation.
.PARAMETER PassThru
Emit the verification result and return instead of exiting with its exit_code.
Operational errors remain terminating and emit no result object.
.PARAMETER WhatIf
Resolve the package/INF/catalog/tool plan and emit it without Add-Type
compilation, WinVerifyTrust/Authenticode observation, or signtool verification.
.EXAMPLE
.\Test-DriverPackageSignature.ps1 -PackageDirectory C:\Signed\netkvm
.EXAMPLE
.\Test-DriverPackageSignature.ps1 -PackageDirectory C:\Signed\netkvm `
    -ExpectedCertificateThumbprint $thumbprint -PassThru
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [string] $PackageDirectory,

    [string[]] $Inf,

    [string[]] $TargetOS,

    [string] $SignToolPath,

    [string] $ExpectedCertificateThumbprint,

    [switch] $Verify,

    [switch] $PassThru
)

Set-StrictMode -Version Latest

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

    # INFs without a BOM are commonly ANSI. Prefer UTF-8 when the bytes
    # round-trip through the UTF-8 encoding, then fall back to the system
    # ANSI code page. This avoids a non-throwing replacement decoder while
    # keeping the verifier free of mutable/file-writing constructors.
    $utf8 = [System.Text.Encoding]::UTF8
    $decoded = $utf8.GetString($bytes)
    $roundTrip = $utf8.GetBytes($decoded)
    if ($roundTrip.Length -eq $bytes.Length) {
        $same = $true
        $index = 0
        while ($index -lt $bytes.Length) {
            if ($bytes[$index] -ne $roundTrip[$index]) {
                $same = $false
                break
            }
            $index = $index + 1
        }
        if ($same) {
            return $decoded
        }
    }
    return [System.Text.Encoding]::Default.GetString($bytes)
}

function Remove-DriverPackageInfComment {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $Line)

    $builder = ''
    $inQuotes = $false
    foreach ($character in $Line.ToCharArray()) {
        if ($character -eq '"') {
            $inQuotes = -not $inQuotes
            $builder += $character
        } elseif ($character -eq ';' -and -not $inQuotes) {
            break
        } else {
            $builder += $character
        }
    }
    return $builder
}

function ConvertFrom-DriverPackageInf {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $Text,
          [System.Collections.Hashtable] $SectionNames)

    # Flat entries keep the parser free of mutable member state. Continuation
    # lines are joined before key/value parsing; the complete section-name set
    # is returned separately so empty sections are still known to exist.
    $entries = @()
    $knownSectionNames = @{}
    $currentSection = ''
    $buffer = ''
    $bufferLine = 0
    $lineNumber = 0
    foreach ($rawLine in ($Text -split "`r`n|`n|`r")) {
        $lineNumber = $lineNumber + 1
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
            $currentSection = $Matches[1].Trim()
            $literalSection = ConvertTo-DriverPackageInfLiteralValue -Value $currentSection
            if (-not $knownSectionNames.ContainsKey($literalSection)) {
                $knownSectionNames.Add($literalSection, $true)
            }
            continue
        }
        if ($currentSection.Length -eq 0) {
            continue
        }
        $separator = $logicalLine.IndexOf('=')
        if ($separator -ge 0) {
            $entries += [pscustomobject]@{
                Section = $currentSection
                Key = $logicalLine.Substring(0, $separator).Trim()
                Value = $logicalLine.Substring($separator + 1).Trim()
                Raw = $logicalLine
                HasEquals = $true
                Line = $logicalNumber
            }
        } else {
            $entries += [pscustomobject]@{
                Section = $currentSection
                Key = $logicalLine
                Value = $null
                Raw = $logicalLine
                HasEquals = $false
                Line = $logicalNumber
            }
        }
    }
    if ($buffer.Length -gt 0 -and $currentSection.Length -gt 0) {
        $separator = $buffer.IndexOf('=')
        if ($separator -ge 0) {
            $entries += [pscustomobject]@{
                Section = $currentSection
                Key = $buffer.Substring(0, $separator).Trim()
                Value = $buffer.Substring($separator + 1).Trim()
                Raw = $buffer
                HasEquals = $true
                Line = $bufferLine
            }
        } else {
            $entries += [pscustomobject]@{
                Section = $currentSection
                Key = $buffer
                Value = $null
                Raw = $buffer
                HasEquals = $false
                Line = $bufferLine
            }
        }
    }
    if ($null -ne $SectionNames) {
        foreach ($name in $knownSectionNames.Keys) {
            if (-not $SectionNames.ContainsKey($name)) {
                $SectionNames.Add($name, $true)
            }
        }
    }
    return $entries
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

    $items = @()
    if ($null -eq $Value) {
        return $items
    }
    $builder = ''
    $inQuotes = $false
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq '"') {
            $inQuotes = -not $inQuotes
            $builder += $character
        } elseif ($character -eq ',' -and -not $inQuotes) {
            $items += $builder.Trim()
            $builder = ''
        } else {
            $builder += $character
        }
    }
    $items += $builder.Trim()
    return $items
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
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]] $Entries,
          [switch] $PreserveUnresolved)

    $raw = @{}
    $stringEntries = @($Entries | Where-Object -FilterScript {
        $_.Section -ieq 'Strings' -and $_.HasEquals
    } -ErrorAction Stop)
    foreach ($entry in $stringEntries) {
        if (-not $raw.ContainsKey($entry.Key)) {
            $raw.Add($entry.Key, (Remove-DriverPackageInfQuote -Value $entry.Value))
        }
    }
    $resolved = @{}
    foreach ($key in $raw.Keys) {
        $value = Resolve-DriverPackageInfStringValue -Value $raw[$key] -Raw $raw
        if (-not $PreserveUnresolved) {
            $value = $value.Replace([string][char]0xE000, '%').Replace([string][char]0xE001, '%')
        }
        $resolved.Add($key, $value)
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
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]] $Entries,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Strings,
          [Parameter(Mandatory = $true)] [string] $InfRelativePath,
          [AllowEmptyCollection()] [System.Collections.Hashtable] $Unresolved)

    $catalogs = @()
    $seen = @{}
    $versionEntries = @($Entries | Where-Object -FilterScript {
        $_.Section -ieq 'Version' -and $_.HasEquals
    } -ErrorAction Stop)
    foreach ($entry in $versionEntries) {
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
                if ($null -ne $Unresolved -and -not $Unresolved.ContainsKey($literal)) {
                    $Unresolved.Add($literal, $true)
                }
                continue
            }
            if ($literal.IndexOfAny([char[]]@('*', '?', '[')) -ge 0 -or
                -not (Test-DriverPackageInfRelativeReference -Path $literal)) {
                throw "CatalogFile in '$InfRelativePath' must be a relative file name without traversal, wildcards, or alternate data streams: '$literal'."
            }
            if (-not $seen.ContainsKey($literal)) {
                $seen.Add($literal, $true)
                $catalogs += $literal
            }
        }
    }
    return $catalogs
}

function Add-DriverPackageInfReference {
    param([AllowEmptyCollection()] [string[]] $List,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Seen,
          [AllowEmptyCollection()] [System.Collections.Hashtable] $Unresolved,
          [AllowEmptyString()] [string] $Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return ,$List
    }
    $candidate = $Path.Trim()
    $isUnresolved = Test-DriverPackageInfUnresolvedValue -Value $candidate
    $literal = ConvertTo-DriverPackageInfLiteralValue -Value $candidate
    if ($isUnresolved) {
        if ($null -ne $Unresolved -and -not $Unresolved.ContainsKey($literal)) {
            $Unresolved.Add($literal, $true)
        }
        return ,$List
    }
    if ($Seen.ContainsKey($literal)) {
        return ,$List
    }
    $Seen.Add($literal, $true)
    return ,($List + $literal)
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

function Test-DriverPackageLegacyOsToken {
    param([Parameter(Mandatory = $true)] [string] $Token)

    return ($Token -match '(?i)^(?:[678](?:_|$)|XP(?:_|$)|2000(?:_|$)|2003(?:_|$)|Vista(?:_|$)|Server2000|Server2003|Server2008|Server2012|Server8(?:_|$)|Server6_3(?:_|$)|NETServer|Longhorn)')
}

function ConvertTo-DriverPackageOsTokenList {
    param([string[]] $TargetOS)

    if ($null -eq $TargetOS -or $TargetOS.Count -eq 0) {
        throw 'TargetOS is required and must contain at least one Inf2Cat OS token.'
    }
    $tokens = @()
    $seen = @{}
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
            $seen.Add($token, $true)
            $tokens += $token
        }
    }
    if ($tokens.Count -eq 0) {
        throw 'TargetOS is required and must contain at least one Inf2Cat OS token.'
    }
    return ,([string[]]$tokens)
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
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]] $Entries,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Strings,
          [System.Collections.Hashtable] $SectionNames,
          [System.Collections.Hashtable] $RequiredArchitectures,
          [switch] $ReportUnknownArchitecture)

    $references = @()
    $unresolved = @{}
    $seen = @{}
    $sourceDisks = @{}
    $sourceDisksByArch = @{}
    $sourceDiskPaths = @{}
    $sourceDiskPathsByArch = @{}
    $knownSectionNames = @{}
    if ($null -ne $SectionNames) {
        foreach ($name in $SectionNames.Keys) {
            $literal = ConvertTo-DriverPackageInfLiteralValue -Value ([string]$name)
            if (-not $knownSectionNames.ContainsKey($literal)) {
                $knownSectionNames.Add($literal, $true)
            }
        }
    }
    foreach ($entry in $Entries) {
        $literal = ConvertTo-DriverPackageInfLiteralValue -Value $entry.Section
        if (-not $knownSectionNames.ContainsKey($literal)) {
            $knownSectionNames.Add($literal, $true)
        }
    }
    if ($ReportUnknownArchitecture) {
        foreach ($name in @($knownSectionNames.Keys)) {
            $decision = Test-DriverPackageInfSectionIncluded -SectionName $name `
                -RequiredArchitectures $RequiredArchitectures -IsSourceDisksSection `
                -ReportUnknownArchitecture
            if ($decision.Unknown -and -not $unresolved.ContainsKey($name)) {
                $unresolved.Add($name, $true)
            }
        }
    }

    # SourceDisksNames maps a disk id to its optional source subdirectory
    # (the fourth field: diskid = "desc"[,tagfile[,flags[,subdir]]]).
    foreach ($entry in $Entries) {
        $decision = Test-DriverPackageInfSectionIncluded -SectionName $entry.Section `
            -RequiredArchitectures $RequiredArchitectures -IsSourceDisksSection `
            -ReportUnknownArchitecture:$ReportUnknownArchitecture
        if ($decision.Unknown) {
            if (-not $unresolved.ContainsKey($entry.Section)) {
                $unresolved.Add($entry.Section, $true)
            }
            continue
        }
        if (-not $decision.Include) {
            continue
        }
        if ($entry.Section -notmatch '(?i)^SourceDisksNames(?:\.|$)') {
            continue
        }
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
            foreach ($item in @($diskId, $diskPath)) {
                if ([string]::IsNullOrWhiteSpace($item) -or
                    -not (Test-DriverPackageInfUnresolvedValue -Value $item)) {
                    continue
                }
                $literal = ConvertTo-DriverPackageInfLiteralValue -Value $item
                if (-not $unresolved.ContainsKey($literal)) {
                    $unresolved.Add($literal, $true)
                }
            }
            continue
        }
        $architecture = Get-DriverPackageInfSectionArchitecture -SectionName $entry.Section
        if ($architecture -eq '') {
            if (-not $sourceDiskPaths.ContainsKey($diskId)) {
                $sourceDiskPaths.Add($diskId, $diskPath)
            }
        } else {
            if (-not $sourceDiskPathsByArch.ContainsKey($architecture)) {
                $sourceDiskPathsByArch.Add($architecture, @{})
            }
            $archDiskPaths = $sourceDiskPathsByArch[$architecture]
            if (-not $archDiskPaths.ContainsKey($diskId)) {
                $archDiskPaths.Add($diskId, $diskPath)
            }
        }
    }

    # SourceDisksFiles maps package file names to their source subdirectory.
    foreach ($entry in $Entries) {
        $decision = Test-DriverPackageInfSectionIncluded -SectionName $entry.Section `
            -RequiredArchitectures $RequiredArchitectures -IsSourceDisksSection `
            -ReportUnknownArchitecture:$ReportUnknownArchitecture
        if ($decision.Unknown) {
            if (-not $unresolved.ContainsKey($entry.Section)) {
                $unresolved.Add($entry.Section, $true)
            }
            continue
        }
        if (-not $decision.Include) {
            continue
        }
        if ($entry.Section -notmatch '(?i)^SourceDisksFiles(?:\.|$)') {
            continue
        }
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
            foreach ($item in @($diskId, $subdirectory)) {
                if ([string]::IsNullOrWhiteSpace($item) -or
                    -not (Test-DriverPackageInfUnresolvedValue -Value $item)) {
                    continue
                }
                $literal = ConvertTo-DriverPackageInfLiteralValue -Value $item
                if (-not $unresolved.ContainsKey($literal)) {
                    $unresolved.Add($literal, $true)
                }
            }
            continue
        }
        $architecture = Get-DriverPackageInfSectionArchitecture -SectionName $entry.Section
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
                $sourceDisks.Add($name, $combined)
            }
        } else {
            if (-not $sourceDisksByArch.ContainsKey($architecture)) {
                $sourceDisksByArch.Add($architecture, @{})
            }
            $archFiles = $sourceDisksByArch[$architecture]
            if (-not $archFiles.ContainsKey($name)) {
                $archFiles.Add($name, $combined)
            }
        }
    }

    # Decorated SourceDisksFiles entries take precedence over generic entries
    # for the same file name. Add each architecture's path once.
    $decoratedNames = @{}
    foreach ($archName in @($sourceDisksByArch.Keys)) {
        $archFiles = $sourceDisksByArch[$archName]
        foreach ($name in @($archFiles.Keys)) {
            if (-not $decoratedNames.ContainsKey($name)) {
                $decoratedNames.Add($name, $true)
            }
            $references = Add-DriverPackageInfReference -List $references -Seen $seen `
                -Unresolved $unresolved -Path $archFiles[$name]
        }
    }
    foreach ($name in @($sourceDisks.Keys)) {
        if ($decoratedNames.ContainsKey($name)) {
            continue
        }
        $references = Add-DriverPackageInfReference -List $references -Seen $seen `
            -Unresolved $unresolved -Path $sourceDisks[$name]
    }

    # Second pass: CopyFiles directives, including @file and file-list section
    # forms. RenFiles entries are destination-side rename pairs and are skipped.
    foreach ($entry in $Entries) {
        $decision = Test-DriverPackageInfSectionIncluded -SectionName $entry.Section `
            -RequiredArchitectures $RequiredArchitectures `
            -ReportUnknownArchitecture:$ReportUnknownArchitecture
        if (-not $decision.Include) {
            continue
        }
        if ($entry.Section -ieq 'Strings' -or $entry.Section -ieq 'Version' -or
            $entry.Section -imatch '^SourceDisks(?:Names|Files)(?:\.|$)') {
            continue
        }
        if (-not $entry.HasEquals -or $entry.Key -ine 'CopyFiles') {
            continue
        }
        $referenceArchitecture = Get-DriverPackageInfSectionArchitecture -SectionName $entry.Section
        $items = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings -PreserveUnresolved))
        foreach ($item in $items) {
            $target = Remove-DriverPackageInfQuote -Value $item
            if ([string]::IsNullOrWhiteSpace($target)) {
                continue
            }
            if ($target.StartsWith('@', [System.StringComparison]::Ordinal)) {
                $clean = Remove-DriverPackageInfQuote -Value ($target.Substring(1))
                $resolved = Resolve-DriverPackageInfSourceDiskFile -GenericMap $sourceDisks -ArchMap $sourceDisksByArch -Name $clean -Architecture $referenceArchitecture
                if ($null -ne $resolved) {
                    $clean = $resolved
                }
                $references = Add-DriverPackageInfReference -List $references -Seen $seen `
                    -Unresolved $unresolved -Path $clean
                continue
            }
            $targetLiteral = ConvertTo-DriverPackageInfLiteralValue -Value $target
            $sectionEntries = @($Entries | Where-Object -FilterScript {
                (ConvertTo-DriverPackageInfLiteralValue -Value $_.Section) -ieq $targetLiteral
            } -ErrorAction Stop)
            if ($sectionEntries.Count -eq 0) {
                # An existing-but-empty section is a valid empty file list;
                # only a missing section is an unresolved reference.
                if (-not $knownSectionNames.ContainsKey($targetLiteral) -and
                    -not $unresolved.ContainsKey($targetLiteral)) {
                    $unresolved.Add($targetLiteral, $true)
                }
                continue
            }
            foreach ($line in $sectionEntries) {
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
                $clean = Remove-DriverPackageInfQuote -Value $source
                $resolved = Resolve-DriverPackageInfSourceDiskFile -GenericMap $sourceDisks -ArchMap $sourceDisksByArch -Name $clean -Architecture $referenceArchitecture
                if ($null -ne $resolved) {
                    $clean = $resolved
                }
                $references = Add-DriverPackageInfReference -List $references -Seen $seen `
                    -Unresolved $unresolved -Path $clean
            }
        }
    }
    $unresolvedNames = @($unresolved.Keys)
    return [pscustomobject]@{
        References = [string[]]$references
        Unresolved = [string[]]$unresolvedNames
    }
}

function Resolve-DriverPackageInfSelection {
    param([Parameter(Mandatory = $true)] [string] $PackagePath,
          [string[]] $Inf)

    $selected = @()
    $seen = @{}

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
            $full = [System.IO.Path]::GetFullPath((Join-Path -Path $PackagePath -ChildPath $native -ErrorAction Stop))
            if (-not (Test-DriverPackagePathWithin -Parent $PackagePath -Child $full)) {
                throw "Inf path '$relative' resolves outside the package directory."
            }
            if (-not (Test-Path -LiteralPath $full -PathType Leaf -ErrorAction Stop)) {
                throw "Inf path '$relative' does not name an existing file in the package directory."
            }
            $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Inf path '$relative' is a reparse point."
            }
            $normalized = Get-DriverPackageRelativePath -Root $PackagePath -FullName $item.FullName
            if ($seen.ContainsKey($normalized)) {
                throw "Inf path '$relative' is selected more than once."
            }
            $seen.Add($normalized, $true)
            $selected += [pscustomobject]@{
                RelativePath = $normalized
                FullName = $item.FullName
                Name = $item.Name
            }
        }
    } else {
        $rootInfs = @(Get-ChildItem -LiteralPath $PackagePath -File -Force -ErrorAction Stop |
            Where-Object -FilterScript { $_.Extension -ieq '.inf' } -ErrorAction Stop)
        if ($rootInfs.Count -eq 0) {
            throw 'No root INF was found in PackageDirectory. Supply -Inf to select one explicitly.'
        }
        foreach ($item in @($rootInfs | Sort-Object -Property Name -ErrorAction Stop)) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Root INF '$($item.Name)' is a reparse point."
            }
            $selected += [pscustomobject]@{
                RelativePath = $item.Name
                FullName = $item.FullName
                Name = $item.Name
            }
        }
    }
    return $selected
}

function Get-DriverPackageHresultInfo {
    param([Parameter(Mandatory = $true)] [int] $Hresult)

    $hex = '0x' + $Hresult.ToString('X8')
    switch ($hex) {
        '0x00000000' {
            return [pscustomobject]@{ hresult = $Hresult; hresult_hex = $hex; classification = 'trusted'; detail = 'trusted' }
        }
        '0x80096010' {
            return [pscustomobject]@{ hresult = $Hresult; hresult_hex = $hex; classification = 'invalid'; detail = 'bad_digest' }
        }
        '0x80092004' {
            return [pscustomobject]@{ hresult = $Hresult; hresult_hex = $hex; classification = 'invalid'; detail = 'absent_member' }
        }
        '0x80092009' {
            return [pscustomobject]@{ hresult = $Hresult; hresult_hex = $hex; classification = 'invalid'; detail = 'absent_member' }
        }
        '0x800B0100' {
            return [pscustomobject]@{ hresult = $Hresult; hresult_hex = $hex; classification = 'invalid'; detail = 'member_not_found' }
        }
        '0x800B0109' {
            return [pscustomobject]@{ hresult = $Hresult; hresult_hex = $hex; classification = 'untrusted'; detail = 'untrusted_root' }
        }
        '0x800B010A' {
            return [pscustomobject]@{ hresult = $Hresult; hresult_hex = $hex; classification = 'untrusted'; detail = 'chaining' }
        }
        default {
            return [pscustomobject]@{ hresult = $Hresult; hresult_hex = $hex; classification = 'unknown'; detail = 'unknown' }
        }
    }
}

function Get-DriverPackageWinTrustObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('File', 'Catalog')]
        [string] $Mode,

        [Alias('FilePath')]
        [string] $Path,

        [Alias('Catalog')]
        [string] $CatalogPath,

        [Alias('Member')]
        [string] $MemberPath
    )

    # The only Add-Type/P-Invoke definition in the verifier. It is deliberately
    # pinned: x86/x64-safe sequential layouts, no UI, no revocation retrieval,
    # and a mandatory state close for every verification.
    if ($null -eq ('DriverPackage.Native.WinTrust' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace DriverPackage.Native
{
    public static class WinTrust
    {
        private static readonly Guid GenericVerifyV2 =
            new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_CHOICE_CATALOG = 2;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        private const int E_FAIL = unchecked((int)0x80004005);
        private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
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

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminAcquireContext2(
            out IntPtr phCatAdmin,
            IntPtr pgSubsystem,
            [MarshalAs(UnmanagedType.LPWStr)] string pwszHashAlgorithm,
            IntPtr pStrongHashPolicy,
            uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(
            IntPtr hCatAdmin,
            IntPtr hFile,
            ref uint pcbHash,
            byte[] pbHash,
            uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminReleaseContext(
            IntPtr hCatAdmin,
            uint dwFlags);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern uint SetFilePointer(
            IntPtr hFile,
            int lDistanceToMove,
            IntPtr lpDistanceToMoveHigh,
            uint dwMoveMethod);

        private static int Verify(uint choice, IntPtr info)
        {
            WINTRUST_DATA data = new WINTRUST_DATA();
            data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
            data.pPolicyCallbackData = IntPtr.Zero;
            data.pSIPClientData = IntPtr.Zero;
            data.dwUIChoice = WTD_UI_NONE;
            data.fdwRevocationChecks = WTD_REVOKE_NONE;
            data.dwUnionChoice = choice;
            data.pInfo = info;
            data.dwStateAction = WTD_STATEACTION_VERIFY;
            data.hWVTStateData = IntPtr.Zero;
            data.pwszURLReference = IntPtr.Zero;
            data.dwProvFlags = 0;
            data.dwUIContext = 0;
            data.pSignatureSettings = IntPtr.Zero;

            Guid action = GenericVerifyV2;
            int result = E_FAIL;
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

        private static string ToHex(byte[] bytes, int length)
        {
            char[] characters = new char[length * 2];
            const string alphabet = "0123456789ABCDEF";
            for (int index = 0; index < length; index++)
            {
                int value = bytes[index];
                characters[index * 2] = alphabet[value >> 4];
                characters[(index * 2) + 1] = alphabet[value & 0x0F];
            }
            return new string(characters);
        }

        public static int VerifyFile(string path)
        {
            WINTRUST_FILE_INFO info = new WINTRUST_FILE_INFO();
            info.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            info.pcwszFilePath = path;
            info.hFile = IntPtr.Zero;
            info.pgKnownSubject = IntPtr.Zero;

            IntPtr buffer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try
            {
                Marshal.StructureToPtr(info, buffer, false);
                return Verify(WTD_CHOICE_FILE, buffer);
            }
            finally
            {
                Marshal.DestroyStructure(buffer, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(buffer);
            }
        }

        public static int VerifyCatalogMember(string catalogPath, string memberPath)
        {
            IntPtr catAdmin = IntPtr.Zero;
            IntPtr fileHandle = IntPtr.Zero;
            IntPtr hashBuffer = IntPtr.Zero;
            IntPtr infoBuffer = IntPtr.Zero;
            try
            {
                if (!CryptCATAdminAcquireContext2(
                        out catAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                {
                    return E_FAIL;
                }

                fileHandle = CreateFileW(
                    memberPath,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    IntPtr.Zero);
                if (fileHandle == IntPtr.Zero || fileHandle == InvalidHandleValue)
                {
                    return E_FAIL;
                }

                uint hashSize = 0;
                SetFilePointer(fileHandle, 0, IntPtr.Zero, 0);
                CryptCATAdminCalcHashFromFileHandle2(
                    catAdmin, fileHandle, ref hashSize, null, 0);
                if (hashSize == 0)
                {
                    return E_FAIL;
                }
                byte[] hash = new byte[(int)hashSize];
                SetFilePointer(fileHandle, 0, IntPtr.Zero, 0);
                if (!CryptCATAdminCalcHashFromFileHandle2(
                        catAdmin, fileHandle, ref hashSize, hash, 0))
                {
                    return E_FAIL;
                }

                hashBuffer = Marshal.AllocHGlobal((int)hashSize);
                Marshal.Copy(hash, 0, hashBuffer, (int)hashSize);

                WINTRUST_CATALOG_INFO info = new WINTRUST_CATALOG_INFO();
                info.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO));
                info.dwCatalogVersion = 0;
                info.pcwszCatalogFilePath = catalogPath;
                info.pcwszMemberTag = ToHex(hash, (int)hashSize);
                info.pcwszMemberFilePath = memberPath;
                info.hMemberFile = fileHandle;
                info.pbCalculatedFileHash = hashBuffer;
                info.cbCalculatedFileHash = hashSize;
                info.pcCatalogContext = IntPtr.Zero;
                info.hCatAdmin = catAdmin;

                infoBuffer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO)));
                Marshal.StructureToPtr(info, infoBuffer, false);
                return Verify(WTD_CHOICE_CATALOG, infoBuffer);
            }
            finally
            {
                if (infoBuffer != IntPtr.Zero)
                {
                    Marshal.DestroyStructure(infoBuffer, typeof(WINTRUST_CATALOG_INFO));
                    Marshal.FreeHGlobal(infoBuffer);
                }
                if (hashBuffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(hashBuffer);
                }
                if (fileHandle != IntPtr.Zero && fileHandle != InvalidHandleValue)
                {
                    CloseHandle(fileHandle);
                }
                if (catAdmin != IntPtr.Zero)
                {
                    CryptCATAdminReleaseContext(catAdmin, 0);
                }
            }
        }
    }
}
'@ -Language CSharp -ErrorAction Stop
    }

    $hresult = 0
    if ($Mode -eq 'File') {
        if ([string]::IsNullOrWhiteSpace($Path)) {
            throw 'Path is required for a file WinVerifyTrust observation.'
        }
        $hresult = [DriverPackage.Native.WinTrust]::VerifyFile($Path)
    } else {
        $member = $MemberPath
        if ([string]::IsNullOrWhiteSpace($member)) {
            $member = $Path
        }
        if ([string]::IsNullOrWhiteSpace($CatalogPath) -or
            [string]::IsNullOrWhiteSpace($member)) {
            throw 'CatalogPath and MemberPath are required for a catalog WinVerifyTrust observation.'
        }
        $hresult = [DriverPackage.Native.WinTrust]::VerifyCatalogMember($CatalogPath, $member)
    }

    $info = Get-DriverPackageHresultInfo -Hresult $hresult
    return [pscustomobject]@{
        mode = $Mode
        hresult = $info.hresult
        hresult_hex = $info.hresult_hex
        classification = $info.classification
        detail = $info.detail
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

function Get-DriverPackageAuthenticodeObservation {
    param([Parameter(Mandatory = $true)]
          [Alias('FilePath')]
          [string] $Path,
          [Parameter(Mandatory = $true)]
          [ValidateSet('sys', 'catalog')]
          [string] $Role)

    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    $signer = $signature.SignerCertificate
    $subject = $null
    $thumbprint = $null
    if ($null -ne $signer) {
        $subject = $signer.Subject
        $thumbprint = $signer.Thumbprint
    }
    $timestamped = $false
    if ($null -ne $signature.TimeStamperCertificate) {
        $timestamped = $true
    }

    # A catalog-covered SYS can be reported by GAS with the catalog's
    # SignatureType and signer/timestamp. Those fields describe the catalog,
    # not the embedded signature, so read the embedded signer directly from
    # the file. Timestamp presence is accepted only when GAS is describing
    # that same embedded signer, never the catalog signature.
    $embeddedSignerAvailable = $true
    if ($Role -eq 'sys') {
        $embeddedSigner = Get-DriverPackageEmbeddedSignerCertificate -Path $Path
        if ($null -eq $embeddedSigner) {
            $subject = $null
            $thumbprint = $null
            $timestamped = $false
            $embeddedSignerAvailable = $false
        } else {
            $subject = $embeddedSigner.Subject
            $thumbprint = $embeddedSigner.GetCertHashString()
            $embeddedSignerAvailable = $true
            $gasThumbprint = $null
            if ($null -ne $signer) {
                try {
                    $gasThumbprint = [string]$signer.Thumbprint
                } catch {
                    $gasThumbprint = $null
                }
                if ([string]::IsNullOrWhiteSpace($gasThumbprint)) {
                    try {
                        $gasThumbprint = [string]$signer.GetCertHashString()
                    } catch {
                        $gasThumbprint = $null
                    }
                }
            }
            if ([string]$signature.SignatureType -eq 'Authenticode' -and
                -not [string]::IsNullOrWhiteSpace($gasThumbprint) -and
                $gasThumbprint -ieq $thumbprint) {
                $timestamped = ($null -ne $signature.TimeStamperCertificate)
            } else {
                $timestamped = $false
            }
        }
    }

    return [pscustomobject]@{
        role = $Role
        status = [string]$signature.Status
        signature_type = [string]$signature.SignatureType
        signer_subject = $subject
        signer_thumbprint = $thumbprint
        timestamped = [bool]$timestamped
        embedded_signer_available = [bool]$embeddedSignerAvailable
    }
}

function Get-DriverPackageToolVersion {
    param([Parameter(Mandatory = $true)] [string] $Path)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    $versionInfo = $item.VersionInfo
    $text = $null
    if ($null -ne $versionInfo) {
        $text = $versionInfo.FileVersion
        if ([string]::IsNullOrWhiteSpace($text)) {
            $text = $versionInfo.ProductVersion
        }
    }
    if ($null -eq $text) {
        $text = ''
    }
    $numeric = ''
    if ($text -match '^\d+(?:\.\d+){1,3}') {
        $numeric = $Matches[0]
    }
    $parsed = $null
    if ($numeric.Length -eq 0 -or -not [version]::TryParse($numeric, [ref]$parsed)) {
        $parsed = [version]'0.0.0.0'
    }
    return [pscustomobject]@{
        Text = $text
        Version = $parsed
    }
}

function Add-DriverPackageToolCandidate {
    param([object[]] $Candidates,
          [Parameter(Mandatory = $true)] [string] $Path,
          [System.Version] $Version,
          [Parameter(Mandatory = $true)] [string] $Architecture)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction Stop)) {
        return ,$Candidates
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer) {
        return ,$Candidates
    }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return ,$Candidates
    }
    if ($null -eq $Version) {
        $Version = (Get-DriverPackageToolVersion -Path $item.FullName).Version
    }
    return ,($Candidates + [pscustomobject]@{
        Path = $item.FullName
        Version = $Version
        Architecture = $Architecture
        ArchitectureRank = if ($Architecture -eq 'x64') { 0 } else { 1 }
        Discovery = 'WDK'
    })
}

function Find-DriverPackageWdkTool {
    param([Parameter(Mandatory = $true)] [string] $ExeName)

    $roots = @()
    $programFilesX86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    $programFiles = [Environment]::GetEnvironmentVariable('ProgramFiles')
    if (-not [string]::IsNullOrWhiteSpace($programFilesX86)) {
        $roots += (Join-Path -Path $programFilesX86 -ChildPath 'Windows Kits\10\bin' -ErrorAction Stop)
    }
    if (-not [string]::IsNullOrWhiteSpace($programFiles)) {
        $candidateRoot = Join-Path -Path $programFiles -ChildPath 'Windows Kits\10\bin' -ErrorAction Stop
        if ($roots -notcontains $candidateRoot) {
            $roots += $candidateRoot
        }
    }

    $candidates = @()
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root -PathType Container -ErrorAction Stop)) {
            continue
        }
        foreach ($architecture in @('x64', 'x86')) {
            $candidates = Add-DriverPackageToolCandidate -Candidates $candidates `
                -Path (Join-Path -Path $root -ChildPath ($architecture + '\' + $ExeName) -ErrorAction Stop) `
                -Architecture $architecture
        }
        $versionDirectories = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop)
        foreach ($directory in $versionDirectories) {
            $version = $null
            if (-not [version]::TryParse($directory.Name, [ref]$version)) {
                continue
            }
            foreach ($architecture in @('x64', 'x86')) {
                $candidates = Add-DriverPackageToolCandidate -Candidates $candidates `
                    -Path (Join-Path -Path $directory.FullName -ChildPath ($architecture + '\' + $ExeName) -ErrorAction Stop) `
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
        @{ Expression = { $_.Path }; Descending = $false } -ErrorAction Stop)
    return $sorted[0]
}

function Resolve-DriverPackageTool {
    [CmdletBinding()]
    param(
        [ValidateSet('SignTool')]
        [Alias('Name', 'Tool')]
        [string] $ToolName = 'SignTool',

        [Alias('Path')]
        [string] $ExplicitPath
    )

    $exeName = 'signtool.exe'
    $candidate = $null

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf -ErrorAction Stop)) {
            throw 'SignTool path must point to an existing signtool.exe.'
        }
        $item = Get-Item -LiteralPath $ExplicitPath -Force -ErrorAction Stop
        if ($item.PSIsContainer -or $item.Name -ine $exeName) {
            throw 'SignTool path must point to an existing signtool.exe.'
        }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'SignTool path must not be a reparse point.'
        }
        $candidate = [pscustomobject]@{
            Path = $item.FullName
            Discovery = 'explicit'
        }
    } else {
        $command = $null
        try {
            $command = Get-Command $exeName -CommandType Application -ErrorAction Stop |
                Select-Object -First 1 -ErrorAction Stop
        } catch {
            $command = $null
        }
        if ($null -ne $command) {
            $commandPath = $command.Path
            if ([string]::IsNullOrWhiteSpace($commandPath)) {
                $commandPath = $command.Source
            }
            if (-not [string]::IsNullOrWhiteSpace($commandPath) -and
                (Test-Path -LiteralPath $commandPath -PathType Leaf -ErrorAction Stop)) {
                $item = Get-Item -LiteralPath $commandPath -Force -ErrorAction Stop
                if (-not $item.PSIsContainer -and $item.Name -ieq $exeName -and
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
            return $null
        }
    }

    $version = Get-DriverPackageToolVersion -Path $candidate.Path
    return [pscustomobject]@{
        Name = $exeName
        Path = $candidate.Path
        Version = $version.Text
        Discovery = $candidate.Discovery
    }
}

function Invoke-DriverPackageSignToolVerify {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string] $ToolPath,
        [Parameter(Mandatory = $true)]
        [Alias('File')]
        [string] $FilePath,
        [Alias('Catalog')]
        [string] $CatalogPath,
        [Parameter(Mandatory = $true)]
        [ValidateSet('kp', 'pa', '/kp', '/pa')]
        [string] $Policy
    )

    $policyName = $Policy.TrimStart('/')
    $exitCode = -1
    $invoked = $false
    try {
        if ($policyName -eq 'kp') {
            if ([string]::IsNullOrWhiteSpace($CatalogPath)) {
                & $ToolPath verify /kp /v $FilePath | Out-Null -ErrorAction Stop
            } else {
                & $ToolPath verify /kp /v /c $CatalogPath $FilePath | Out-Null -ErrorAction Stop
            }
        } else {
            & $ToolPath verify /pa /v $FilePath | Out-Null -ErrorAction Stop
        }
        $exitCode = $LASTEXITCODE
        $invoked = $true
    } catch {
        $invoked = $false
    }

    return [pscustomobject]@{
        policy = $policyName
        exit_code = $exitCode
        invoked = [bool]$invoked
    }
}

function Invoke-DriverPackageVerification {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory = $true)] [string] $PackageDirectory,
        [string[]] $Inf,
        [string[]] $TargetOS,
        [string] $SignToolPath,
        [string] $ExpectedCertificateThumbprint,
        [switch] $Verify,
        [switch] $PassThru
    )

    Set-StrictMode -Version Latest

    if ($env:OS -ne 'Windows_NT') {
        throw 'Driver package verification requires Windows.'
    }
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or
        $PSVersionTable.PSVersion -lt [version]'5.1') {
        throw 'Driver package verification requires Windows PowerShell 5.1.'
    }

    $expectedThumbprint = $null
    if (-not [string]::IsNullOrWhiteSpace($ExpectedCertificateThumbprint)) {
        if ($ExpectedCertificateThumbprint -notmatch '\A[0-9A-Fa-f]{40}\z') {
            throw 'ExpectedCertificateThumbprint must be exactly 40 hexadecimal digits.'
        }
        $expectedThumbprint = $ExpectedCertificateThumbprint.ToUpperInvariant()
    }

    $normalizedTargetOS = $null
    if ($null -ne $TargetOS -and @($TargetOS).Count -gt 0) {
        $normalizedTargetOS = ConvertTo-DriverPackageOsTokenList -TargetOS $TargetOS
    }

    # Step 1: resolve the package, selected INFs, declared catalogs and actual
    # catalog set. All of this is read-only.
    $packageProbe = $PackageDirectory
    $packageRoot = [System.IO.Path]::GetPathRoot($packageProbe)
    if ($packageProbe.Length -gt $packageRoot.Length) {
        $packageProbe = $packageProbe.TrimEnd([char[]]@('\', '/'))
    }
    if (-not (Test-Path -LiteralPath $packageProbe -PathType Container -ErrorAction Stop)) {
        throw 'PackageDirectory must be an existing directory.'
    }
    $packageItem = Get-Item -LiteralPath $packageProbe -Force -ErrorAction Stop
    if (($packageItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'PackageDirectory must be a real directory, not a reparse point.'
    }
    $resolvedPackage = @(Resolve-Path -LiteralPath $PackageDirectory -ErrorAction Stop)
    if ($resolvedPackage.Count -ne 1 -or $resolvedPackage[0].Provider.Name -ne 'FileSystem') {
        throw 'PackageDirectory must resolve to one filesystem directory.'
    }
    $packagePath = ConvertTo-DriverPackageNormalizedPath -Path $resolvedPackage[0].ProviderPath

    $selectedInfs = @(Resolve-DriverPackageInfSelection -PackagePath $packagePath -Inf $Inf -ErrorAction Stop)
    if ($selectedInfs.Count -eq 0) {
        throw 'No INF was selected for verification.'
    }

    $invalidReasons = @()
    $incompleteReasons = @()
    $cryptographicComplete = $true
    $requiredFiles = @()
    $requiredSeen = @{}
    $declaredCatalogFullPaths = @{}
    $allowedCatalogsByFile = @{}
    $infPlans = @()
    $requiredArchitectures = Get-DriverPackageRequiredArchitectures -TargetOS $normalizedTargetOS
    if ($null -ne $normalizedTargetOS -and @($normalizedTargetOS).Count -gt 0 -and $null -eq $requiredArchitectures) {
        $incompleteReasons += 'TargetOS architecture could not be determined; architecture-specific INF sections may be incomplete.'
        $cryptographicComplete = $false
    }

    foreach ($selected in $selectedInfs) {
        if (-not $requiredSeen.ContainsKey($selected.FullName)) {
            $requiredSeen.Add($selected.FullName, $true)
            $requiredFiles += [pscustomobject]@{
                RelativePath = $selected.RelativePath
                FullName = $selected.FullName
                Role = 'selected_inf'
            }
        }
    }

    $sysFiles = @(Get-ChildItem -LiteralPath $packagePath -Recurse -File -Force -ErrorAction Stop |
        Where-Object -FilterScript { $_.Extension -ieq '.sys' } -ErrorAction Stop)
    foreach ($sys in $sysFiles) {
        $relative = Get-DriverPackageRelativePath -Root $packagePath -FullName $sys.FullName
        if (-not $requiredSeen.ContainsKey($sys.FullName)) {
            $requiredSeen.Add($sys.FullName, $true)
            $requiredFiles += [pscustomobject]@{
                RelativePath = $relative
                FullName = $sys.FullName
                Role = 'sys'
            }
        }
    }
    if ($sysFiles.Count -eq 0) {
        $invalidReasons += 'The package contains no .sys file.'
    }

    foreach ($selected in $selectedInfs) {
        $text = Read-DriverPackageInfText -Path $selected.FullName
        $sectionNames = @{}
        $entries = @(ConvertFrom-DriverPackageInf -Text $text -SectionNames $sectionNames)
        $strings = Get-DriverPackageInfStrings -Entries $entries -PreserveUnresolved
        $unresolvedCatalogs = @{}
        $catalogCandidates = @(Get-DriverPackageInfCatalogCandidates -Entries $entries `
            -Strings $strings -InfRelativePath $selected.RelativePath -Unresolved $unresolvedCatalogs)
        foreach ($unresolvedCatalog in @($unresolvedCatalogs.Keys)) {
            $incompleteReasons += "Selected INF '$($selected.RelativePath)' has an unresolved catalog reference '$unresolvedCatalog'."
            $cryptographicComplete = $false
        }
        $infDirectory = Split-Path -Parent $selected.FullName -ErrorAction Stop

        $resolvedCandidates = @()
        foreach ($candidate in $catalogCandidates) {
            $native = $candidate -replace '/', '\'
            $full = [System.IO.Path]::GetFullPath((Join-Path -Path $infDirectory -ChildPath $native -ErrorAction Stop))
            if (-not (Test-DriverPackagePathWithin -Parent $packagePath -Child $full)) {
                $incompleteReasons += "Selected INF '$($selected.RelativePath)' declares a catalog outside the package."
                continue
            }
            $relative = Get-DriverPackageRelativePath -Root $packagePath -FullName $full
            $resolvedCandidates += [pscustomobject]@{
                Declared = $candidate
                RelativePath = $relative
                FullName = $full
            }
            if (-not $declaredCatalogFullPaths.ContainsKey($full)) {
                $declaredCatalogFullPaths.Add($full, $true)
            }
        }

        # Record the catalogs declared by this INF for its own file. Required
        # files referenced by this INF are mapped below; a file referenced by
        # several INFs may bind through any of their declared catalogs.
        if (-not $allowedCatalogsByFile.ContainsKey($selected.FullName)) {
            $allowedCatalogsByFile.Add($selected.FullName, @{})
        }
        $allowedForInf = $allowedCatalogsByFile[$selected.FullName]
        foreach ($candidate in $resolvedCandidates) {
            if (-not $allowedForInf.ContainsKey($candidate.FullName)) {
                $allowedForInf.Add($candidate.FullName, $true)
            }
        }

        $existingCandidates = @($resolvedCandidates | Where-Object -FilterScript {
            Test-Path -LiteralPath $_.FullName -PathType Leaf -ErrorAction Stop
        } -ErrorAction Stop)
        if ($catalogCandidates.Count -eq 0) {
            if ($unresolvedCatalogs.Count -eq 0) {
                $invalidReasons += "Selected INF '$($selected.RelativePath)' has no CatalogFile directive."
            }
        } elseif ($existingCandidates.Count -eq 0) {
            $invalidReasons += "Selected INF '$($selected.RelativePath)' has no existing declared catalog."
        }
        $infPlans += [pscustomobject]@{
            inf = $selected.RelativePath
            catalog_candidates = [string[]]@($resolvedCandidates | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
            existing_catalogs = [string[]]@($existingCandidates | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
        }

        $referenceResult = Get-DriverPackageInfReferences -Entries $entries -Strings $strings `
            -SectionNames $sectionNames -RequiredArchitectures $requiredArchitectures `
            -ReportUnknownArchitecture
        foreach ($unresolvedReference in @($referenceResult.Unresolved)) {
            $incompleteReasons += "Selected INF '$($selected.RelativePath)' contains a reference that could not be resolved: '$unresolvedReference'."
            $cryptographicComplete = $false
        }
        foreach ($reference in @($referenceResult.References)) {
            if ($reference.IndexOfAny([char[]]@('*', '?', '[')) -ge 0) {
                $incompleteReasons += "Selected INF '$($selected.RelativePath)' contains a reference that could not be resolved."
                $cryptographicComplete = $false
                continue
            }
            if (-not (Test-DriverPackageInfRelativeReference -Path $reference)) {
                $incompleteReasons += "Selected INF '$($selected.RelativePath)' contains a reference that could not be resolved."
                $cryptographicComplete = $false
                continue
            }
            $native = $reference -replace '/', '\'
            $referencedPath = [System.IO.Path]::GetFullPath((Join-Path -Path $infDirectory -ChildPath $native -ErrorAction Stop))
            if (-not (Test-DriverPackagePathWithin -Parent $packagePath -Child $referencedPath)) {
                $incompleteReasons += "Selected INF '$($selected.RelativePath)' contains a reference outside the package."
                $cryptographicComplete = $false
                continue
            }
            if (-not (Test-Path -LiteralPath $referencedPath -PathType Leaf -ErrorAction Stop)) {
                $invalidReasons += "Selected INF '$($selected.RelativePath)' references a missing package file '$reference'."
                continue
            }
            if (-not $allowedCatalogsByFile.ContainsKey($referencedPath)) {
                $allowedCatalogsByFile.Add($referencedPath, @{})
            }
            $allowedForReference = $allowedCatalogsByFile[$referencedPath]
            foreach ($candidate in $resolvedCandidates) {
                if (-not $allowedForReference.ContainsKey($candidate.FullName)) {
                    $allowedForReference.Add($candidate.FullName, $true)
                }
            }
            if (-not $requiredSeen.ContainsKey($referencedPath)) {
                $requiredSeen.Add($referencedPath, $true)
                $requiredFiles += [pscustomobject]@{
                    RelativePath = (Get-DriverPackageRelativePath -Root $packagePath -FullName $referencedPath)
                    FullName = $referencedPath
                    Role = 'payload'
                }
            }
        }
    }

    $actualCatalogs = @()
    $catalogItems = @(Get-ChildItem -LiteralPath $packagePath -Recurse -File -Force -ErrorAction Stop |
        Where-Object -FilterScript { $_.Extension -ieq '.cat' } -ErrorAction Stop)
    foreach ($catalog in @($catalogItems | Sort-Object -Property FullName -ErrorAction Stop)) {
        $relative = Get-DriverPackageRelativePath -Root $packagePath -FullName $catalog.FullName
        if (-not $declaredCatalogFullPaths.ContainsKey($catalog.FullName)) {
            $invalidReasons += "The package contains a stale or unreferenced catalog that is not referenced by a selected INF: '$relative'."
        }
        $actualCatalogs += [pscustomobject]@{
            RelativePath = $relative
            FullName = $catalog.FullName
        }
    }

    $requiredFiles = @($requiredFiles | Sort-Object -Property RelativePath -ErrorAction Stop)

    # Step 2/3 preparation: resolve signtool read-only. The verifier never runs
    # a help probe; an actual verify invocation establishes usability.
    $signTool = Resolve-DriverPackageTool -ExplicitPath $SignToolPath
    $signToolAvailable = $false
    $signToolVersion = $null
    $signToolDiscovery = 'not_found'
    if ($null -ne $signTool) {
        $signToolAvailable = $true
        $signToolVersion = $signTool.Version
        $signToolDiscovery = $signTool.Discovery
    }

    if ($WhatIfPreference) {
        return [pscustomobject]@{
            schema_version = 1
            artifact_kind = 'driver_package_verification_plan'
            script_version = '1.0.0'
            mode = 'whatif_plan'
            exit_code = 0
            package = [pscustomobject]@{
                directory_leaf = (Split-Path -Leaf $packagePath -ErrorAction Stop)
                selected_inf_files = [string[]]@($selectedInfs | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
                catalog_files = [string[]]@($actualCatalogs | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
                required_files = [string[]]@($requiredFiles | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
                inf_catalog_plan = [object[]]$infPlans
            }
            tools = [pscustomobject]@{
                signtool = [pscustomobject]@{
                    name = 'signtool.exe'
                    available = [bool]$signToolAvailable
                    version = $signToolVersion
                    discovery = $signToolDiscovery
                }
            }
            planned_checks = [string[]]@(
                'wintrust_catalog_binding',
                'wintrust_embedded_signature',
                'authenticode_observation',
                'signtool_kp',
                'signtool_pa'
            )
            issues = [pscustomobject]@{
                invalid = [string[]]$invalidReasons
                incomplete = [string[]]$incompleteReasons
            }
        }
    }

    # Step 3: catalog membership/binding for every required file, then each
    # catalog's own signature. Non-binding catalog probes are not fatal when a
    # binding-valid catalog exists.
    $bindingObservations = @()
    $bindingByFile = @{}
    $boundCatalogFullPaths = @()
    $catalogSignatureObservations = @()
    $wvtUntrustedObserved = $false

    foreach ($file in $requiredFiles) {
        $fileBindingValid = $false
        $fileHadInvalid = $false
        $fileHadAbsent = $false
        $fileHadUnknown = $false
        $allowedCatalogs = $null
        if ($allowedCatalogsByFile.ContainsKey($file.FullName)) {
            $allowedCatalogs = $allowedCatalogsByFile[$file.FullName]
        }
        foreach ($catalog in $actualCatalogs) {
            if ($null -ne $allowedCatalogs -and -not $allowedCatalogs.ContainsKey($catalog.FullName)) {
                continue
            }
            $observation = $null
            try {
                $observation = Get-DriverPackageWinTrustObservation -Mode Catalog `
                    -CatalogPath $catalog.FullName -MemberPath $file.FullName
            } catch {
                $unknown = Get-DriverPackageHresultInfo -Hresult ([int]0x80004005)
                $observation = [pscustomobject]@{
                    mode = 'Catalog'
                    hresult = $unknown.hresult
                    hresult_hex = $unknown.hresult_hex
                    classification = 'unknown'
                    detail = 'helper_unavailable'
                }
            }
            $bindingObservations += [pscustomobject]@{
                file = $file.RelativePath
                catalog = $catalog.RelativePath
                hresult = $observation.hresult
                hresult_hex = $observation.hresult_hex
                classification = $observation.classification
                detail = $observation.detail
                binding_valid = [bool]($observation.classification -eq 'trusted' -or
                    $observation.classification -eq 'untrusted')
            }
            if ($observation.classification -eq 'trusted' -or
                $observation.classification -eq 'untrusted') {
                $fileBindingValid = $true
                if ($observation.classification -eq 'untrusted') {
                    $wvtUntrustedObserved = $true
                }
                if (-not $bindingByFile.ContainsKey($file.FullName)) {
                    $bindingByFile.Add($file.FullName, $catalog)
                }
                if ($boundCatalogFullPaths -notcontains $catalog.FullName) {
                    $boundCatalogFullPaths += $catalog.FullName
                }
            } elseif ($observation.classification -eq 'invalid') {
                if ($observation.detail -eq 'bad_digest') {
                    $fileHadInvalid = $true
                } else {
                    $fileHadAbsent = $true
                }
            } else {
                $fileHadUnknown = $true
            }
        }
        if (-not $fileBindingValid) {
            if ($fileHadInvalid -or ($fileHadAbsent -and -not $fileHadUnknown)) {
                $invalidReasons += "Required file '$($file.RelativePath)' has no valid catalog binding."
            } elseif ($fileHadUnknown) {
                $incompleteReasons += "Required file '$($file.RelativePath)' catalog binding could not be established."
                $cryptographicComplete = $false
            } else {
                $invalidReasons += "Required file '$($file.RelativePath)' has no catalog binding."
            }
        }
    }

    foreach ($catalog in $actualCatalogs) {
        $observation = $null
        try {
            $observation = Get-DriverPackageWinTrustObservation -Mode File -Path $catalog.FullName
        } catch {
            $unknown = Get-DriverPackageHresultInfo -Hresult ([int]0x80004005)
            $observation = [pscustomobject]@{
                mode = 'File'
                hresult = $unknown.hresult
                hresult_hex = $unknown.hresult_hex
                classification = 'unknown'
                detail = 'helper_unavailable'
            }
        }
        $catalogSignatureObservations += [pscustomobject]@{
            catalog = $catalog.RelativePath
            hresult = $observation.hresult
            hresult_hex = $observation.hresult_hex
            classification = $observation.classification
            detail = $observation.detail
        }
        if ($observation.classification -eq 'untrusted') {
            $wvtUntrustedObserved = $true
        } elseif ($observation.classification -eq 'invalid') {
            $invalidReasons += "Catalog '$($catalog.RelativePath)' has an invalid signature."
        } elseif ($observation.classification -eq 'unknown') {
            $incompleteReasons += "Catalog '$($catalog.RelativePath)' signature could not be verified."
            $cryptographicComplete = $false
        }
    }

    foreach ($catalog in $actualCatalogs) {
        if ($boundCatalogFullPaths -contains $catalog.FullName) {
            continue
        }
        $catalogObservations = @($bindingObservations | Where-Object -FilterScript {
            $_.catalog -eq $catalog.RelativePath
        } -ErrorAction Stop)
        $badDigestObservations = @($catalogObservations | Where-Object -FilterScript {
            $_.classification -eq 'invalid' -and $_.detail -eq 'bad_digest'
        } -ErrorAction Stop)
        $unknownObservations = @($catalogObservations | Where-Object -FilterScript {
            $_.classification -eq 'unknown'
        } -ErrorAction Stop)
        if ($catalogObservations.Count -eq 0 -or $badDigestObservations.Count -gt 0) {
            $invalidReasons += "Catalog '$($catalog.RelativePath)' has no binding-valid member."
        } elseif ($unknownObservations.Count -gt 0) {
            # An absent member is not proof that the catalog is empty while
            # another member observation is still unknown: that unknown could
            # establish a valid binding. Mirror the per-file aggregation.
            $incompleteReasons += "Catalog '$($catalog.RelativePath)' has no binding-valid member; some member observations were inconclusive."
            $cryptographicComplete = $false
        } else {
            # Only definitive absent-member observations remain, so the
            # catalog is proven to have no binding-valid member.
            $invalidReasons += "Catalog '$($catalog.RelativePath)' has no binding-valid member."
        }
    }

    # Step 4: embedded .sys signatures and secondary Authenticode observations.
    $embeddedObservations = @()
    $authenticodeObservations = @()
    $signers = @()
    $invalidAuthenticodeStatuses = @('HashMismatch', 'NotSigned', 'NotSupportedFileFormat', 'Incompatible')

    foreach ($sys in $sysFiles) {
        $relative = Get-DriverPackageRelativePath -Root $packagePath -FullName $sys.FullName
        $wvt = $null
        try {
            $wvt = Get-DriverPackageWinTrustObservation -Mode File -Path $sys.FullName
        } catch {
            $unknown = Get-DriverPackageHresultInfo -Hresult ([int]0x80004005)
            $wvt = [pscustomobject]@{
                mode = 'File'
                hresult = $unknown.hresult
                hresult_hex = $unknown.hresult_hex
                classification = 'unknown'
                detail = 'helper_unavailable'
            }
        }
        $embeddedObservations += [pscustomobject]@{
            file = $relative
            hresult = $wvt.hresult
            hresult_hex = $wvt.hresult_hex
            classification = $wvt.classification
            detail = $wvt.detail
        }

        $gas = $null
        try {
            $gas = Get-DriverPackageAuthenticodeObservation -Path $sys.FullName -Role sys
        } catch {
            $gas = $null
        }
        if ($null -eq $gas) {
            $incompleteReasons += "Authenticode observation failed for payload '$relative'."
            $cryptographicComplete = $false
            if ($wvt.classification -eq 'invalid') {
                $invalidReasons += "Payload '$relative' has an invalid embedded signature."
            } elseif ($wvt.classification -eq 'untrusted') {
                $wvtUntrustedObserved = $true
            } elseif ($wvt.classification -eq 'unknown') {
                $incompleteReasons += "Embedded signature could not be verified for payload '$relative'."
            }
            continue
        }
        $authenticodeObservations += [pscustomobject]@{
            file = $relative
            role = 'sys'
            status = $gas.status
            signature_type = $gas.signature_type
            signer_subject = $gas.signer_subject
            signer_thumbprint = $gas.signer_thumbprint
            timestamped = [bool]$gas.timestamped
        }
        $embeddedSignerAvailable = $true
        if ($null -ne $gas.PSObject.Properties['embedded_signer_available']) {
            $embeddedSignerAvailable = [bool]$gas.PSObject.Properties['embedded_signer_available'].Value
        }
        if (-not $embeddedSignerAvailable) {
            $invalidReasons += "Payload '$relative' has no embedded Authenticode signature."
        }
        $gasInconclusive = ($gas.status -eq 'UnknownError')
        if ($gasInconclusive) {
            # On PS 5.1 an untrusted root surfaces as UnknownError. It is
            # interpreted only together with the WVT classification.
            if ($wvt.classification -ne 'trusted' -and $wvt.classification -ne 'untrusted') {
                $incompleteReasons += "Authenticode observation for payload '$relative' was inconclusive."
                $cryptographicComplete = $false
            }
        } else {
            if ($invalidAuthenticodeStatuses -contains $gas.status) {
                $invalidReasons += "Payload '$relative' has an invalid Authenticode status ($($gas.status))."
            }
            # Embedded-signature presence is established by the WVT file
            # observation below. PS 5.1 GAS may report SignatureType Catalog
            # when a Windows catalog covers a file that also has a valid
            # embedded signature, so signature_type is not a presence proof.
        }
        if (-not [string]::IsNullOrWhiteSpace($gas.signer_thumbprint)) {
            $signers += [pscustomobject]@{
                file = $relative
                role = 'sys'
                subject = $gas.signer_subject
                thumbprint = $gas.signer_thumbprint
                timestamped = [bool]$gas.timestamped
            }
        } elseif ($wvt.classification -eq 'trusted' -or $wvt.classification -eq 'untrusted') {
            $incompleteReasons += "Signer data was unavailable for payload '$relative'."
            $cryptographicComplete = $false
        }

        if ($wvt.classification -eq 'trusted') {
            if (-not $gasInconclusive -and $gas.status -ne 'Valid' -and
                $invalidAuthenticodeStatuses -notcontains $gas.status) {
                $incompleteReasons += "Authenticode and WinVerifyTrust disagree for payload '$relative'."
                $cryptographicComplete = $false
            }
        } elseif ($wvt.classification -eq 'untrusted') {
            # The WVT trust-only result establishes binding-valid/untrusted.
            # A Valid GAS observation cannot upgrade it to trusted.
            $wvtUntrustedObserved = $true
        } elseif ($wvt.classification -eq 'invalid') {
            $invalidReasons += "Payload '$relative' has an invalid embedded signature."
        } elseif (-not $gasInconclusive) {
            $incompleteReasons += "Embedded signature could not be verified for payload '$relative'."
            $cryptographicComplete = $false
        }
    }

    foreach ($catalog in $actualCatalogs) {
        $gas = $null
        try {
            $gas = Get-DriverPackageAuthenticodeObservation -Path $catalog.FullName -Role catalog
        } catch {
            $gas = $null
        }
        if ($null -eq $gas) {
            $incompleteReasons += "Authenticode observation failed for catalog '$($catalog.RelativePath)'."
            $cryptographicComplete = $false
            continue
        }
        $authenticodeObservations += [pscustomobject]@{
            file = $catalog.RelativePath
            role = 'catalog'
            status = $gas.status
            signature_type = $gas.signature_type
            signer_subject = $gas.signer_subject
            signer_thumbprint = $gas.signer_thumbprint
            timestamped = [bool]$gas.timestamped
        }
        $catalogWvt = @($catalogSignatureObservations | Where-Object -FilterScript {
            $_.catalog -eq $catalog.RelativePath
        } -ErrorAction Stop | Select-Object -First 1 -ErrorAction Stop)
        $catalogWvtClass = 'unknown'
        if ($catalogWvt.Count -gt 0) {
            $catalogWvtClass = $catalogWvt[0].classification
        }
        $gasInconclusive = ($gas.status -eq 'UnknownError')
        if ($gasInconclusive) {
            # Symmetric to the payload rule: UnknownError is interpreted only
            # with the catalog WVT classification.
            if ($catalogWvtClass -ne 'trusted' -and $catalogWvtClass -ne 'untrusted') {
                $incompleteReasons += "Authenticode observation for catalog '$($catalog.RelativePath)' was inconclusive."
                $cryptographicComplete = $false
            }
        } elseif ($invalidAuthenticodeStatuses -contains $gas.status) {
            $invalidReasons += "Catalog '$($catalog.RelativePath)' has an invalid Authenticode status ($($gas.status))."
        }
        if (-not [string]::IsNullOrWhiteSpace($gas.signer_thumbprint)) {
            $signers += [pscustomobject]@{
                file = $catalog.RelativePath
                role = 'catalog'
                subject = $gas.signer_subject
                thumbprint = $gas.signer_thumbprint
                timestamped = [bool]$gas.timestamped
            }
        } else {
            $incompleteReasons += "Signer data was unavailable for catalog '$($catalog.RelativePath)'."
            $cryptographicComplete = $false
        }

        if (-not $gasInconclusive) {
            if ($catalogWvtClass -eq 'trusted') {
                if ($gas.status -ne 'Valid' -and
                    $invalidAuthenticodeStatuses -notcontains $gas.status) {
                    $incompleteReasons += "Authenticode and WinVerifyTrust disagree for catalog '$($catalog.RelativePath)'."
                    $cryptographicComplete = $false
                }
            } elseif ($catalogWvtClass -eq 'invalid') {
                $invalidReasons += "Catalog '$($catalog.RelativePath)' has an invalid signature."
            } elseif ($catalogWvtClass -ne 'untrusted') {
                $incompleteReasons += "Catalog '$($catalog.RelativePath)' signature could not be verified."
                $cryptographicComplete = $false
            }
        }
    }

    # Step 5: signer consistency and the optional expected thumbprint.
    $signerThumbprints = @($signers | ForEach-Object -Process { $_.thumbprint } -ErrorAction Stop)
    $distinctSigners = @($signerThumbprints | ForEach-Object -Process {
        $_.ToUpperInvariant()
    } -ErrorAction Stop | Sort-Object -Unique -ErrorAction Stop)
    $signersConsistent = $distinctSigners.Count -le 1
    if (-not $signersConsistent) {
        $invalidReasons += 'The package payload/catalog signers are not consistent.'
    }
    if ($null -ne $expectedThumbprint) {
        if ($signerThumbprints.Count -eq 0) {
            $invalidReasons += 'No package signer was available to match ExpectedCertificateThumbprint.'
        } else {
            foreach ($thumbprint in $signerThumbprints) {
                if ($thumbprint -ine $expectedThumbprint) {
                    $invalidReasons += 'A package signer does not match ExpectedCertificateThumbprint.'
                    break
                }
            }
        }
    }

    # Step 6: signtool /kp is the policy observation; /pa is informational only.
    $kpObservations = @()
    $paObservations = @()
    $kpInconclusive = $false
    $kpWarning = $false

    if ($signToolAvailable) {
        foreach ($catalog in $actualCatalogs) {
            $catalogWvt = @($catalogSignatureObservations | Where-Object -FilterScript {
                $_.catalog -eq $catalog.RelativePath
            } -ErrorAction Stop | Select-Object -First 1 -ErrorAction Stop)
            $catalogWvtClass = 'unknown'
            if ($catalogWvt.Count -gt 0) {
                $catalogWvtClass = $catalogWvt[0].classification
            }
            $kp = Invoke-DriverPackageSignToolVerify -ToolPath $signTool.Path `
                -FilePath $catalog.FullName -Policy kp
            $kpObservations += [pscustomobject]@{
                role = 'catalog'
                file = $catalog.RelativePath
                catalog = $null
                exit_code = $kp.exit_code
                invoked = [bool]$kp.invoked
                wvt_classification = $catalogWvtClass
            }
            if (-not $kp.invoked) {
                $kpInconclusive = $true
            } elseif ($kp.exit_code -eq 2) {
                # signtool exit 2 is a warning: preserve it as an
                # inconclusive policy observation, never as trust or failure.
                $kpInconclusive = $true
                $kpWarning = $true
            } elseif ($catalogWvtClass -eq 'trusted') {
                if ($kp.exit_code -ne 0) { $kpInconclusive = $true }
            } elseif ($catalogWvtClass -eq 'untrusted') {
                if ($kp.exit_code -eq 0) { $kpInconclusive = $true }
            } elseif ($catalogWvtClass -eq 'unknown') {
                $kpInconclusive = $true
            }

            $pa = Invoke-DriverPackageSignToolVerify -ToolPath $signTool.Path `
                -FilePath $catalog.FullName -Policy pa
            $paObservations += [pscustomobject]@{
                role = 'catalog'
                file = $catalog.RelativePath
                catalog = $null
                exit_code = $pa.exit_code
                invoked = [bool]$pa.invoked
            }
        }

        foreach ($sys in $sysFiles) {
            $relative = Get-DriverPackageRelativePath -Root $packagePath -FullName $sys.FullName
            $sysWvt = @($embeddedObservations | Where-Object -FilterScript {
                $_.file -eq $relative
            } -ErrorAction Stop | Select-Object -First 1 -ErrorAction Stop)
            $sysWvtClass = 'unknown'
            if ($sysWvt.Count -gt 0) {
                $sysWvtClass = $sysWvt[0].classification
            }
            $kp = Invoke-DriverPackageSignToolVerify -ToolPath $signTool.Path `
                -FilePath $sys.FullName -Policy kp
            $kpObservations += [pscustomobject]@{
                role = 'sys'
                file = $relative
                catalog = $null
                exit_code = $kp.exit_code
                invoked = [bool]$kp.invoked
                wvt_classification = $sysWvtClass
            }
            if (-not $kp.invoked) {
                $kpInconclusive = $true
            } elseif ($kp.exit_code -eq 2) {
                $kpInconclusive = $true
                $kpWarning = $true
            } elseif ($sysWvtClass -eq 'trusted') {
                if ($kp.exit_code -ne 0) { $kpInconclusive = $true }
            } elseif ($sysWvtClass -eq 'untrusted') {
                if ($kp.exit_code -eq 0) { $kpInconclusive = $true }
            } elseif ($sysWvtClass -eq 'unknown') {
                $kpInconclusive = $true
            }

            $pa = Invoke-DriverPackageSignToolVerify -ToolPath $signTool.Path `
                -FilePath $sys.FullName -Policy pa
            $paObservations += [pscustomobject]@{
                role = 'sys'
                file = $relative
                catalog = $null
                exit_code = $pa.exit_code
                invoked = [bool]$pa.invoked
            }
        }

        foreach ($file in $requiredFiles) {
            if (-not $bindingByFile.ContainsKey($file.FullName)) {
                continue
            }
            $bindingCatalog = $bindingByFile[$file.FullName]
            $bindingWvt = @($bindingObservations | Where-Object -FilterScript {
                $_.file -eq $file.RelativePath -and $_.catalog -eq $bindingCatalog.RelativePath
            } -ErrorAction Stop | Select-Object -First 1 -ErrorAction Stop)
            $bindingWvtClass = 'unknown'
            if ($bindingWvt.Count -gt 0) {
                $bindingWvtClass = $bindingWvt[0].classification
            }
            $kp = Invoke-DriverPackageSignToolVerify -ToolPath $signTool.Path `
                -FilePath $file.FullName -CatalogPath $bindingCatalog.FullName -Policy kp
            $kpObservations += [pscustomobject]@{
                role = 'binding'
                file = $file.RelativePath
                catalog = $bindingCatalog.RelativePath
                exit_code = $kp.exit_code
                invoked = [bool]$kp.invoked
                wvt_classification = $bindingWvtClass
            }
            if (-not $kp.invoked) {
                $kpInconclusive = $true
            } elseif ($kp.exit_code -eq 2) {
                $kpInconclusive = $true
                $kpWarning = $true
            } elseif ($bindingWvtClass -eq 'trusted') {
                if ($kp.exit_code -ne 0) { $kpInconclusive = $true }
            } elseif ($bindingWvtClass -eq 'untrusted') {
                if ($kp.exit_code -eq 0) { $kpInconclusive = $true }
            } elseif ($bindingWvtClass -eq 'unknown') {
                $kpInconclusive = $true
            }
        }

        if ($kpObservations.Count -eq 0) {
            $kpInconclusive = $true
        }
        if ($kpInconclusive) {
            $message = 'signtool /kp policy results were inconclusive or disagreed with WinVerifyTrust.'
            if ($kpWarning) {
                $message += ' signtool exited 2 (warning).'
            }
            $incompleteReasons += $message
        }
    } else {
        $incompleteReasons += 'signtool.exe was not available; policy trust was not checked.'
    }

    # Step 7: one result object. Invalid dominates incomplete; a policy-only
    # gap leaves signature_valid true.
    $isInvalid = $invalidReasons.Count -gt 0
    $isIncomplete = $incompleteReasons.Count -gt 0
    $signatureValid = (-not $isInvalid) -and $cryptographicComplete -and $signersConsistent
    if ($null -ne $expectedThumbprint -and $signerThumbprints.Count -eq 0) {
        $signatureValid = $false
    }

    $verificationStatus = 'valid_trusted'
    $exitCode = 0
    if ($isInvalid) {
        $verificationStatus = 'invalid'
        $exitCode = 1
    } elseif ($isIncomplete) {
        $verificationStatus = 'incomplete'
        $exitCode = 3
    } elseif ($wvtUntrustedObserved) {
        $verificationStatus = 'valid_untrusted'
        $exitCode = 2
    }

    $policyTrust = 'unknown'
    if ($verificationStatus -eq 'valid_trusted') {
        $policyTrust = 'trusted'
    } elseif ($verificationStatus -eq 'valid_untrusted') {
        $policyTrust = 'not_trusted'
    } elseif ($verificationStatus -eq 'invalid') {
        if ($wvtUntrustedObserved) {
            $policyTrust = 'not_trusted'
        } else {
            $policyTrust = 'unknown'
        }
    } else {
        if (-not $signToolAvailable) {
            $policyTrust = 'not_checked'
        } else {
            $policyTrust = 'unknown'
        }
    }

    return [pscustomobject]@{
        schema_version = 1
        artifact_kind = 'driver_package_verification'
        script_version = '1.0.0'
        verification_status = $verificationStatus
        signature_valid = [bool]$signatureValid
        policy_trust = $policyTrust
        exit_code = [int]$exitCode
        package = [pscustomobject]@{
            directory_leaf = (Split-Path -Leaf $packagePath -ErrorAction Stop)
            selected_inf_files = [string[]]@($selectedInfs | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
            catalog_files = [string[]]@($actualCatalogs | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
            required_files = [string[]]@($requiredFiles | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
            inf_catalog_plan = [object[]]$infPlans
        }
        checks = [pscustomobject]@{
            catalog_bindings = [object[]]$bindingObservations
            catalog_signatures = [object[]]$catalogSignatureObservations
            embedded_signatures = [object[]]$embeddedObservations
            authenticode = [object[]]$authenticodeObservations
            signtool = [pscustomobject]@{
                available = [bool]$signToolAvailable
                version = $signToolVersion
                discovery = $signToolDiscovery
                kp = [object[]]$kpObservations
                pa = [object[]]$paObservations
            }
        }
        signers = [object[]]$signers
        signer_consistent = [bool]$signersConsistent
        expected_certificate_thumbprint = $expectedThumbprint
        tools = [pscustomobject]@{
            signtool = [pscustomobject]@{
                name = 'signtool.exe'
                available = [bool]$signToolAvailable
                version = $signToolVersion
                discovery = $signToolDiscovery
            }
        }
        messages = [pscustomobject]@{
            invalid = [string[]]$invalidReasons
            incomplete = [string[]]$incompleteReasons
        }
    }
}

# Entry point. Dot-sourcing loads the functions without executing verification.
if ($MyInvocation.InvocationName -ne '.') {
    try {
        $result = Invoke-DriverPackageVerification -PackageDirectory $PackageDirectory `
            -Inf $Inf -TargetOS $TargetOS -SignToolPath $SignToolPath `
            -ExpectedCertificateThumbprint $ExpectedCertificateThumbprint `
            -Verify:$Verify -PassThru:$PassThru -WhatIf:$WhatIfPreference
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
        [Console]::Error.WriteLine("Test-DriverPackageSignature: $($_.Exception.Message)")
        if ($PassThru) {
            # In-process callers (Sign) must receive a terminating error so
            # their own cleanup runs. Standalone invocation keeps exit 4.
            throw
        }
        exit 4
    }
}
