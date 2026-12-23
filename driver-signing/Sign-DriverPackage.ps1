#Requires -Version 5.1
<#
.SYNOPSIS
Plans a Windows driver-package signing operation, or refuses normal signing
while the staged implementation is incomplete.
.DESCRIPTION
Read-only contract layer for the driver-package signing workflow. It resolves
the selected package INFs, validates Inf2Cat and signtool, selects an existing
CurrentUser\My signing identity, performs a conservative INF preflight, takes a
deterministic source-tree snapshot, and emits a plan under -WhatIf.

This revision deliberately has no staging, copy, signing, manifest, or publish
path. A normal invocation stops after validation with an explicit
not-yet-implemented error. -WhatIf performs no mutation and never prompts.
The script is self-contained: it has no runtime dependency on maintenance
helpers, the lab, or a target VM.
.PARAMETER InputDirectory
Existing staged package directory. It must be a real directory, not a reparse
point, and is never modified.
.PARAMETER OutputDirectory
New directory to publish. It must not exist, its parent must exist, and it may
not be the input directory or live inside the input tree.
.PARAMETER Inf
Optional INF paths relative to the package root. Without a selection the sole
root INF is used; multiple root INFs require an explicit selection.
.PARAMETER TargetOS
One or more Inf2Cat OS tokens, for example 10_X64 and Server10_X64. Elements
may be comma-separated. Only Windows 10-or-later token families are accepted.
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
    [string] $OutputDirectory,

    [Parameter(ParameterSetName = 'Sign')]
    [string[]] $Inf,

    [Parameter(Mandatory = $true, ParameterSetName = 'Sign')]
    [string[]] $TargetOS,

    [Parameter(ParameterSetName = 'Sign')]
    [string] $CertificateThumbprint,

    [Parameter(ParameterSetName = 'Sign')]
    [string] $Inf2CatPath,

    [Parameter(ParameterSetName = 'Sign')]
    [string] $SignToolPath,

    [Parameter(ParameterSetName = 'Sign')]
    [string] $TimestampUrl,

    # Empty is the "not supplied" sentinel. The effective default is SHA256
    # whenever -TimestampUrl enables timestamping.
    [Parameter(ParameterSetName = 'Sign')]
    [string] $TimestampDigestAlgorithm = '',

    [Parameter(ParameterSetName = 'Sign')]
    [string] $Inf2CatTime = 'Local',

    [Parameter(ParameterSetName = 'Sign')]
    [switch] $PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$script:DriverPackageScriptVersion = '1.0.0'
$script:DriverPackageTreeHashAlgorithm = 'sha256-relative-path-length-file-sha256-v1'
$script:DriverPackageSigningNotImplementedMessage = 'Driver package signing is not yet implemented in this contract-only revision. Use -WhatIf to inspect the plan; no staging, copy, signing, manifest, or publish operation was performed.'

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

function Test-DriverPackageLegacyOsToken {
    param([Parameter(Mandatory = $true)] [string] $Token)

    # Inf2Cat's pre-Windows-10 families: NT 6.x (Vista/7/8 and Server
    # 2008/2012), the named XP/2000/2003/Vista/Server families, and the
    # equivalent legacy spellings. Windows 10+ tokens are left authoritative
    # to Inf2Cat rather than hard-coded to one WDK version.
    return ($Token -match '(?i)^(?:[678](?:_|$)|XP(?:_|$)|2000(?:_|$)|2003(?:_|$)|Vista(?:_|$)|Server2000|Server2003|Server2008|Server2012|NETServer|Longhorn)')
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
    return $tokens.ToArray()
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
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Inf path '$relative' is a reparse point."
            }
            $normalized = Get-DriverPackageRelativePath -Root $InputPath -FullName $item.FullName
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
        $rootInfs = @(Get-ChildItem -LiteralPath $InputPath -Filter '*.inf' -File -Force -ErrorAction Stop)
        if ($rootInfs.Count -eq 0) {
            throw 'No root INF was found in InputDirectory. Supply -Inf to select one explicitly.'
        }
        if ($rootInfs.Count -gt 1) {
            throw 'InputDirectory contains multiple root INFs. Use -Inf to select the package INF(s) explicitly.'
        }
        $item = $rootInfs[0]
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Root INF '$($item.Name)' is a reparse point."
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
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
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
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $Text)

    $sections = [System.Collections.Generic.List[object]]::new()
    $current = $null
    $lineNumber = 0
    foreach ($rawLine in ($Text -split "`r`n|`n|`r")) {
        $lineNumber++
        $line = (Remove-DriverPackageInfComment -Line $rawLine).Trim()
        if ($line.Length -eq 0) {
            continue
        }
        if ($line -match '^\[([^\]]+)\]$') {
            $current = [pscustomobject]@{
                Name = $Matches[1].Trim()
                Entries = [System.Collections.Generic.List[object]]::new()
            }
            $sections.Add($current)
            continue
        }
        if ($null -eq $current) {
            continue
        }
        $separator = $line.IndexOf('=')
        if ($separator -ge 0) {
            $current.Entries.Add([pscustomobject]@{
                Key = $line.Substring(0, $separator).Trim()
                Value = $line.Substring($separator + 1).Trim()
                Raw = $line
                HasEquals = $true
                Line = $lineNumber
            })
        } else {
            $current.Entries.Add([pscustomobject]@{
                Key = $line
                Value = $null
                Raw = $line
                HasEquals = $false
                Line = $lineNumber
            })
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
          [Parameter(Mandatory = $true)] [System.Collections.Hashtable] $Strings,
          [int] $Depth = 0)

    if ($null -eq $Value -or $Value.Length -eq 0) {
        return ''
    }
    if ($Depth -gt 8) {
        return $Value
    }
    return [regex]::Replace($Value, '%([^%]+)%', {
        param($match)
        $name = $match.Groups[1].Value
        if ($Strings.ContainsKey($name)) {
            Resolve-DriverPackageInfValue -Value $Strings[$name] -Strings $Strings -Depth ($Depth + 1)
        } else {
            $match.Value
        }
    })
}

function Get-DriverPackageInfStrings {
    param([Parameter(Mandatory = $true)] $Sections)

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
        $resolved[$key] = Resolve-DriverPackageInfValue -Value $raw[$key] -Strings $raw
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
    param([Parameter(Mandatory = $true)] $Sections,
          [Parameter(Mandatory = $true)] [System.Collections.Hashtable] $Strings,
          [Parameter(Mandatory = $true)] [string] $InfRelativePath)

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
            $value = Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings
            foreach ($item in (Split-DriverPackageInfList -Value $value)) {
                $candidate = Remove-DriverPackageInfQuote -Value $item
                if ([string]::IsNullOrWhiteSpace($candidate)) {
                    continue
                }
                if ($candidate.IndexOfAny([char[]]@('*', '?', '[')) -ge 0 -or
                    -not (Test-DriverPackageInfRelativeReference -Path $candidate)) {
                    throw "CatalogFile in '$InfRelativePath' must be a relative file name without traversal, wildcards, or alternate data streams: '$candidate'."
                }
                if (-not $seen.ContainsKey($candidate)) {
                    $seen[$candidate] = $true
                    $catalogs.Add($candidate)
                }
            }
        }
    }
    return $catalogs.ToArray()
}

function Add-DriverPackageInfReference {
    param([Parameter(Mandatory = $true)] [System.Collections.Generic.List[string]] $List,
          [Parameter(Mandatory = $true)] [System.Collections.Hashtable] $Seen,
          [AllowEmptyString()] [string] $Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return
    }
    $candidate = $Path.Trim()
    if ($Seen.ContainsKey($candidate)) {
        return
    }
    $Seen[$candidate] = $true
    $List.Add($candidate)
}

function Get-DriverPackageInfReferences {
    param([Parameter(Mandatory = $true)] $Sections,
          [Parameter(Mandatory = $true)] [System.Collections.Hashtable] $Strings)

    $references = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sourceDisks = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)

    # First pass: SourceDisksFiles maps package file names to their source
    # subdirectory. CopyFiles/RenFiles often name only the source file, so the
    # mapping is needed to avoid a false missing-file result.
    foreach ($section in $Sections) {
        if ($section.Name -notmatch '(?i)^SourceDisksFiles(?:\.|$)') {
            continue
        }
        foreach ($entry in $section.Entries) {
            if (-not $entry.HasEquals) {
                continue
            }
            $name = Remove-DriverPackageInfQuote -Value (Resolve-DriverPackageInfValue -Value $entry.Key -Strings $Strings)
            if ([string]::IsNullOrWhiteSpace($name)) {
                continue
            }
            $values = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings))
            $subdirectory = ''
            if ($values.Count -ge 2) {
                $subdirectory = Remove-DriverPackageInfQuote -Value $values[1]
            }
            $combined = if ([string]::IsNullOrWhiteSpace($subdirectory)) {
                $name
            } else {
                $subdirectory.TrimEnd([char[]]@('\', '/')) + '\' + $name
            }
            if (-not $sourceDisks.ContainsKey($name)) {
                $sourceDisks[$name] = $combined
            }
            Add-DriverPackageInfReference -List $references -Seen $seen -Path $combined
        }
    }

    $addCopyReference = {
        param([AllowEmptyString()] [string] $Name)
        $clean = Remove-DriverPackageInfQuote -Value $Name
        if ([string]::IsNullOrWhiteSpace($clean)) {
            return
        }
        if ($sourceDisks.ContainsKey($clean)) {
            $clean = $sourceDisks[$clean]
        }
        Add-DriverPackageInfReference -List $references -Seen $seen -Path $clean
    }

    # Second pass: CopyFiles/RenFiles directives, including @file and
    # file-list section forms. [Strings] tokens and [Version] metadata are not
    # install sections, so a token or value that merely looks like a directive
    # is not treated as one.
    foreach ($section in $Sections) {
        if ($section.Name -ieq 'Strings' -or $section.Name -ieq 'Version' -or
            $section.Name -imatch '^SourceDisksFiles(?:\.|$)') {
            continue
        }
        foreach ($entry in $section.Entries) {
            if (-not $entry.HasEquals) {
                continue
            }
            if ($entry.Key -ine 'CopyFiles' -and $entry.Key -ine 'RenFiles') {
                continue
            }
            $items = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings))
            foreach ($item in $items) {
                $target = Remove-DriverPackageInfQuote -Value $item
                if ([string]::IsNullOrWhiteSpace($target)) {
                    continue
                }
                if ($target.StartsWith('@', [System.StringComparison]::Ordinal)) {
                    & $addCopyReference ($target.Substring(1))
                    continue
                }
                $targetSection = @($Sections | Where-Object { $_.Name -ieq $target } | Select-Object -First 1)
                if ($targetSection.Count -eq 0) {
                    # Ambiguous or complex syntax is left to Inf2Cat.
                    continue
                }
                foreach ($line in $targetSection[0].Entries) {
                    # File-list entries are raw comma-separated names; a '=' can
                    # legally appear in a file name, so do not treat it as an
                    # INF key/value separator here.
                    $fields = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $line.Raw -Strings $Strings))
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
                    & $addCopyReference $source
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
    param([Parameter(Mandatory = $true)] [System.Collections.Generic.List[object]] $Candidates,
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
        & $Path '/?' 2>&1 | Out-String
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
        $candidates = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' -ErrorAction Stop | Where-Object {
            $_.Subject -ieq 'CN=Lab Driver Test Signing' -and $_.HasPrivateKey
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

    $memory = [System.IO.MemoryStream]::new()
    $writer = $null
    try {
        $writer = [System.IO.StreamWriter]::new($memory, [System.Text.UTF8Encoding]::new($false))
        $writer.NewLine = "`n"
        foreach ($relative in $paths) {
            $entry = $byPath[$relative]
            $fileHash = (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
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
    }
}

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
    if (($inputItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'InputDirectory must be a real directory, not a reparse point.'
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

    # Step 4: resolve selected root INF(s).
    $selectedInfs = Resolve-DriverPackageInfSelection -InputPath $inputPath -Inf $Inf

    # Step 5 (sibling verifier resolution) belongs to the later Verify/signing
    # commits; this contract has no post-sign verification path.

    # Step 6: discover and validate both WDK tools before any mutation.
    $inf2cat = Resolve-DriverPackageTool -ToolName Inf2Cat -ExplicitPath $Inf2CatPath
    $signTool = Resolve-DriverPackageTool -ToolName SignTool -ExplicitPath $SignToolPath `
        -RequireTimestampSupport:$timestampEnabled

    # Step 7: select and validate the signing identity.
    $certificateSelection = Resolve-DriverPackageCertificate -Thumbprint $thumbprint
    $certificate = $certificateSelection.Certificate

    # Step 8: conservative INF preflight and package payload requirement.
    $sysInSource = @(Get-ChildItem -LiteralPath $inputPath -Recurse -Force -File -Filter '*.sys' -ErrorAction Stop)
    if ($sysInSource.Count -eq 0) {
        throw 'The package must contain at least one .sys file.'
    }

    $catalogPlan = [System.Collections.Generic.List[object]]::new()
    foreach ($selected in $selectedInfs) {
        $text = Read-DriverPackageInfText -Path $selected.FullName
        $sections = @(ConvertFrom-DriverPackageInf -Text $text)
        $strings = Get-DriverPackageInfStrings -Sections $sections
        $catalogs = @(Get-DriverPackageInfCatalogCandidates -Sections $sections `
            -Strings $strings -InfRelativePath $selected.RelativePath)
        if ($catalogs.Count -eq 0) {
            throw "Selected INF '$($selected.RelativePath)' has no CatalogFile directive in its [Version] section."
        }
        $catalogPlan.Add([pscustomobject]@{
            inf = $selected.RelativePath
            catalogs = [string[]]$catalogs
        })

        $references = @(Get-DriverPackageInfReferences -Sections $sections -Strings $strings)
        $infDirectory = Split-Path -Parent $selected.FullName
        foreach ($reference in $references) {
            if ($reference -match '%[^%]+%') {
                # Unresolved string substitution is left to Inf2Cat.
                continue
            }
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

    # Step 9: enumerate source, reject reparse points, require unsigned .sys
    # files and never reuse a source catalog.
    $sourceFiles = @(Get-DriverPackageSourceFiles -InputPath $inputPath)
    $sysFiles = @($sourceFiles | Where-Object { $_.Extension -ieq '.sys' })
    if ($sysFiles.Count -eq 0) {
        throw 'The package must contain at least one .sys file.'
    }
    foreach ($sys in $sysFiles) {
        $signature = Get-AuthenticodeSignature -LiteralPath $sys.FullName -ErrorAction Stop
        if ($signature.Status -ne 'NotSigned') {
            $relative = Get-DriverPackageRelativePath -Root $inputPath -FullName $sys.FullName
            throw "Source .sys '$relative' must be unsigned (Authenticode status: $($signature.Status))."
        }
    }
    $sourceCatalogs = @($sourceFiles | Where-Object { $_.Extension -ieq '.cat' })
    foreach ($catalog in $sourceCatalogs) {
        $signature = Get-AuthenticodeSignature -LiteralPath $catalog.FullName -ErrorAction Stop
        if ($signature.Status -ne 'NotSigned') {
            $relative = Get-DriverPackageRelativePath -Root $inputPath -FullName $catalog.FullName
            throw "Source catalog '$relative' is signed or cannot be established as unsigned. A source catalog is never reused."
        }
    }

    # Step 10: deterministic source snapshot and complete plan.
    $snapshot = Get-DriverPackageSourceSnapshot -InputPath $inputPath -Files $sourceFiles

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
        signing_implemented = $false
        not_implemented_reason = $script:DriverPackageSigningNotImplementedMessage
        source = $sourcePlan
        selection = $selectionPlan
        certificate = $certificatePlan
        tools = $toolPlan
        timestamp = $timestampPlan
        output = $outputPlan
        planned_operations = [string[]]$plannedOperations
    }

    # Step 11: -WhatIf returns the plan without prompting. Normal mode follows
    # the standard confirmation order, then stops at the explicit
    # not-yet-implemented refusal; no staging or other mutation exists here.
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
    throw $script:DriverPackageSigningNotImplementedMessage
}

# Entry point. Dot-sourcing loads the functions without executing the contract.
if ($MyInvocation.InvocationName -ne '.') {
    try {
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
        exit 4
    }
}