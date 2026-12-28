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

    $text = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    if ($null -eq $text) {
        return ''
    }
    return [string]$text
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
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $Text)

    # Flat entries keep the parser free of mutable member state. Each entry
    # records its section, key/value split, raw text and source line.
    $entries = @()
    $currentSection = ''
    $lineNumber = 0
    foreach ($rawLine in ($Text -split "`r`n|`n|`r")) {
        $lineNumber = $lineNumber + 1
        $line = (Remove-DriverPackageInfComment -Line $rawLine).Trim()
        if ($line.Length -eq 0) {
            continue
        }
        if ($line -match '^\[([^\]]+)\]$') {
            $currentSection = $Matches[1].Trim()
            continue
        }
        if ($currentSection.Length -eq 0) {
            continue
        }
        $separator = $line.IndexOf('=')
        if ($separator -ge 0) {
            $entries += [pscustomobject]@{
                Section = $currentSection
                Key = $line.Substring(0, $separator).Trim()
                Value = $line.Substring($separator + 1).Trim()
                Raw = $line
                HasEquals = $true
                Line = $lineNumber
            }
        } else {
            $entries += [pscustomobject]@{
                Section = $currentSection
                Key = $line
                Value = $null
                Raw = $line
                HasEquals = $false
                Line = $lineNumber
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
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]] $Entries)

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
        $resolved.Add($key, (Resolve-DriverPackageInfValue -Value $raw[$key] -Strings $raw))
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
          [Parameter(Mandatory = $true)] [string] $InfRelativePath)

    $catalogs = @()
    $seen = @{}
    $versionEntries = @($Entries | Where-Object -FilterScript {
        $_.Section -ieq 'Version' -and $_.HasEquals
    } -ErrorAction Stop)
    foreach ($entry in $versionEntries) {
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
                $seen.Add($candidate, $true)
                $catalogs += $candidate
            }
        }
    }
    return $catalogs
}

function Add-DriverPackageInfReference {
    param([string[]] $List,
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Seen,
          [AllowEmptyString()] [string] $Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return ,$List
    }
    $candidate = $Path.Trim()
    if ($Seen.ContainsKey($candidate)) {
        return ,$List
    }
    $Seen.Add($candidate, $true)
    return ,($List + $candidate)
}

function Get-DriverPackageInfSectionArchitecture {
    param([Parameter(Mandatory = $true)] [AllowEmptyString()] [string] $SectionName)

    if ([string]::IsNullOrWhiteSpace($SectionName)) {
        return ''
    }
    $suffix = ''
    if ($SectionName -match '(?i)^[^\.]+\.([A-Za-z0-9]+)(?:\.|$)') {
        $suffix = $Matches[1].ToLowerInvariant()
    }
    switch ($suffix) {
        'amd64' { return 'amd64' }
        'ntamd64' { return 'amd64' }
        'x86' { return 'x86' }
        'ntx86' { return 'x86' }
        'arm64' { return 'arm64' }
        'ntarm64' { return 'arm64' }
        'arm' { return 'arm' }
        'ntarm' { return 'arm' }
        'ia64' { return 'ia64' }
        'ntia64' { return 'ia64' }
        default { return '' }
    }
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
          [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Hashtable] $Strings)

    $references = @()
    $unresolved = @()
    $seen = @{}
    $sourceDisks = @{}
    $sourceDisksByArch = @{}
    $sourceDiskPaths = @{}
    $sourceDiskPathsByArch = @{}

    # SourceDisksNames maps a disk id to its optional source subdirectory
    # (the fourth field: diskid = "desc"[,tagfile[,flags[,subdir]]]).
    # Decorated sections take precedence over the generic section for their
    # architecture.
    foreach ($entry in $Entries) {
        if ($entry.Section -notmatch '(?i)^SourceDisksNames(?:\.|$)') {
            continue
        }
        if (-not $entry.HasEquals) {
            continue
        }
        $diskId = Remove-DriverPackageInfQuote -Value (Resolve-DriverPackageInfValue -Value $entry.Key -Strings $Strings)
        if ([string]::IsNullOrWhiteSpace($diskId)) {
            continue
        }
        $values = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings))
        $diskPath = ''
        if ($values.Count -ge 4) {
            $diskPath = Remove-DriverPackageInfQuote -Value $values[3]
            $diskPath = $diskPath.TrimStart([char[]]@('\', '/'))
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
        if ($entry.Section -notmatch '(?i)^SourceDisksFiles(?:\.|$)') {
            continue
        }
        if (-not $entry.HasEquals) {
            continue
        }
        $name = Remove-DriverPackageInfQuote -Value (Resolve-DriverPackageInfValue -Value $entry.Key -Strings $Strings)
        if ([string]::IsNullOrWhiteSpace($name)) {
            continue
        }
        $values = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings))
        $diskId = ''
        $subdirectory = ''
        if ($values.Count -ge 1) {
            $diskId = Remove-DriverPackageInfQuote -Value $values[0]
        }
        if ($values.Count -ge 2) {
            $subdirectory = Remove-DriverPackageInfQuote -Value $values[1]
            $subdirectory = $subdirectory.TrimStart([char[]]@('\', '/'))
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
            $path = $archFiles[$name]
            $references = Add-DriverPackageInfReference -List $references -Seen $seen -Path $path
        }
    }
    foreach ($name in @($sourceDisks.Keys)) {
        if ($decoratedNames.ContainsKey($name)) {
            continue
        }
        $path = $sourceDisks[$name]
        $references = Add-DriverPackageInfReference -List $references -Seen $seen -Path $path
    }

    # Second pass: CopyFiles directives, including @file and file-list section
    # forms. [Strings] tokens and [Version] metadata are not install sections,
    # so a token or value that merely looks like a directive is not treated as
    # one. RenFiles entries are destination-side rename pairs and are skipped.
    foreach ($entry in $Entries) {
        if ($entry.Section -ieq 'Strings' -or $entry.Section -ieq 'Version' -or
            $entry.Section -imatch '^SourceDisksFiles(?:\.|$)') {
            continue
        }
        if (-not $entry.HasEquals) {
            continue
        }
        if ($entry.Key -ine 'CopyFiles') {
            continue
        }
        $referenceArchitecture = Get-DriverPackageInfSectionArchitecture -SectionName $entry.Section
        $items = @(Split-DriverPackageInfList -Value (Resolve-DriverPackageInfValue -Value $entry.Value -Strings $Strings))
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
                $references = Add-DriverPackageInfReference -List $references -Seen $seen -Path $clean
                continue
            }
            $sectionEntries = @($Entries | Where-Object -FilterScript {
                $_.Section -ieq $target
            } -ErrorAction Stop)
            if ($sectionEntries.Count -eq 0) {
                # Ambiguous or complex syntax is left to the caller as an
                # unresolved reference rather than silently omitted.
                $unresolved += $target
                continue
            }
            foreach ($line in $sectionEntries) {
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
                $clean = Remove-DriverPackageInfQuote -Value $source
                $resolved = Resolve-DriverPackageInfSourceDiskFile -GenericMap $sourceDisks -ArchMap $sourceDisksByArch -Name $clean -Architecture $referenceArchitecture
                if ($null -ne $resolved) {
                    $clean = $resolved
                }
                $references = Add-DriverPackageInfReference -List $references -Seen $seen -Path $clean
            }
        }
    }
    return [pscustomobject]@{
        References = [string[]]$references
        Unresolved = [string[]]$unresolved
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
        $rootInfs = @(Get-ChildItem -LiteralPath $PackagePath -Filter '*.inf' -File -Force -ErrorAction Stop |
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
    return [pscustomobject]@{
        role = $Role
        status = [string]$signature.Status
        signature_type = [string]$signature.SignatureType
        signer_subject = $subject
        signer_thumbprint = $thumbprint
        timestamped = [bool]$timestamped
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

    $sysFiles = @(Get-ChildItem -LiteralPath $packagePath -Recurse -File -Filter '*.sys' -Force -ErrorAction Stop |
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
        $entries = @(ConvertFrom-DriverPackageInf -Text $text)
        $strings = Get-DriverPackageInfStrings -Entries $entries
        $catalogCandidates = @(Get-DriverPackageInfCatalogCandidates -Entries $entries `
            -Strings $strings -InfRelativePath $selected.RelativePath)
        $infDirectory = Split-Path -Parent $selected.FullName -ErrorAction Stop

        $resolvedCandidates = @()
        foreach ($candidate in $catalogCandidates) {
            if ($candidate -match '%[^%]+%') {
                $incompleteReasons += "Selected INF '$($selected.RelativePath)' has an unresolved catalog reference."
                continue
            }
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
            $invalidReasons += "Selected INF '$($selected.RelativePath)' has no CatalogFile directive."
        } elseif ($existingCandidates.Count -eq 0) {
            $invalidReasons += "Selected INF '$($selected.RelativePath)' has no existing declared catalog."
        }
        $infPlans += [pscustomobject]@{
            inf = $selected.RelativePath
            catalog_candidates = [string[]]@($resolvedCandidates | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
            existing_catalogs = [string[]]@($existingCandidates | ForEach-Object -Process { $_.RelativePath } -ErrorAction Stop)
        }

        $referenceResult = Get-DriverPackageInfReferences -Entries $entries -Strings $strings
        foreach ($unresolvedReference in @($referenceResult.Unresolved)) {
            $incompleteReasons += "Selected INF '$($selected.RelativePath)' contains a reference that could not be resolved: '$unresolvedReference'."
            $cryptographicComplete = $false
        }
        foreach ($reference in @($referenceResult.References)) {
            if ($reference -match '%[^%]+%' -or
                $reference.IndexOfAny([char[]]@('*', '?', '[')) -ge 0) {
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
    $catalogItems = @(Get-ChildItem -LiteralPath $packagePath -Recurse -File -Filter '*.cat' -Force -ErrorAction Stop |
        Where-Object -FilterScript { $_.Extension -ieq '.cat' } -ErrorAction Stop)
    foreach ($catalog in @($catalogItems | Sort-Object -Property FullName -ErrorAction Stop)) {
        $relative = Get-DriverPackageRelativePath -Root $packagePath -FullName $catalog.FullName
        if (-not $declaredCatalogFullPaths.ContainsKey($catalog.FullName)) {
            throw "The package contains a catalog that is not referenced by a selected INF: '$relative'."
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
        $definitiveObservations = @($catalogObservations | Where-Object -FilterScript {
            $_.classification -eq 'invalid'
        } -ErrorAction Stop)
        if ($catalogObservations.Count -eq 0 -or $definitiveObservations.Count -gt 0) {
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
            $incompleteReasons += 'signtool /kp policy results were inconclusive or disagreed with WinVerifyTrust.'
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
            -Inf $Inf -SignToolPath $SignToolPath `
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
