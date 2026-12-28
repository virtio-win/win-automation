# Windows driver test signing

Use this post-build workflow for development/debugging with an approved test
identity. Ordinary public builds remain unsigned. No release signing or release
CI credentials belong on the developer workstation or in this workflow.

## Contents

- [Driver package workflow overview](#driver-package-workflow-overview)
- [Signing machine](#signing-machine)
  1. [Create a test identity and choose its validity](#create-a-reusable-test-identity-and-choose-its-validity), or [restore an existing private identity](#restore-the-private-test-identity).
  2. [Sign an unsigned driver binary](#sign-an-unsigned-driver-binary).
  3. [Sign an INF driver package](#sign-an-inf-driver-package).
  4. [Verify a signed driver package](#verify-a-signed-driver-package).
  - Optional: [Remove the private signing certificate](#remove-the-private-signing-certificate-from-the-developer-account).
- [Target machine](#target-machine)
  1. [Install the public certificate on the debug VM](#install-public-trust-on-the-debug-vm).
  2. [Enable or disable `TESTSIGNING`](#enable-testsigning-on-the-debug-vm).
  - Optional: [Remove managed public trust](#remove-managed-public-trust).
- [Optional bootstrap integration](#optional-bootstrap-integration)
- [Native smoke check](#native-smoke-check)
- [Troubleshooting](#troubleshooting): [check the embedded signature using Windows trust](#check-the-embedded-signature-using-windows-trust), or [driver package signing and verification](#driver-package-signing-and-verification)

Signing and loading are separate roles. The **signing machine** keeps the
private key in `CurrentUser\My`; it does not need to trust the signer in
Windows to produce a signed SYS or package. The **target machine** receives
only the public certificate and needs the appropriate trust and boot policy.
If one machine serves both roles, configure each role separately.

Examples below run from the repository root. The package scripts require
Windows PowerShell 5.1, Desktop edition, on Windows.

There are five public scripts, none of which needs `internal/`:

| Script | Purpose |
|---|---|
| [`Set-DriverTestSigningHost.ps1`](Set-DriverTestSigningHost.ps1) | Create, restore or retire a test identity on the signing machine. |
| [`Set-DriverTestTarget.ps1`](Set-DriverTestTarget.ps1) | Install or remove public trust and configure `TESTSIGNING` separately. |
| [`Sign-DriverBinary.ps1`](Sign-DriverBinary.ps1) | Sign a copy of a SYS manually or in test CI/CD. |
| [`Sign-DriverPackage.ps1`](Sign-DriverPackage.ps1) | Sign a staged INF package into a new output directory, or delegate verification with `-Verify`. |
| [`Test-DriverPackageSignature.ps1`](Test-DriverPackageSignature.ps1) | Verify package signatures, catalog bindings and local policy observations read-only. |

The two package scripts are a **deployed pair**: copy them into the same
directory. `Sign-DriverPackage.ps1` invokes its sibling
`Test-DriverPackageSignature.ps1` for post-sign verification and for `-Verify`.
Neither script needs the repository's maintenance helpers, the lab, or a target
VM.

`internal/` contains maintenance helpers for `win-bootstrap.ps1`, not
runtime dependencies of these commands. Package signing is an explicit
post-build operation on a staged copy; it does not change the public build
output.

## Driver package workflow overview

| Package state | How it is produced | What it means |
|---|---|---|
| Unsigned build | The ordinary public build, with no package-signing step run. | Input for development, debugging or a separately controlled signing process. It is not a release-signed package. |
| Test-signed package | `Sign-DriverPackage.ps1` copies a selected staged package, embed-signs every `.sys`, generates and signs new catalogs, verifies staging, and publishes a new directory with a manifest. | Suitable only for the approved development/debug trust domain. A signing-only workstation commonly reports `valid_untrusted`; this is not target readiness. |
| Release-signed package | The organization's existing controlled release-signing process and credentials. | Outside this workflow. These scripts neither access release credentials nor convert a test-signed package into a release-signed one. |

Workstream A performs no target-side action. Installing public trust,
removing it, enabling `TESTSIGNING`, changing Secure Boot or HVCI, configuring
kernel debugging, installing a driver, and rebooting are all separate,
explicitly authorized operations. See
[Install public trust on the debug VM](#install-public-trust-on-the-debug-vm),
[Remove managed public trust](#remove-managed-public-trust), and
[Enable `TESTSIGNING` on the debug VM](#enable-testsigning-on-the-debug-vm).
The [bootstrap integration](#optional-bootstrap-integration) keeps kernel
debugging separate from `TESTSIGNING`; the target section documents the Secure
Boot, HVCI and recovery prerequisites. Installing public trust grants authority
to code signed by that identity and must remain a separate target-side
decision.

## Signing machine

### Create a reusable test identity and choose its validity

On the Windows developer workstation, open PowerShell as the **normal
developer account** that will be signing. Do not import into another user's
store or a golden image. If the expected certificate is already in
`Cert:\CurrentUser\My` with its private key, reuse it. The signing script does
not generate a replacement key or access Bitwarden.

Use an approved existing test certificate, or, if permitted and no identity
exists, create a dedicated test certificate once. The setup scripts below
cover only a standalone, self-signed lab identity, not an enterprise or
release signing chain. Run `-Action New` by itself to use the defaults:

```powershell
.\driver-signing\Set-DriverTestSigningHost.ps1 -Action New
```

For example, to create a new identity valid for **365 days** and export it to
a different protected directory:

```powershell
.\driver-signing\Set-DriverTestSigningHost.ps1 -Action New `
    -Subject 'CN=Lab Driver Test Signing 365d' `
    -ValidityDays 365 `
    -OutputDirectory "$env:LOCALAPPDATA\DriverTestIdentity-365d"
```

Each option can be used independently:

| Option | Default | Use it to |
|---|---|---|
| `-Subject` | `CN=Lab Driver Test Signing` | Choose a distinct name for a new identity. |
| `-ValidityDays` | `730` | Set the lifetime of a **new** certificate, from `1` to `1825` days. |
| `-OutputDirectory` | `%LOCALAPPDATA%\DriverTestIdentity` | Choose where to export the files. Use `.` only if the current directory is protected. |

Choose a validity period allowed by your organization and record the returned
`NotAfter`. If the subject already matches an installed identity, changing
`-ValidityDays` does not renew it. Issue a new certificate with a distinct
subject and update the pinned public trust when rotating the identity.

The script prompts securely for the backup password. Press Enter to export
without password protection; only do this in a protected local directory.
Prefer a nonempty password for backups that will leave the dev workstation.
The script creates the key as an
exportable identity under `CurrentUser\My` and publishes `driver-test.pfx` and
`driver-test.cer` in the selected directory. If either output already exists,
the script lists those files and asks whether to overwrite them; the default
is to keep the existing files and cancel. `-WhatIf` does not prompt for
replacement or create a certificate. Use a different output directory if
you need to keep the previous backup. If there is exactly one usable
certificate with the same subject, the script returns its thumbprint and
expiry without asking for a password or writing any files. If you need to
export missing recovery files for that same identity, use:

```powershell
.\driver-signing\Set-DriverTestSigningHost.ps1 -Action New -ExportExisting
```

This does not generate a new key. A working copy restored as non-exportable
cannot be exported again; recover the original PFX from the approved backup.
The script does not pick among multiple matching certificates or automatically
replace an expired or unusable identity. If export or publication fails,
inspect the reported identity and any recovery staging directory before
retrying; the script does not delete the generated key.

Record the displayed `Thumbprint` and expiry privately. If policy permits, attach
the encrypted PFX to an access-restricted Bitwarden item and keep the password
according to policy. Remove temporary local PFX copies after verifying backup
or recovery. Do not commit recovery files or transfer them through chat, MCP,
VM images or command-line secrets. **Never transfer the PFX to a debug VM.**

### Restore the private test identity

The creation script already installs the private identity on the originating
dev workstation. Restore under the developer account on the new workstation:

```powershell
.\driver-signing\Set-DriverTestSigningHost.ps1 -Action Restore `
    -PfxFile $protectedPfxPath
```

Press Enter at the password prompt if the PFX was exported without one.
Without `-ExpectedThumbprint`, the script shows the discovered subject,
thumbprint, expiry and destination before import; the default is No. Use
`-ExpectedThumbprint` to enforce a reviewed pin and `-ExpectedComputerName`
if an additional machine check is wanted. The installer does not request an
exportable working copy and checks for the imported private key.
The PFX backup remains the recovery copy. Schedule rotation before expiry and
remove obsolete trust explicitly.

### Sign an unsigned driver binary

Use Windows PowerShell 5.1 or later on Windows and the Windows SDK/WDK
`signtool.exe` on `PATH` or supply `-SignToolPath`. No other verifier is
required or downloaded. Without
`-CertificateThumbprint`, the script prompts before using the unique
`CN=Lab Driver Test Signing` identity with a private key. For a custom
subject or multiple matches, pass the reviewed thumbprint explicitly. The output
directory must exist, and the output file must not exist.

```powershell
$manifest = .\driver-signing\Sign-DriverBinary.ps1 `
    -InputFile C:\Build\ExampleDriver.sys `
    -OutputFile C:\Signed\ExampleDriver.sys
$manifest | ConvertTo-Json
```

For non-interactive test CI, provision the lab test identity separately in
`CurrentUser\My` for the Windows runner account, and select it by exact
thumbprint. The script does not import private keys or access release signing:

```powershell
powershell.exe -NoProfile -NonInteractive -File .\driver-signing\Sign-DriverBinary.ps1 `
    -InputFile C:\Build\ExampleDriver.sys -OutputFile C:\Signed\ExampleDriver.sys `
    -CertificateThumbprint $thumbprint
```

Use `-WhatIf` to check paths, tool availability and certificate metadata without
copying or signing. The script refuses an existing output or signed input.
It signs with SHA-256 without timestamping and publishes the new binary only
after SignTool reports signing success. The manifest reports `signing_status:
signed`, the requested signer, and input/output SHA-256 values. Use the
**output** hash for deployment checks. Signing success is not independent
signature or signer verification. The signing script does not check Windows
trust (`windows_trust: not_checked`). Do not post real signer information or
the manifest in a public PR.

This produces **a signed SYS, not an installable INF/CAT package**. The SIP PE
image hash excludes the PE checksum and certificate table, so adding an
embedded signature does not by itself invalidate a catalog. Changing bytes
covered by that hash, such as code or data inside a PE section, does invalidate
it. The package workflow nevertheless embed-signs first and generates the
catalog afterward, following the upstream convention and ensuring that every
subsequent step operates on the final bytes. A successful workstation
Authenticode check does not prove the Windows kernel on a target will load the
SYS. This script does not install the driver, change certificate trust, set
`TESTSIGNING` or change Secure Boot/HVCI.

### Sign an INF driver package

Use this workflow on a complete, unsigned staged package. It creates a new
signed package; it never signs the source directory in place. Prerequisites:

- an existing signing identity with its private key in `Cert:\CurrentUser\My`;
- WDK `Inf2Cat.exe` and `signtool.exe`, either discoverable on `PATH` or in the
  installed Windows Kits directories, or supplied explicitly; and
- the sibling [`Test-DriverPackageSignature.ps1`](Test-DriverPackageSignature.ps1)
  in the same directory.

Select the reviewed identity by its 40-hex thumbprint with
`-CertificateThumbprint`. Without it, the script requires exactly one current
`CN=Lab Driver Test Signing` certificate with a private key and asks a
separate default-No confirmation before using it. An explicitly selected
certificate must be a currently valid, non-CA end-entity certificate with the
Code Signing EKU and a usable private key; it need not be self-issued. The
script does not create or import an identity.

The staged input must contain at least one `.sys`, the selected INF(s), all
payload referenced by those INFs, and a `CatalogFile` directive in each
selected INF's `[Version]` section. Source `.sys` files must be unsigned. An
unsigned source `.cat` is excluded and regenerated; a signed source `.cat` is
refused rather than silently replaced.

Set `$thumbprint` to the reviewed 40-hex certificate thumbprint, then preview
the complete discovery and validation result:

```powershell
$thumbprint = '<40-hex-pin>'
.\driver-signing\Sign-DriverPackage.ps1 `
    -InputDirectory C:\Build\wkl-example `
    -OutputDirectory C:\Signed\wkl-example `
    -Inf wkl-example.inf `
    -TargetOS 10_X64,Server10_X64 `
    -CertificateThumbprint $thumbprint `
    -WhatIf
```

`-WhatIf` emits the plan with exit code `0` and does not create staging or the
output directory, prompt, or mutate the certificate store, trust store or
package. After reviewing the selected INFs, OS tokens, tools, identity and
operations, run the real operation to a **new** output directory:

```powershell
$manifest = .\driver-signing\Sign-DriverPackage.ps1 `
    -InputDirectory C:\Build\wkl-example `
    -OutputDirectory C:\Signed\wkl-example `
    -Inf wkl-example.inf `
    -TargetOS 10_X64,Server10_X64 `
    -Inf2CatTime Local `
    -CertificateThumbprint $thumbprint
$manifest | ConvertTo-Json -Depth 10
```

The output parent must already exist, and the output directory itself must not
exist. The script stages as a uniquely named sibling and publishes with a
no-replace directory move. It refuses an output inside the input tree and never
overwrites an output that appears after planning. Identical resolved
input/output paths always fail with:

```text
in-place signing is intentionally unsupported; choose a new output directory.
```

There is no in-place switch or override. The source is only read. Source hashes
are snapshotted before planning and checked again immediately before publish;
a source change aborts the operation rather than publishing a mixed result.
Unselected INFs and all source catalogs are excluded from the copy, while the
selected INFs and other payload are copied with hash verification.

#### Package-signing parameters

`Sign` is the default parameter set. `-Verify` selects the mutually exclusive
`VerifyOnly` set. The exact public surface is:

| Parameter | Set / default | Meaning |
|---|---|---|
| `-InputDirectory` | Sign, required | Existing real staged package directory, not a reparse point. It is never modified. |
| `-OutputDirectory` | Both, required | Sign: new directory to publish; its parent must exist and the output must not exist or reside inside the input. VerifyOnly: existing package to inspect. `-PackageDirectory` is a parameter alias. |
| `-Inf` | Both, optional | Relative `.inf` path(s), without rooted paths, `..`, wildcards or ADS. Sign defaults to the sole root INF and requires explicit selection when several root INFs exist. VerifyOnly passes the selection through; its verifier defaults to all root INFs. |
| `-TargetOS` | Sign, required; VerifyOnly, optional | Inf2Cat OS token array used to select architecture-specific INF sections; elements may also be comma-separated and are trimmed. Tokens may contain only letters, digits and `_`; empty and duplicate tokens are refused. Only Windows 10-or-later token families are accepted; Inf2Cat remains authoritative for tokens not recognized as legacy. VerifyOnly passes the selection to the verifier; an unknown architecture suffix is reported as `incomplete`. |
| `-CertificateThumbprint` | Sign, optional | Exact 40-hex `CurrentUser\My` selector. Without it, use the unique default lab identity after confirmation. |
| `-Inf2CatPath` | Sign, optional | Explicit `Inf2Cat.exe`; otherwise discover on `PATH`, then installed WDK bin directories. |
| `-SignToolPath` | Both, optional | Explicit `signtool.exe`, otherwise discovered the same way. VerifyOnly passes it to the verifier. |
| `-TimestampUrl` | Sign, optional | Explicit opt-in to RFC 3161 timestamping. Must be an absolute HTTP/HTTPS URI without user-info. There is no default. |
| `-TimestampDigestAlgorithm` | Sign, effective default `SHA256` | `SHA256`, `SHA384`, or `SHA512`; valid only when `-TimestampUrl` is supplied. |
| `-Inf2CatTime` | Sign, `Local` | `Local` passes Inf2Cat `/uselocaltime`, matching the upstream build convention. `Utc` omits it. The value is recorded as `selection.inf2cat_time` in the manifest. |
| `-Verify` | VerifyOnly, required | Verify an existing `-OutputDirectory` through the sibling verifier. No Inf2Cat, certificate selection, staging, manifest or package mutation. |
| `-ExpectedCertificateThumbprint` | VerifyOnly, optional | Require every payload/catalog signer to match this 40-hex pin and each other. |
| `-PassThru` | Both, optional | Return the result object, which carries `exit_code`, instead of terminating with that process exit code. A declined confirmation returns no object; operational errors remain terminating. |
| `-WhatIf` | Common | Emit the read-only plan with exit `0` and no mutation. |
| `-Confirm` | Common | Standard `ShouldProcess` confirmation with `ConfirmImpact = Medium`; the default-identity confirmation is separate. |

There is deliberately no `-Force`, in-place, PFX, password, PIN,
certificate-creation, or implicit timestamp-server parameter.

When multiple INFs share the package root, select each intended package INF
with `-Inf`. Unselected INFs are not copied, which prevents accidental catalog
generation for them. A dependency on an excluded **package** INF is an Inf2Cat
error: stage a coherent package or select the required INF. `Include`/`Needs`
references to system INFs such as `machine.inf` or `netvwifibus.inf` are normal
Windows INF behavior, not missing package files.

Pre-Windows-10 token families such as `6_*`, `7_*`, `8_*`, `Server2008*`,
`Server2012*`, `Server8*`, and `Server6_3*` are refused. Version 1 supports Windows 10-or-later SHA-256
catalog semantics only. `-Inf2CatTime Local` avoids false future-date rejection
near midnight in UTC+ zones when the INF uses local `DriverVer` dates; use
`-Inf2CatTime Utc` only when the staged INF dates follow that convention.

#### Exact signing order

The package order is part of the safety contract:

1. Validate parameters, paths, INF selection, tools and identity. Enumerate
   the source, reject reparse points, establish that every source `.sys` and
   `.cat` is unsigned, and compute the source snapshot.
2. Run the INF reference preflight against that snapshot, recheck the source,
   and create a sibling staging directory. Copy only the selected INFs and
   payload, verify the copied hashes, and recheck the complete staging file
   set and hashes before any signature operation.
3. Embed-sign every staged `.sys`, recursively, using the selected identity.
4. Run Inf2Cat against the staging root. It generates the declared catalogs
   only after the SYS bytes are final.
5. Validate that every selected INF has a generated, nonempty declared catalog,
   then sign every generated catalog with the same identity and timestamp
   policy.
6. Invoke the sibling verifier against staging. Publish only when it reports
   `signature_valid = true`. `valid_untrusted` and a publishable `incomplete`
   result produce a warning and retain their exact nested status.
7. Write the manifest in staging, recheck the source snapshot, and publish the
   whole directory with a no-replace move.

The native signing operation has this shape for each SYS and then each
generated catalog:

```text
signtool.exe sign /fd SHA256 /s My /sha1 <thumbprint> [/tr <url> /td <algorithm>] <file>
```

There is no implicit timestamp option. **Timestamping is off by default.**
When `-TimestampUrl $timestampUrl` is explicitly supplied, the script adds
`/tr $timestampUrl /td <algorithm>` before the file operand, validates the
`signtool sign /?` help for `/tr` and `/td`, and requires a timestamp
countersignature before publication. Timestamp presence for a SYS is
recorded immediately after its embedded signature is created and is scoped to
the embedded signer via `CreateFromSignedFile`; a later catalog timestamp is
never attributed to the SYS. The URL is used only for signing and is never
written to the manifest.

Inf2Cat is invoked with an argument array equivalent to:

```text
Inf2Cat.exe [/uselocaltime] "/driver:<fully-qualified-staging-directory>" /os:<comma-separated-target-os>
```

`/uselocaltime` is present only for the default `-Inf2CatTime Local`. The
staging directory, never the source directory, is the Inf2Cat target.

A signed `.sys` alone is **not a signed package**. A publishable package also
contains the selected INF(s), the payload, a newly generated signed catalog,
and the manifest; verification requires both the embedded SYS signature and
catalog hash binding. If post-sign verification is `invalid`, or `incomplete`
with `signature_valid = false`, nothing is published. A verifier operational
error also publishes nothing.

For unattended use, provision an identity whose key provider can sign without
interactive UI. A smart-card/HSM provider can display its own PIN prompt; this
script neither suppresses nor automates that provider UI and has no PIN
parameter.

#### Manifest and redaction

A successful output contains `driver-package-manifest.json` at its root,
written as UTF-8 without BOM. A source file with that reserved name is refused.
The manifest includes:

| Field group | Contents |
|---|---|
| Identity/version | `schema_version`, `artifact_kind`, `script_version`, `created_utc`, and top-level `exit_code`. |
| `source` / `output` | Input leaf, file counts, deterministic tree hashes and hash algorithm, plus excluded INF/catalog lists for the source. No absolute source or output path is stored. |
| `selection` | Target OS tokens, selected INF files, generated catalogs, signed SYS files, and `inf2cat_time`. |
| `signer` | Subject, thumbprint, `CurrentUser\My` store, selection mode, and certificate validity interval. |
| `tools` | Inf2Cat and signtool names, versions and discovery sources, without full paths. |
| `timestamp` | Enabled state and digest algorithm; `url_recorded` is always `false`. |
| `files` | Every output file except the manifest itself, with relative path, size, SHA-256 and role. |
| `signatures` | Exactly which SYS/catalog files were signed, signer data, WVT/Authenticode observations, timestamp state and catalog bindings. |
| `operations` | Ordered native operation and verification exit-code observations. The optional `diagnostic` field is null in this revision; sanitized diagnostics are surfaced only in local console errors. No raw command lines, localized verification output, or unsanitized diagnostics are recorded. |
| `verification` | Nested `verification_status`, `signature_valid`, `policy_trust`, verifier `exit_code`, checks, signer consistency, tool availability and sanitized messages. |
| `redaction` | Marks that signer identity is present and must be redacted before publication, plus the excluded-data list. |

`signer.subject`, `signer.thumbprint`, per-signature signer fields and
certificate validity dates are **local-only identifying fields**. They are
public-certificate data, not private-key secrets, but can identify an operator
or organization. Remove or redact them before posting a manifest publicly.
Private keys, key containers/providers, PFX paths, passwords/PINs, raw
certificate blobs, certificate serial numbers, user/machine names, absolute
paths, raw command lines, environment values, timestamp URLs and unsanitized
tool output are never written.

#### Sign-mode process exit codes

| Exit | Direct signing outcome | `-Verify` delegation outcome |
|---:|---|---|
| `0` | Package published, `-WhatIf` plan emitted, or confirmation declined with no output. Publishing includes nested `valid_untrusted` and publishable `incomplete`; warnings are emitted. | Verifier `valid_trusted`. |
| `1` | Post-sign verification proved the package `invalid`; nothing was published. | Verifier `invalid`. |
| `2` | Not a direct signing outcome. A published package whose nested verifier returned `valid_untrusted` still has top-level exit `0`. | Verifier `valid_untrusted`. |
| `3` | Post-sign verification was `incomplete` with `signature_valid = false`; nothing was published. | Verifier `incomplete`; `signature_valid` can be true for a policy-only gap. |
| `4` | Parameter/tool/identity/INF validation, copy, signing, source-change, publish, or verifier operational failure; nothing was published. | Verifier operational/usage error. No result object is produced. |

With `-PassThru`, a result object that exists carries its `exit_code` and the
script returns to the caller instead of terminating the host. A declined
`ShouldProcess` or default-identity prompt returns success with no output
directory and no object. Operational errors remain terminating and produce no
verification result object.

### Verify a signed driver package

Run the read-only verifier on Windows PowerShell 5.1, Desktop edition:

```powershell
$thumbprint = '<40-hex-pin>'
.\driver-signing\Test-DriverPackageSignature.ps1 `
    -PackageDirectory C:\Signed\wkl-example `
    -ExpectedCertificateThumbprint $thumbprint
$LASTEXITCODE
```

`-ExpectedCertificateThumbprint` is optional. When supplied, every signed
payload and catalog signer must match it and each other. The equivalent
convenience entry point is:

```powershell
.\driver-signing\Sign-DriverPackage.ps1 -Verify `
    -PackageDirectory C:\Signed\wkl-example `
    -ExpectedCertificateThumbprint $thumbprint
```

`-Verify` uses the same sibling verifier and returns its result and process
exit code; it does not copy, sign, create a manifest, or modify the package.

#### Verifier parameters

| Parameter | Required / default | Meaning |
|---|---|---|
| `-PackageDirectory` | Required | Existing signed package directory; it must be a real directory, not a reparse point. |
| `-Inf` | Optional | Relative INF selection. The default is every root `*.inf`; no root INF is an error. Explicit paths use the same safety validation as signing. |
| `-TargetOS` | Optional | Inf2Cat OS token selection for architecture-specific INF sections. Tokens use the same validation as signing: elements may be comma-separated and are trimmed; empty, duplicate and pre-Windows-10 tokens are refused. Unknown architecture suffixes are reported as `incomplete` rather than silently ignored. |
| `-SignToolPath` | Optional | Explicit `signtool.exe`. An invalid explicit path is an operational error. If discovery finds no signtool, policy trust is `not_checked` and the result is `incomplete`, not successful. |
| `-ExpectedCertificateThumbprint` | Optional | Exact 40-hex signer pin for every payload/catalog signer. |
| `-Verify` | Optional switch | Interface-symmetry switch only; verification is already the default and this enables no mutation. |
| `-PassThru` | Optional switch | Emit the result object and return instead of exiting with its `exit_code`. Operational errors remain terminating and emit no result object. |
| `-WhatIf` | Common | Resolve the package/INF/catalog/tool plan and emit it with exit `0`, without Add-Type compilation, WinVerifyTrust/Authenticode observation, or signtool verification. |

The verifier accepts the common `-Confirm` parameter through its cmdlet
binding, but does not call `ShouldProcess`; `-Confirm` changes no behavior.

The verifier is read-only. It requires every selected INF to declare a
`CatalogFile` and at least one corresponding catalog to exist. Every catalog
in the package must be referenced by a selected INF; a stale or unrelated
catalog makes the result `invalid` (exit `1`), not an operational error. The
required file set is the selected INF(s), every `.sys` recursively, and every
file referenced by the selected INFs. Architecture is read only from
decoration segments after the base section name; `NT` alone is
architecture-neutral, and an unknown architecture decoration makes the result
`incomplete` rather than silently omitting a file. For `SourceDisksNames` and
`SourceDisksFiles`, only the plain section, `.NT`, or a recognized architecture
are accepted; any other suffix is an unknown decoration, not a generic
section. A catalog with a `bad_digest` observation is `invalid`; otherwise,
if any member observation is unknown, the catalog is `incomplete` even when
another member is absent; with only absent-member observations it is
`invalid`.

One pinned WinVerifyTrust (WVT) helper supplies the primary evidence:

- `WTD_CHOICE_CATALOG` checks catalog membership and hash binding for every
  `(catalog, required file)` pair;
- `WTD_CHOICE_FILE` checks the catalog's own signature and every `.sys`
  embedded signature using `WINTRUST_ACTION_GENERIC_VERIFY_V2`; and
- each WVT state is closed, and raw HRESULTs are classified without localized
  message text.

`Get-AuthenticodeSignature` is a secondary observation for each `.sys` and
`.cat`, including signature type, signer and timestamp presence. When GAS
reports `SignatureType = Catalog` for a `.sys`, that signer and timestamp
belong to the catalog and are not used as the embedded identity; the embedded
signer is read with `X509Certificate.CreateFromSignedFile`. A `.sys` covered
only by a catalog is not enough: it must have its own embedded Authenticode
signature. Payload/catalog signer consistency is required.

When signtool is available, the verifier invokes `signtool verify /kp /v` for
each catalog, each `.sys`, and each required file with its binding catalog.
**Only the `/kp` exit codes are the contractual kernel-policy observation.**
It also invokes `/pa` for catalogs and `.sys` files as an informational-only
observation. `/pa` cannot upgrade `/kp` or the WVT classification. Localized
signtool output is never parsed or used as classification evidence.

| `verification_status` | Meaning | `signature_valid` | `policy_trust` | Exit |
|---|---|---|---:|---:|
| `valid_trusted` | All required WVT bindings/signatures are trusted and every `/kp` check exits `0`. | `true` | `trusted` | `0` |
| `valid_untrusted` | Bindings and signatures are valid; at least one required WVT result is trust-only, and `/kp` failures are consistent with those same untrusted items. | `true` | `not_trusted` | `2` |
| `incomplete` | A WVT observation is unknown/unavailable, all members of a catalog are unknown, signtool is unavailable, or `/kp` is inconclusive, exits `2` (warning), or disagrees with WVT. | `true` only when all cryptographic/binding checks completed; otherwise `false` | `not_checked` or `unknown` | `3` |
| `invalid` | WVT proved a bad digest/absent member, secondary Authenticode proved invalidity, a required file/signature is missing, a selected INF has no `CatalogFile` directive or its declared catalog is missing, a stale/unreferenced catalog is present, or signers differ. | `false` | `unknown` or `not_trusted` | `1` |
| operational/usage error | Bad path, parameters, explicit tool path, or another failure before a verification result. A missing `CatalogFile` directive or declared catalog is `invalid` (exit `1`), not an operational error. There is no result object. | n/a | n/a | `4` |

On a signing-only workstation, **`valid_untrusted` (exit `2`) is the expected
result for a correctly signed package whose test root is not trusted locally**.
It means the cryptographic signatures and bindings are valid but local Windows
policy does not trust the signer. Do not install trust merely to turn this into
`valid_trusted`. `Sign-DriverPackage.ps1` publishes this result with a warning
and records top-level signing exit `0` with nested verifier exit `2`.

An `incomplete` result can still have `signature_valid = true`, for example
when only policy observation is unavailable. Direct signing may publish that
case with a warning, while retaining verifier exit `3` in the manifest.
`valid_trusted`, `valid_untrusted`, and `incomplete` are workstation
observations, not proof that a target will load the driver. Target trust, boot
policy, code-integrity policy and the actual load/start result are separate
checks.

### Remove the private signing certificate from the developer account

Run locally as the normal developer account that owns the certificate:

```powershell
.\driver-signing\Set-DriverTestSigningHost.ps1 -Action Remove -WhatIf
```

The menu lists matching test identities from `CurrentUser\My`, including
expired ones. It defaults to the generator's subject; pass `-Subject` for a
custom or rotated subject, or `-Thumbprint $thumbprint` to select an exact
test certificate directly. Press Enter to cancel. Remove `-WhatIf` and
confirm to apply. By default the script removes only the certificate store
entry, not the backing private key.

For full cleanup of this Windows signing identity, select it from the menu
or pass an exact `-Thumbprint`:

```powershell
.\driver-signing\Set-DriverTestSigningHost.ps1 -Action Remove `
    -DeleteKey -WhatIf
```

The script never removes `.cer` or `.pfx` files. If you want to clean up
exported files, remove them manually. Remove `-WhatIf` and confirm after
reviewing the exact identity. A recovery
backup is optional and is neither read nor checked. If you delete the key
without a backup, issue a new test identity for future signing and update the
trusted public certificates and pinned thumbprint on the debug VMs. Deletion
is limited to a named current-user Microsoft
software RSA CNG key. It refuses unsupported or shared keys and checks that
the certificate and named key are gone after deletion. An exportable working
copy is not required for deletion. Public trust, Bitwarden/PFX backups and
boot policy are unaffected.

## Target machine

### Install public trust on the debug VM

For an approved dedicated debug VM, copy just
[`Set-DriverTestTarget.ps1`](Set-DriverTestTarget.ps1) and the **public `.cer`**.
No `internal/` directory or PFX is needed. Run from the directory containing
those two files in an elevated PowerShell session on the VM:

```powershell
.\Set-DriverTestTarget.ps1 -CertificateFile .\driver-test.cer -WhatIf
```

To apply an approved change, remove `-WhatIf` and confirm the displayed
certificate and destination. `-ExpectedThumbprint` is optional for this
standalone command; automated bootstrap still requires a pin. The standalone
command checks `LocalMachine\TrustedPublisher` and `LocalMachine\Root` and
adds only missing entries. On a signing workstation that also needs local
Windows trust, run the same command with `-Scope Developer` separately;
that uses `CurrentUser` and is not part of signing. Root trust
grants trust to what this test key signs; do not install it on shared images
or unrelated machines. If adding one store succeeds and the other fails,
inspect both stores and the exact thumbprint before rerunning. Nothing here
enables `TESTSIGNING`, changes Secure Boot/HVCI, or installs a driver.

### Remove managed public trust

To preview removal, use the same scope you used for installation. On a debug
VM, run from elevated PowerShell:

```powershell
.\Set-DriverTestTarget.ps1 -RemovePublicTrust -WhatIf
```

Without `-Thumbprint`, the script lists matching managed identities with
subject, thumbprint, expiry and stores. Choose a number or press Enter to
cancel. With `-Thumbprint $thumbprint`, it selects that exact managed identity
directly. Remove `-WhatIf` and confirm to apply. For developer public trust,
use `-Scope Developer` instead.

The installer and bootstrap mark only store entries they actually add.
Removal requires the store-local marker and the exact public certificate.
A manually imported `.cer` does not carry that marker. Trust from earlier
preview versions that used a separate registry receipt is not adopted;
review and remove those entries manually if authorized. Neither the private signing identity in `CurrentUser\My`,
the PFX backup, nor `TESTSIGNING` is changed. Before removing trust, check that
the VM does not depend on a test-signed driver at the next boot.

### Enable `TESTSIGNING` on the debug VM

This is an explicit lab operator action for a **dedicated debug VM**, not a
prerequisite for signing on the dev workstation. Confirm the exact target,
record its current boot entry and keep a known-good recovery checkpoint and
console access before changing boot policy. If BitLocker is enabled, verify
that the approved recovery procedure is available before making a BCD change.

In an elevated PowerShell session **on that VM**, review the current boot
entry and record the existing `testsigning` setting, including whether it is
absent:

```powershell
hostname.exe
(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
bcdedit.exe /enum '{current}'
.\Set-DriverTestTarget.ps1 -TestSigning Status
```

`Status` reports the configured BCD value and checks Secure Boot first with
`Confirm-SecureBootUEFI`, then with the UEFI `SecureBoot` variable if needed.
`unknown` includes the failed query identifiers and any registry hint. A
missing firmware value or a registry hint alone does not authorize enabling
`TESTSIGNING`. If Secure Boot or
organizational policy prevents the change, stop and select an approved debug
profile; do not bypass policy. Leave Memory Integrity (HVCI) and Code
Integrity policy unchanged. `TESTSIGNING` does not make an unsigned binary
loadable under HVCI, nor does it guarantee that any particular driver will load.

Preview the helper locally on the selected VM. The confirmation and result
show the actual Windows computer name; verify it before applying:

```powershell
.\Set-DriverTestTarget.ps1 -TestSigning On -WhatIf
```

After approval, remove `-WhatIf` and confirm at the prompt. The helper
requires verified Secure Boot off before enabling, accepts the `Yes`/`No`
format from BCDEdit and refuses ambiguous values. It writes only
the `testsigning` value for the current boot entry, reads the configuration
back, and reports the prior setting for rollback. If the requested value is
already configured, it does not write anything. If the write fails or cannot
be verified, inspect the BCD entry before retrying or rebooting.

The edit alone is **next-boot configuration**, not evidence of active test
mode. The helper never reboots the VM. Reboot as a separately approved action.
After reboot, verify it
is the intended new boot and check the BCD entry again. A Test Mode watermark
can corroborate the setting, but the final acceptance is that the exact
signed driver loads and starts without an attached debugger. If it does not
load, inspect `Microsoft-Windows-CodeIntegrity/Operational` in Event Viewer
and check the selected device or service instead of changing additional
security controls.

To turn test signing off, first ensure that no required test-signed driver
remains active or necessary at boot. Preview and then apply the off setting:

```powershell
.\Set-DriverTestTarget.ps1 -TestSigning Off -WhatIf
```

Remove `-WhatIf` and confirm to apply. The setting persists from the next
boot onward. For an exact rollback to a previously *absent* setting instead
of explicit off, use `bcdedit.exe /deletevalue '{current}' testsigning` after
reviewing the saved baseline. If recovery is required, use the agreed
checkpoint procedure. Reboot only after approval and verify the baseline.
See
[Microsoft's TESTSIGNING documentation](https://learn.microsoft.com/windows-hardware/drivers/install/the-testsigning-boot-configuration-option).

## Optional bootstrap integration

The existing `win-bootstrap` `root_ca` step targets `LocalMachine\Root` only.
It does not install a pinned test signer into both trust stores. The
`kernel_debugging` block configures the debugger, not `TESTSIGNING`.

Use the optional [`driver_test_signer`](../docs/windows-bootstrap.md#driver_test_signer)
step to apply the same public-certificate validation and store rules as the
manual installer. Supply the expected thumbprint and one source: inline
Base64, a local public DER `.cer`, or a Bitwarden reference to Base64 text.
Controller-side `-ResolveSecretsTo` reduces these to inline Base64 for
deployment without a separate certificate file or vault access in the guest.
Starting with a `.cer`? See [use the file directly or convert it to Base64](../docs/windows-bootstrap.md#start-with-a-public-cer-file).
The bootstrap step does not depend on a guest rename. Run
`-Only driver_test_signer -Verify` with inline or file input to check `Root`
and `TrustedPublisher` without writing or accessing a vault. Private identity
recovery stays interactive under the real developer account; boot mode is a
separate operator action.

The published bootstrap is a standalone script. After changing shared public
certificate helpers, run `driver-signing/internal/Sync-DriverTestSignerBootstrap.ps1`; `-Check`
detects a stale embedded copy without changing any files.

`Set-DriverTestTarget.ps1` is maintained directly and requires no generation.
When changing public trust behavior, review both the target script and the
bootstrap separately. They must continue to use the same store-local marker so
the managed removal command can remove trust installed by either workflow.

## Native smoke check

On an approved Windows workstation, use a disposable test identity in
`CurrentUser\My` but absent from `Root` and `TrustedPublisher`. Preview with
`-WhatIf`, sign an unsigned fixture to a new path, and compare the input hash
before and after. Verify that neither trust store changed, the manifest reports
`signed` with `windows_trust: not_checked`, and a second run to the same output
is refused.
If retaining a recovery copy, verify that it can restore the same identity
under the intended user on an approved Windows workstation or disposable profile.

For an INF package, start with a complete unsigned staged directory and record
its file hashes before signing:

```powershell
$before = Get-ChildItem -LiteralPath C:\Build\wkl-example -Recurse -File -Force |
    Sort-Object FullName |
    Get-FileHash -Algorithm SHA256
```

Run `Sign-DriverPackage.ps1 -WhatIf`, then the real command from
[Sign an INF driver package](#sign-an-inf-driver-package), using a new output
directory. Inspect the generated catalog, embedded SYS signature and manifest,
then run `Test-DriverPackageSignature.ps1` against the output as shown in
[Verify a signed driver package](#verify-a-signed-driver-package). On a
signing-only workstation, expect `valid_untrusted` and preserve the distinction
between that result and target readiness.

Afterward, compute the same source hashes and compare them; no output from
`Compare-Object` means the paths and hashes are unchanged:

```powershell
$after = Get-ChildItem -LiteralPath C:\Build\wkl-example -Recurse -File -Force |
    Sort-Object FullName |
    Get-FileHash -Algorithm SHA256
Compare-Object -ReferenceObject $before -DifferenceObject $after `
    -Property Path, Hash
```

Also confirm that a second signing attempt to the same output is refused and
that it does not replace the first package. Compare before/after observations
of `CurrentUser` and `LocalMachine` `Root`/`TrustedPublisher`, the signing
identity in `CurrentUser\My`, and `bcdedit.exe /enum '{current}'`; package
signing must not change trust stores or boot configuration. No target VM,
target trust, Secure Boot, HVCI, kernel-debugging or reboot action is part of
this smoke procedure.

On a disposable debug VM, verify that public trust is initially missing,
apply the reviewed public signer, and verify that both stores contain it.
Reapply to check idempotence. Before changing boot policy, agree on recovery
and preview the change. Check on/off write and readback; reboot and confirm
that the exact test-signed driver loads without an attached debugger only
as separately approved. Workstation signature verification is not proof of
target loading.

## Troubleshooting

### Check the embedded signature using Windows trust

Run this manually on the target, or on a Windows workstation already
configured to trust the public signer:

```powershell
signtool.exe verify /pa /v C:\Signed\ExampleDriver.sys
```

`/pa` uses the local Windows Authenticode policy. For a self-signed lab
certificate, the verifying machine must trust the public certificate in
Trusted Root Certification Authorities. SignTool does not accept a `.cer`
as a per-command trust override. A trust error on a signing-only workstation
does not by itself mean signing failed; do not install public trust there
just to make this check pass. Even successful `/pa` verification does not
prove the target kernel can load the driver. Check the actual load and Code
Integrity log on the target if needed.

### Driver package signing and verification

- **Missing INF-referenced files.** The signing preflight checks
  `SourceDisksFiles`, `CopyFiles`, `RenFiles`, `@file` entries and resolvable
  `[Strings]` substitutions before staging. Both package parsers join
  backslash-continuation lines, treat `%%` as a literal percent sign, and
  track empty section names so an intentionally empty file-list section is
  not mistaken for a missing one. A definite missing file names the selected
  INF and relative path. Fix the build/staging directory so the complete
  payload is present, then rerun to a new output. Unresolved or complex syntax
  is left to Inf2Cat; an Inf2Cat failure likewise means the staged package is
  incomplete or invalid, not that the output can be reused.
  `Include`/`Needs` references to system INFs such as `machine.inf` or
  `netvwifibus.inf` are normal and do not require copying those system INFs.

- **Missing `CatalogFile`.** Every selected INF must declare at least one
  `CatalogFile` or decorated `CatalogFile.*` value in `[Version]`. The tools
  do not invent or add one. Correct the INF/build, stage a fresh package and
  use a new output directory. A declared catalog that Inf2Cat did not generate
  is also an error.

- **Multiple root INFs or an invalid `-Inf`.** Without `-Inf`, signing requires
  exactly one root INF; verification defaults to all root INFs. Select package
  INFs explicitly when needed. `-Inf` paths must be relative `.inf` names
  without `..`, wildcards, drive/ADS syntax or reparse points. Do not select an
  unrelated root INF that happens to share a build directory.

- **Wrong tool path or version.** `-Inf2CatPath` and `-SignToolPath` must name
  an existing, non-reparse `Inf2Cat.exe` or `signtool.exe` with the expected
  tool identity. Signing validates version metadata and the tool help banner
  before mutation (`Inf2Cat /?` or `signtool sign /?`); timestamping
  additionally requires `/tr` and `/td` support.
  Automatic WDK discovery chooses the highest version and prefers x64 when
  versions tie. Use explicit paths when a particular WDK version is required.
  In the verifier, a bad explicit path is operational exit `4`; automatic
  discovery finding no signtool instead produces `incomplete` with
  `policy_trust = not_checked`.

- **`OutputDirectory already exists`.** Signing never overwrites a directory.
  Keep the completed output and choose a different, nonexistent output path
  whose parent already exists. An output that appears after planning is also
  preserved and causes a publish failure. Do not work around this with an
  in-place path.

- **Identical input/output paths.** The always-refused error is `in-place
  signing is intentionally unsupported; choose a new output directory.`
  In-place signing is intentionally unsupported and there is no override.
  Outputs inside the input tree are also refused; use a separate destination.

- **Pre-Windows-10 `TargetOS` token.** Legacy token families are rejected
  because this version supports only Windows 10-or-later SHA-256/catalog
  semantics. Select a Windows 10-or-later token accepted by the installed
  Inf2Cat; do not disguise a legacy target with a different token.

- **Already-signed source `.sys`.** Every source `.sys` must be unsigned in a
  WinVerifyTrust file-mode check (`TRUST_E_NOSIGNATURE`, `0x800B0100`). Start
  again from the original unsigned build output, not from a previously signed
  package or a manually signed SYS. The script never replaces an existing
  embedded signature.

- **Signed source or stale catalogs.** An unsigned source `.cat` is excluded
  and regenerated, but a signed source `.cat` is refused so a release or
  third-party catalog is not silently replaced. During verification, every
  `.cat` in the package must be referenced by a selected INF; a stale or
  unrelated catalog makes the result `invalid` (exit `1`). Remove stale or
  unrelated catalogs by rebuilding/re-staging the intended package rather than
  deleting evidence from a signed output.

- **Untrusted root / `valid_untrusted`.** Exit `2` with `signature_valid =
  true` is expected on a signing-only workstation when WVT finds valid
  signatures/bindings but the test root is not trusted. `/kp` failures must be
  consistent with those same WVT-untrusted items. This is not a bad-digest
  result and not target readiness. Do not install public trust on the signing
  workstation just to make it report `valid_trusted`; trust installation is a
  separate target-side decision. Direct signing publishes this result with a
  warning and top-level exit `0`.

- **Unavailable signtool.** Direct signing requires a validated signtool before
  mutation and fails with exit `4` if none can be found. The read-only verifier
  can still complete WVT/Authenticode observations without it, but then reports
  `incomplete`, `policy_trust = not_checked`, and exit `3`; it must not report
  `valid_trusted`. Install/select a WDK signtool and rerun verification.

- **AV/indexer lock or staging left behind.** Cleanup and publication failures
  are not retried. If a lock prevents cleanup, the error names the local
  staging directory, which is left for operator inspection/cleanup. Resolve
  the locking process, then use a fresh output directory. A source change
  between snapshots similarly aborts publication: rebuild/re-stage instead of
  blindly retrying.

- **Provider PIN prompt.** A smart-card/HSM key provider can display its own
  PIN UI even though the script is non-interactive. That UI is provider-owned;
  the script neither suppresses nor answers it. For unattended signing, use an
  approved identity/provider that can sign non-interactively. The script has
  no password, PIN, PFX or key-container parameter.

- **Missing sibling verifier.** Post-sign verification and `-Verify` require
  `Test-DriverPackageSignature.ps1` next to `Sign-DriverPackage.ps1`. Deploy
  both public scripts together. No `internal/` helper is needed.

- **Reserved manifest name or missing requested timestamp.** A source
  `driver-package-manifest.json` is rejected before staging so the generated
  manifest cannot overwrite it. If `-TimestampUrl` was requested, a missing
  countersignature after signing also prevents publication; investigate the
  provider/timestamp failure instead of treating the signed files as a
  completed package.
