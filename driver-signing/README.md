# Windows driver test signing

Use this post-build workflow for development/debugging with an approved test
identity. Ordinary builds remain unchanged. No release signing or release CI
credentials belong on the developer workstation or in this workflow.

## Contents

- [Signing machine](#signing-machine)
  1. [Create a test identity and choose its validity](#create-a-reusable-test-identity-and-choose-its-validity), or [restore an existing private identity](#restore-the-private-test-identity).
  2. [Sign an unsigned driver binary](#sign-an-unsigned-driver-binary).
  - Optional: [Remove the private signing certificate](#remove-the-private-signing-certificate-from-the-developer-account).
- [Target machine](#target-machine)
  1. [Install the public certificate on the debug VM](#install-public-trust-on-the-debug-vm).
  2. [Enable or disable `TESTSIGNING`](#enable-testsigning-on-the-debug-vm).
  - Optional: [Remove managed public trust](#remove-managed-public-trust).
- [Optional bootstrap integration](#optional-bootstrap-integration)
- [Native smoke check](#native-smoke-check)
- [Troubleshooting](#troubleshooting): [check the embedded signature using Windows trust](#check-the-embedded-signature-using-windows-trust)

Signing and loading are separate roles. The **signing machine** keeps the
private key in `CurrentUser\My`; it does not need to trust the signer in
Windows to produce a signed SYS. The **target machine** receives
only the public certificate and needs the appropriate trust and boot policy.
If one machine serves both roles, configure each role separately.

Examples below run from the repository root. Use Windows PowerShell 5.1 or
later on Windows for the setup and signing scripts.

There are three standalone scripts, none of which needs `internal/`:

| Script | Purpose |
|---|---|
| [`Set-DriverTestSigningHost.ps1`](Set-DriverTestSigningHost.ps1) | Create, restore or retire a test identity on the signing machine. |
| [`Set-DriverTestTarget.ps1`](Set-DriverTestTarget.ps1) | Install or remove public trust and configure `TESTSIGNING` separately. |
| [`Sign-DriverBinary.ps1`](Sign-DriverBinary.ps1) | Sign a copy of a SYS manually or in test CI/CD. |

`internal/` contains maintenance helpers for `win-bootstrap.ps1`, not
runtime dependencies of these commands.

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

This produces **a signed SYS, not an installable INF/CAT package**. Modifying
the SYS invalidates any catalog that listed the original bytes. A successful
workstation Authenticode check does not prove the Windows kernel on a target
will load it. This script does not install the driver, change certificate
trust, set `TESTSIGNING` or change Secure Boot/HVCI.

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
