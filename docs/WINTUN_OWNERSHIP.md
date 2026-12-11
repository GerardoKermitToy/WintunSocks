# Wintun adapter ownership safety

## Cause

Wintun's user-mode DLL, not the SOCKS data plane, can remove other clients'
network devices. The original API at upstream commit
`ec0a6b98456fe1ba52567bb2add4bbf5f64315a1` has three independent global paths:

- `DllMain(DLL_PROCESS_ATTACH)` calls `AdapterCleanupLegacyDevices`, deleting
  `ROOT\\NET` devices with the Wintun hardware ID, even when another application
  owns them. Direct imports mean this runs before `main`, including help/version.
- Create/open/close queue `AdapterCleanupOrphanedDevices`, which enumerates all
  Wintun devices and treats a problem status or failed status query as grounds
  for removal. Disabled and temporarily restarting devices are not abandoned.
- `DriverInstall` treats all Wintun adapters as "ours". A newer embedded driver
  triggers disabling existing devices, waiting for the shared driver to unload,
  and force-deleting older INF packages. Those devices belong to other clients.

Matching display names, proxy aliases and the `TunnelType` argument are not
ownership checks and cannot prevent these paths. Changing application-side
`WintunCloseAdapter` calls alone cannot fix a sweep performed at DLL load time.

The investigated local API was 0.14.2; the comparison AmneziaWG checkout used
0.14.1. Both use the same `WintunCreateAdapter(name, type, guid)` API. A newer
embedded driver can enter the upgrade path where the older DLL does not; this
can explain a behavioral difference without making global cleanup safe in general.

## Ownership fix and driver updates

[The source patch](../patches/wintun-ownership.patch) removes the global legacy
and orphan cleanup code, its background jobs and all automatic calls. Driver
updates no longer remove devices, disable all adapters or force-delete old INF
packages. Existing devices keep their identities and settings; updating their
shared driver can still interrupt active sessions or require a system restart.

Before `WintunCreateAdapter` or `WintunOpenAdapter` uses an adapter, the DLL:

1. Enumerates compatible packages. Numeric version is authoritative; the INF
   date only breaks ties. An older version with a newer date cannot block 0.14.2.
2. Stages the embedded signed package when no package at least as new exists.
   Equal/newer installed packages are reused, never downgraded or reinstalled
   solely because the date or binary hash differs.
3. Enumerates present network devices and matches the exact `Wintun` hardware ID
   in their MULTI_SZ hardware-ID property, including legacy `ROOT\\NET` devices.
   Display names and problem status never authorize device removal.
4. Upgrades older Wintun devices **in place**, including disabled devices, using
   `DiInstallDevice` with the explicitly selected newest compatible version.
   This avoids an older differently signed INF winning automatic driver ranking.
   Devices already at the embedded version or newer are not reinstalled. If PnP
   enables a previously disabled device, the DLL restores its disabled state
   using a targeted `DICS_DISABLE`, including after a partial update failure;
   failure to restore the state is reported as an error. Enabled devices are
   never disabled to unload the shared driver. Old packages are retained rather
   than uninstalled from other clients.
5. Checks the selected adapter's actual driver version before returning its
   handle. A newly created device that Windows initially binds to an older
   package is also upgraded before use. Installation/enumeration/metadata errors
   fail closed, without falling back to the old driver or a deletion sweep.

If PnP reports `NeedReboot`, `DI_NEEDREBOOT` or `DI_NEEDRESTART`, setup fails with
`ERROR_SUCCESS_REBOOT_REQUIRED` (3010). The DLL neither restarts Windows nor
silently starts using an old driver. Its unchanged API has no separate reboot
result, so callers inspect `GetLastError()` after create/open returns `NULL`.
A partially completed update keeps the successfully staged package/devices;
there is no destructive rollback. The new installation API requires a native
process; an unsupported WOW64 installation fails instead of removing devices.
Merely loading the DLL, querying metadata or closing a handle performs no update.

`WintunCreateAdapter` marks its private descriptor as owning the newly created
device. `WintunCloseAdapter` removes only that owned instance. Descriptors from
`WintunOpenAdapter` do not themselves authorize PnP removal. The application
calls `WintunCreateAdapter` first. Only if creation fails does it explicitly
remove the same-name Wintun using its PnP name property, then retry creation.
This path has no GUID/hardware-ID/session preflight or application-side timer;
it runs under the per-alias instance mutex. Disabled same-name devices can be
removed without enabling them. There is no global device sweep. The application
never imports or calls `WintunOpenAdapter` or `WintunDeleteDriver`; the DLL's
explicit uninstall API is not used and no longer triggers an orphan sweep.

The DLL keeps the original exported function set and calling conventions. Both
applications use only the standard, directly imported Wintun API: no additional
export, runtime capability check or dynamic symbol lookup is required. Older
and upstream DLLs remain ABI-compatible, but **the application cannot determine
whether a DLL contains the ownership fix**. Deploy the patched DLL beside each
EXE; replacing it with an upstream DLL restores upstream cleanup behavior.

This change does not modify the application's existing NetworkList profile
tracking or route ownership journals.

## API-only build

The helper requires Visual Studio C++, the Windows SDK/WDK toolset and an
existing architecture-matched driver package under the supplied source tree's
`Release/amd64/driver`. It accepts the pinned source with the patch either
already applied or not applied; incompatible/partial patches are refused.
Existing source changes outside the patch are left alone.

From the application repository root:

```powershell
.\tools\build_owned_wintun.ps1 -SourceDirectory C:\wintun_src -Deploy
```

This compiles **only the x64 user-mode API**, with output and its PDB under
`build/wintun-owned/`. The API project uses the dynamic MSVC CRT: `/MD` in
Release and `/MDd` in Debug, overriding the shared WDK defaults for the DLL only.
The Release DLL requires the matching x64 Visual C++ Redistributable; kernel
driver CRT/build settings are unchanged. It copies the supplied SYS/INF/CAT
byte-for-byte, verifies the copies, and does not build/install/uninstall/load a
driver or create adapters.
`-Deploy` preserves the previous root DLL in a uniquely named backup before
copying the new API to the root. Omit `-Deploy` to produce artifacts only.
Rebuild both applications afterward to copy the new DLL beside their EXEs.

The modified API DLL from this API-only helper is **not Authenticode-signed**.
The helper does not use private certificates, contact timestamp servers, change
test-signing policy or re-sign the existing driver package. To rebuild and sign
both binaries explicitly, use the separate workflow described next. Kernel-driver
signing and compatibility requirements remain unchanged. This is not an official
Wintun release; see [third-party notices](../THIRD_PARTY_NOTICES.md) before
redistribution.

## Explicit signed driver and API build

`tools/build_signed_wintun.ps1` applies
[the driver build settings](../patches/wintun-build-0.14.2.patch), rebuilds the
x64 kernel driver with `/INTEGRITYCHECK` and retains version **0.14.2**. It signs the SYS using the
explicitly supplied certificate, regenerates and signs the matching catalogue,
embeds that exact SYS/INF/CAT package in the patched DLL, then signs the DLL.
The public DLL exports, signatures and calling conventions remain unchanged.

The certificate password is accepted as a `SecureString`, not stored in source
or build logs. Supply your own PFX, additional CA certificate and WDK Inf2Cat
paths. The catalog tool and its native dependencies must have matching
architectures. On the current host, the SDK's x86-folder Inf2Cat is an x64 .NET
binary paired with an x86 Wintrust library and fails with `0x8007000B`; use the
separately prepared x64 catalog-tool directory, not a modified SDK/system DLL.
The installed WDK and Windows files must remain unchanged. For example:

```powershell
.\tools\build_signed_wintun.ps1 `
    -SourceDirectory C:\wintun_src `
    -CertificateFile C:\certificates\driver.pfx `
    -AdditionalCertificateFile C:\certificates\root-ca.der `
    -CertificatePassword (Read-Host 'PFX password' -AsSecureString) `
    -CertificateSubject 'Your driver signing certificate' `
    -CatalogTool 'C:\path\to\Inf2Cat.exe' `
    -TimestampServer http://timestamp.digicert.com `
    -Deploy
```

This workflow contacts the requested timestamp server as part of signing. It
backs up previous source build artifacts, writes logs under `build/wintun-owned`,
verifies Authenticode signatures and catalogue membership, and optionally copies
the signed DLL to the application root. It does **not** install/load a driver,
modify certificate stores, change Windows signing policy or touch adapters and
routes. A locally trusted Authenticode signature does not by itself establish
Microsoft production kernel-signing eligibility.

## Offline regression tests

Enable the additional test against the patched source:

```powershell
cmake --preset vs2026 -DWINTUN_SOURCE_DIR=C:/wintun_src
```

```powershell
cmake --build --preset release --parallel
```

```powershell
ctest --preset release
```

`wintun-policy` compiles the actual patched `main.c`, `adapter.c` and `driver.c`
with injected native calls. It checks inert DLL attach, null/created/opened
adapter closure, older-driver updates, equal/newer reuse, mixed/disabled/unrelated
hardware, exact MULTI_SZ matching, pending reboot, error handling and first-install
staging without real PnP or driver changes. It does not load
`wintun.dll`. `wintun-imports` verifies the standard API imports and rejects
nonstandard and global-uninstall imports using PE metadata only.
The API build helper verifies the DLL's exported function set against the
upstream definition file. Ordinary CTest suites remain adapter/route-free.

Live adapter preservation should be checked only in an explicitly authorized,
isolated Windows environment. Do not reproduce the old DLL's deletion behavior
against a user's real VPN adapters.
