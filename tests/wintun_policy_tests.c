// SPDX-License-Identifier: GPL-2.0
// Tests execute the patched upstream C functions with injected native calls.
#include "wintun_policy_mocks.h"
#include "logger.h"
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

BOOL APIENTRY DllMain(HINSTANCE, DWORD, LPVOID);
static unsigned checks, enumeration, removals, disables, closes, destroyed, queued, installs, uninstalls;
static DWORD installed = 1, enum_error, install_error, copy_error;
static DI_FUNCTION pending_operation;
static void check(BOOL value, const char *name)
{
    ++checks;
    if (!value) { fprintf(stderr, "FAIL: %s (error %lu)\n", name, GetLastError()); exit(1); }
}
static void reset(void)
{
    enumeration = removals = disables = closes = destroyed = queued = installs = uninstalls = 0;
    installed = 1;
    enum_error = install_error = copy_error = 0;
    pending_operation = 0;
}
HDEVINFO WINAPI TestGetClassDevs(const GUID *g, PCWSTR e, HWND w, DWORD f, HDEVINFO d, PCWSTR m, PVOID r)
{
    ++enumeration;
    SetLastError(ERROR_ACCESS_DENIED);
    return INVALID_HANDLE_VALUE;
}
HDEVINFO WINAPI TestCreateDeviceInfoList(const GUID *g, HWND w, PCWSTR m, PVOID r) { return (HDEVINFO)1; }
BOOL WINAPI TestCreateDeviceInfo(HDEVINFO d, PCWSTR n, const GUID *g, PCWSTR s, HWND w, DWORD f, PSP_DEVINFO_DATA i) { return TRUE; }
BOOL WINAPI TestSetDeviceRegistryProperty(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD p, const BYTE *v, DWORD n) { return TRUE; }
BOOL WINAPI TestBuildDriverInfoList(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD t) { return TRUE; }
BOOL WINAPI TestEnumDriverInfo(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD t, DWORD index, PSP_DRVINFO_DATA_W info)
{
    if (enum_error) { SetLastError(enum_error); return FALSE; }
    if (index >= installed) { SetLastError(ERROR_NO_MORE_ITEMS); return FALSE; }
    // The installed package is older than the embedded 0.14.2 fixture. It must
    // be reused without unloading, disabling or uninstalling anything.
    info->DriverVersion = 0x0000000e00010000ULL;
    info->DriverDate.dwHighDateTime = 1;
    info->DriverDate.dwLowDateTime = index;
    return TRUE;
}
BOOL WINAPI TestDestroyDriverInfoList(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD t) { return TRUE; }
BOOL WINAPI TestDestroyDeviceInfoList(HDEVINFO d) { ++destroyed; return TRUE; }
BOOL WINAPI TestSetClassInstallParams(HDEVINFO d, PSP_DEVINFO_DATA i, PSP_CLASSINSTALL_HEADER p, DWORD n)
{
    pending_operation = p->InstallFunction;
    return TRUE;
}
BOOL WINAPI TestCallClassInstaller(DI_FUNCTION f, HDEVINFO d, PSP_DEVINFO_DATA i)
{
    check(f == pending_operation, "class operation identifies its target");
    if (f == DIF_REMOVE) ++removals; else ++disables;
    return TRUE;
}
BOOL WINAPI TestCopyOEMInf(PCWSTR a, PCWSTR b, DWORD c, DWORD d, PWSTR e, DWORD f, PDWORD g, PWSTR *h)
{
    ++installs;
    SetLastError(install_error);
    return !install_error;
}
BOOL WINAPI TestUninstallOEMInf(PCWSTR p, DWORD f, PVOID r) { ++uninstalls; return TRUE; }
VOID WINAPI TestSwDeviceClose(HSWDEVICE d) { ++closes; }
BOOL WINAPI TestDeleteFile(PCWSTR p) { return TRUE; }
BOOL WINAPI TestRemoveDirectory(PCWSTR p) { return TRUE; }
BOOL WINAPI TestQueueUserWorkItem(LPTHREAD_START_ROUTINE f, PVOID c, ULONG flags) { ++queued; return TRUE; }
HANDLE NamespaceTakeDriverInstallationMutex(VOID) { return (HANDLE)2; }
HANDLE NamespaceTakeDeviceInstallationMutex(VOID) { return (HANDLE)3; }
VOID NamespaceReleaseMutex(HANDLE h) {}
VOID NamespaceInit(VOID) {}
VOID NamespaceDone(VOID) {}
BOOL ResourceCreateTemporaryDirectory(LPWSTR p) { wcscpy_s(p, MAX_PATH, L"C:\\not-a-real-wintun-test-directory"); return TRUE; }
BOOL ResourceCopyToFile(LPCWSTR p, LPCWSTR n) { SetLastError(copy_error); return !copy_error; }
DWORD LoggerLogV(WINTUN_LOGGER_LEVEL l, LPCWSTR f, va_list args) { return GetLastError(); }
DWORD LoggerErrorV(DWORD e, LPCWSTR f, va_list args) { SetLastError(e); return e; }
// Unexercised upstream functions still need link symbols under LTCG. Fail
// immediately if a test accidentally enters device setup or registry tracking.
LPWSTR RegistryQueryString(HKEY k, LPCWSTR n, BOOL log) { check(FALSE, "unexpected registry string read"); return NULL; }
BOOL RegistryQueryDWORD(HKEY k, LPCWSTR n, DWORD *v, BOOL log) { check(FALSE, "unexpected registry DWORD read"); return FALSE; }
VOID LoggerGetRegistryKeyPath(HKEY k, LPWSTR p) { check(FALSE, "unexpected registry path lookup"); }
DWORD WINAPI TestSetConnectionName(const GUID *g, LPCWSTR n) { check(FALSE, "unexpected connection rename"); return ERROR_ACCESS_DENIED; }

static void test_close(BOOL owns, BOOL software_device)
{
    reset();
    WINTUN_ADAPTER *adapter = Zalloc(sizeof(*adapter));
    check(adapter != NULL, "allocate private test descriptor");
    adapter->OwnsDevice = owns;
    adapter->DevInfo = (HDEVINFO)1;
    adapter->DevInfoData.cbSize = sizeof(adapter->DevInfoData);
    adapter->SwDevice = software_device ? (HSWDEVICE)4 : NULL;
    WintunCloseAdapter(adapter);
    check(removals == (owns ? 1u : 0u), "only a created adapter may be removed");
    check(closes == (software_device ? 1u : 0u), "software-device handle is closed once");
    check(destroyed == 1, "device-information handle is always released");
    check(!enumeration && !queued && !disables && !uninstalls, "close never sweeps/restarts foreign devices");
}
int main(void)
{
    reset();
    check(DllMain(GetModuleHandleW(NULL), DLL_PROCESS_ATTACH, NULL), "DLL attach succeeds");
    check(!enumeration && !queued && !removals && !disables, "DLL attach never sweeps legacy devices");
    test_close(FALSE, FALSE);
    test_close(TRUE, FALSE);
    test_close(TRUE, TRUE);
    reset();
    WintunCloseAdapter(NULL);
    check(!removals && !closes && !queued, "null close is inert");
    for (DWORD count = 1; count <= 2; ++count)
    {
        reset(); installed = count;
        check(DriverInstall(), "reuse an older compatible installed driver");
        check(!enumeration && !removals && !disables && !uninstalls && !installs && !queued,
            "existing shared drivers/devices are never changed");
    }
    reset(); enum_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED, "enumeration errors fail closed");
    check(!installs && !uninstalls && !disables, "enumeration failure is not mistaken for missing driver");
    reset(); installed = 0;
    check(DriverInstall() && installs == 1, "stage package only when no compatible driver exists");
    check(!enumeration && !removals && !disables && !uninstalls, "first install never touches existing devices");
    reset(); installed = 0; install_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED, "package staging failure propagates");
    check(!removals && !disables && !uninstalls, "staging failure never triggers global cleanup");
    reset(); installed = 0; copy_error = ERROR_DISK_FULL;
    check(!DriverInstall() && GetLastError() == ERROR_DISK_FULL, "package extraction failure propagates");
    check(!installs && !removals && !disables && !uninstalls, "extraction failure leaves shared drivers alone");
    check(DllMain(GetModuleHandleW(NULL), DLL_PROCESS_DETACH, NULL), "DLL detach succeeds");
    printf("PASS: %u ownership checks\n", checks);
    return 0;
}
