// SPDX-License-Identifier: GPL-2.0
// Tests execute the patched upstream C functions with injected native calls.
#include "wintun_policy_mocks.h"
#include "logger.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define OLD_VERSION 0x0000000e00010000ULL
#define OUR_VERSION 0x0000000e00020000ULL
#define NEW_VERSION 0x0000000e00030000ULL
#define DEVICE_SET ((HDEVINFO)5)

BOOL APIENTRY DllMain(HINSTANCE, DWORD, LPVOID);
typedef struct {
    DWORDLONG version;
    FILETIME date;
} PACKAGE;
typedef struct {
    LPCWSTR ids;
    DWORD ids_bytes;
    DWORDLONG version;
    BOOL disabled;
    DWORD flags;
    BOOL originally_disabled;
} DEVICE;
static PACKAGE packages[4];
static DEVICE devices[4];
static unsigned checks, enumeration, removals, disables, closes, destroyed, queued, installs, uninstalls;
static unsigned updates, builds, driver_lists_destroyed, extracts;
static DWORD installed, device_count, enum_error, device_enum_error, install_error, copy_error;
static DWORD update_error, property_error, hardware_error, status_error, disable_error;
static BOOL need_reboot, leave_old, malformed_version, malformed_ids, leave_enabled;
static DWORDLONG last_selected;
static DI_FUNCTION pending_operation;
static DWORD pending_state;
static void check(BOOL value, const char *name)
{
    ++checks;
    if (!value) { fprintf(stderr, "FAIL: %s (error %lu)\n", name, GetLastError()); exit(1); }
}
static void reset(void)
{
    enumeration = removals = disables = closes = destroyed = queued = installs = uninstalls = 0;
    updates = builds = driver_lists_destroyed = extracts = 0;
    installed = 1;
    device_count = 0;
    enum_error = device_enum_error = install_error = copy_error = update_error = 0;
    property_error = hardware_error = status_error = disable_error = 0;
    need_reboot = leave_old = malformed_version = malformed_ids = leave_enabled = FALSE;
    last_selected = 0;
    pending_operation = 0;
    pending_state = 0;
    memset(devices, 0, sizeof(devices));
    memset(packages, 0, sizeof(packages));
    packages[0] = (PACKAGE){ OLD_VERSION, { 0, 9 } }; // Older version, later INF date.
    SetLastError(ERROR_SUCCESS);
}
static DEVICE *device(PSP_DEVINFO_DATA data)
{
    check(data->DevInst >= 1 && data->DevInst <= device_count, "exact enumerated device is targeted");
    return &devices[data->DevInst - 1];
}
static void add_device(DWORDLONG version, BOOL disabled)
{
    check(device_count < _countof(devices), "device fixture has space");
    devices[device_count++] = (DEVICE){ L"Wintun\0", sizeof(L"Wintun\0"), version, disabled, 0, disabled };
}
static void intact(void)
{
    check(!removals && !uninstalls && !queued,
        "upgrade never removes devices, uninstalls packages or queues a sweep");
    if (!disable_error && !leave_enabled)
        for (DWORD i = 0; i < device_count; ++i)
            check(devices[i].disabled == devices[i].originally_disabled, "each device's original enabled/disabled state is preserved");
    check(builds == driver_lists_destroyed, "all compatible-driver lists are released");
}
HDEVINFO WINAPI TestGetClassDevs(const GUID *g, PCWSTR e, HWND w, DWORD f, HDEVINFO d, PCWSTR m, PVOID r)
{
    ++enumeration;
    check(e == NULL && f == DIGCF_PRESENT, "update enumerates present network devices including legacy ROOT devices");
    return DEVICE_SET;
}
HDEVINFO WINAPI TestCreateDeviceInfoList(const GUID *g, HWND w, PCWSTR m, PVOID r) { return (HDEVINFO)1; }
BOOL WINAPI TestCreateDeviceInfo(HDEVINFO d, PCWSTR n, const GUID *g, PCWSTR s, HWND w, DWORD f, PSP_DEVINFO_DATA i)
{
    i->DevInst = 0;
    return TRUE;
}
BOOL WINAPI TestSetDeviceRegistryProperty(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD p, const BYTE *v, DWORD n) { return TRUE; }
BOOL WINAPI TestBuildDriverInfoList(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD t) { ++builds; return TRUE; }
BOOL WINAPI TestEnumDriverInfo(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD t, DWORD index, PSP_DRVINFO_DATA_W info)
{
    if (enum_error) { SetLastError(enum_error); return FALSE; }
    if (index >= installed) { SetLastError(ERROR_NO_MORE_ITEMS); return FALSE; }
    info->DriverVersion = packages[index].version;
    info->DriverDate = packages[index].date;
    return TRUE;
}
BOOL WINAPI TestEnumDeviceInfo(HDEVINFO d, DWORD index, PSP_DEVINFO_DATA info)
{
    check(d == DEVICE_SET, "device enumeration uses the fixture set");
    if (device_enum_error) { SetLastError(device_enum_error); return FALSE; }
    if (index >= device_count) { SetLastError(ERROR_NO_MORE_ITEMS); return FALSE; }
    info->DevInst = index + 1;
    return TRUE;
}
BOOL WINAPI TestGetDeviceRegistryProperty(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD p, PDWORD type, PBYTE out, DWORD size, PDWORD needed)
{
    DEVICE *dev = device(i);
    check(p == SPDRP_HARDWAREID, "only exact hardware IDs select upgrade targets");
    if (hardware_error) { SetLastError(hardware_error); return FALSE; }
    *type = REG_MULTI_SZ;
    *needed = dev->ids_bytes;
    if (size < *needed) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(out, dev->ids, *needed);
    if (malformed_ids) ((WCHAR *)out)[*needed / sizeof(WCHAR) - 1] = L'x';
    return TRUE;
}
BOOL WINAPI TestGetDeviceProperty(HDEVINFO d, PSP_DEVINFO_DATA i, const DEVPROPKEY *key, DEVPROPTYPE *type,
    PBYTE out, DWORD size, PDWORD needed, DWORD flags)
{
    DEVICE *dev = device(i);
    check(!memcmp(key, &DEVPKEY_Device_DriverVersion, sizeof(*key)), "inspect the device's actual installed driver version");
    if (property_error) { SetLastError(property_error); return FALSE; }
    WCHAR text[64];
    if (malformed_version) wcscpy_s(text, _countof(text), L"0.14.2.invalid");
    else swprintf_s(text, _countof(text), L"%u.%u.%u.%u", (DWORD)(dev->version >> 48),
        (DWORD)((dev->version >> 32) & 0xffff), (DWORD)((dev->version >> 16) & 0xffff), (DWORD)(dev->version & 0xffff));
    *type = DEVPROP_TYPE_STRING;
    *needed = (DWORD)((wcslen(text) + 1) * sizeof(WCHAR));
    if (size < *needed) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(out, text, *needed);
    return TRUE;
}
BOOL WINAPI TestGetDeviceInstallParams(HDEVINFO d, PSP_DEVINFO_DATA i, PSP_DEVINSTALL_PARAMS_W p)
{
    p->Flags = device(i)->flags;
    return TRUE;
}
BOOL WINAPI TestSetDeviceInstallParams(HDEVINFO d, PSP_DEVINFO_DATA i, PSP_DEVINSTALL_PARAMS_W p)
{
    check((p->Flags & DI_QUIETINSTALL) != 0, "device update requests quiet installation");
    device(i)->flags = p->Flags;
    return TRUE;
}
CONFIGRET WINAPI TestGetDevNodeStatus(PULONG status, PULONG problem, DEVINST node, ULONG flags)
{
    if (status_error) return status_error;
    check(node >= 1 && node <= device_count, "status lookup targets an enumerated device");
    *status = devices[node - 1].disabled ? DN_HAS_PROBLEM : DN_STARTED;
    *problem = devices[node - 1].disabled ? CM_PROB_DISABLED : 0;
    return CR_SUCCESS;
}
BOOL WINAPI TestInstallDevice(HWND w, HDEVINFO d, PSP_DEVINFO_DATA i, PSP_DRVINFO_DATA_W selected, DWORD flags, PBOOL reboot)
{
    DEVICE *dev = device(i);
    ++updates;
    check(selected != NULL && !flags && reboot != NULL, "update explicitly selects a non-null driver and captures reboot status");
    check(selected->DriverVersion >= OUR_VERSION && selected->DriverVersion > dev->version,
        "update never selects an old version or downgrades a newer device");
    last_selected = selected->DriverVersion;
    *reboot = need_reboot;
    dev->disabled = FALSE; // Model PnP enabling the device, including on partial failure.
    if (update_error) { SetLastError(update_error); return FALSE; }
    if (!leave_old && !need_reboot) dev->version = selected->DriverVersion;
    return TRUE;
}
BOOL WINAPI TestDestroyDriverInfoList(HDEVINFO d, PSP_DEVINFO_DATA i, DWORD t) { ++driver_lists_destroyed; return TRUE; }
BOOL WINAPI TestDestroyDeviceInfoList(HDEVINFO d) { ++destroyed; return TRUE; }
BOOL WINAPI TestSetClassInstallParams(HDEVINFO d, PSP_DEVINFO_DATA i, PSP_CLASSINSTALL_HEADER p, DWORD n)
{
    pending_operation = p->InstallFunction;
    pending_state = p->InstallFunction == DIF_PROPERTYCHANGE ? ((SP_PROPCHANGE_PARAMS *)p)->StateChange : 0;
    return TRUE;
}
BOOL WINAPI TestCallClassInstaller(DI_FUNCTION f, HDEVINFO d, PSP_DEVINFO_DATA i)
{
    check(f == pending_operation, "class operation identifies its target");
    if (f == DIF_REMOVE) {
        check(i->DevInst == 99, "only the created test adapter may be removed");
        ++removals;
        return TRUE;
    }
    check(f == DIF_PROPERTYCHANGE && pending_state == DICS_DISABLE,
        "only restoration of a previously disabled device is permitted");
    DEVICE *dev = device(i);
    check(dev->originally_disabled, "never disable an originally enabled foreign adapter");
    ++disables;
    if (disable_error) { SetLastError(disable_error); return FALSE; }
    if (!leave_enabled) dev->disabled = TRUE;
    return TRUE;
}
BOOL WINAPI TestCopyOEMInf(PCWSTR a, PCWSTR b, DWORD c, DWORD flags, PWSTR e, DWORD f, PDWORD g, PWSTR *h)
{
    ++installs;
    check(flags == 0, "package staging never force-deletes an existing INF");
    if (!install_error) {
        check(installed < _countof(packages), "package fixture has space");
        packages[installed++] = (PACKAGE){ OUR_VERSION, { 0, 2 } };
    }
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
BOOL ResourceCopyToFile(LPCWSTR p, LPCWSTR n) { ++extracts; SetLastError(copy_error); return !copy_error; }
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
    adapter->DevInfoData.DevInst = 99;
    adapter->SwDevice = software_device ? (HSWDEVICE)4 : NULL;
    WintunCloseAdapter(adapter);
    check(removals == (owns ? 1u : 0u), "only a created adapter may be removed");
    check(closes == (software_device ? 1u : 0u), "software-device handle is closed once");
    check(destroyed == 1, "device-information handle is always released");
    check(!enumeration && !queued && !disables && !uninstalls, "close never sweeps/restarts foreign devices");
}
static void test_upgrade(void)
{
    reset();
    add_device(OLD_VERSION, FALSE);
    check(DriverInstall(), "older installed driver upgrades before adapter use even with a later old INF date");
    check(installs == 1 && extracts == 3 && updates == 1 && devices[0].version == OUR_VERSION,
        "embedded package is staged then installed on the existing device");
    intact();
    unsigned staged = installs, updated = updates;
    check(DriverInstall() && installs == staged && updates == updated, "repeated use does not reinstall an equal version");
    intact();

    for (DWORDLONG version = OUR_VERSION; version <= NEW_VERSION; version += 0x10000) {
        reset(); packages[0].version = version;
        add_device(version, FALSE);
        check(DriverInstall() && !installs && !updates && !extracts, "equal/newer packages and devices are reused");
        intact();
    }
    reset(); installed = 2; packages[1] = (PACKAGE){ OUR_VERSION, { 0, 1 } };
    add_device(OLD_VERSION, FALSE);
    check(DriverInstall() && !installs && updates == 1 && last_selected == OUR_VERSION,
        "already-staged embedded package still upgrades devices bound to an old INF");
    intact();

    reset(); installed = 3;
    packages[1] = (PACKAGE){ NEW_VERSION, { 0, 0 } };
    packages[2] = (PACKAGE){ OUR_VERSION, { 0, 2 } };
    add_device(OLD_VERSION, FALSE);
    check(DriverInstall() && !installs && updates == 1 && last_selected == NEW_VERSION,
        "newest version wins independent of enumeration order and build date");
    intact();

    reset();
    add_device(OLD_VERSION, FALSE);
    add_device(OUR_VERSION, FALSE);
    add_device(NEW_VERSION, FALSE);
    add_device(OLD_VERSION, TRUE);
    check(DriverInstall() && updates == 2 && devices[3].version == OUR_VERSION && devices[3].disabled && disables == 1,
        "both active and disabled old devices upgrade while current/newer devices and disabled state are preserved");
    intact();

    reset(); add_device(OLD_VERSION, FALSE);
    devices[0].ids = L"NotWintun\0"; devices[0].ids_bytes = sizeof(L"NotWintun\0");
    check(DriverInstall() && !updates, "similarly named non-Wintun hardware is not updated");
    intact();
    reset(); add_device(OLD_VERSION, FALSE);
    devices[0].ids = L"OtherId\0wInTuN\0"; devices[0].ids_bytes = sizeof(L"OtherId\0wInTuN\0");
    check(DriverInstall() && updates == 1, "all MULTI_SZ hardware IDs are matched exactly and case-insensitively");
    intact();

    reset(); installed = 0;
    check(DriverInstall() && installs == 1 && !updates, "missing driver package is staged without creating any device");
    intact();
}
static void test_failures(void)
{
    reset(); enum_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED, "driver enumeration errors fail closed");
    check(!installs && !updates, "enumeration failure is not mistaken for a missing driver");
    intact();
    reset(); install_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED && !updates, "package staging failure propagates before devices change");
    intact();
    reset(); copy_error = ERROR_DISK_FULL;
    check(!DriverInstall() && GetLastError() == ERROR_DISK_FULL && !installs && !updates, "extraction failure leaves devices untouched");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); device_enum_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED && !updates, "device enumeration errors fail closed");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); hardware_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED && !updates, "hardware-ID read errors fail closed");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); hardware_error = ERROR_INVALID_DATA;
    check(DriverInstall() && !updates, "unrelated devices without hardware IDs are skipped");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); malformed_ids = TRUE;
    check(!DriverInstall() && GetLastError() == ERROR_INVALID_DATA && !updates, "unterminated hardware IDs fail closed");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); status_error = CR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED && !updates, "device status errors never trigger deletion or restart");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); property_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED && !updates, "unknown installed version is not overwritten");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); malformed_version = TRUE;
    check(!DriverInstall() && GetLastError() == ERROR_INVALID_DATA && !updates, "malformed driver version fails closed");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); update_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED && updates == 1, "PnP update failure is returned without uninstall fallback");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); leave_old = TRUE;
    check(!DriverInstall() && GetLastError() == ERROR_REVISION_MISMATCH, "successful native call cannot hide an unchanged old driver");
    intact();
    reset(); add_device(OLD_VERSION, FALSE); need_reboot = TRUE;
    check(!DriverInstall() && GetLastError() == ERROR_SUCCESS_REBOOT_REQUIRED, "required reboot is returned instead of using the old driver");
    intact();
    reset(); add_device(OUR_VERSION, FALSE); devices[0].flags = DI_NEEDREBOOT;
    check(!DriverInstall() && GetLastError() == ERROR_SUCCESS_REBOOT_REQUIRED && !updates, "pending reboot is not hidden by a current package version");
    intact();
    reset(); add_device(OUR_VERSION, FALSE); devices[0].flags = DI_NEEDRESTART;
    check(!DriverInstall() && GetLastError() == ERROR_SUCCESS_REBOOT_REQUIRED && !updates, "pending device restart also blocks use");
    intact();
    reset(); add_device(OLD_VERSION, TRUE); packages[0].version = OUR_VERSION;
    SP_DEVINFO_DATA data = { .cbSize = sizeof(data), .DevInst = 1 };
    check(DriverEnsureAdapter(DEVICE_SET, &data) && updates == 1 && devices[0].version == OUR_VERSION && devices[0].disabled,
        "direct per-device guard also upgrades a disabled old device and restores its state");
    intact();
    reset(); add_device(OLD_VERSION, TRUE); update_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED && disables == 1 && devices[0].disabled,
        "disabled state is restored even after a partially failed PnP update");
    intact();
    reset(); add_device(OLD_VERSION, TRUE); need_reboot = TRUE;
    check(!DriverInstall() && GetLastError() == ERROR_SUCCESS_REBOOT_REQUIRED && disables == 1 && devices[0].disabled,
        "disabled state is restored when PnP requires reboot");
    intact();
    reset(); add_device(OLD_VERSION, TRUE); disable_error = ERROR_ACCESS_DENIED;
    check(!DriverInstall() && GetLastError() == ERROR_ACCESS_DENIED && updates == 1 && disables == 1,
        "failure to restore disabled state is an error, not silent success");
    intact();
    reset(); add_device(OLD_VERSION, TRUE); leave_enabled = TRUE;
    check(!DriverInstall() && GetLastError() == ERROR_SUCCESS_REBOOT_REQUIRED && disables == 1,
        "a pending disable requires restart instead of reporting preserved state");
    intact();
    reset(); add_device(OLD_VERSION, FALSE);
    check(!DriverEnsureAdapter(DEVICE_SET, &data) && GetLastError() == ERROR_REVISION_MISMATCH && !updates,
        "final per-device guard refuses a stale driver when no current package can be selected");
    intact();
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
    test_upgrade();
    test_failures();
    check(DllMain(GetModuleHandleW(NULL), DLL_PROCESS_DETACH, NULL), "DLL detach succeeds");
    printf("PASS: %u ownership and driver-upgrade checks\n", checks);
    return 0;
}
