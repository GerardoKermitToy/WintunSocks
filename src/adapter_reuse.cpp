#include "adapter_reuse.hpp"
#include "network.hpp"
#include "shutdown.hpp"
#include <cfgmgr32.h>
#include <devguid.h>
#include <setupapi.h>
#include <objbase.h>
#include <algorithm>
#include <cwchar>

namespace ws {
bool wintun_hardware_ids(std::span<const wchar_t> ids) {
    if (ids.size() < 2 || ids.back() || ids[ids.size() - 2]) return false;
    bool found = false;
    while (!ids.empty() && ids.front()) {
        const auto end = std::find(ids.begin(), ids.end(), L'\0');
        const std::wstring_view id(ids.data(), static_cast<size_t>(end - ids.begin()));
        found |= id.size() == 6 && _wcsnicmp(id.data(), L"Wintun", 6) == 0;
        ids = ids.subspan(id.size() + 1);
    }
    return found && std::all_of(ids.begin(), ids.end(), [](wchar_t c) { return !c; });
}
namespace {
class Devices {
public:
    HDEVINFO handle = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
    Devices() { if (handle == INVALID_HANDLE_VALUE) fail("Enumerate existing network devices"); }
    ~Devices() { SetupDiDestroyDeviceInfoList(handle); }
    Devices(const Devices&) = delete;
    Devices& operator=(const Devices&) = delete;
};
bool device_guid(HDEVINFO devices, SP_DEVINFO_DATA& device, const GUID& wanted) {
    const auto key = SetupDiOpenDevRegKey(devices, &device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE);
    if (key == INVALID_HANDLE_VALUE) return false;
    wchar_t text[39]{};
    DWORD size = sizeof(text);
    const auto error = RegGetValueW(key, nullptr, L"NetCfgInstanceId", RRF_RT_REG_SZ, nullptr, text, &size);
    RegCloseKey(key);
    GUID guid{};
    return !error && SUCCEEDED(CLSIDFromString(text, &guid)) && IsEqualGUID(guid, wanted);
}
void require_wintun(HDEVINFO devices, SP_DEVINFO_DATA& device) {
    DWORD type = 0, size = 0;
    if (SetupDiGetDeviceRegistryPropertyW(devices, &device, SPDRP_HARDWAREID, &type, nullptr, 0, &size) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        fail("Read existing adapter hardware IDs", ERROR_INVALID_DATA);
    if (type != REG_MULTI_SZ || size % sizeof(wchar_t))
        fail("Read existing adapter hardware IDs", ERROR_INVALID_DATA);
    std::vector<wchar_t> ids(size / sizeof(wchar_t));
    if (!SetupDiGetDeviceRegistryPropertyW(devices, &device, SPDRP_HARDWAREID, &type,
            reinterpret_cast<BYTE*>(ids.data()), size, &size))
        fail("Read existing adapter hardware IDs");
    if (type != REG_MULTI_SZ || size % sizeof(wchar_t) || size / sizeof(wchar_t) > ids.size() ||
        !wintun_hardware_ids(std::span(ids).first(size / sizeof(wchar_t))))
        throw std::runtime_error("The requested interface name belongs to a non-Wintun device");
}
struct IdleSession {
    WINTUN_ADAPTER_HANDLE adapter = nullptr;
    WINTUN_SESSION_HANDLE session = nullptr;
    ~IdleSession() {
        if (session) WintunEndSession(session);
        if (adapter) WintunCloseAdapter(adapter);
    }
    void open(const wchar_t* alias, const NET_LUID& expected) {
        adapter = WintunOpenAdapter(alias);
        if (!adapter) fail("WintunOpenAdapter(existing interface)");
        NET_LUID actual{};
        WintunGetAdapterLUID(adapter, &actual);
        if (actual.Value != expected.Value)
            throw std::runtime_error("Existing Wintun identity changed during startup");
        // A client outside our instance-mutex protocol must not lose an active
        // data plane either. Reserve the driver session before PnP removal.
        session = WintunStartSession(adapter, WINTUN_MIN_RING_CAPACITY);
        if (!session) fail("WintunStartSession(existing interface)");
    }
};
bool absent(DWORD error) {
    return error == ERROR_NOT_FOUND || error == ERROR_FILE_NOT_FOUND || error == ERROR_INVALID_PARAMETER;
}
}
void reclaim_adapter(std::string_view alias, HANDLE stop) {
    if (alias.empty()) throw std::runtime_error("Adapter reclaim requires a nonempty interface name");
    check_stop(stop);
    const auto name = widen(alias);
    NET_LUID luid{};
    auto error = ConvertInterfaceAliasToLuid(name.c_str(), &luid);
    if (absent(error)) return;
    if (error) fail("Find existing adapter", error);
    GUID guid{};
    error = ConvertInterfaceLuidToGuid(&luid, &guid);
    if (error) fail("Identify existing adapter", error);
    WintunLogger logger;
    Devices devices;
    for (DWORD i = 0;; ++i) {
        check_stop(stop);
        SP_DEVINFO_DATA device{}; device.cbSize = sizeof(device);
        if (!SetupDiEnumDeviceInfo(devices.handle, i, &device)) {
            error = GetLastError();
            if (error == ERROR_NO_MORE_ITEMS) break;
            fail("Enumerate existing network device", error);
        }
        if (!device_guid(devices.handle, device, guid)) continue;
        require_wintun(devices.handle, device);
        ULONG status = 0, problem = 0;
        const auto result = CM_Get_DevNode_Status(&status, &problem, device.DevInst, 0);
        if (result != CR_SUCCESS) fail("Read existing Wintun device status", CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE));
        IdleSession idle;
        // A disabled device cannot have an active session and need not be
        // enabled just to remove it. Do not change any other device's state.
        if (!(status & DN_HAS_PROBLEM) || problem != CM_PROB_DISABLED) idle.open(name.c_str(), luid);
        check_stop(stop);
        SP_DEVINSTALL_PARAMS_W params{}; params.cbSize = sizeof(params);
        if (!SetupDiGetDeviceInstallParamsW(devices.handle, &device, &params))
            fail("Read existing Wintun installation state");
        if (params.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART))
            fail("Existing Wintun requires a Windows restart", ERROR_SUCCESS_REBOOT_REQUIRED);
        params.Flags |= DI_QUIETINSTALL;
        if (!SetupDiSetDeviceInstallParamsW(devices.handle, &device, &params))
            fail("Set quiet Wintun removal");
        SP_REMOVEDEVICE_PARAMS remove{};
        remove.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        remove.ClassInstallHeader.InstallFunction = DIF_REMOVE;
        remove.Scope = DI_REMOVEDEVICE_GLOBAL;
        if (!SetupDiSetClassInstallParamsW(devices.handle, &device, &remove.ClassInstallHeader, sizeof(remove)) ||
            !SetupDiCallClassInstaller(DIF_REMOVE, devices.handle, &device))
            fail("Remove idle Wintun adapter");
        if (!SetupDiGetDeviceInstallParamsW(devices.handle, &device, &params))
            fail("Read Wintun removal result");
        if (params.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART))
            fail("Remove idle Wintun adapter (Windows restart required)", ERROR_SUCCESS_REBOOT_REQUIRED);
        // Check the captured GUID, never a fresh name lookup which could refer
        // to a replacement device. Finish removal before route/DNS snapshots.
        const auto deadline = now_ms() + 15000;
        for (;;) {
            NET_LUID remaining{};
            error = ConvertInterfaceGuidToLuid(&guid, &remaining);
            if (absent(error)) break;
            if (error) fail("Confirm idle Wintun removal", error);
            if (now_ms() >= deadline) fail("Wait for idle Wintun removal", ERROR_TIMEOUT);
            wait_interruptible(stop, 50);
        }
        log("Reclaimed idle Wintun adapter: " + std::string(alias));
        return;
    }
    fail("Find existing Wintun device by interface GUID", ERROR_NOT_FOUND);
}
}
