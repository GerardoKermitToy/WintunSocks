#include "adapter_reuse.hpp"
#include "network.hpp"
#include <devguid.h>
#include <setupapi.h>
#include <array>
#include <cwchar>

namespace ws {
namespace {
// The existing Wintun device-name property, also used by WintunOpenAdapter.
constexpr DEVPROPKEY wintun_name = {
    {0x3361c968, 0x2f2e, 0x4660, {0xb4, 0x7e, 0x69, 0x9c, 0xdc, 0x4c, 0x32, 0xb9}}, 3};
struct Devices {
    HDEVINFO handle = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, L"SWD\\Wintun", nullptr, 0);
    Devices() { if (handle == INVALID_HANDLE_VALUE) fail("Enumerate Wintun adapters"); }
    ~Devices() { SetupDiDestroyDeviceInfoList(handle); }
};
void remove_adapter_by_name(LPCWSTR name) {
    Devices devices;
    for (DWORD i = 0;; ++i) {
        SP_DEVINFO_DATA device{}; device.cbSize = sizeof(device);
        if (!SetupDiEnumDeviceInfo(devices.handle, i, &device)) {
            const auto error = GetLastError();
            if (error == ERROR_NO_MORE_ITEMS) return;
            fail("Enumerate Wintun adapter", error);
        }
        std::array<wchar_t, MAX_ADAPTER_NAME> actual{};
        DEVPROPTYPE type = 0;
        if (!SetupDiGetDevicePropertyW(devices.handle, &device, &wintun_name, &type,
                reinterpret_cast<BYTE*>(actual.data()), sizeof(actual), nullptr, 0) ||
            type != DEVPROP_TYPE_STRING || _wcsicmp(actual.data(), name)) continue;
        SP_REMOVEDEVICE_PARAMS remove{};
        remove.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        remove.ClassInstallHeader.InstallFunction = DIF_REMOVE;
        remove.Scope = DI_REMOVEDEVICE_GLOBAL;
        if (!SetupDiSetClassInstallParamsW(devices.handle, &device, &remove.ClassInstallHeader, sizeof(remove)) ||
            !SetupDiCallClassInstaller(DIF_REMOVE, devices.handle, &device))
            fail("Remove existing Wintun adapter");
        return;
    }
}
}
WINTUN_ADAPTER_HANDLE create_adapter(LPCWSTR name) {
    auto adapter = WintunCreateAdapter(name, adapter_tunnel_type, nullptr);
    if (adapter) return adapter;
    try { remove_adapter_by_name(name); }
    catch (const std::exception& error) { log(std::string("Wintun removal: ") + error.what()); }
    adapter = WintunCreateAdapter(name, adapter_tunnel_type, nullptr);
    if (!adapter) fail("WintunCreateAdapter (administrator required)");
    return adapter;
}
}
