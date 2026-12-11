#include "network.hpp"
#include "shutdown.hpp"
#include <devguid.h>
#include <netcfgx.h>
#include <wrl/client.h>

namespace ws {
namespace {
using Microsoft::WRL::ComPtr;
void check_hresult(HRESULT status, std::string_view operation) {
    if (FAILED(status)) fail(operation, static_cast<DWORD>(status));
    if (status == NETCFG_S_REBOOT)
        log(std::string(operation) + ": Windows reports that a restart is required; continuing with the current adapter");
}
class ComApartment {
public:
    ComApartment() { check_hresult(CoInitializeEx(nullptr, COINIT_MULTITHREADED), "CoInitializeEx(bindings)"); }
    ~ComApartment() { CoUninitialize(); }
    ComApartment(const ComApartment&) = delete;
    ComApartment& operator=(const ComApartment&) = delete;
};
class ComString {
public:
    LPWSTR value = nullptr;
    ~ComString() { CoTaskMemFree(value); }
    ComString() = default;
    ComString(const ComString&) = delete;
    ComString& operator=(const ComString&) = delete;
};
class NetConfiguration {
    ComPtr<INetCfgLock> lock_;
    bool locked_ = false;
    bool initialized_ = false;
public:
    ComPtr<INetCfg> config;
    void initialize(HANDLE stop) {
        check_stop(stop);
        check_hresult(CoCreateInstance(CLSID_CNetCfg, nullptr, CLSCTX_INPROC_SERVER,
            IID_PPV_ARGS(&config)), "Create network configuration");
        check_hresult(config.As(&lock_), "Get network configuration lock");
        ComString owner;
        const auto status = lock_->AcquireWriteLock(0, L"wintun-socks adapter configuration", &owner.value);
        check_hresult(status, "Acquire network configuration lock");
        if (status != S_OK) throw std::runtime_error("Network configuration is busy; skipping optional binding changes");
        locked_ = true;
        check_stop(stop);
        check_hresult(config->Initialize(nullptr), "Initialize network configuration");
        initialized_ = true;
    }
    ~NetConfiguration() {
        if (initialized_) config->Uninitialize();
        if (locked_) lock_->ReleaseWriteLock();
    }
    NetConfiguration() = default;
    NetConfiguration(const NetConfiguration&) = delete;
    NetConfiguration& operator=(const NetConfiguration&) = delete;
};
ComPtr<INetCfgComponent> find_adapter(INetCfg* config, const GUID& guid) {
    ComPtr<IEnumNetCfgComponent> adapters;
    check_hresult(config->EnumComponents(&GUID_DEVCLASS_NET, &adapters), "Enumerate network adapters");
    for (;;) {
        ComPtr<INetCfgComponent> adapter;
        ULONG count = 0;
        check_hresult(adapters->Next(1, &adapter, &count), "Read network adapter");
        if (!count) break;
        GUID candidate{};
        check_hresult(adapter->GetInstanceGuid(&candidate), "Read network adapter GUID");
        if (IsEqualGUID(candidate, guid)) return adapter;
    }
    throw std::runtime_error("Created Wintun GUID was not found in network configuration");
}
void configure_paths(INetCfg* config, const GUID& guid, bool ipv6, HANDLE stop) {
    check_stop(stop);
    auto adapter = find_adapter(config, guid);
    ComPtr<INetCfgComponentBindings> bindings;
    check_hresult(adapter.As(&bindings), "Get Wintun bindings");
    ComPtr<IEnumNetCfgBindingPath> paths;
    check_hresult(bindings->EnumBindingPaths(EBP_ABOVE, &paths), "Enumerate Wintun binding paths");
    for (;;) {
        check_stop(stop);
        ComPtr<INetCfgBindingPath> path;
        ULONG count = 0;
        check_hresult(paths->Next(1, &path, &count), "Read Wintun binding path");
        if (!count) break;
        ComPtr<INetCfgComponent> owner;
        check_hresult(path->GetOwner(&owner), "Get binding owner");
        ComString id;
        check_hresult(owner->GetId(&id.value), "Get binding component ID");
        if (!id.value) throw std::runtime_error("Binding component has no ID");
        const bool is_ipv4 = _wcsicmp(id.value, L"ms_tcpip") == 0;
        const bool is_ipv6 = _wcsicmp(id.value, L"ms_tcpip6") == 0;
        const bool keep = is_ipv4 || (ipv6 && is_ipv6);
        const auto enabled = path->IsEnabled();
        check_hresult(enabled, "Read Wintun binding state");
        if ((enabled == S_OK) == keep) continue;
        check_hresult(path->Enable(keep), "Change Wintun binding");
        char text[256]{};
        WideCharToMultiByte(CP_UTF8, 0, id.value, -1, text, sizeof(text), nullptr, nullptr);
        log(std::string("Wintun binding: ") + text + (keep ? " enabled" : " disabled"));
    }
}
}
void configure_ip_bindings(const NET_LUID& luid, bool ipv6, HANDLE stop) {
    check_stop(stop);
    GUID guid{};
    const auto error = ConvertInterfaceLuidToGuid(&luid, &guid);
    if (error) fail("ConvertInterfaceLuidToGuid(bindings)", error);
    ComApartment apartment;
    NetConfiguration settings;
    settings.initialize(stop);
    // EnumBindingPaths(EBP_ABOVE) is scoped to the exact adapter GUID.
    // No component is uninstalled or globally disabled.
    configure_paths(settings.config.Get(), guid, ipv6, stop);
    check_stop(stop);
    check_hresult(settings.config->Apply(), "Apply Wintun bindings");
    log(ipv6 ? "Wintun binding configuration requested: IPv4/IPv6 only" :
        "Wintun binding configuration requested: IPv4 only");
}
void disable_adapter_name_services(const NET_LUID& luid) {
    GUID guid{};
    auto error = ConvertInterfaceLuidToGuid(&luid, &guid);
    if (error) fail("ConvertInterfaceLuidToGuid(DNS settings)", error);
    DNS_INTERFACE_SETTINGS settings{};
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags = DNS_SETTING_REGISTRATION_ENABLED | DNS_SETTING_REGISTER_ADAPTER_NAME |
        DNS_SETTINGS_ENABLE_LLMNR | DNS_SETTINGS_QUERY_ADAPTER_NAME;
    // Only the flagged options are changed. Do not touch other interfaces,
    // DNS server lists or global DNS Client/NetBT/firewall services.
    error = SetInterfaceDnsSettings(guid, &settings);
    if (error) fail("SetInterfaceDnsSettings(Wintun)", error);
    log("Wintun DNS registration, adapter-name queries, LLMNR and mDNS disable requested");
}
}
