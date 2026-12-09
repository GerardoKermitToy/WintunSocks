#include "network.hpp"
#include "shutdown.hpp"
#include <wbemidl.h>
#include <wrl/client.h>

namespace ws {
namespace {
using Microsoft::WRL::ComPtr;

void check_hresult(HRESULT result, std::string_view operation) {
    if (FAILED(result)) fail(operation, static_cast<DWORD>(result));
}
class ComApartment {
public:
    ComApartment() { check_hresult(CoInitializeEx(nullptr, COINIT_MULTITHREADED), "CoInitializeEx(NetBIOS)"); }
    ~ComApartment() { CoUninitialize(); }
    ComApartment(const ComApartment&) = delete;
    ComApartment& operator=(const ComApartment&) = delete;
};
class Bstr {
    BSTR value_;
public:
    explicit Bstr(const wchar_t* text) : value_(SysAllocString(text)) {
        if (!value_) throw std::bad_alloc();
    }
    ~Bstr() { SysFreeString(value_); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    operator BSTR() const { return value_; }
};
class Variant {
public:
    VARIANT value{};
    ~Variant() { VariantClear(&value); }
    Variant() = default;
    Variant(const Variant&) = delete;
    Variant& operator=(const Variant&) = delete;
};
uint32_t wmi_uint32(IWbemClassObject* object, const wchar_t* property) {
    Variant result;
    check_hresult(object->Get(property, 0, &result.value, nullptr, nullptr), "Read WMI NetBIOS property");
    // CIM uint32 is normally represented by a signed VT_I4 in Automation.
    if (result.value.vt == VT_I4) return static_cast<uint32_t>(result.value.lVal);
    if (result.value.vt == VT_UI4) return result.value.ulVal;
    throw std::runtime_error("WMI NetBIOS numeric property has VARIANT type=" + std::to_string(result.value.vt) +
        "; cannot confirm NetBIOS is disabled");
}
ComPtr<IWbemClassObject> find_configuration(IWbemServices* services, BSTR query) {
    ComPtr<IEnumWbemClassObject> enumeration;
    check_hresult(services->ExecQuery(Bstr(L"WQL"), query,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumeration), "Query Wintun WMI configuration");
    ComPtr<IWbemClassObject> result;
    ULONG count = 0;
    const auto status = enumeration->Next(1000, 1, &result, &count);
    check_hresult(status, "Enumerate Wintun WMI configuration");
    if (!count) return {};
    return result;
}
void set_disabled(IWbemServices* services, IWbemClassObject* configuration) {
    ComPtr<IWbemClassObject> definition, input_definition, input;
    check_hresult(services->GetObject(Bstr(L"Win32_NetworkAdapterConfiguration"), 0, nullptr,
        &definition, nullptr), "Get WMI adapter class");
    const Bstr method(L"SetTcpipNetbios");
    check_hresult(definition->GetMethod(method, 0, &input_definition, nullptr), "Get SetTcpipNetbios method");
    check_hresult(input_definition->SpawnInstance(0, &input), "Create SetTcpipNetbios parameters");
    Variant disabled;
    disabled.value.vt = VT_I4;
    disabled.value.lVal = 2;
    check_hresult(input->Put(L"TcpipNetbiosOptions", 0, &disabled.value, 0), "Set NetBIOS disabled parameter");
    Variant path;
    check_hresult(configuration->Get(L"__PATH", 0, &path.value, nullptr, nullptr), "Get Wintun WMI object path");
    if (path.value.vt != VT_BSTR || !path.value.bstrVal || !SysStringLen(path.value.bstrVal))
        throw std::runtime_error("Wintun WMI object path is unavailable");
    ComPtr<IWbemClassObject> output;
    check_hresult(services->ExecMethod(path.value.bstrVal, method, 0, nullptr, input.Get(),
        &output, nullptr), "SetTcpipNetbios(Wintun)");
    if (!output) throw std::runtime_error("SetTcpipNetbios returned no result");
    const auto result = wmi_uint32(output.Get(), L"ReturnValue");
    if (result == 1) throw std::runtime_error("Disabling NetBIOS requires a Windows restart; refusing to start the bridge");
    if (result != 0) throw std::runtime_error("SetTcpipNetbios(Wintun) failed, WMI return code=" + std::to_string(result));
}
}
void disable_netbios(const NET_LUID& luid, HANDLE stop) {
    check_stop(stop);
    GUID guid{};
    DWORD error = ConvertInterfaceLuidToGuid(&luid, &guid);
    if (error) fail("ConvertInterfaceLuidToGuid(NetBIOS)", error);
    NET_IFINDEX index = 0;
    error = ConvertInterfaceLuidToIndex(&luid, &index);
    if (error) fail("ConvertInterfaceLuidToIndex(NetBIOS)", error);
    wchar_t guid_text[39]{};
    if (!StringFromGUID2(guid, guid_text, static_cast<int>(std::size(guid_text))))
        throw std::runtime_error("Cannot format Wintun GUID for NetBIOS configuration");
    // Never use an unfiltered adapter enumeration for a configuration change.
    // Match both the freshly created interface's GUID and its interface index.
    const Bstr query((std::wstring(L"SELECT * FROM Win32_NetworkAdapterConfiguration WHERE SettingID = '") +
        guid_text + L"' AND IPEnabled = TRUE AND InterfaceIndex = " + std::to_wstring(index)).c_str());
    ComApartment apartment;
    const auto security = CoInitializeSecurity(nullptr, -1, nullptr, nullptr,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    if (security != RPC_E_TOO_LATE) check_hresult(security, "CoInitializeSecurity(NetBIOS)");
    ComPtr<IWbemLocator> locator;
    check_hresult(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(&locator)), "Create WMI locator");
    ComPtr<IWbemServices> services;
    check_hresult(locator->ConnectServer(Bstr(L"ROOT\\CIMV2"), nullptr, nullptr, nullptr, 0,
        nullptr, nullptr, &services), "Connect to local WMI(NetBIOS)");
    check_hresult(CoSetProxyBlanket(services.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE), "Set WMI proxy security");
    // Newly created adapters can take a moment to appear in the WMI provider.
    ComPtr<IWbemClassObject> configuration;
    const auto discovery_deadline = now_ms() + 10000;
    do {
        check_stop(stop);
        configuration = find_configuration(services.Get(), query);
        if (configuration) break;
        wait_interruptible(stop, 100);
    } while (now_ms() < discovery_deadline);
    if (!configuration) throw std::runtime_error("Wintun configuration did not appear in WMI; cannot disable NetBIOS");
    if (wmi_uint32(configuration.Get(), L"TcpipNetbiosOptions") != 2)
        set_disabled(services.Get(), configuration.Get());
    // A successful method return alone is insufficient: read a fresh instance.
    const auto verification_deadline = now_ms() + 5000;
    do {
        check_stop(stop);
        configuration = find_configuration(services.Get(), query);
        if (configuration && wmi_uint32(configuration.Get(), L"TcpipNetbiosOptions") == 2) {
            log("[PASS] NetBIOS over TCP/IP disabled on Wintun ifIndex=" + std::to_string(index) +
                " (TcpipNetbiosOptions=2)");
            return;
        }
        wait_interruptible(stop, 100);
    } while (now_ms() < verification_deadline);
    throw std::runtime_error("Could not verify TcpipNetbiosOptions=2 on Wintun; refusing to start the bridge");
}
}
