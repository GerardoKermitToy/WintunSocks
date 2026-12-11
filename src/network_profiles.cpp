#include "network_profiles.hpp"
#include "shutdown.hpp"
#include <netlistmgr.h>
#include <wrl/client.h>
#include <algorithm>
#include <optional>

namespace ws {
namespace {
using Microsoft::WRL::ComPtr;
constexpr wchar_t network_list_path[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList";
constexpr wchar_t profiles_path[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles";
constexpr wchar_t signatures_path[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Unmanaged";
constexpr wchar_t managed_path[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures\\Managed";

class Key {
    HKEY value_ = nullptr;
public:
    explicit Key(const wchar_t* path, REGSAM access = KEY_READ) {
        const auto error = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, access | KEY_WOW64_64KEY, &value_);
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND && error)
            fail("Open NetworkList registry key", error);
    }
    ~Key() { if (value_) RegCloseKey(value_); }
    HKEY get() const { return value_; }
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
};
std::vector<std::wstring> subkeys(const wchar_t* path) {
    Key key(path);
    std::vector<std::wstring> result;
    if (!key.get()) return result;
    for (DWORD index = 0;; ++index) {
        wchar_t name[256]{};
        DWORD size = static_cast<DWORD>(std::size(name));
        const auto error = RegEnumKeyExW(key.get(), index, name, &size, nullptr, nullptr, nullptr, nullptr);
        if (error == ERROR_NO_MORE_ITEMS) return result;
        if (error) fail("Enumerate NetworkList registry keys", error);
        result.emplace_back(name, size);
    }
}
bool contains_name(const std::vector<std::wstring>& names, const std::wstring& name) {
    return std::any_of(names.begin(), names.end(), [&](const auto& old) { return _wcsicmp(old.c_str(), name.c_str()) == 0; });
}
std::wstring guid_text(const GUID& guid) {
    wchar_t text[39]{};
    if (!StringFromGUID2(guid, text, static_cast<int>(std::size(text))))
        throw std::runtime_error("Cannot format NetworkList GUID");
    return text;
}
std::optional<GUID> signature_profile(const wchar_t* parent, const std::wstring& name) {
    const auto path = std::wstring(parent) + L"\\" + name;
    Key key(path.c_str());
    if (!key.get()) return {};
    wchar_t text[39]{};
    DWORD size = sizeof(text);
    const auto error = RegGetValueW(key.get(), nullptr, L"ProfileGuid", RRF_RT_REG_SZ, nullptr, text, &size);
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_UNSUPPORTED_TYPE || error == ERROR_MORE_DATA) return {};
    if (error) fail("Read signature ProfileGuid", error);
    GUID guid{};
    if (FAILED(CLSIDFromString(text, &guid))) return {};
    return guid;
}
void remove_subkey(const wchar_t* parent, const std::wstring& name) {
    Key key(parent, KEY_READ | KEY_WRITE | DELETE);
    if (!key.get()) return;
    const auto error = RegDeleteTreeW(key.get(), name.c_str());
    if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND && error)
        fail("Remove owned NetworkList key", error);
}
void check_hresult(HRESULT status, const char* operation) {
    if (FAILED(status)) fail(operation, static_cast<DWORD>(status));
}
class NetworkList {
public:
    ComPtr<INetworkListManager> manager;
    NetworkList() {
        check_hresult(CoInitializeEx(nullptr, COINIT_MULTITHREADED), "CoInitializeEx(NetworkList)");
        try {
            check_hresult(CoCreateInstance(CLSID_NetworkListManager, nullptr, CLSCTX_ALL,
                IID_PPV_ARGS(&manager)), "Create Network List Manager");
        } catch (...) { CoUninitialize(); throw; }
    }
    ~NetworkList() { manager.Reset(); CoUninitialize(); }
    NetworkList(const NetworkList&) = delete;
    NetworkList& operator=(const NetworkList&) = delete;
};
bool exclusive_network(INetwork* network, const GUID& adapter) {
    ComPtr<IEnumNetworkConnections> connections;
    check_hresult(network->GetNetworkConnections(&connections), "Read network profile connections");
    for (;;) {
        ComPtr<INetworkConnection> connection;
        ULONG count = 0;
        check_hresult(connections->Next(1, &connection, &count), "Enumerate profile connections");
        if (!count) return true;
        GUID id{};
        check_hresult(connection->GetAdapterId(&id), "Read profile adapter GUID");
        // Even a disconnected association to another adapter prevents deletion.
        if (!IsEqualGUID(id, adapter)) return false;
    }
}
bool network_inactive(INetworkListManager* manager, const GUID& id, const GUID& adapter) {
    ComPtr<INetwork> network;
    const auto status = manager->GetNetwork(id, &network);
    if (status == E_INVALIDARG || status == HRESULT_FROM_WIN32(ERROR_NOT_FOUND)) return true;
    check_hresult(status, "Find owned network profile");
    if (!network || !exclusive_network(network.Get(), adapter)) return false;
    VARIANT_BOOL connected = VARIANT_TRUE;
    check_hresult(network->get_IsConnected(&connected), "Check owned network profile connectivity");
    return connected == VARIANT_FALSE;
}
std::optional<std::wstring> string_value(const wchar_t* parent, const std::wstring& name, const wchar_t* value) {
    const auto path = std::wstring(parent) + L"\\" + name;
    Key key(path.c_str());
    if (!key.get()) return {};
    wchar_t text[1024]{};
    DWORD size = sizeof(text);
    const auto error = RegGetValueW(key.get(), nullptr, value, RRF_RT_REG_SZ, nullptr, text, &size);
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_UNSUPPORTED_TYPE || error == ERROR_MORE_DATA) return {};
    if (error) fail("Read NetworkList string", error);
    return std::wstring(text);
}
bool legacy_profile(const std::wstring& name, std::wstring_view alias) {
    const auto profile = string_value(profiles_path, name, L"ProfileName");
    const auto description = string_value(profiles_path, name, L"Description");
    if (!profile || !description || !matches_adapter_profile(*profile, *description, alias)) return false;
    const auto path = std::wstring(profiles_path) + L"\\" + name;
    Key key(path.c_str());
    if (!key.get()) return false;
    DWORD category = 2, size = sizeof(category);
    const auto error = RegGetValueW(key.get(), nullptr, L"Category", RRF_RT_REG_DWORD, nullptr, &category, &size);
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_UNSUPPORTED_TYPE) return false;
    if (error) fail("Read network profile category", error);
    return category != 2;
}
bool absent_adapter(const GUID& adapter) {
    NET_LUID luid{};
    const auto error = ConvertInterfaceGuidToLuid(&adapter, &luid);
    if (!error) return false; // Includes existing, disabled and hidden interfaces.
    if (error != ERROR_FILE_NOT_FOUND && error != ERROR_NOT_FOUND && error != ERROR_INVALID_PARAMETER)
        fail("Check stale profile adapter", error);
    return true;
}
bool stale_network(INetworkListManager* manager, const GUID& id) {
    ComPtr<INetwork> network;
    const auto status = manager->GetNetwork(id, &network);
    if (status == E_INVALIDARG || status == HRESULT_FROM_WIN32(ERROR_NOT_FOUND)) return true;
    check_hresult(status, "Find stale network profile");
    if (!network) return false;
    VARIANT_BOOL connected = VARIANT_TRUE;
    check_hresult(network->get_IsConnected(&connected), "Check stale profile connectivity");
    if (connected != VARIANT_FALSE) return false;
    ComPtr<IEnumNetworkConnections> connections;
    check_hresult(network->GetNetworkConnections(&connections), "Read stale profile connections");
    for (;;) {
        ComPtr<INetworkConnection> connection;
        ULONG count = 0;
        check_hresult(connections->Next(1, &connection, &count), "Enumerate stale profile connections");
        if (!count) return true;
        GUID adapter{};
        check_hresult(connection->GetAdapterId(&adapter), "Read stale profile adapter GUID");
        if (!absent_adapter(adapter)) return false;
    }
}
std::optional<std::vector<std::wstring>> legacy_signatures(const GUID& profile, std::wstring_view alias) {
    for (const auto& name : subkeys(managed_path)) {
        const auto id = signature_profile(managed_path, name);
        if (id && IsEqualGUID(*id, profile)) return {};
    }
    std::vector<std::wstring> result;
    for (const auto& name : subkeys(signatures_path)) {
        const auto id = signature_profile(signatures_path, name);
        if (!id || !IsEqualGUID(*id, profile)) continue;
        const auto description = string_value(signatures_path, name, L"Description");
        const auto first = string_value(signatures_path, name, L"FirstNetwork");
        if (!description || !first || *description != alias || *first != alias) return {};
        result.push_back(name);
    }
    // Without a matching signature, a legacy display name alone is not proof
    // of ownership. Preserve ambiguous records instead of guessing.
    if (result.empty()) return {};
    std::sort(result.begin(), result.end());
    return result;
}
}
bool matches_adapter_profile(std::wstring_view profile, std::wstring_view description, std::wstring_view alias) {
    if (alias.empty() || description != alias || !profile.starts_with(alias)) return false;
    auto suffix = profile.substr(alias.size());
    if (suffix.empty()) return true;
    if (suffix.size() < 2 || suffix.front() != L' ') return false;
    suffix.remove_prefix(1);
    return std::all_of(suffix.begin(), suffix.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
}
void cleanup_stale_network_profiles(std::string_view adapter_alias) noexcept {
    try {
        const auto alias = widen(adapter_alias);
        // An existing same-name interface does not make every old profile active.
        // Check each candidate's actual NLM connections instead of skipping all.
        // Avoid COM startup entirely when no profile has our legacy identity.
        std::vector<std::wstring> candidates;
        for (const auto& name : subkeys(profiles_path))
            if (legacy_profile(name, alias)) candidates.push_back(name);
        if (candidates.empty()) return;
        NetworkList list;
        for (const auto& name : candidates) {
            if (shutdown_cleanup_deadline()) return;
            GUID profile{};
            if (FAILED(CLSIDFromString(name.c_str(), &profile))) continue;
            const auto signatures = legacy_signatures(profile, alias);
            if (!signatures || !stale_network(list.manager.Get(), profile)) continue;
            // Revalidate immediately before deleting. Any active association,
            // managed signature, renamed profile or changed signature is unsafe.
            if (!legacy_profile(name, alias) || !stale_network(list.manager.Get(), profile) ||
                legacy_signatures(profile, alias) != signatures) continue;
            for (const auto& signature : *signatures) {
                const auto id = signature_profile(signatures_path, signature);
                if (!id || !IsEqualGUID(*id, profile))
                    throw std::runtime_error("Stale signature identity changed; stopping cleanup");
                remove_subkey(signatures_path, signature);
            }
            remove_subkey(profiles_path, name);
            log("[PASS] Removed stale NetworkList profile " + utf8(name) + " and " +
                std::to_string(signatures->size()) + " unmanaged signature(s) for " + std::string(adapter_alias));
        }
    } catch (const std::exception& error) {
        log(std::string("[WARN] Stale NetworkList cleanup: ") + error.what());
    }
}
struct NetworkProfiles::Impl {
    std::vector<std::wstring> original_profiles;
    std::vector<std::wstring> original_signatures;
    bool snapshot_valid = false;
    std::vector<GUID> owned;
    GUID adapter{};
    bool attached = false;
    bool warned = false;
    HKEY watch_key = nullptr;
    HANDLE changed = nullptr;
    ~Impl() {
        // Cancel the native watch before its event disappears. Adapter outlives
        // the bridge's joined thread-pool wait on this event.
        if (watch_key) RegCloseKey(watch_key);
        if (changed) CloseHandle(changed);
    }
    void arm() {
        ResetEvent(changed);
        const auto error = RegNotifyChangeKeyValue(watch_key, TRUE,
            REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC, changed, TRUE);
        if (error) {
            RegCloseKey(std::exchange(watch_key, nullptr));
            ResetEvent(changed); // a disabled optional watch must not spin
            fail("Watch NetworkList changes", error);
        }
    }
};
NetworkProfiles::NetworkProfiles() : impl_(std::make_unique<Impl>()) {
    try {
        impl_->original_profiles = subkeys(profiles_path);
        impl_->original_signatures = subkeys(signatures_path);
        impl_->snapshot_valid = true;
        const auto error = RegOpenKeyExW(HKEY_LOCAL_MACHINE, network_list_path, 0,
            KEY_NOTIFY | KEY_WOW64_64KEY, &impl_->watch_key);
        if (error) fail("Open NetworkList change notifications", error);
        impl_->changed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!impl_->changed) {
            RegCloseKey(std::exchange(impl_->watch_key, nullptr));
            fail("CreateEvent(NetworkList changes)");
        }
        impl_->arm();
    } catch (const std::exception& error) {
        // Without a baseline, do not guess which records are ours. Housekeeping
        // is optional and must not prevent a usable adapter from starting.
        log(std::string("[WARN] Network profile tracking initialization: ") + error.what());
    }
}
NetworkProfiles::~NetworkProfiles() = default;
HANDLE NetworkProfiles::event() const noexcept { return impl_->watch_key ? impl_->changed : nullptr; }
void NetworkProfiles::capture(const NET_LUID& luid, bool force) noexcept {
    try {
        if (!impl_->snapshot_valid) return;
        const bool changed = impl_->watch_key && WaitForSingleObject(impl_->changed, 0) == WAIT_OBJECT_0;
        if (!force && !changed) return;
        // Arm before enumeration so edits racing capture are not lost. No
        // timer, COM enumeration or registry scan runs while nothing changes.
        if (changed) impl_->arm();
        GUID adapter{};
        const auto error = ConvertInterfaceLuidToGuid(&luid, &adapter);
        if (error) fail("Get Wintun GUID for network profile tracking", error);
        if (impl_->attached && !IsEqualGUID(adapter, impl_->adapter))
            throw std::runtime_error("Network profile tracker may not change its adapter GUID");
        impl_->adapter = adapter;
        impl_->attached = true;
        NetworkList list;
        ComPtr<IEnumNetworkConnections> connections;
        check_hresult(list.manager->GetNetworkConnections(&connections), "Read Network List connections");
        for (;;) {
            ComPtr<INetworkConnection> connection;
            ULONG count = 0;
            check_hresult(connections->Next(1, &connection, &count), "Enumerate Network List connections");
            if (!count) break;
            GUID id{};
            check_hresult(connection->GetAdapterId(&id), "Read Network List adapter GUID");
            if (!IsEqualGUID(adapter, id)) continue;
            ComPtr<INetwork> network;
            check_hresult(connection->GetNetwork(&network), "Get Wintun network profile");
            check_hresult(network->GetNetworkId(&id), "Read Wintun network profile GUID");
            if (contains_name(impl_->original_profiles, guid_text(id)) || !exclusive_network(network.Get(), adapter)) continue;
            if (std::none_of(impl_->owned.begin(), impl_->owned.end(), [&](const auto& old) { return IsEqualGUID(old, id); })) {
                impl_->owned.push_back(id);
                char ascii[39]{};
                const auto text = guid_text(id);
                WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, ascii, sizeof(ascii), nullptr, nullptr);
                log("Tracking newly created Wintun network profile " + std::string(ascii));
            }
        }
    } catch (const std::exception& error) {
        if (!impl_->warned) { impl_->warned = true; log(std::string("[WARN] Network profile tracking: ") + error.what()); }
    }
}
void NetworkProfiles::cleanup() noexcept {
    try {
        if (!impl_->attached || impl_->owned.empty()) return;
        // WintunCloseAdapter triggers asynchronous PnP removal. Never erase a
        // profile while the interface still exists or NLM considers it active.
        CleanupBudget removal(15000);
        CleanupBudget housekeeping;
        if (housekeeping.expired()) return;
        NET_LUID existing{};
        DWORD error = NO_ERROR;
        do {
            if (removal.expired()) break;
            error = ConvertInterfaceGuidToLuid(&impl_->adapter, &existing);
            if (error) break;
            removal.pause();
        } while (!removal.expired());
        if (!error) throw std::runtime_error("Wintun is still present; preserving its network profiles");
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_NOT_FOUND && error != ERROR_INVALID_PARAMETER)
            fail("Confirm Wintun removal before profile cleanup", error);
        if (housekeeping.expired()) return;
        NetworkList list;
        for (const auto& profile : impl_->owned) {
            if (housekeeping.expired()) return;
            const auto name = guid_text(profile);
            if (contains_name(impl_->original_profiles, name)) continue;
            CleanupBudget disconnect(5000);
            bool inactive = false;
            do {
                if (disconnect.expired()) break;
                inactive = network_inactive(list.manager.Get(), profile, impl_->adapter);
                if (inactive) break;
                disconnect.pause();
            } while (!disconnect.expired());
            if (housekeeping.expired()) return;
            if (!inactive) { log("[WARN] Network profile still active/shared; preserved"); continue; }
            // Domain-managed profiles and pre-existing signature keys are never
            // removed, even if Windows has reassigned one to this new profile.
            bool safe = true;
            for (const auto& signature : subkeys(managed_path)) {
                const auto reference = signature_profile(managed_path, signature);
                if (reference && IsEqualGUID(*reference, profile)) safe = false;
            }
            std::vector<std::wstring> signatures;
            for (const auto& signature : subkeys(signatures_path)) {
                const auto reference = signature_profile(signatures_path, signature);
                if (!reference || !IsEqualGUID(*reference, profile)) continue;
                if (contains_name(impl_->original_signatures, signature)) safe = false;
                signatures.push_back(signature);
            }
            if (housekeeping.expired()) return;
            if (!safe) { log("[WARN] Network profile has a managed/pre-existing signature; preserved"); continue; }
            for (const auto& signature : signatures) {
                if (housekeeping.expired()) return;
                const auto reference = signature_profile(signatures_path, signature);
                if (!reference || !IsEqualGUID(*reference, profile))
                    throw std::runtime_error("Signature ProfileGuid changed during cleanup; stopping");
                remove_subkey(signatures_path, signature);
            }
            if (housekeeping.expired()) return;
            remove_subkey(profiles_path, name);
            log("[PASS] Removed owned NetworkList profile and " + std::to_string(signatures.size()) + " unmanaged signature(s)");
        }
    } catch (const std::exception& error) {
        log(std::string("[WARN] Network profile cleanup: ") + error.what());
    }
}
}
