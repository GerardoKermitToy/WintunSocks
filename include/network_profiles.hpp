#pragma once
#include "common.hpp"
#include <iphlpapi.h>
#include <memory>

namespace ws {
// Legacy profiles use the exact adapter alias, optionally followed by a Windows
// numeric suffix. Never treat arbitrary Wintun/VPN profiles as ours.
bool matches_adapter_profile(std::wstring_view profile, std::wstring_view description, std::wstring_view alias);
// Clean this alias's stale profiles before the registry snapshot and adapter
// creation, even if a same-name interface exists; preserve live associations.
void cleanup_stale_network_profiles(std::string_view adapter_alias) noexcept;
// Snapshot before adapter creation; only newly created, exclusively associated
// NLA profiles may be removed. Pre-existing profiles/signatures are preserved.
class NetworkProfiles {
    struct Impl;
    std::unique_ptr<Impl> impl_;
public:
    NetworkProfiles();
    ~NetworkProfiles();
    NetworkProfiles(const NetworkProfiles&) = delete;
    NetworkProfiles& operator=(const NetworkProfiles&) = delete;
    HANDLE event() const noexcept;
    void capture(const NET_LUID& luid, bool force = false) noexcept;
    void cleanup() noexcept;
};
}
