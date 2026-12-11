#pragma once
#include "wintun_imports.hpp"

namespace ws {
void remove_adapter_by_name(LPCWSTR name);
struct AdapterCreateApi {
    WINTUN_CREATE_ADAPTER_FUNC* create = WintunCreateAdapter;
    void (*remove)(LPCWSTR) = remove_adapter_by_name;
};
// Create first. On failure, remove the same-name Wintun and create again.
// The caller holds the per-alias instance mutex. No preflight checks or timers.
WINTUN_ADAPTER_HANDLE create_adapter(LPCWSTR name, AdapterCreateApi api = {});
}
