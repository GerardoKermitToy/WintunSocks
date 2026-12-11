#pragma once
#include "wintun_imports.hpp"

namespace ws {
// Create first. On failure, remove the same-name Wintun and create again.
// The caller holds the per-alias instance mutex. No preflight checks or timers.
WINTUN_ADAPTER_HANDLE create_adapter(LPCWSTR name);
}
