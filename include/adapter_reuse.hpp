#pragma once
#include "common.hpp"

namespace ws {
// Validate the complete REG_MULTI_SZ, accepting only an exact Wintun hardware ID.
bool wintun_hardware_ids(std::span<const wchar_t> ids);
// Requires ownership of Global\WintunSocks.Instance.<lowercase-alias>.
// Remove only an idle Wintun with this exact interface identity, before DNS and
// routing snapshots. The normal Adapter lifecycle then creates a clean device.
void reclaim_adapter(std::string_view alias, HANDLE stop = nullptr);
}
