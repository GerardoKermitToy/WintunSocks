// Elevated live fixture: force the first create to fail, then use real native calls.
#include "adapter_reuse.hpp"
#include "network.hpp"
#include <iostream>

namespace {
unsigned attempts = 0;
WINTUN_ADAPTER_HANDLE WINAPI first_create_fails(LPCWSTR name, LPCWSTR type, const GUID* guid) {
    if (!attempts++) { SetLastError(ERROR_DEVICE_NOT_AVAILABLE); return nullptr; }
    return WintunCreateAdapter(name, type, guid);
}
}
int main(int argc, char** argv) {
    try {
        if (argc != 2) throw std::runtime_error("Usage: adapter-create-retry ADAPTER_NAME");
        ws::WintunLogger logger;
        const auto name = ws::widen(argv[1]);
        const auto adapter = ws::create_adapter(name.c_str(), {first_create_fails, ws::remove_adapter_by_name});
        WintunCloseAdapter(adapter);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
