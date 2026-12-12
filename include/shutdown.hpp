#pragma once
#include "common.hpp"
#include <memory>

namespace ws {
class ShutdownRequested : public std::runtime_error {
public:
    ShutdownRequested() : std::runtime_error("Shutdown requested") {}
};
// Stable machine-wide name containing the exact adapter alias. External
// controllers open with EVENT_MODIFY_STATE, SetEvent, then CloseHandle.
// Newly created named events allow SYSTEM, Administrators and the owner;
// observer-created events retain their original permissions.
std::wstring shutdown_event_name(std::string_view adapter_alias);
// Readiness notification. Observers may create a manual-reset, unsignaled
// event before startup, then wait with SYNCHRONIZE access.
std::wstring completed_event_name(std::string_view adapter_alias);
// One controller per process. Its lifetime must enclose all network resources.
// A hidden TOP-LEVEL window receives shutdown/logoff broadcasts in both builds.
class Shutdown {
    struct Impl;
    std::unique_ptr<Impl> impl_;
public:
    explicit Shutdown(bool console);
    // Claim the interface before DNS, profile cleanup or adapter creation.
    // A machine-wide mutex excludes another owner through all network cleanup.
    // Create/reuse and reset both manual-reset events under that lock; Stop
    // requests from this point also cancel setup. Retained handles are allowed.
    void claim_adapter(std::string_view adapter_alias);
    // Signal readiness only after all setup has succeeded. Requires a claim;
    // normal destruction resets readiness before releasing the instance lock.
    void publish_completed();
    ~Shutdown();
    Shutdown(const Shutdown&) = delete;
    Shutdown& operator=(const Shutdown&) = delete;
    HANDLE event() const noexcept;
    bool requested() const noexcept;
    void check() const;
};
void check_stop(HANDLE stop);
// Keep a recoverable setup/housekeeping failure local to that operation.
// Cancellation and exhausted process memory are not optional API failures.
template<class Operation>
bool try_network_setup(std::string_view description, Operation&& operation, HANDLE stop = nullptr) {
    check_stop(stop);
    try {
        std::forward<Operation>(operation)();
        check_stop(stop);
        return true;
    } catch (const ShutdownRequested&) { throw; }
    catch (const std::bad_alloc&) { throw; }
    catch (const std::exception& error) { warn(description, error.what()); }
    check_stop(stop);
    return false;
}
void wait_interruptible(HANDLE stop, DWORD milliseconds);
// Nonzero only for a time-limited OS/window-close notification. Optional
// profile housekeeping must not consume the time needed to remove the adapter.
uint64_t shutdown_cleanup_deadline() noexcept;
// Re-read the global limit on every call: shutdown may arrive AFTER ordinary
// cleanup has already started with its longer, local timeout.
class CleanupBudget {
    uint64_t deadline_;
public:
    explicit CleanupBudget(DWORD milliseconds = INFINITE) noexcept;
    DWORD remaining() const noexcept;
    bool expired() const noexcept { return remaining() == 0; }
    void pause(DWORD milliseconds = 100) const noexcept;
};
// Diagnostic network checks must not fail graceful shutdown when network
// services disappear during a check. Real startup/configuration errors remain
// errors; use this only for teardown-time diagnostics.
template<class Check>
void check_unless_shutting_down(Check&& check) {
    if (shutdown_cleanup_deadline()) return;
    try { std::forward<Check>(check)(); }
    catch (...) { if (!shutdown_cleanup_deadline()) throw; }
}
}
