#pragma once
#include "common.hpp"
#include "resolver.hpp"
#include <memory>

namespace ws {
// Windows 11 socket-state notifications. One IOCP handles all sockets plus
// thread-pool notifications for the Wintun/stop events. No polling thread and
// no wait-handle-per-flow/WaitForMultipleObjects socket-count boundary.
class SocketNotifications {
    struct Node;
    struct Impl;
    std::unique_ptr<Impl> impl_;
    void retire(Node* node) noexcept;
public:
    class Registration {
        SocketNotifications& owner_;
        Node* node_ = nullptr;
    public:
        // Nonzero edge_interests registers persistent edges immediately, before
        // a new UDP socket can send/receive replies. Existing readiness must be
        // drained explicitly; ordinary streams use deferred one-shot levels.
        Registration(SocketNotifications& owner, Socket socket = {}, short edge_interests = 0);
        // Preserve dispatch callbacks while retiring the old native key safely.
        // Empty registrations can dispatch DNS completions before a socket exists.
        void replace(Socket socket, short edge_interests = 0);
        ~Registration();
        Registration(const Registration&) = delete;
        Registration& operator=(const Registration&) = delete;
        SOCKET get() const;
        short take_events();
        void watch(short interests);
        void on_ready(void (*callback)(void*), void* context);
        void activate();
        // One-shot operation/idle deadline. UINT64_MAX cancels it. No periodic
        // flow scan: only due registrations enter the ready queue.
        void deadline(uint64_t when);
        // Socket ownership remains with the IOCP until REMOVE is dequeued.
        // This prevents stale completion keys and premature handle reuse.
        void reset() noexcept;
    };
    SocketNotifications(HANDLE input, HANDLE stop, ResolverApi resolver_api = {}, HANDLE network = nullptr,
        HANDLE profiles = nullptr);
    ~SocketNotifications();
    SocketNotifications(const SocketNotifications&) = delete;
    SocketNotifications& operator=(const SocketNotifications&) = delete;
    void wait(DWORD milliseconds);
    // Thread-safe wake for an actual external completion (e.g. live self-test).
    void wake() noexcept;
    void dispatch(uint64_t now = now_ms());
    DWORD wait_timeout(uint64_t now = now_ms()) const;
    // Call between dispatch batches, never from a ready callback. Preserves
    // queued node indices and joins no native DNS/socket operations.
    void maintenance() noexcept;
    bool has_ready() const;
    // Set only by dequeuing the external event's IOCP completion, not a timer.
    bool take_network_change();
    // Detach a failed optional notification source without affecting sockets.
    void disable_network_changes() noexcept;
    bool take_profile_change();
    Resolver& resolver();
};
}
