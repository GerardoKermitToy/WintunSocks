#pragma once
#include "common.hpp"
#include <memory>
#include <optional>

namespace ws {
// Injectable native calls keep timeout/cancellation tests independent of DNS.
struct ResolverApi {
    decltype(&GetAddrInfoExW) start = GetAddrInfoExW;
    decltype(&GetAddrInfoExCancel) cancel = GetAddrInfoExCancel;
    decltype(&FreeAddrInfoExW) release = FreeAddrInfoExW;
};
class Resolver {
    struct Query;
    ResolverApi api_;
    std::vector<std::weak_ptr<Query>> queries_;
public:
    class Request {
        friend class Resolver;
        std::shared_ptr<Query> query_;
        explicit Request(std::shared_ptr<Query> query) : query_(std::move(query)) {}
    public:
        ~Request();
        Request(const Request&) = delete;
        Request& operator=(const Request&) = delete;
        // nullopt means pending. Call only from the owning event-loop thread.
        std::optional<Endpoint> poll(uint64_t now = now_ms());
        std::optional<std::vector<Endpoint>> poll_all(uint64_t now = now_ms());
        // Startup only: interruptible wait before any Wintun routing is installed.
        std::vector<Endpoint> wait(HANDLE stop = nullptr);
    };
    explicit Resolver(ResolverApi api = {}) : api_(api) {}
    ~Resolver();
    Resolver(const Resolver&) = delete;
    Resolver& operator=(const Resolver&) = delete;
    // Requests must be destroyed first. Cancellation never waits in the hot
    // path; the resolver joins outstanding cancellations before WSACleanup.
    std::unique_ptr<Request> start(std::string_view host, uint16_t port, uint64_t deadline,
        int family = AF_UNSPEC, int type = SOCK_STREAM);
    // Event-loop maintenance: reclaim expired weak references even if no new
    // queries start. Pending cancellations remain pinned through completion.
    void collect() noexcept;
};
}
