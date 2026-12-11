#include "resolver.hpp"
#include "storage.hpp"
#include "shutdown.hpp"
#include <algorithm>
#include <atomic>
#include <limits>

namespace ws {
struct Resolver::Signal {
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<bool> retired = false;
    Signal() { if (!event) fail("CreateEvent(DNS notifications)"); }
    ~Signal() { CloseHandle(event); }
};
struct Resolver::Query {
    struct Operation : OVERLAPPED { Query* query = nullptr; } operation{};
    ResolverApi api;
    std::wstring host;
    ADDRINFOEXW hints{};
    PADDRINFOEXW addresses = nullptr;
    timeval timeout{};
    HANDLE handle = nullptr;
    HANDLE completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::atomic<DWORD> status = WSA_IO_PENDING;
    std::shared_ptr<Query> pending; // pins native output/OVERLAPPED until completion
    std::shared_ptr<Signal> signal;
    void (*ready)(void*) = nullptr;
    void* context = nullptr;
    uint64_t deadline;
    uint16_t port;
    bool cancelled = false;
    Query(ResolverApi api, std::shared_ptr<Signal> signal, std::string_view host, uint16_t port,
            uint64_t deadline, int family, int type)
        : api(api), host(widen(host)), signal(std::move(signal)), deadline(deadline), port(port) {
        if (!completed) fail("CreateEvent(DNS completion)");
        operation.query = this;
        hints.ai_family = family;
        hints.ai_socktype = type;
    }
    ~Query() {
        signal->retired.store(true);
        if (addresses) api.release(addresses);
        CloseHandle(completed);
    }
    static void CALLBACK complete(DWORD error, DWORD, OVERLAPPED* operation) {
        auto& query = *static_cast<Operation*>(operation)->query;
        auto signal = query.signal;
        auto keep_alive = std::move(query.pending);
        query.status.store(error, std::memory_order_release);
        // The callback only signals events. Flow callbacks run on the owner
        // thread after its IOCP wakes, with no periodic DNS polling. Drop the
        // native self-reference before waking collection of cancelled queries.
        SetEvent(query.completed);
        keep_alive.reset();
        SetEvent(signal->event);
    }
    void cancel() noexcept {
        if (!cancelled && status.load(std::memory_order_acquire) == WSA_IO_PENDING) {
            cancelled = true;
            (void)api.cancel(&handle);
        }
    }
};
Resolver::Resolver(ResolverApi api) : api_(api), signal_(std::make_shared<Signal>()) {}
HANDLE Resolver::event() const { return signal_->event; }
void Resolver::dispatch() {
    ResetEvent(signal_->event); // completion racing the scan leaves it signaled
    for (auto& weak : queries_) if (auto query = weak.lock()) {
        if (query->status.load(std::memory_order_acquire) == WSA_IO_PENDING) continue;
        if (const auto callback = std::exchange(query->ready, nullptr)) callback(query->context);
    }
    collect();
}
Resolver::~Resolver() {
    // Cancel all first, then join only at bridge teardown, not when one flow
    // fails/expires. Native request storage must outlive asynchronous cancel.
    for (auto& weak : queries_) if (auto query = weak.lock()) query->cancel();
    for (auto& weak : queries_) if (auto query = weak.lock()) WaitForSingleObject(query->completed, INFINITE);
}
void Resolver::collect() noexcept {
    if (signal_->retired.exchange(false))
        std::erase_if(queries_, [](const auto& weak) { return weak.expired(); });
    compact_vector(queries_);
}
std::unique_ptr<Resolver::Request> Resolver::start(std::string_view host, uint16_t port, uint64_t deadline, int family, int type) {
    if (host.empty() || host.find('\0') != host.npos || !port) throw std::runtime_error("Invalid proxy/relay host/port");
    const auto now = now_ms();
    if (now >= deadline) throw std::runtime_error("Proxy/relay DNS timed out");
    auto query = std::make_shared<Query>(api_, signal_, host, port, deadline, family, type);
    auto request = std::unique_ptr<Request>(new Request(query));
    collect();
    queries_.push_back(query); // all throwing allocations precede the native call
    const auto remaining = std::min<uint64_t>(deadline - now, std::numeric_limits<DWORD>::max());
    query->timeout.tv_sec = static_cast<long>(remaining / 1000);
    query->timeout.tv_usec = static_cast<long>((remaining % 1000) * 1000);
    query->pending = query;
    const auto error = api_.start(query->host.c_str(), nullptr, NS_ALL, nullptr, &query->hints,
        &query->addresses, &query->timeout, &query->operation, Query::complete, &query->handle);
    // The native completion routine is invoked only for WSA_IO_PENDING.
    if (error != WSA_IO_PENDING) Query::complete(error, 0, &query->operation);
    return request;
}
Resolver::Request::~Request() { query_->ready = nullptr; query_->cancel(); }
uint64_t Resolver::Request::deadline() const { return query_->deadline; }
void Resolver::Request::on_ready(void (*callback)(void*), void* context) {
    query_->ready = callback; query_->context = context;
}
std::optional<std::vector<Endpoint>> Resolver::Request::poll_all(uint64_t now) {
    const auto status = query_->status.load(std::memory_order_acquire);
    if (status == WSA_IO_PENDING) {
        if (now >= query_->deadline) { query_->cancel(); throw std::runtime_error("Proxy/relay DNS timed out"); }
        return std::nullopt;
    }
    if (status) fail("Resolve proxy/relay", status);
    std::vector<Endpoint> result;
    for (auto* address = query_->addresses; address; address = address->ai_next) {
        if (!address->ai_addr || (query_->hints.ai_family != AF_UNSPEC && address->ai_family != query_->hints.ai_family)) continue;
        if ((address->ai_family == AF_INET && address->ai_addrlen >= sizeof(sockaddr_in)) ||
                (address->ai_family == AF_INET6 && address->ai_addrlen >= sizeof(sockaddr_in6)))
            result.push_back(endpoint_from_sockaddr(address->ai_addr, address->ai_addrlen, query_->port));
    }
    if (result.empty()) throw std::runtime_error("No usable IPv4/IPv6 address for proxy/relay");
    return result;
}
std::optional<Endpoint> Resolver::Request::poll(uint64_t now) {
    const auto addresses = poll_all(now);
    return addresses ? std::optional<Endpoint>(addresses->front()) : std::nullopt;
}
std::vector<Endpoint> Resolver::Request::wait(HANDLE stop) {
    const HANDLE events[]{query_->completed, stop};
    for (;;) {
        check_stop(stop);
        if (auto addresses = poll_all()) return std::move(*addresses);
        const auto now = now_ms();
        const auto remaining = query_->deadline > now ? query_->deadline - now : 0;
        const auto timeout = static_cast<DWORD>(std::min<uint64_t>(remaining, MAXDWORD - 1));
        const auto result = WaitForMultipleObjects(stop ? 2 : 1, events, FALSE, timeout);
        if (result == WAIT_FAILED) fail("WaitForMultipleObjects(proxy DNS)");
    }
}
}
