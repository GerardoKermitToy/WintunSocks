#include "resolver.hpp"
#include "socket_notifications.hpp"
#include <functional>
#include <thread>

namespace {
struct FakeDns {
    static inline FakeDns* active = nullptr;
    LPLOOKUPSERVICE_COMPLETION_ROUTINE completion = nullptr;
    OVERLAPPED* operation = nullptr;
    PADDRINFOEXW* output = nullptr;
    timeval timeout{};
    bool synchronous = false;
    DWORD error = ERROR_SUCCESS;
    unsigned starts = 0, cancels = 0, releases = 0;
    FakeDns() { active = this; }
    ~FakeDns() { active = nullptr; }
    static INT WSAAPI start(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW*, PADDRINFOEXW* output,
            timeval* timeout, OVERLAPPED* operation, LPLOOKUPSERVICE_COMPLETION_ROUTINE completion, LPHANDLE handle) {
        auto& self = *active;
        ++self.starts;
        self.output = output; self.timeout = *timeout;
        self.operation = operation; self.completion = completion;
        *handle = &self;
        if (!self.synchronous) return WSA_IO_PENDING;
        self.completion = nullptr;
        self.fill();
        return static_cast<INT>(self.error);
    }
    void fill() {
        if (error) return;
        auto* result = new ADDRINFOEXW{};
        auto* address = new sockaddr_in(ws::Endpoint{ws::parse_ipv4("127.0.0.1"), 0}.sockaddr());
        result->ai_family = AF_INET; result->ai_addrlen = sizeof(*address);
        result->ai_addr = reinterpret_cast<sockaddr*>(address);
        *output = result;
    }
    void finish(DWORD result = ERROR_SUCCESS) {
        error = result; fill();
        auto callback = std::exchange(completion, nullptr);
        callback(error, 0, operation);
    }
    static INT WSAAPI cancel(LPHANDLE handle) {
        ++static_cast<FakeDns*>(*handle)->cancels;
        // Deliberately do not complete here: cancellation is asynchronous.
        return ERROR_SUCCESS;
    }
    static void WSAAPI release(PADDRINFOEXW address) {
        ++active->releases;
        delete reinterpret_cast<sockaddr_in*>(address->ai_addr);
        delete address;
    }
    ws::ResolverApi api() const { return {start, cancel, release}; }
};
struct CompleteOnExit {
    FakeDns& fake;
    ~CompleteOnExit() { if (fake.completion) fake.finish(WSA_OPERATION_ABORTED); }
};
}
void test_resolver(const std::function<void(bool, const char*)>& check) {
    const auto address = ws::parse_ipv4("127.0.0.1");
    {
        FakeDns fake;
        ws::Resolver resolver(fake.api());
        CompleteOnExit complete_on_exit{fake};
        auto request = resolver.start("relay.invalid", 5353, ws::now_ms() + 15000);
        check(!request->poll(), "asynchronous DNS yields while the native request is pending");
        check(fake.timeout.tv_sec >= 14 && fake.timeout.tv_sec <= 15, "DNS timeout uses the remaining SOCKS deadline");
        fake.finish();
        check(request->poll() == ws::Endpoint{address, 5353}, "asynchronous DNS preserves the UDP relay port");
        request.reset();
        check(fake.releases == 1 && fake.cancels == 0, "completed DNS frees results without cancellation");
    }
    {
        FakeDns fake; fake.synchronous = true;
        ws::Resolver resolver(fake.api());
        CompleteOnExit complete_on_exit{fake};
        auto request = resolver.start("relay.invalid", 53, ws::now_ms() + 15000);
        check(request->poll() == ws::Endpoint{address, 53}, "immediate DNS success needs no asynchronous callback");
    }
    {
        FakeDns fake; fake.synchronous = true; fake.error = WSAHOST_NOT_FOUND;
        ws::Resolver resolver(fake.api());
        CompleteOnExit complete_on_exit{fake};
        auto request = resolver.start("relay.invalid", 53, ws::now_ms() + 15000);
        bool failed = false;
        try { (void)request->poll(); } catch (const std::runtime_error&) { failed = true; }
        check(failed, "immediate DNS error fails the association instead of direct fallback");
    }
    {
        FakeDns fake;
        ws::Resolver resolver(fake.api());
        CompleteOnExit complete_on_exit{fake};
        auto request = resolver.start("relay.invalid", 53, ws::now_ms() + 15000);
        request.reset();
        check(fake.cancels == 1 && fake.completion != nullptr, "destroying a pending request cancels without waiting for completion");
        fake.finish(); // a successful completion can race cancellation
        check(fake.releases == 1, "late DNS completion retains native storage after flow destruction");
    }
    {
        FakeDns fake;
        ws::Resolver resolver(fake.api());
        CompleteOnExit complete_on_exit{fake};
        const auto deadline = ws::now_ms() + 15000;
        auto request = resolver.start("relay.invalid", 53, deadline);
        bool timed_out = false;
        try { (void)request->poll(deadline); } catch (const std::runtime_error&) { timed_out = true; }
        check(timed_out && fake.cancels == 1, "pending DNS is cancelled at its deadline without blocking");
        request.reset();
        check(fake.cancels == 1, "request destruction does not cancel the same native operation twice");
        fake.finish(WSA_OPERATION_ABORTED);
    }
    {
        FakeDns fake;
        ws::Resolver resolver(fake.api());
        CompleteOnExit complete_on_exit{fake};
        auto request = resolver.start("relay.invalid", 53, ws::now_ms() + 15000);
        fake.finish(WSAHOST_NOT_FOUND);
        bool failed = false;
        try { (void)request->poll(); } catch (const std::runtime_error&) { failed = true; }
        check(failed, "asynchronous DNS failure is reported to the event-loop thread");
    }
    {
        FakeDns fake;
        std::jthread completion;
        {
            ws::Resolver resolver(fake.api());
            auto request = resolver.start("relay.invalid", 53, ws::now_ms() + 15000);
            request.reset();
            completion = std::jthread([&] { fake.finish(WSA_OPERATION_ABORTED); });
            // Resolver teardown must join this native completion even though
            // the originating flow/request has already disappeared.
        }
        completion.join();
        check(fake.cancels == 1 && !fake.completion, "resolver teardown joins detached cancellation before Winsock cleanup");
    }
    {
        FakeDns fake;
        struct Events {
            HANDLE input = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            ~Events() { CloseHandle(input); CloseHandle(stop); }
        } events;
        check(events.input && events.stop, "create isolated DNS completion events");
        ws::SocketNotifications notifications(events.input, events.stop, fake.api());
        CompleteOnExit complete_on_exit{fake};
        ws::SocketNotifications::Registration owner(notifications);
        unsigned calls = 0;
        owner.on_ready([](void* arg) { ++*static_cast<unsigned*>(arg); }, &calls);
        auto request = notifications.resolver().start("relay.invalid", 53, ws::now_ms() + 15000);
        request->on_ready([](void* arg) { static_cast<ws::SocketNotifications::Registration*>(arg)->activate(); }, &owner);
        std::jthread complete([&] { Sleep(50); fake.finish(); });
        const auto before = ws::now_ms();
        notifications.wait(5000);
        check(ws::now_ms() - before < 2000 && notifications.has_ready() && calls == 0,
            "native DNS completion wakes blocked IOCP and only queues the owner, without polling or off-thread flow access");
        notifications.dispatch();
        check(calls == 1 && request->poll() == ws::Endpoint{address, 53},
            "DNS owner consumes its completed result on the event-loop thread");
        complete.join();
        notifications.wait(0); notifications.dispatch();
        check(calls == 1, "a DNS completion callback is consumed only once");
    }
    {
        FakeDns fake;
        ws::Resolver resolver(fake.api());
        CompleteOnExit complete_on_exit{fake};
        unsigned calls = 0;
        auto request = resolver.start("relay.invalid", 53, ws::now_ms() + 15000);
        request->on_ready([](void* arg) { ++*static_cast<unsigned*>(arg); }, &calls);
        request.reset(); fake.finish(WSA_OPERATION_ABORTED);
        resolver.dispatch();
        check(calls == 0, "retiring a pending request cancels its queued DNS wake callback");
    }
    {
        FakeDns fake;
        ws::Resolver resolver(fake.api());
        for (const auto host : {std::string_view{}, std::string_view{"relay\0invalid", 13}}) {
            bool rejected = false;
            try { (void)resolver.start(host, 53, ws::now_ms() + 15000); } catch (const std::runtime_error&) { rejected = true; }
            check(rejected, "invalid relay hostname is rejected before native DNS");
        }
        bool expired = false;
        try { (void)resolver.start("relay.invalid", 53, 0); } catch (const std::runtime_error&) { expired = true; }
        check(expired && fake.starts == 0, "expired handshake never starts a new DNS query");
    }
}
