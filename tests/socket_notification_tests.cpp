#include "socket_notifications.hpp"
#include <chrono>
#include <functional>
#include <memory>
#include <thread>

namespace {
struct Event {
    HANDLE value = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Event() { if (!value) ws::fail("CreateEvent(notification test)"); }
    ~Event() { CloseHandle(value); }
};
ws::Socket writable_socket() {
    ws::Socket socket(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (!socket) ws::socket_fail("socket(notification test)");
    socket.nonblocking();
    return socket;
}
}
void test_socket_notifications(const std::function<void(bool, const char*)>& check) {
    Event input, stop;
    ws::SocketNotifications notifications(input.value, stop.value);
    const auto await_writable = [&](ws::SocketNotifications::Registration& socket) {
        for (int attempt = 0; attempt < 20; ++attempt) {
            notifications.wait(100);
            if (socket.take_events() & POLLWRNORM) return true;
        }
        return false;
    };
    {
        ws::SocketNotifications::Registration socket(notifications, writable_socket());
        socket.watch(POLLWRNORM);
        notifications.wait(1000);
        check((socket.take_events() & POLLWRNORM) != 0, "native IOCP reports writable socket without network traffic");
        check(socket.take_events() == 0, "socket readiness record is consumed once");
        socket.watch(0);
        notifications.wait(0);
        check(socket.take_events() == 0, "one-shot registration stays disabled without write interest");
        socket.watch(POLLWRNORM);
        notifications.wait(1000);
        check((socket.take_events() & POLLWRNORM) != 0, "level-triggered registration can rearm existing readiness");
        const auto owned = socket.get();
        socket.reset();
        check(socket.get() == INVALID_SOCKET, "retired flow loses access while IOCP retains socket ownership");
        int type = 0, length = sizeof(type);
        check(getsockopt(owned, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &length) == 0 && type == SOCK_DGRAM,
            "retirement does not recycle the socket handle before its REMOVE completion is consumed");
        notifications.wait(0);
    }
    {
        ws::SocketNotifications::Registration persistent(notifications, writable_socket(), POLLWRNORM);
        // An already-writable socket need not generate an initial edge. An
        // explicit first operation/drain is the caller's bootstrap contract.
        persistent.watch(0);
        notifications.wait(0);
        (void)persistent.take_events(); // a record may already have preceded disable
        notifications.wait(0);
        check(persistent.take_events() == 0, "disabling an eagerly registered edge socket stops notifications");
        persistent.watch(POLLWRNORM);
        notifications.wait(0);
        persistent.reset();
        check(persistent.get() == INVALID_SOCKET, "persistent edge registration retires through the same deferred ownership path");
    }
    {
        ws::SocketNotifications::Registration socket(notifications);
        unsigned calls = 0;
        socket.on_ready([](void* context) { ++*static_cast<unsigned*>(context); }, &calls);
        socket.activate(); notifications.dispatch();
        check(calls == 1 && socket.get() == INVALID_SOCKET, "pending DNS dispatch needs no native socket");
        socket.replace(writable_socket()); socket.watch(POLLWRNORM);
        check(await_writable(socket), "a resolved proxy can install its socket after pending DNS");
        socket.activate(); notifications.dispatch();
        const auto old = socket.get();
        socket.replace(writable_socket()); socket.watch(POLLWRNORM);
        int type = 0, size = sizeof(type);
        check(getsockopt(old, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &size) == 0,
            "trying another proxy address retains the old key until REMOVE");
        socket.activate(); notifications.dispatch();
        check(calls == 3, "socket replacement preserves callbacks and cancels stale ready records");
        check(await_writable(socket), "replacement socket can register after the retired key is removed");
    }
    {
        constexpr size_t count = 600;
        std::vector<std::unique_ptr<ws::SocketNotifications::Registration>> sockets;
        for (size_t i = 0; i < count; ++i) {
            auto socket = std::make_unique<ws::SocketNotifications::Registration>(notifications, writable_socket());
            socket->watch(POLLWRNORM); sockets.push_back(std::move(socket));
        }
        size_t ready = 0;
        for (int batch = 0; batch < 10 && ready != count; ++batch) {
            notifications.wait(1000);
            for (auto& socket : sockets) {
                if (socket->take_events() & POLLWRNORM) { ++ready; socket->watch(0); }
            }
        }
        check(ready == count, "native completion batches retain more than 64 and 256 sockets without a count quota");
        sockets.clear(); // REMOVE records can outlive all owning flows.
        for (int i = 0; i < 4; ++i) notifications.wait(0);
        ws::SocketNotifications::Registration replacement(notifications, writable_socket());
        replacement.watch(POLLWRNORM);
        check(await_writable(replacement), "new socket remains usable after batched asynchronous removals");
    }
    {
        struct Context {
            ws::SocketNotifications::Registration* socket;
            unsigned calls = 0;
        };
        ws::SocketNotifications::Registration socket(notifications, writable_socket());
        Context context{&socket};
        socket.on_ready([](void* arg) {
            auto& state = *static_cast<Context*>(arg);
            if (++state.calls == 1) state.socket->activate();
        }, &context);
        socket.activate(); socket.activate();
        notifications.dispatch();
        check(context.calls == 1 && notifications.has_ready(), "ready queue deduplicates activation and defers reactivation to the next batch");
        notifications.dispatch();
        check(context.calls == 2 && !notifications.has_ready(), "deferred activation runs once without an idle spin loop");
    }
    {
        using Registration = ws::SocketNotifications::Registration;
        struct Context { std::unique_ptr<Registration> first, second; unsigned unexpected = 0; } context;
        context.first = std::make_unique<Registration>(notifications, writable_socket());
        context.second = std::make_unique<Registration>(notifications, writable_socket());
        context.first->on_ready([](void* arg) {
            auto& state = *static_cast<Context*>(arg);
            state.first.reset(); state.second.reset();
        }, &context);
        context.second->on_ready([](void* arg) { ++static_cast<Context*>(arg)->unexpected; }, &context);
        context.first->watch(POLLWRNORM); context.second->watch(POLLWRNORM);
        context.first->activate(); context.second->activate();
        notifications.dispatch(); notifications.wait(0);
        check(context.unexpected == 0 && !notifications.has_ready(), "flow deletion cancels ready callbacks and dirty registrations before freeing their keys");
    }
    {
        // Use an isolated port and signal only after wait() starts, so stale
        // socket removals or the ready-input fast path cannot pass this test.
        Event delayed_input, delayed_stop;
        ws::SocketNotifications delayed(delayed_input.value, delayed_stop.value);
        std::jthread signal([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            SetEvent(delayed_input.value);
        });
        const auto before = ws::now_ms();
        delayed.wait(5000);
        check(WaitForSingleObject(delayed_input.value, 0) == WAIT_OBJECT_0 && ws::now_ms() - before < 2000,
            "a future Wintun-style event wakes a blocking IOCP through the thread pool");
        signal.join();
        ResetEvent(delayed_input.value);
        std::jthread stop_signal([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            SetEvent(delayed_stop.value);
        });
        const auto stop_before = ws::now_ms();
        delayed.wait(5000);
        check(WaitForSingleObject(delayed_stop.value, 0) == WAIT_OBJECT_0 && ws::now_ms() - stop_before < 2000,
            "a future stop event wakes the same IOCP without a polling thread");
    }
    {
        Event network_input, network_stop, network_event;
        ws::SocketNotifications external(network_input.value, network_stop.value, {}, network_event.value);
        check(!external.take_network_change(), "network recovery is not scheduled by ordinary event-loop maintenance");
        std::jthread signal([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            SetEvent(network_event.value);
        });
        const auto before = ws::now_ms();
        external.wait(5000);
        check(ws::now_ms() - before < 2000 && external.take_network_change() && !external.take_network_change(),
            "a native-style network event wakes the IOCP directly and schedules one recovery, without a timer");
        signal.join(); ResetEvent(network_event.value);
        external.wait(0);
        (void)external.take_network_change(); // a duplicate completion is harmless
        std::jthread again([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            SetEvent(network_event.value);
        });
        external.wait(5000);
        check(external.take_network_change(), "network wait rearms for a later outage/recovery notification");
        again.join(); ResetEvent(network_event.value);
        external.disable_network_changes();
        SetEvent(network_event.value); // A broken optional source may stay signaled.
        external.wait(0);
        check(!external.take_network_change(), "detaching an optional network wait ignores stale completions and does not rearm its signaled event");
        ws::SocketNotifications::Registration alive(external, writable_socket());
        alive.watch(POLLWRNORM);
        bool writable = false;
        for (unsigned attempt = 0; attempt < 20 && !writable; ++attempt) {
            external.wait(100);
            writable = (alive.take_events() & POLLWRNORM) != 0;
        }
        check(writable, "socket IOCP remains usable after a failed optional network source is detached");
    }
    {
        Event timer_input, timer_stop;
        ws::SocketNotifications timed(timer_input.value, timer_stop.value);
        ws::SocketNotifications::Registration first(timed), second(timed), cancelled(timed);
        unsigned first_calls = 0, second_calls = 0, cancelled_calls = 0;
        first.on_ready([](void* arg) { ++*static_cast<unsigned*>(arg); }, &first_calls);
        second.on_ready([](void* arg) { ++*static_cast<unsigned*>(arg); }, &second_calls);
        cancelled.on_ready([](void* arg) { ++*static_cast<unsigned*>(arg); }, &cancelled_calls);
        check(timed.wait_timeout(1000) == INFINITE, "an empty IOCP has no housekeeping timer");
        first.deadline(61000); second.deadline(16000); cancelled.deadline(1250);
        cancelled.reset();
        check(timed.wait_timeout(1000) == 15000, "only the earliest live operation deadline bounds the wait");
        timed.dispatch(15999);
        check(first_calls == 0 && second_calls == 0 && cancelled_calls == 0,
            "idle registrations are not inspected or dispatched before their deadlines");
        timed.dispatch(16000);
        check(second_calls == 1 && first_calls == 0 && timed.wait_timeout(16000) == 45000,
            "a deadline activates only its owner and is consumed once");
        first.deadline(91000); first.deadline(91000);
        timed.dispatch(61000);
        check(first_calls == 0 && timed.wait_timeout(61000) == 30000,
            "activity replaces the idle deadline without leaving a stale timer");
        first.replace(writable_socket());
        timed.dispatch(91000);
        check(first_calls == 1 && timed.wait_timeout(91000) == INFINITE,
            "socket replacement preserves the operation deadline and callback");
        second.deadline(92000); second.deadline(UINT64_MAX);
        timed.dispatch(93000);
        check(second_calls == 1 && timed.wait_timeout(93000) == INFINITE,
            "cancelling the final deadline restores an unbounded event wait");
    }
    {
        Event profile_input, profile_stop, profile_event;
        ws::SocketNotifications profiles(profile_input.value, profile_stop.value, {}, nullptr, profile_event.value);
        std::jthread signal([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            SetEvent(profile_event.value);
        });
        profiles.wait(INFINITE);
        check(profiles.take_profile_change() && !profiles.take_profile_change() && !profiles.take_network_change(),
            "NetworkList notification wakes the IOCP once without route recovery or periodic COM polling");
        signal.join(); ResetEvent(profile_event.value);
    }
    {
        Event idle_input, idle_stop;
        ws::SocketNotifications idle(idle_input.value, idle_stop.value);
        std::jthread signal([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            idle.wake();
        });
        const auto before_idle = ws::now_ms();
        idle.wait(INFINITE);
        check(ws::now_ms() - before_idle >= 250 && idle.wait_timeout() == INFINITE,
            "idle wait stays asleep past the old 250ms cadence until a real completion");
    }
    SetEvent(input.value);
    auto before = ws::now_ms();
    notifications.wait(5000);
    check(ws::now_ms() - before < 2000, "Wintun-style manual event interrupts IOCP wait through the Windows thread pool");
    ResetEvent(input.value);
    SetEvent(stop.value);
    before = ws::now_ms();
    notifications.wait(5000);
    check(ws::now_ms() - before < 2000, "shutdown event interrupts IOCP wait without a polling thread");
}
