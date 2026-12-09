#include "socket_notifications.hpp"
#include "storage.hpp"
#include <algorithm>
#include <atomic>
#include <list>
#include <limits>

namespace ws {
namespace {
struct Port {
    HANDLE value = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
    Port() { if (!value) fail("CreateIoCompletionPort"); }
    ~Port() { if (value) CloseHandle(value); }
    void reset() { if (value) CloseHandle(std::exchange(value, nullptr)); }
};
constexpr ULONG_PTR network_completion_key = 1;
// Context and port outlive every callback, including cancellation at teardown.
struct EventWait {
    HANDLE port, event;
    ULONG_PTR key;
    PTP_WAIT wait = nullptr;
    std::atomic<bool> armed = false;
    std::atomic<DWORD>& error;
    EventWait(HANDLE port, HANDLE event, std::atomic<DWORD>& error, ULONG_PTR key = 0)
        : port(port), event(event), key(key), error(error) {
        wait = CreateThreadpoolWait([](PTP_CALLBACK_INSTANCE, void* context, PTP_WAIT, TP_WAIT_RESULT) {
            auto& self = *static_cast<EventWait*>(context);
            self.armed.store(false);
            if (!PostQueuedCompletionStatus(self.port, 0, self.key, nullptr)) self.error.store(GetLastError());
        }, this, nullptr);
        if (!wait) fail("CreateThreadpoolWait");
    }
    void cancel() {
        SetThreadpoolWait(wait, nullptr, nullptr);
        WaitForThreadpoolWaitCallbacks(wait, TRUE);
    }
    ~EventWait() { cancel(); CloseThreadpoolWait(wait); }
    void arm() {
        if (!armed.exchange(true)) SetThreadpoolWait(wait, event, nullptr);
    }
};
UINT16 event_filter(short interests) {
    UINT16 result = 0;
    if (interests & POLLRDNORM) result |= SOCK_NOTIFY_REGISTER_EVENT_IN;
    if (interests & POLLWRNORM) result |= SOCK_NOTIFY_REGISTER_EVENT_OUT;
    // HANGUP is receive-side EOF, not writable progress. A half-closed TCP
    // socket can remain write-blocked; rearming its level HANGUP would spin.
    if (interests & POLLRDNORM) result |= SOCK_NOTIFY_REGISTER_EVENT_HANGUP;
    return result;
}
}
struct SocketNotifications::Node {
    Socket socket;
    short interests = 0, armed_interests = 0, events = 0;
    bool registered = false, armed = false, retired = false, persistent = false, dirty = false;
    enum class Queue { None, Ready, Processing } queue = Queue::None;
    size_t ready_index = 0, dirty_index = 0;
    void (*callback)(void*) = nullptr;
    void* context = nullptr;
    std::list<Node>::iterator position;
    explicit Node(Socket socket) : socket(std::move(socket)) {}
};
struct SocketNotifications::Impl {
    Resolver resolver;
    Port port;
    std::atomic<DWORD> callback_error = ERROR_SUCCESS;
    EventWait input, stop;
    std::unique_ptr<EventWait> network;
    bool network_changed = false;
    std::list<Node> sockets; // stable completion keys until REMOVE, not until flow destruction
    std::vector<SOCK_NOTIFY_REGISTRATION> changes;
    std::vector<Node*> updates, ready, processing;
    void schedule(Node& node) {
        if (node.retired || !node.callback || node.queue != Node::Queue::None) return;
        const auto index = ready.size(); ready.push_back(&node);
        node.ready_index = index; node.queue = Node::Queue::Ready;
    }
    void update(Node& node) {
        if (node.retired || node.dirty) return;
        const auto index = updates.size(); updates.push_back(&node);
        node.dirty_index = index; node.dirty = true;
    }
    void cancel(Node& node) {
        if (node.queue == Node::Queue::Ready) ready[node.ready_index] = nullptr;
        else if (node.queue == Node::Queue::Processing) processing[node.ready_index] = nullptr;
        node.queue = Node::Queue::None;
        if (node.dirty) updates[node.dirty_index] = nullptr;
        node.dirty = false;
    }
    Impl(HANDLE input, HANDLE stop, ResolverApi resolver_api, HANDLE network)
        : resolver(resolver_api), input(port.value, input, callback_error), stop(port.value, stop, callback_error) {
        this->stop.arm();
        if (network) {
            this->network = std::make_unique<EventWait>(port.value, network, callback_error, network_completion_key);
            this->network->arm();
        }
    }
    ~Impl() {
        input.cancel(); stop.cancel();
        if (network) network->cancel();
        // No more callbacks or dequeues can use keys. Closing the port first
        // discards pending removal records before retiring socket handles/keys.
        port.reset(); sockets.clear();
    }
};
SocketNotifications::SocketNotifications(HANDLE input, HANDLE stop, ResolverApi resolver_api, HANDLE network)
    : impl_(std::make_unique<Impl>(input, stop, resolver_api, network)) {}
SocketNotifications::~SocketNotifications() = default;
Resolver& SocketNotifications::resolver() { return impl_->resolver; }
SocketNotifications::Registration::Registration(SocketNotifications& owner, Socket socket, short edge_interests) : owner_(owner) {
    if (edge_interests && !socket) throw std::runtime_error("Edge registration requires a socket");
    auto& state = *owner_.impl_;
    auto it = state.sockets.emplace(state.sockets.end(), std::move(socket));
    node_ = &*it; node_->position = it;
    if (edge_interests) {
        // Register before the first send. Deferring an edge registration until
        // wait() could miss a fast relay reply that is already in the buffer.
        SOCK_NOTIFY_REGISTRATION registration{node_->socket.get(), node_, event_filter(edge_interests), SOCK_NOTIFY_OP_ENABLE,
            SOCK_NOTIFY_TRIGGER_EDGE | SOCK_NOTIFY_TRIGGER_PERSISTENT, 0};
        const auto result = ProcessSocketNotifications(state.port.value, 1, &registration, 0, 0, nullptr, nullptr);
        if (result || registration.registrationResult) {
            state.sockets.erase(it); node_ = nullptr;
            fail("Socket edge registration", result ? result : registration.registrationResult);
        }
        node_->persistent = true; node_->registered = true; node_->armed = true;
        node_->interests = edge_interests; node_->armed_interests = edge_interests;
    }
}
SocketNotifications::Registration::~Registration() { reset(); }
void SocketNotifications::Registration::replace(Socket socket, short edge_interests) {
    Registration replacement(owner_, std::move(socket), edge_interests);
    if (node_) { replacement.node_->callback = node_->callback; replacement.node_->context = node_->context; }
    std::swap(node_, replacement.node_);
}
SOCKET SocketNotifications::Registration::get() const { return node_ ? node_->socket.get() : INVALID_SOCKET; }
short SocketNotifications::Registration::take_events() { return node_ ? std::exchange(node_->events, short{0}) : 0; }
void SocketNotifications::Registration::watch(short interests) {
    if (!node_) return;
    if (interests && !node_->socket) throw std::runtime_error("Cannot watch a pending DNS registration");
    node_->interests = interests;
    if ((interests && !node_->armed) || (node_->armed && interests != node_->armed_interests)) owner_.impl_->update(*node_);
}
void SocketNotifications::Registration::on_ready(void (*callback)(void*), void* context) {
    if (node_) { node_->callback = callback; node_->context = context; }
}
void SocketNotifications::Registration::activate() { if (node_) owner_.impl_->schedule(*node_); }
void SocketNotifications::Registration::reset() noexcept {
    if (node_) owner_.retire(std::exchange(node_, nullptr));
}
void SocketNotifications::retire(Node* node) noexcept {
    impl_->cancel(*node);
    if (!node->registered) { impl_->sockets.erase(node->position); return; }
    node->retired = true;
    SOCK_NOTIFY_REGISTRATION removal{node->socket.get(), node, 0, SOCK_NOTIFY_OP_REMOVE, 0, 0};
    const auto result = ProcessSocketNotifications(impl_->port.value, 1, &removal, 0, 0, nullptr, nullptr);
    if (result || removal.registrationResult) {
        // Keep the socket/key alive even on failure; teardown closes the port
        // before these retained nodes can be reused by a different connection.
        impl_->callback_error.store(result ? result : removal.registrationResult);
    }
}
void SocketNotifications::wait(DWORD milliseconds) {
    auto& state = *impl_;
    if (const auto error = state.callback_error.load()) fail("Socket notification completion", error);
    if (state.network) state.network->arm();
    // Avoid a thread-pool hop when Wintun input became ready after step()'s
    // drain. The wait is still armed if the ring is empty, closing the race.
    if (milliseconds) {
        const auto input = WaitForSingleObject(state.input.event, 0);
        if (input == WAIT_FAILED) fail("WaitForSingleObject(Wintun input)");
        if (input == WAIT_OBJECT_0) milliseconds = 0;
        else state.input.arm();
    }
    state.changes.clear();
    for (auto* pending : state.updates) {
        if (!pending) continue;
        auto& node = *pending;
        node.dirty = false;
        if (node.retired) continue;
        if (!node.interests && !node.armed) continue;
        if (node.armed && node.interests == node.armed_interests) continue;
        const auto operation = static_cast<UINT8>(node.interests ? SOCK_NOTIFY_OP_ENABLE : SOCK_NOTIFY_OP_DISABLE);
        const auto trigger = node.persistent ? SOCK_NOTIFY_TRIGGER_EDGE | SOCK_NOTIFY_TRIGGER_PERSISTENT :
            SOCK_NOTIFY_TRIGGER_LEVEL | SOCK_NOTIFY_TRIGGER_ONESHOT;
        state.changes.push_back({node.socket.get(), &node, event_filter(node.interests), operation,
            static_cast<UINT8>(node.interests ? trigger : 0), 0});
    }
    state.updates.clear();
    std::array<OVERLAPPED_ENTRY, 256> completions;
    UINT32 received = 0;
    // Only the API's UINT32 registration-count boundary splits submission; the
    // socket table and completion-port backlog have no application count quota.
    if (state.changes.empty()) {
        // Persistent datagram edges need only a dequeue, not the registration
        // API's socket-update path on every receive batch.
        ULONG count = 0;
        if (!GetQueuedCompletionStatusEx(state.port.value, completions.data(), static_cast<ULONG>(completions.size()),
                &count, milliseconds, FALSE) && GetLastError() != WAIT_TIMEOUT)
            fail("GetQueuedCompletionStatusEx");
        received = count;
    } else {
        size_t first = 0;
        do {
            const auto count = static_cast<UINT32>(std::min<size_t>(state.changes.size() - first, std::numeric_limits<UINT32>::max()));
            const bool last = first + count == state.changes.size();
            const auto result = ProcessSocketNotifications(state.port.value, count, state.changes.data() + first,
                last ? milliseconds : 0, last ? static_cast<ULONG>(completions.size()) : 0,
                last ? completions.data() : nullptr, last ? &received : nullptr);
            if (result != ERROR_SUCCESS && result != WAIT_TIMEOUT) fail("ProcessSocketNotifications", result);
            for (size_t i = first; i < first + count; ++i) {
                const auto& change = state.changes[i];
                if (change.registrationResult) fail("Socket notification registration", change.registrationResult);
                auto& node = *static_cast<Node*>(change.completionKey);
                node.registered = true; node.armed = change.operation == SOCK_NOTIFY_OP_ENABLE;
                node.armed_interests = node.interests;
            }
            first += count;
        } while (first < state.changes.size());
    }
    for (UINT32 i = 0; i < received; ++i) {
        const auto& completion = completions[i];
        if (!completion.lpCompletionKey) continue; // Wintun/stop thread-pool notification
        if (completion.lpCompletionKey == network_completion_key) { state.network_changed = true; continue; }
        auto* node = reinterpret_cast<Node*>(completion.lpCompletionKey);
        const auto events = SocketNotificationRetrieveEvents(&completions[i]);
        if (events & SOCK_NOTIFY_EVENT_REMOVE) {
            if (node->retired) { state.cancel(*node); state.sockets.erase(node->position); }
            else { node->registered = false; node->armed = false; node->events |= POLLERR; state.schedule(*node); }
            continue;
        }
        if (!node->persistent) node->armed = false;
        if (node->retired) continue;
        if (events & SOCK_NOTIFY_EVENT_IN) node->events |= POLLRDNORM;
        if (events & SOCK_NOTIFY_EVENT_OUT) node->events |= POLLWRNORM;
        if (events & SOCK_NOTIFY_EVENT_HANGUP) node->events |= POLLHUP;
        if (events & SOCK_NOTIFY_EVENT_ERR) node->events |= POLLERR;
        state.schedule(*node);
    }
    if (const auto error = state.callback_error.load()) fail("Socket notification completion", error);
}
void SocketNotifications::maintenance() noexcept {
    auto& state = *impl_;
    state.resolver.collect();
    // wait() has finished consuming registration records. Other vectors may
    // still contain live indices: compact_vector preserves their order/slots.
    state.changes.clear();
    const auto live = state.sockets.size();
    compact_vector(state.changes, live); compact_vector(state.updates, live);
    compact_vector(state.ready, live); compact_vector(state.processing, live);
}
bool SocketNotifications::has_ready() const { return !impl_->ready.empty(); }
bool SocketNotifications::take_network_change() { return std::exchange(impl_->network_changed, false); }
void SocketNotifications::dispatch() {
    auto& state = *impl_;
    state.processing.swap(state.ready);
    for (size_t i = 0; i < state.processing.size(); ++i) {
        if (auto* node = state.processing[i]) { node->queue = Node::Queue::Processing; node->ready_index = i; }
    }
    for (auto* node : state.processing) {
        if (!node) continue;
        node->queue = Node::Queue::None;
        const auto callback = node->callback;
        auto* context = node->context;
        // Callback may delete its flow and an unregistered node. Never access
        // node afterward. Reactivations go to the NEXT dispatch batch.
        callback(context);
    }
    state.processing.clear();
}
}
