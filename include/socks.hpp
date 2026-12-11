#pragma once
#include "network.hpp"
#include "protocol.hpp"
#include "socket_notifications.hpp"
namespace ws {
class SocksStream {
    enum class State { ResolvingProxy, Connecting, SendGreeting, ReadGreeting, SendAuth, ReadAuth, SendRequest, ReadReply, ResolvingRelay, Ready, Failed };
    SocketNotifications::Registration socket_;
    Resolver& resolver_;
    std::unique_ptr<Resolver::Request> resolution_;
    const ProxyConfig& config_; // The bridge owns the configuration for all flows.
    Outbound outbound_;
    std::vector<Endpoint> candidates_;
    size_t next_candidate_ = 0;
    Endpoint target_;
    Endpoint relay_;
    uint8_t command_;
    State state_ = State::Connecting;
    Bytes outgoing_;
    Bytes incoming_;
    size_t sent_ = 0;
    uint64_t deadline_ = 0;
    std::string error_;
    void prepare(State state, Bytes bytes);
    bool write_pending();
    bool read_to(size_t size);
    void start_greeting();
    void connect_next();
public:
    // config and notifications must outlive this stream.
    SocksStream(const ProxyConfig& config, const Outbound& outbound, Endpoint target, bool udp, SocketNotifications& notifications);
    short take_events() { return socket_.take_events(); }
    void watch(short interests) { socket_.watch(interests); }
    void on_ready(void (*callback)(void*), void* context) { socket_.on_ready(callback, context); }
    void activate() { socket_.activate(); }
    void wake_at(uint64_t deadline) { socket_.deadline(deadline); }
    SOCKET socket() const { return socket_.get(); }
    short interests() const;
    void advance(short events);
    bool ready() const { return state_ == State::Ready; }
    bool failed() const { return state_ == State::Failed; }
    uint64_t deadline() const { return ready() || failed() ? UINT64_MAX : deadline_; }
    const std::string& error() const { return error_; }
    Endpoint relay() const { return relay_; }
    const Outbound& outbound() const { return outbound_; }
    void reject(std::string message);
};
}
