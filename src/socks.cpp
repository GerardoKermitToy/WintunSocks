#include "socks.hpp"
#include <algorithm>
namespace ws {
SocksStream::SocksStream(const ProxyConfig& config, const Outbound& outbound, Endpoint target, bool udp, SocketNotifications& notifications)
    : socket_(notifications), resolver_(notifications.resolver()), config_(config), outbound_(outbound), target_(target), command_(udp ? 3 : 1), deadline_(now_ms() + 15000) {
    if (config_.resolve_each_connection) {
        state_ = State::ResolvingProxy;
        resolution_ = resolver_.start(config_.host, config_.port, deadline_);
        resolution_->on_ready([](void* arg) { static_cast<SocksStream*>(arg)->activate(); }, this);
        advance(0); // Numeric/cached results may complete immediately.
        if (failed()) throw std::runtime_error(error_); // No dispatch callback is installed yet.
    } else {
        candidates_.push_back(outbound_.proxy);
        connect_next();
    }
}
void SocksStream::connect_next() {
    std::string error = "No reachable SOCKS proxy address";
    while (next_candidate_ < candidates_.size()) {
        const auto endpoint = candidates_[next_candidate_++];
        try {
            // Stay on the pre-Wintun interface, even if an explicit tunnel route
            // covers a newly resolved address. Never recursively connect via TUN.
            auto path = config_.resolve_each_connection ? outbound_.for_destination(endpoint) : outbound_;
            socket_.replace(path.socket(SOCK_STREAM));
            outbound_ = path;
            if (!connect_socket(socket_.get(), outbound_.proxy)) { start_greeting(); return; }
            const auto code = WSAGetLastError();
            if (code == WSAEWOULDBLOCK || code == WSAEINPROGRESS) { state_ = State::Connecting; return; }
            error = "connect(SOCKS proxy): " + error_text(code);
        } catch (const std::runtime_error& failure) { error = failure.what(); }
    }
    throw std::runtime_error(error);
}
void SocksStream::reject(std::string message) { error_ = std::move(message); state_ = State::Failed; resolution_.reset(); socket_.reset(); }
void SocksStream::prepare(State state, Bytes bytes) { state_ = state; outgoing_ = std::move(bytes); sent_ = 0; incoming_.clear(); }
void SocksStream::start_greeting() {
    std::vector<Endpoint>{}.swap(candidates_);
    prepare(State::SendGreeting, socks_greeting(config_));
}
bool SocksStream::write_pending() {
    while (sent_ < outgoing_.size()) {
        const int n = send(socket_.get(), reinterpret_cast<const char*>(outgoing_.data() + sent_), static_cast<int>(outgoing_.size() - sent_), 0);
        if (n == SOCKET_ERROR) { if (WSAGetLastError() == WSAEWOULDBLOCK) return false; socket_fail("send(SOCKS handshake)"); }
        if (!n) throw std::runtime_error("SOCKS handshake send returned zero");
        sent_ += n;
    }
    // Credentials are no longer needed in the wire buffer.
    SecureZeroMemory(outgoing_.data(), outgoing_.size());
    outgoing_.clear(); sent_ = 0;
    return true;
}
bool SocksStream::read_to(size_t size) {
    while (incoming_.size() < size) {
        uint8_t buffer[262];
        const int wanted = static_cast<int>(std::min(size - incoming_.size(), std::size(buffer)));
        const int n = recv(socket_.get(), reinterpret_cast<char*>(buffer), wanted, 0);
        if (n == SOCKET_ERROR) { if (WSAGetLastError() == WSAEWOULDBLOCK) return false; socket_fail("recv(SOCKS handshake)"); }
        if (!n) throw std::runtime_error("Proxy closed during SOCKS handshake");
        incoming_.insert(incoming_.end(), buffer, buffer + n);
    }
    return true;
}
short SocksStream::interests() const {
    switch (state_) {
    case State::Connecting: case State::SendGreeting: case State::SendAuth: case State::SendRequest: return POLLWRNORM;
    case State::ReadGreeting: case State::ReadAuth: case State::ReadReply: case State::Ready: return POLLRDNORM;
    default: return 0;
    }
}
void SocksStream::advance(short events) {
    if (failed() || ready()) return;
    try {
        if (now_ms() >= deadline_) throw std::runtime_error("SOCKS handshake timed out");
        if (state_ == State::ResolvingProxy) {
            if (auto addresses = resolution_->poll_all()) {
                candidates_ = std::move(*addresses); resolution_.reset(); connect_next();
            }
            return;
        }
        if (state_ == State::ResolvingRelay) {
            if (const auto addresses = resolution_->poll_all()) {
                const auto same_family = std::find_if(addresses->begin(), addresses->end(),
                    [&](const Endpoint& address) { return address.ipv6 == outbound_.source.ipv6; });
                relay_ = same_family != addresses->end() ? *same_family : Outbound::find(*addresses, outbound_.index).proxy;
                resolution_.reset(); state_ = State::Ready;
            }
            return;
        }
        if (!(events & (interests() | POLLERR | POLLHUP | POLLNVAL))) return;
        if (state_ == State::Connecting) {
            if (!(events & (POLLWRNORM | POLLERR | POLLHUP))) return;
            int error = 0, size = sizeof(error);
            if (getsockopt(socket_.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size)) socket_fail("SO_ERROR");
            if (error) {
                if (next_candidate_ >= candidates_.size()) fail("connect(SOCKS proxy)", error);
                connect_next();
                if (state_ == State::Connecting) return;
            } else start_greeting();
        }
        // Operations are nonblocking. Reading exact handshake lengths prevents
        // consuming application bytes coalesced with the final SOCKS reply.
        for (int transitions = 0; transitions < 12; ++transitions) {
            switch (state_) {
            case State::SendGreeting:
                if (!write_pending()) return;
                state_ = State::ReadGreeting; break;
            case State::ReadGreeting:
                if (!read_to(2)) return;
                if (incoming_[0] != 5 || incoming_[1] != (config_.username.empty() ? 0 : 2)) throw std::runtime_error("Proxy rejected the requested SOCKS authentication method");
                if (!config_.username.empty()) prepare(State::SendAuth, socks_auth(config_));
                else prepare(State::SendRequest, socks_request(command_, target_));
                break;
            case State::SendAuth:
                if (!write_pending()) return;
                state_ = State::ReadAuth; break;
            case State::ReadAuth:
                if (!read_to(2)) return;
                if (incoming_[0] != 1 || incoming_[1] != 0) throw std::runtime_error("SOCKS username/password authentication failed");
                prepare(State::SendRequest, socks_request(command_, target_)); break;
            case State::SendRequest:
                if (!write_pending()) return;
                state_ = State::ReadReply; break;
            case State::ReadReply: {
                if (!read_to(4)) return;
                size_t needed = 4;
                if (incoming_[3] == 1) needed = 10;
                else if (incoming_[3] == 4) needed = 22;
                else if (incoming_[3] == 3) { if (!read_to(5)) return; needed = 7 + incoming_[4]; }
                // Validate REP/VER/RSV even when the variable-length reply is incomplete.
                (void)socks_reply_size(incoming_);
                if (!read_to(needed)) return;
                if (!socks_reply_size(incoming_)) throw std::runtime_error("Truncated SOCKS5 reply");
                if (command_ == 3) {
                    auto bound = socks_bound_address(incoming_, outbound_.proxy);
                    relay_ = bound.endpoint;
                    if (!bound.host.empty()) {
                        resolution_ = resolver_.start(bound.host, relay_.port, deadline_, AF_UNSPEC, SOCK_DGRAM);
                        resolution_->on_ready([](void* arg) { static_cast<SocksStream*>(arg)->activate(); }, this);
                        state_ = State::ResolvingRelay;
                    }
                }
                Bytes{}.swap(incoming_); Bytes{}.swap(outgoing_);
                if (!resolution_) state_ = State::Ready;
                return;
            }
            default: return;
            }
        }
    } catch (const std::exception& error) { reject(error.what()); }
}
}
