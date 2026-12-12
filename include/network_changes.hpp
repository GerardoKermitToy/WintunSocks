#pragma once
#include "common.hpp"
#include <iphlpapi.h>
#include <atomic>

namespace ws {
struct NetworkChangeApi {
    decltype(&NotifyIpInterfaceChange) interfaces = NotifyIpInterfaceChange;
    decltype(&NotifyUnicastIpAddressChange) addresses = NotifyUnicastIpAddressChange;
    decltype(&NotifyRouteChange2) routes = NotifyRouteChange2;
    decltype(&CancelMibChangeNotify2) cancel = CancelMibChangeNotify2;
};
// Callbacks only signal an event. Route selection, socket retirement and all
// lwIP work stay on the owning event-loop thread. There is no retry/poll timer.
// Subscription failures are warnings; independent successful sources stay live.
class NetworkChanges {
    NetworkChangeApi api_;
    NET_LUID excluded_;
    HANDLE event_ = nullptr, interfaces_ = nullptr, addresses_ = nullptr, routes_ = nullptr;
    std::atomic<bool> pending_ = false;
    std::atomic<DWORD> error_ = ERROR_SUCCESS;
    void signal() noexcept;
    void cancel() noexcept;
    static void CALLBACK interface_changed(void*, MIB_IPINTERFACE_ROW*, MIB_NOTIFICATION_TYPE) noexcept;
    static void CALLBACK address_changed(void*, MIB_UNICASTIPADDRESS_ROW*, MIB_NOTIFICATION_TYPE) noexcept;
    static void CALLBACK route_changed(void*, MIB_IPFORWARD_ROW2*, MIB_NOTIFICATION_TYPE) noexcept;
public:
    explicit NetworkChanges(NET_LUID excluded, NetworkChangeApi api = {});
    ~NetworkChanges();
    NetworkChanges(const NetworkChanges&) = delete;
    NetworkChanges& operator=(const NetworkChanges&) = delete;
    HANDLE event() const { return event_; }
    // Consume only after the event's IOCP notification, never from maintenance.
    bool consume();
};
}
