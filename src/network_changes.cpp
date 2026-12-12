#include "network_changes.hpp"

namespace ws {
void NetworkChanges::signal() noexcept {
    pending_.store(true, std::memory_order_release);
    if (!SetEvent(event_)) error_.store(GetLastError(), std::memory_order_release);
}
void CALLBACK NetworkChanges::interface_changed(void* context, MIB_IPINTERFACE_ROW* row, MIB_NOTIFICATION_TYPE type) noexcept {
    auto& self = *static_cast<NetworkChanges*>(context);
    if (type != MibInitialNotification && (!row || row->InterfaceLuid.Value != self.excluded_.Value)) self.signal();
}
void CALLBACK NetworkChanges::address_changed(void* context, MIB_UNICASTIPADDRESS_ROW* row, MIB_NOTIFICATION_TYPE type) noexcept {
    auto& self = *static_cast<NetworkChanges*>(context);
    if (type != MibInitialNotification && (!row || row->InterfaceLuid.Value != self.excluded_.Value)) self.signal();
}
void CALLBACK NetworkChanges::route_changed(void* context, MIB_IPFORWARD_ROW2* row, MIB_NOTIFICATION_TYPE type) noexcept {
    auto& self = *static_cast<NetworkChanges*>(context);
    if (type != MibInitialNotification && (!row || row->InterfaceLuid.Value != self.excluded_.Value)) self.signal();
}
NetworkChanges::NetworkChanges(NET_LUID excluded, NetworkChangeApi api) : api_(api), excluded_(excluded) {
    event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!event_) { warn("CreateEvent(network changes)", GetLastError()); return; }
    const auto subscribe = [](std::string_view operation, DWORD error) {
        if (error) warn(operation, error);
    };
    // Each subscription is independent: a failed optional notification source
    // must not destroy the adapter or discard the remaining working sources.
    subscribe("NotifyIpInterfaceChange", api_.interfaces(AF_UNSPEC, interface_changed, this, FALSE, &interfaces_));
    subscribe("NotifyUnicastIpAddressChange", api_.addresses(AF_UNSPEC, address_changed, this, FALSE, &addresses_));
    subscribe("NotifyRouteChange2", api_.routes(AF_UNSPEC, route_changed, this, FALSE, &routes_));
    // One initial event closes the setup/subscription race. Subsequent
    // attempts require a native change notification, not elapsed time.
    signal();
}
void NetworkChanges::cancel() noexcept {
    // CancelMibChangeNotify2 joins in-flight callbacks. Never invoke it from one
    // of those callbacks; their context and event remain alive until all join.
    for (auto* handle : {&routes_, &addresses_, &interfaces_})
        if (*handle) api_.cancel(std::exchange(*handle, nullptr));
}
NetworkChanges::~NetworkChanges() { cancel(); if (event_) CloseHandle(event_); }
bool NetworkChanges::consume() {
    if (!event_) return false;
    if (const auto error = error_.load(std::memory_order_acquire)) fail("Network notification", error);
    // Reset BEFORE taking pending: a concurrent callback is either consumed by
    // this refresh or leaves a signaled event for the next one. A duplicate IOCP
    // completion may clear a stale signal, but cannot lose a newer notification.
    if (!ResetEvent(event_)) fail("ResetEvent(network changes)");
    return pending_.exchange(false, std::memory_order_acq_rel);
}
}
