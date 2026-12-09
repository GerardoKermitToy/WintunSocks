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
    if (!event_) fail("CreateEvent(network changes)");
    try {
        auto error = api_.interfaces(AF_UNSPEC, interface_changed, this, FALSE, &interfaces_);
        if (error) fail("NotifyIpInterfaceChange", error);
        error = api_.addresses(AF_UNSPEC, address_changed, this, FALSE, &addresses_);
        if (error) fail("NotifyUnicastIpAddressChange", error);
        error = api_.routes(AF_UNSPEC, route_changed, this, FALSE, &routes_);
        if (error) fail("NotifyRouteChange2", error);
        // One initial event closes the setup/subscription race. Subsequent
        // attempts require a native change notification, not elapsed time.
        signal();
    } catch (...) {
        cancel(); CloseHandle(event_); throw;
    }
}
void NetworkChanges::cancel() noexcept {
    // CancelMibChangeNotify2 joins in-flight callbacks. Never invoke it from one
    // of those callbacks; their context and event remain alive until all join.
    for (auto* handle : {&routes_, &addresses_, &interfaces_})
        if (*handle) api_.cancel(std::exchange(*handle, nullptr));
}
NetworkChanges::~NetworkChanges() { cancel(); CloseHandle(event_); }
bool NetworkChanges::consume() {
    if (const auto error = error_.load(std::memory_order_acquire)) fail("Network notification", error);
    // Reset BEFORE taking pending: a concurrent callback is either consumed by
    // this refresh or leaves a signaled event for the next one. A duplicate IOCP
    // completion may clear a stale signal, but cannot lose a newer notification.
    if (!ResetEvent(event_)) fail("ResetEvent(network changes)");
    return pending_.exchange(false, std::memory_order_acq_rel);
}
}
