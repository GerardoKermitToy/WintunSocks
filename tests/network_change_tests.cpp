#include "network_changes.hpp"
#include <algorithm>
#include <functional>
#include <thread>

namespace {
struct FakeChanges {
    static inline FakeChanges* active = nullptr;
    PIPINTERFACE_CHANGE_CALLBACK interface_callback = nullptr;
    PUNICAST_IPADDRESS_CHANGE_CALLBACK address_callback = nullptr;
    PIPFORWARD_CHANGE_CALLBACK route_callback = nullptr;
    void* interface_context = nullptr;
    void* address_context = nullptr;
    void* route_context = nullptr;
    unsigned registrations = 0, fail_registration = 0;
    bool native_settings = true, fail_all = false;
    std::vector<uintptr_t> cancellations;
    FakeChanges() { active = this; }
    ~FakeChanges() { active = nullptr; }
    NETIO_STATUS install(ADDRESS_FAMILY family, BOOLEAN initial, HANDLE* handle) {
        native_settings = native_settings && family == AF_UNSPEC && !initial;
        if (++registrations == fail_registration || fail_all) return ERROR_NOT_ENOUGH_MEMORY;
        *handle = reinterpret_cast<HANDLE>(uintptr_t(registrations));
        return NO_ERROR;
    }
    static NETIO_STATUS WINAPI interfaces(ADDRESS_FAMILY family, PIPINTERFACE_CHANGE_CALLBACK callback,
            void* context, BOOLEAN initial, HANDLE* handle) {
        auto& self = *active; self.interface_callback = callback; self.interface_context = context;
        return self.install(family, initial, handle);
    }
    static NETIO_STATUS WINAPI addresses(ADDRESS_FAMILY family, PUNICAST_IPADDRESS_CHANGE_CALLBACK callback,
            void* context, BOOLEAN initial, HANDLE* handle) {
        auto& self = *active; self.address_callback = callback; self.address_context = context;
        return self.install(family, initial, handle);
    }
    static NETIO_STATUS WINAPI routes(ADDRESS_FAMILY family, PIPFORWARD_CHANGE_CALLBACK callback,
            void* context, BOOLEAN initial, HANDLE* handle) {
        auto& self = *active; self.route_callback = callback; self.route_context = context;
        return self.install(family, initial, handle);
    }
    static NETIO_STATUS WINAPI cancel(HANDLE handle) {
        active->cancellations.push_back(reinterpret_cast<uintptr_t>(handle));
        return NO_ERROR;
    }
    ws::NetworkChangeApi api() const { return {interfaces, addresses, routes, cancel}; }
};
}
void test_network_changes(const std::function<void(bool, const char*)>& check) {
    NET_LUID own{}; own.Value = 99;
    {
        FakeChanges fake;
        {
            ws::NetworkChanges changes(own, fake.api());
            check(fake.registrations == 3 && fake.native_settings, "subscribe to native IPv4/IPv6 interface, address and route events without polling");
            check(WaitForSingleObject(changes.event(), 0) == WAIT_OBJECT_0 && changes.consume() && !changes.consume(),
                "one initial notification closes the subscription race and is consumed once");
            MIB_IPINTERFACE_ROW interface{}; interface.InterfaceLuid.Value = 7;
            MIB_UNICASTIPADDRESS_ROW address{}; address.InterfaceLuid.Value = 7;
            MIB_IPFORWARD_ROW2 route{}; route.InterfaceLuid.Value = 7;
            fake.interface_callback(fake.interface_context, &interface, MibParameterNotification);
            check(changes.consume(), "external link/metric change signals recovery");
            fake.address_callback(fake.address_context, &address, MibAddInstance);
            check(changes.consume(), "external DHCP/source-address addition signals recovery");
            fake.address_callback(fake.address_context, &address, MibDeleteInstance);
            fake.route_callback(fake.route_context, &route, MibDeleteInstance);
            fake.route_callback(fake.route_context, &route, MibAddInstance);
            check(changes.consume() && !changes.consume(), "a burst of native address/route changes coalesces without a debounce timer");
            interface.InterfaceLuid = address.InterfaceLuid = route.InterfaceLuid = own;
            fake.interface_callback(fake.interface_context, &interface, MibParameterNotification);
            fake.address_callback(fake.address_context, &address, MibAddInstance);
            fake.route_callback(fake.route_context, &route, MibAddInstance);
            fake.route_callback(fake.route_context, nullptr, MibInitialNotification);
            check(!changes.consume() && WaitForSingleObject(changes.event(), 0) == WAIT_TIMEOUT,
                "own Wintun changes and initial native records cannot cause a recovery loop");
            std::jthread callback([&] {
                for (unsigned i = 0; i < 1000; ++i)
                    fake.route_callback(fake.route_context, nullptr, MibParameterNotification);
            });
            for (unsigned i = 0; i < 1000; ++i) (void)changes.consume();
            callback.join();
            (void)changes.consume();
            fake.route_callback(fake.route_context, nullptr, MibParameterNotification);
            check(changes.consume() && !changes.consume(), "concurrent callback/consume races preserve the next distinct notification");
        }
        check(fake.cancellations == std::vector<uintptr_t>{3, 2, 1}, "all native subscriptions join before the callback event/context is destroyed");
    }
    for (unsigned failure = 1; failure <= 3; ++failure) {
        FakeChanges fake; fake.fail_registration = failure;
        {
            ws::NetworkChanges changes(own, fake.api());
            check(fake.registrations == 3 && changes.consume(),
                "failed network subscription does not stop startup or skip the remaining subscriptions and initial refresh");
            if (failure != 3) fake.route_callback(fake.route_context, nullptr, MibParameterNotification);
            else fake.address_callback(fake.address_context, nullptr, MibParameterNotification);
            check(changes.consume(), "a surviving notification source still wakes network recovery after partial subscription failure");
        }
        check(fake.cancellations.size() == 2 &&
            std::find(fake.cancellations.begin(), fake.cancellations.end(), failure) == fake.cancellations.end(),
            "partial network subscription failure joins only successful registrations on normal teardown");
    }
    {
        FakeChanges fake; fake.fail_all = true;
        {
            ws::NetworkChanges changes(own, fake.api());
            check(fake.registrations == 3 && changes.consume() && !changes.consume(),
                "failure of all optional subscriptions still allows startup and one initial reconciliation without polling");
        }
        check(fake.cancellations.empty(), "failed subscriptions do not leave native handles to cancel");
    }
    {
        ws::NetworkChanges native(own);
        check(native.consume(), "real IP Helper subscriptions can start and cancel without adapters, routes or traffic");
    }
}
