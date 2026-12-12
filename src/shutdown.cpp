#include "shutdown.hpp"
#include <sddl.h>
#include <algorithm>
#include <atomic>
#include <limits>
#include <mutex>
#include <thread>

namespace ws {
namespace {
constexpr wchar_t window_class[] = L"WintunSocks.Shutdown";
constexpr UINT finish_message = WM_APP + 1;
constexpr DWORD cleanup_budget_ms = 4000;
std::atomic<uint64_t> cleanup_deadline = 0;
std::unique_ptr<void, decltype(&LocalFree)> control_object_security(bool named) {
    // A SYSTEM/service default DACL may block another administrator's restart
    // through a retained mutex, or prevent signaling control events. Grant full
    // access only to SYSTEM, Administrators and the owner for new named objects.
    // Windows ignores creation attributes for existing objects; keep their DACLs.
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (named && !ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr))
        fail("Create shutdown control object security descriptor");
    return {descriptor, LocalFree};
}
class Event {
    HANDLE handle_ = nullptr;
    bool existing_ = false;
public:
    explicit Event(const wchar_t* name = nullptr) {
        const auto security = control_object_security(name != nullptr);
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), security.get(), FALSE};
        // Request only reset/signal/wait rights, including for pre-created events.
        handle_ = CreateEventExW(name ? &attributes : nullptr, name, CREATE_EVENT_MANUAL_RESET,
            EVENT_MODIFY_STATE | SYNCHRONIZE);
        const auto error = GetLastError();
        if (!handle_) fail("CreateEvent(shutdown)", error);
        existing_ = name && error == ERROR_ALREADY_EXISTS;
    }
    ~Event() { if (handle_) CloseHandle(handle_); }
    HANDLE get() const noexcept { return handle_; }
    void reset_existing() { if (existing_ && !ResetEvent(handle_)) fail("ResetEvent(shutdown)"); }
    void set() { if (!SetEvent(handle_)) fail("SetEvent(shutdown)"); }
    Event(const Event&) = delete;
    Event& operator=(const Event&) = delete;
};
class InstanceMutex {
    HANDLE handle_ = nullptr;
public:
    explicit InstanceMutex(std::string_view adapter_alias) {
        // Generated aliases are ASCII. Windows interface aliases ignore case,
        // but kernel object names do not: serialize case-only variants too.
        auto alias = std::string(adapter_alias);
        for (auto& c : alias) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        const auto name = L"Global\\WintunSocks.Instance." + widen(alias);
        const auto security = control_object_security(true);
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), security.get(), FALSE};
        handle_ = CreateMutexExW(&attributes, name.c_str(), 0, SYNCHRONIZE | MUTEX_MODIFY_STATE);
        if (!handle_) fail("CreateMutex(adapter instance)");
        const auto result = WaitForSingleObject(handle_, 0);
        if (result == WAIT_OBJECT_0 || result == WAIT_ABANDONED) return;
        const auto error = result == WAIT_TIMEOUT ? ERROR_ALREADY_EXISTS : GetLastError();
        CloseHandle(handle_);
        handle_ = nullptr;
        if (result == WAIT_TIMEOUT)
            fail("Another instance is already using interface: " + std::string(adapter_alias), error);
        fail("WaitForSingleObject(adapter instance)", error);
    }
    ~InstanceMutex() { ReleaseMutex(handle_); CloseHandle(handle_); }
    InstanceMutex(const InstanceMutex&) = delete;
    InstanceMutex& operator=(const InstanceMutex&) = delete;
};
}
std::wstring shutdown_event_name(std::string_view adapter_alias) {
    return L"Global\\WintunSocks.Stop." + widen(adapter_alias);
}
std::wstring completed_event_name(std::string_view adapter_alias) {
    return L"Global\\WintunSocks.Completed." + widen(adapter_alias);
}
struct Shutdown::Impl {
    // Declared first, released last: no new owner may reset events until all
    // callbacks, the notification window and this owner's handles are gone.
    std::unique_ptr<InstanceMutex> instance_mutex;
    Event stop, done, ready;
    std::unique_ptr<Event> named_stop, named_completed;
    HANDLE named_wait = nullptr;
    bool completed_published = false;
    std::thread thread;
    std::atomic<HWND> window = nullptr;
    DWORD startup_error = ERROR_SUCCESS;
    bool console_registered = false;
    static std::mutex handler_mutex;
    static Impl* handler_target;

    static void CALLBACK named_stop_callback(void* context, BOOLEAN) noexcept {
        static_cast<Impl*>(context)->request(false);
    }
    void claim_adapter(std::string_view adapter_alias) {
        if (adapter_alias.empty()) throw std::runtime_error("Instance lock requires a nonempty adapter name");
        if (instance_mutex) throw std::runtime_error("An adapter is already claimed");
        auto ownership = std::make_unique<InstanceMutex>(adapter_alias);
        auto event = std::make_unique<Event>(shutdown_event_name(adapter_alias).c_str());
        auto completion = std::make_unique<Event>(completed_event_name(adapter_alias).c_str());
        // Only the mutex owner may discard signals left by a previous run.
        // CreateEvent's initial state is ignored when an observer holds it open.
        completion->reset_existing();
        // A fresh Stop is already unsignaled: do not erase a command sent by
        // a controller immediately after it first opened the new event.
        event->reset_existing();
        HANDLE wait = nullptr;
        // Signals arriving after the reset survive until registration, including
        // requests made before DNS or adapter configuration has finished.
        if (!RegisterWaitForSingleObject(&wait, event->get(), named_stop_callback,
                this, INFINITE, WT_EXECUTEONLYONCE))
            fail("RegisterWaitForSingleObject(stop event)");
        instance_mutex = std::move(ownership);
        named_stop = std::move(event);
        named_completed = std::move(completion);
        named_wait = wait;
    }
    void publish_completed() {
        if (!instance_mutex) throw std::runtime_error("Claim an adapter before publishing Completed");
        if (completed_published) throw std::runtime_error("Completed event is already published");
        check_stop(stop.get());
        check_stop(named_stop->get());
        // Signal the same object that observers may already be waiting on.
        named_completed->set();
        completed_published = true;
    }
    void request(bool limited) noexcept {
        if (limited) {
            uint64_t unset = 0;
            cleanup_deadline.compare_exchange_strong(unset, now_ms() + cleanup_budget_ms);
        }
        SetEvent(stop.get());
    }
    void await_cleanup() noexcept {
        const auto deadline = cleanup_deadline.load();
        const auto now = now_ms();
        if (deadline > now)
            WaitForSingleObject(done.get(), static_cast<DWORD>(deadline - now));
    }
    static BOOL WINAPI console_handler(DWORD type) noexcept {
        // Keep the target/handles alive until this callback has finished. The
        // destructor signals done BEFORE taking this lock, so it cannot deadlock.
        std::lock_guard lock(handler_mutex);
        if (!handler_target) return FALSE;
        switch (type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
            handler_target->request(false);
            return TRUE;
        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            handler_target->request(true);
            // Returning immediately lets Windows kill the main thread before
            // its RAII owners have removed routes and closed the Wintun adapter.
            handler_target->await_cleanup();
            return TRUE;
        default:
            return FALSE;
        }
    }
    static LRESULT CALLBACK window_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) noexcept {
        auto* self = reinterpret_cast<Impl*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (message == WM_NCCREATE) {
            self = static_cast<Impl*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        }
        if (self) {
            switch (message) {
            case WM_QUERYENDSESSION:
                // Consent promptly, but do not stop: another application may
                // cancel shutdown, followed by WM_ENDSESSION(FALSE).
                return TRUE;
            case WM_ENDSESSION:
                if (wparam) {
                    self->request(true);
                    // Windows can end the session as soon as this returns.
                    self->await_cleanup();
                }
                return 0;
            case WM_CLOSE:
                self->request(true);
                return 0;
            case finish_message:
                DestroyWindow(hwnd);
                return 0;
            case WM_DESTROY:
                PostQuitMessage(0);
                return 0;
            }
        }
        return DefWindowProcW(hwnd, message, wparam, lparam);
    }
    void window_thread() noexcept {
        const auto instance = GetModuleHandleW(nullptr);
        WNDCLASSEXW klass{};
        klass.cbSize = sizeof(klass);
        klass.lpfnWndProc = window_proc;
        klass.hInstance = instance;
        klass.lpszClassName = window_class;
        if (!RegisterClassExW(&klass)) {
            startup_error = GetLastError();
            SetEvent(ready.get());
            return;
        }
        // Not HWND_MESSAGE: message-only windows do not receive the system's
        // WM_QUERYENDSESSION / WM_ENDSESSION broadcast. Never show this window.
        const auto hwnd = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            window_class, L"Wintun SOCKS5 shutdown", WS_POPUP,
            0, 0, 0, 0, nullptr, nullptr, instance, this);
        if (!hwnd) startup_error = GetLastError();
        window.store(hwnd);
        SetEvent(ready.get());
        if (hwnd) {
            MSG message{};
            for (;;) {
                const auto result = GetMessageW(&message, nullptr, 0, 0);
                if (result <= 0) { if (result == -1) request(false); break; }
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            if (IsWindow(hwnd)) DestroyWindow(hwnd);
            window.store(nullptr);
        }
        UnregisterClassW(window_class, instance);
    }
    void start(bool console) {
        cleanup_deadline.store(0);
        thread = std::thread([this] { window_thread(); });
        if (WaitForSingleObject(ready.get(), INFINITE) != WAIT_OBJECT_0) fail("Wait for shutdown window");
        if (startup_error) fail("Create shutdown notification window", startup_error);
        if (console) {
            std::lock_guard lock(handler_mutex);
            if (handler_target) throw std::runtime_error("Only one console shutdown controller is allowed");
            handler_target = this;
            if (!SetConsoleCtrlHandler(console_handler, TRUE)) {
                const auto error = GetLastError();
                handler_target = nullptr;
                fail("SetConsoleCtrlHandler", error);
            }
            console_registered = true;
        }
    }
    ~Impl() {
        // Shutdown's owner has already unwound every network resource.
        SetEvent(done.get());
        // Join any in-flight callback before releasing its target or handles.
        if (named_wait) UnregisterWaitEx(named_wait, INVALID_HANDLE_VALUE);
        // Retained observers can wait for the next run after normal exit. A
        // crash cannot reset readiness; the next mutex owner resets it on claim.
        if (named_completed) ResetEvent(named_completed->get());
        if (console_registered) {
            SetConsoleCtrlHandler(console_handler, FALSE);
            std::lock_guard lock(handler_mutex);
            handler_target = nullptr;
        }
        if (const auto hwnd = window.load()) PostMessageW(hwnd, finish_message, 0, 0);
        if (thread.joinable()) thread.join();
    }
};
std::mutex Shutdown::Impl::handler_mutex;
Shutdown::Impl* Shutdown::Impl::handler_target = nullptr;
Shutdown::Shutdown(bool console) : impl_(std::make_unique<Impl>()) { impl_->start(console); }
Shutdown::~Shutdown() = default;
void Shutdown::claim_adapter(std::string_view adapter_alias) { impl_->claim_adapter(adapter_alias); }
void Shutdown::publish_completed() { impl_->publish_completed(); }
HANDLE Shutdown::event() const noexcept { return impl_->stop.get(); }
bool Shutdown::requested() const noexcept { return WaitForSingleObject(event(), 0) == WAIT_OBJECT_0; }
void Shutdown::check() const { check_stop(event()); }
void check_stop(HANDLE stop) {
    if (stop && WaitForSingleObject(stop, 0) == WAIT_OBJECT_0) throw ShutdownRequested();
}
void wait_interruptible(HANDLE stop, DWORD milliseconds) {
    if (!stop) { Sleep(milliseconds); return; }
    const auto result = WaitForSingleObject(stop, milliseconds);
    if (result == WAIT_OBJECT_0) throw ShutdownRequested();
    if (result == WAIT_FAILED) fail("Wait for shutdown");
}
uint64_t shutdown_cleanup_deadline() noexcept { return cleanup_deadline.load(); }
CleanupBudget::CleanupBudget(DWORD milliseconds) noexcept
    : deadline_(milliseconds == INFINITE ? std::numeric_limits<uint64_t>::max() : now_ms() + milliseconds) {}
DWORD CleanupBudget::remaining() const noexcept {
    auto deadline = deadline_;
    if (const auto shutdown = shutdown_cleanup_deadline()) {
        // Leave time for final RAII unwinding and the done acknowledgment.
        constexpr uint64_t acknowledgment_reserve_ms = 250;
        deadline = std::min(deadline, shutdown > acknowledgment_reserve_ms ? shutdown - acknowledgment_reserve_ms : 0);
    }
    const auto now = now_ms();
    if (now >= deadline) return 0;
    return static_cast<DWORD>(std::min<uint64_t>(deadline - now, MAXDWORD));
}
void CleanupBudget::pause(DWORD milliseconds) const noexcept {
    const auto delay = std::min(remaining(), milliseconds);
    if (delay) Sleep(delay);
}
}
