#include "shutdown.hpp"
#include <aclapi.h>
#include <sddl.h>
#include <atomic>
#include <iostream>
#include <memory>
#include <thread>

namespace {
unsigned checks = 0;
void check(bool value, const char* message) { ++checks; if (!value) throw std::runtime_error(message); }
HWND notification_window() {
    struct Search { HWND window = nullptr; } search;
    EnumWindows([](HWND hwnd, LPARAM param) -> BOOL {
        DWORD process = 0;
        GetWindowThreadProcessId(hwnd, &process);
        wchar_t name[128]{};
        if (process == GetCurrentProcessId() && GetClassNameW(hwnd, name, 128) &&
            wcscmp(name, L"WintunSocks.Shutdown") == 0) {
            reinterpret_cast<Search*>(param)->window = hwnd;
            return FALSE;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&search));
    return search.window;
}
LRESULT send(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) {
    DWORD_PTR result = 0;
    if (!SendMessageTimeoutW(hwnd, message, wparam, lparam, SMTO_ABORTIFHUNG | SMTO_BLOCK, 7000, &result))
        ws::fail("Send shutdown test notification");
    return static_cast<LRESULT>(result);
}
void test_notification(LPARAM flags) {
    auto stop = std::make_unique<ws::Shutdown>(false);
    const auto hwnd = notification_window();
    check(hwnd != nullptr && !IsWindowVisible(hwnd), "notification window exists and is hidden");
    check(GetParent(hwnd) == nullptr, "notification window is top-level, not message-only");
    check(!stop->requested(), "shutdown starts unsignaled");
    check(send(hwnd, WM_QUERYENDSESSION, 0, flags) == TRUE, "shutdown query accepted");
    check(!stop->requested(), "query alone must not stop the program");
    check(send(hwnd, WM_ENDSESSION, FALSE, flags) == 0 && !stop->requested(), "cancelled session end leaves the program running");
    std::atomic<bool> returned = false;
    std::atomic<bool> sender_ok = false;
    std::jthread sender([&] {
        try { sender_ok = send(hwnd, WM_ENDSESSION, TRUE, flags) == 0; } catch (...) {}
        returned = true;
    });
    check(WaitForSingleObject(stop->event(), 2000) == WAIT_OBJECT_0, "confirmed session end signals stop");
    bool cancelled = false;
    try { stop->check(); } catch (const ws::ShutdownRequested&) { cancelled = true; }
    check(cancelled, "startup work observes cancellation");
    check(ws::shutdown_cleanup_deadline() > ws::now_ms(), "OS cleanup has a finite deadline");
    // Simulate a resource owner unwinding before Shutdown's destructor.
    Sleep(100);
    check(!returned, "WM_ENDSESSION waits for cleanup rather than allowing early OS termination");
    stop.reset();
    sender.join();
    check(returned && sender_ok, "notification completes after cleanup acknowledgment");
    check(!IsWindow(hwnd), "notification thread and window are removed");
}
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
using LocalMemory = std::unique_ptr<void, decltype(&LocalFree)>;
LocalMemory security_descriptor(const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr))
        ws::fail("Convert shutdown test security descriptor");
    return LocalMemory(descriptor, LocalFree);
}
LocalMemory object_security(HANDLE object) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const auto error = GetSecurityInfo(object, SE_KERNEL_OBJECT,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &descriptor);
    if (error) ws::fail("Read shutdown test object security", error);
    return LocalMemory(descriptor, LocalFree);
}
LocalMemory event_security(const std::wstring& name) {
    Handle event(OpenEventW(READ_CONTROL, FALSE, name.c_str()), CloseHandle);
    if (!event) ws::fail("Open shutdown test event security");
    return object_security(event.get());
}
PACL descriptor_dacl(PSECURITY_DESCRIPTOR descriptor) {
    BOOL present = FALSE, defaulted = FALSE;
    PACL acl = nullptr;
    if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted))
        ws::fail("Read shutdown test DACL");
    check(present && acl, "control objects have an explicit non-null DACL");
    return acl;
}
ws::Bytes well_known_sid(WELL_KNOWN_SID_TYPE type) {
    ws::Bytes sid(SECURITY_MAX_SID_SIZE);
    DWORD size = static_cast<DWORD>(sid.size());
    if (!CreateWellKnownSid(type, nullptr, sid.data(), &size)) ws::fail("Create shutdown test SID");
    sid.resize(size);
    return sid;
}
DWORD allowed_mask(PACL acl, PSID sid) {
    DWORD mask = 0;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(acl, i, &entry)) ws::fail("Read shutdown test ACE");
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            !(ace->Header.AceFlags & INHERIT_ONLY_ACE) && EqualSid(&ace->SidStart, sid))
            mask |= ace->Mask;
    }
    return mask;
}
std::wstring dacl_text(PSECURITY_DESCRIPTOR descriptor) {
    wchar_t* text = nullptr;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION, &text, nullptr)) ws::fail("Format shutdown test DACL");
    LocalMemory memory(text, LocalFree);
    return text;
}
class DefaultDacl {
    Handle token_{nullptr, CloseHandle};
    ws::Bytes previous_;
public:
    explicit DefaultDacl(PSECURITY_DESCRIPTOR descriptor) {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &token))
            ws::fail("Open shutdown test token");
        token_.reset(token);
        DWORD size = 0;
        GetTokenInformation(token_.get(), TokenDefaultDacl, nullptr, 0, &size);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) ws::fail("Size shutdown test default DACL");
        previous_.resize(size);
        if (!GetTokenInformation(token_.get(), TokenDefaultDacl, previous_.data(), size, &size))
            ws::fail("Read shutdown test default DACL");
        TOKEN_DEFAULT_DACL replacement{descriptor_dacl(descriptor)};
        if (!SetTokenInformation(token_.get(), TokenDefaultDacl, &replacement, sizeof(replacement)))
            ws::fail("Set shutdown test default DACL");
    }
    ~DefaultDacl() {
        if (!SetTokenInformation(token_.get(), TokenDefaultDacl, previous_.data(), static_cast<DWORD>(previous_.size())))
            std::terminate();
    }
    DefaultDacl(const DefaultDacl&) = delete;
    DefaultDacl& operator=(const DefaultDacl&) = delete;
};
void check_control_object_security(PSECURITY_DESCRIPTOR descriptor, DWORD full_access) {
    const auto acl = descriptor_dacl(descriptor);
    auto system = well_known_sid(WinLocalSystemSid);
    auto administrators = well_known_sid(WinBuiltinAdministratorsSid);
    auto owner = well_known_sid(WinCreatorOwnerRightsSid);
    check((allowed_mask(acl, system.data()) & full_access) == full_access,
        "SYSTEM can fully access application-created control objects");
    check((allowed_mask(acl, administrators.data()) & full_access) == full_access,
        "administrators can fully access control objects independently of the creator's default DACL");
    check((allowed_mask(acl, owner.data()) & full_access) == full_access,
        "the object owner retains control without depending on administrator membership");
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(acl, i, &entry)) ws::fail("Read control object ACE");
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
        const auto sid = &ace->SidStart;
        check(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceFlags == 0 &&
            (EqualSid(sid, system.data()) || EqualSid(sid, administrators.data()) || EqualSid(sid, owner.data())),
            "control object permissions are limited to SYSTEM, administrators and the owner");
    }
}
void check_event_absent(const std::wstring& name) {
    Handle opened(OpenEventW(SYNCHRONIZE, FALSE, name.c_str()), CloseHandle);
    const auto error = GetLastError();
    check(!opened && error == ERROR_FILE_NOT_FOUND, "named event disappears after the last handle closes");
}
void test_named_event() {
    const auto alias = "shutdown-test-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(ws::now_ms());
    const auto name = ws::shutdown_event_name(alias);
    check(name == L"Global\\WintunSocks.Stop." + ws::widen(alias), "stop event name contains the exact interface alias in the global namespace");
    auto stop = std::make_unique<ws::Shutdown>(false);
    const auto hwnd = notification_window();
    check_event_absent(name);
    bool empty_rejected = false;
    try { stop->claim_adapter({}); }
    catch (const std::runtime_error&) { empty_rejected = true; }
    check(empty_rejected && !stop->requested(), "no interface is claimed without an adapter identity");
    Handle opened(CreateEventW(nullptr, TRUE, TRUE, name.c_str()), CloseHandle);
    check(bool(opened), "controller can create Stop before application startup");
    stop->claim_adapter(alias);
    check(!stop->requested() && WaitForSingleObject(opened.get(), 0) == WAIT_TIMEOUT,
        "claim reuses Stop and discards a previous run's signal");
    bool duplicate_rejected = false;
    try { stop->claim_adapter(alias + "-unused"); }
    catch (const std::runtime_error&) { duplicate_rejected = true; }
    check(duplicate_rejected && !stop->requested() && notification_window() == hwnd,
        "a controller cannot accidentally replace its claimed interface");
    check_event_absent(ws::shutdown_event_name(alias + "-unused"));
    check_event_absent(ws::completed_event_name(alias + "-unused"));
    const auto other_name = ws::shutdown_event_name(alias + "-other");
    Handle unrelated(CreateEventW(nullptr, TRUE, FALSE, other_name.c_str()), CloseHandle);
    check(unrelated && SetEvent(unrelated.get()) && !stop->requested(),
        "signaling another interface's event does not stop this controller");
    Handle writer(OpenEventW(EVENT_MODIFY_STATE, FALSE, name.c_str()), CloseHandle);
    check(writer && SetEvent(writer.get()), "external controller signals with only EVENT_MODIFY_STATE access");
    writer.reset();
    check(WaitForSingleObject(stop->event(), 1000) == WAIT_OBJECT_0 && stop->requested(),
        "named event cancels setup through the common application stop event");
    check(WaitForSingleObject(stop->event(), 0) == WAIT_OBJECT_0 &&
        WaitForSingleObject(opened.get(), 0) == WAIT_OBJECT_0,
        "stop events are manual-reset and stay signaled for every waiter");
    bool cancelled = false;
    try { ws::wait_interruptible(stop->event(), 10000); }
    catch (const ws::ShutdownRequested&) { cancelled = true; }
    check(cancelled, "named stop interrupts self-test and other interruptible waits");
    check(ws::shutdown_cleanup_deadline() == 0 && ws::CleanupBudget(15000).remaining() > 10000,
        "external stop retains the full ordinary cleanup budget");
    stop.reset();
    check(!IsWindow(hwnd), "named shutdown controller removes its notification window");
    check(WaitForSingleObject(opened.get(), 0) == WAIT_OBJECT_0,
        "external handle keeps the signaled Stop alive after owner exit");
    {
        ws::Shutdown restarted(false);
        restarted.claim_adapter(alias);
        check(!restarted.requested() && WaitForSingleObject(opened.get(), 0) == WAIT_TIMEOUT,
            "restart succeeds with the same retained Stop handle and clears its old signal");
    }
    opened.reset();
    check_event_absent(name);
    const auto mutex_alias = alias + "-mutex";
    const auto mutex_name = ws::shutdown_event_name(mutex_alias);
    Handle mutex(CreateMutexW(nullptr, FALSE, mutex_name.c_str()), CloseHandle);
    check(bool(mutex), "prepare conflicting named kernel object");
    {
        ws::Shutdown conflicting(false);
        bool rejected = false;
        try { conflicting.claim_adapter(mutex_alias); }
        catch (const std::runtime_error&) { rejected = true; }
        check(rejected && !conflicting.requested(), "an existing non-event kernel object is not adopted");
    }
}
void test_completed_event() {
    const auto alias = "completed-test-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(ws::now_ms());
    const auto name = ws::completed_event_name(alias);
    check(name == L"Global\\WintunSocks.Completed." + ws::widen(alias), "Completed name contains the exact adapter alias");
    check_event_absent(name);
    Handle existing(CreateEventW(nullptr, TRUE, FALSE, name.c_str()), CloseHandle);
    Handle completed(OpenEventW(SYNCHRONIZE, FALSE, name.c_str()), CloseHandle);
    check(existing && completed, "observer creates Completed before startup and opens a wait-only handle");
    std::atomic<DWORD> first{WAIT_FAILED}, second{WAIT_FAILED};
    std::jthread first_waiter([&] { first = WaitForSingleObject(completed.get(), 5000); });
    std::jthread second_waiter([&] { second = WaitForSingleObject(completed.get(), 5000); });
    auto stop = std::make_unique<ws::Shutdown>(false);
    bool no_claim_rejected = false;
    try { stop->publish_completed(); }
    catch (const std::runtime_error&) { no_claim_rejected = true; }
    check(no_claim_rejected && !stop->requested(), "Completed cannot be published before claiming an interface");
    stop->claim_adapter(alias);
    check(WaitForSingleObject(completed.get(), 0) == WAIT_TIMEOUT && first == WAIT_FAILED && second == WAIT_FAILED,
        "claim leaves the pre-created Completed unsignaled until setup succeeds");
    stop->publish_completed();
    first_waiter.join();
    second_waiter.join();
    check(first == WAIT_OBJECT_0 && second == WAIT_OBJECT_0,
        "publication wakes all observers on the same event created before startup");
    check(WaitForSingleObject(completed.get(), 0) == WAIT_OBJECT_0 &&
        WaitForSingleObject(completed.get(), 0) == WAIT_OBJECT_0,
        "Completed remains signaled for late and repeated observers");
    check(!stop->requested(), "Completed readiness does not request shutdown");
    bool repeated_rejected = false;
    try { stop->publish_completed(); }
    catch (const std::runtime_error&) { repeated_rejected = true; }
    check(repeated_rejected && WaitForSingleObject(completed.get(), 0) == WAIT_OBJECT_0,
        "Completed cannot be accidentally republished or reset");
    stop.reset();
    check_event_absent(ws::shutdown_event_name(alias));
    check(WaitForSingleObject(completed.get(), 0) == WAIT_TIMEOUT,
        "normal cleanup resets retained Completed before releasing ownership");
    check(SetEvent(existing.get()) != FALSE, "simulate stale readiness after an abnormal exit");
    {
        ws::Shutdown restarted(false);
        restarted.claim_adapter(alias);
        check(WaitForSingleObject(completed.get(), 0) == WAIT_TIMEOUT && !restarted.requested(),
            "new owner resets stale readiness while observer handles remain open");
        restarted.publish_completed();
        check(WaitForSingleObject(completed.get(), 0) == WAIT_OBJECT_0,
            "restart signals the original observer handle again");
    }
    completed.reset();
    existing.reset();
    check_event_absent(name);
    {
        ws::Shutdown fresh(false);
        fresh.claim_adapter(alias);
        Handle observer(OpenEventW(SYNCHRONIZE, FALSE, name.c_str()), CloseHandle);
        check(observer && WaitForSingleObject(observer.get(), 0) == WAIT_TIMEOUT,
            "application creates unsignaled Completed when no observer pre-created it");
        fresh.publish_completed();
        check(WaitForSingleObject(observer.get(), 0) == WAIT_OBJECT_0 && !fresh.requested(),
            "application-created Completed uses the same readiness protocol");
    }
    check_event_absent(name);
    {
        ws::Shutdown cancelled(false);
        cancelled.claim_adapter(alias);
        Handle sender(OpenEventW(EVENT_MODIFY_STATE, FALSE, ws::shutdown_event_name(alias).c_str()), CloseHandle);
        Handle observer(OpenEventW(SYNCHRONIZE, FALSE, name.c_str()), CloseHandle);
        check(sender && observer && SetEvent(sender.get()), "request stop before readiness publication");
        bool interrupted = false;
        try { cancelled.publish_completed(); }
        catch (const ws::ShutdownRequested&) { interrupted = true; }
        check(interrupted && WaitForSingleObject(observer.get(), 0) == WAIT_TIMEOUT,
            "cancelled startup never signals Completed");
    }
    check_event_absent(name);
    check_event_absent(ws::shutdown_event_name(alias));
    const auto mutex_alias = alias + "-mutex";
    const auto mutex_name = ws::completed_event_name(mutex_alias);
    {
        Handle mutex(CreateMutexW(nullptr, FALSE, mutex_name.c_str()), CloseHandle);
        check(bool(mutex), "prepare conflicting Completed kernel object");
        ws::Shutdown conflicting(false);
        bool rejected = false;
        try { conflicting.claim_adapter(mutex_alias); }
        catch (const std::runtime_error&) { rejected = true; }
        check(rejected && !conflicting.requested(), "claim rejects a conflicting non-event Completed object");
        mutex.reset();
        conflicting.claim_adapter(mutex_alias);
        conflicting.publish_completed();
        check(!conflicting.requested(), "failed claim releases ownership and can be retried");
    }
    check_event_absent(mutex_name);
}
DWORD child_claim(const std::string& alias, bool abandon = false) {
    std::wstring executable(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    check(size && size < executable.size(), "find shutdown-test executable for cross-process ownership check");
    executable.resize(size);
    auto command = L"\"" + executable + L"\" " + (abandon ? L"--abandon " : L"--claim ") + ws::widen(alias);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process))
        ws::fail("CreateProcess(instance test)");
    Handle process_handle(process.hProcess, CloseHandle), thread_handle(process.hThread, CloseHandle);
    check(WaitForSingleObject(process_handle.get(), 5000) == WAIT_OBJECT_0, "ownership-check child exits promptly");
    DWORD code = 0;
    if (!GetExitCodeProcess(process_handle.get(), &code)) ws::fail("GetExitCodeProcess(instance test)");
    return code;
}
void test_instance_mutex() {
    const auto alias = "instance-test-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(ws::now_ms());
    const auto mutex_name = L"Global\\WintunSocks.Instance." + ws::widen(alias);
    Handle retained(CreateMutexExW(nullptr, mutex_name.c_str(), 0, SYNCHRONIZE | MUTEX_MODIFY_STATE), CloseHandle);
    check(bool(retained), "observer may retain an unowned instance-mutex handle");
    const auto stop_name = ws::shutdown_event_name(alias), completed_name = ws::completed_event_name(alias);
    Handle stop_event(CreateEventW(nullptr, TRUE, FALSE, stop_name.c_str()), CloseHandle);
    Handle completed(CreateEventW(nullptr, TRUE, FALSE, completed_name.c_str()), CloseHandle);
    check(stop_event && completed, "prepare persistent external notification handles");
    {
        ws::Shutdown owner(false);
        owner.claim_adapter(alias);
        check(child_claim(alias) == 1, "another process cannot claim the interface even before readiness");
        check(WaitForSingleObject(completed.get(), 0) == WAIT_TIMEOUT && !owner.requested(),
            "duplicate startup does not change the owner's pending notifications");
        owner.publish_completed();
        auto case_variant = alias;
        case_variant.front() = 'I';
        check(child_claim(case_variant) == 1, "case-only interface aliases share the same instance lock");
        check_event_absent(ws::shutdown_event_name(case_variant));
        check_event_absent(ws::completed_event_name(case_variant));
        check(WaitForSingleObject(completed.get(), 0) == WAIT_OBJECT_0 && !owner.requested(),
            "duplicate rejection does not reset readiness or stop the active owner");
        check(child_claim(alias + "-other") == 0, "another interface can run independently");
        check(SetEvent(stop_event.get()) && WaitForSingleObject(owner.event(), 1000) == WAIT_OBJECT_0,
            "request owner cleanup while keeping external handles");
        check(child_claim(alias) == 1 && WaitForSingleObject(stop_event.get(), 0) == WAIT_OBJECT_0 &&
            WaitForSingleObject(completed.get(), 0) == WAIT_OBJECT_0,
            "ownership continues through cleanup; a duplicate cannot consume pending signals");
    }
    check(WaitForSingleObject(retained.get(), 0) == WAIT_OBJECT_0,
        "normal destruction releases mutex ownership, not just its handle");
    check(ReleaseMutex(retained.get()) != FALSE, "release the observer's test acquisition");
    check(child_claim(alias) == 0 && WaitForSingleObject(stop_event.get(), 0) == WAIT_TIMEOUT,
        "retained event and mutex handles do not prevent a clean restart");
    check(child_claim(alias, true) == 0 && WaitForSingleObject(completed.get(), 0) == WAIT_OBJECT_0,
        "simulate a process exiting without releasing its owned mutex or readiness");
    {
        ws::Shutdown recovered(false);
        recovered.claim_adapter(alias);
        check(!recovered.requested() && WaitForSingleObject(completed.get(), 0) == WAIT_TIMEOUT,
            "abandoned mutex is acquired and stale readiness reset by the next owner");
        recovered.publish_completed();
        check(WaitForSingleObject(completed.get(), 0) == WAIT_OBJECT_0,
            "recovered owner can notify the same persistent observer");
    }
    const auto conflict_alias = alias + "-conflict";
    const auto conflict_name = L"Global\\WintunSocks.Instance." + ws::widen(conflict_alias);
    Handle conflict(CreateEventW(nullptr, TRUE, FALSE, conflict_name.c_str()), CloseHandle);
    check(conflict && child_claim(conflict_alias) == 1, "an event cannot masquerade as the instance mutex");
    check_event_absent(ws::shutdown_event_name(conflict_alias));
    check_event_absent(ws::completed_event_name(conflict_alias));
}
void test_instance_mutex_security() {
    const auto alias = "mutex-security-test-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(ws::now_ms());
    const auto name = L"Global\\WintunSocks.Instance." + ws::widen(alias);
    // A service's default DACL may grant administrators read access but not
    // mutex ownership/release rights. Retained handles must not block restart.
    auto restricted = security_descriptor(L"D:P(A;;GA;;;SY)(A;;GR;;;BA)");
    Handle retained(nullptr, CloseHandle);
    std::wstring original;
    {
        ws::Shutdown owner(false);
        {
            DefaultDacl default_dacl(restricted.get());
            owner.claim_adapter(alias);
        }
        Handle reader(OpenMutexW(READ_CONTROL, FALSE, name.c_str()), CloseHandle);
        check(bool(reader), "inspect application-created instance mutex security");
        const auto descriptor = object_security(reader.get());
        check_control_object_security(descriptor.get(), MUTEX_ALL_ACCESS);
        original = dacl_text(descriptor.get());
        retained.reset(OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE | READ_CONTROL, FALSE, name.c_str()));
        check(bool(retained), "observer opens the mutex despite the creator's restrictive default DACL");
        check(child_claim(alias) == 1, "explicit mutex permissions do not allow a second owner");
    }
    check(child_claim(alias) == 0, "a retained application-created mutex permits restart after normal cleanup");
    check(child_claim(alias, true) == 0 && child_claim(alias) == 0,
        "a retained application-created mutex permits restart after owner abandonment");
    check(dacl_text(object_security(retained.get()).get()) == original,
        "restart and cleanup preserve a retained application-created mutex's DACL");
    retained.reset();
    {
        // Creation attributes must not broaden an observer's existing mutex.
        auto descriptor = security_descriptor(L"D:P(A;;GA;;;OW)");
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor.get(), FALSE};
        Handle private_mutex(CreateMutexExW(&attributes, name.c_str(), 0, MUTEX_ALL_ACCESS), CloseHandle);
        check(bool(private_mutex), "observer pre-creates an unowned mutex with a private DACL");
        const auto private_dacl = dacl_text(object_security(private_mutex.get()).get());
        {
            ws::Shutdown owner(false);
            owner.claim_adapter(alias);
            check(dacl_text(object_security(private_mutex.get()).get()) == private_dacl,
                "claim leaves a pre-created mutex's DACL unchanged");
        }
        check(dacl_text(object_security(private_mutex.get()).get()) == private_dacl,
            "cleanup leaves a pre-created mutex's DACL unchanged");
    }
    Handle absent(OpenMutexW(SYNCHRONIZE, FALSE, name.c_str()), CloseHandle);
    const auto error = GetLastError();
    check(!absent && error == ERROR_FILE_NOT_FOUND, "instance mutex disappears after the last observer closes");
}
void test_control_event_security() {
    const auto alias = "security-test-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(ws::now_ms());
    const auto stop_name = ws::shutdown_event_name(alias), completed_name = ws::completed_event_name(alias);
    // Reproduce a SYSTEM/service default DACL that does not let another
    // administrator modify events. Only this test process's token is changed.
    auto restricted = security_descriptor(L"D:P(A;;GA;;;SY)(A;;GR;;;BA)");
    {
        ws::Shutdown stop(false);
        {
            DefaultDacl default_dacl(restricted.get());
            stop.claim_adapter(alias);
        }
        check_control_object_security(event_security(stop_name).get(), EVENT_ALL_ACCESS);
        check_control_object_security(event_security(completed_name).get(), EVENT_ALL_ACCESS);
        Handle writer(OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, stop_name.c_str()), CloseHandle);
        Handle observer(OpenEventW(SYNCHRONIZE, FALSE, completed_name.c_str()), CloseHandle);
        check(writer && observer, "controller opens control events despite the creator's restrictive default DACL");
        stop.publish_completed();
        check(WaitForSingleObject(observer.get(), 0) == WAIT_OBJECT_0, "controller observes readiness with the explicit event DACL");
        check(SetEvent(writer.get()) && WaitForSingleObject(stop.event(), 1000) == WAIT_OBJECT_0,
            "controller stops the application with the explicit event DACL");
    }
    check_event_absent(stop_name);
    check_event_absent(completed_name);
    {
        // An observer may deliberately allow only the owner. Creation attributes
        // supplied by the application must not broaden these existing DACLs.
        auto descriptor = security_descriptor(L"D:P(A;;GA;;;OW)");
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor.get(), FALSE};
        Handle writer(CreateEventExW(&attributes, stop_name.c_str(), CREATE_EVENT_MANUAL_RESET,
            EVENT_ALL_ACCESS), CloseHandle);
        Handle observer(CreateEventExW(&attributes, completed_name.c_str(), CREATE_EVENT_MANUAL_RESET,
            EVENT_ALL_ACCESS), CloseHandle);
        check(writer && observer, "observer pre-creates control events with a private DACL");
        const auto original_stop = dacl_text(event_security(stop_name).get());
        const auto original_completed = dacl_text(event_security(completed_name).get());
        {
            ws::Shutdown stop(false);
            stop.claim_adapter(alias);
            check(dacl_text(event_security(stop_name).get()) == original_stop &&
                dacl_text(event_security(completed_name).get()) == original_completed,
                "claim preserves both observer-created event DACLs exactly");
            stop.publish_completed();
            check(WaitForSingleObject(observer.get(), 0) == WAIT_OBJECT_0 && SetEvent(writer.get()) &&
                WaitForSingleObject(stop.event(), 1000) == WAIT_OBJECT_0,
                "private pre-created events retain readiness and stop semantics");
        }
        check(dacl_text(event_security(stop_name).get()) == original_stop &&
            dacl_text(event_security(completed_name).get()) == original_completed,
            "cleanup leaves observer-created event DACLs unchanged");
    }
    check_event_absent(stop_name);
    check_event_absent(completed_name);
}
void test_late_shutdown() {
    ws::Shutdown stop(false);
    const auto hwnd = notification_window();
    ws::CleanupBudget removal(15000);
    ws::CleanupBudget disconnect(5000);
    check(removal.remaining() > 10000 && disconnect.remaining() > 4000,
        "normal cleanup starts with ordinary timeouts");
    bool checked = false;
    ws::check_unless_shutting_down([&] { checked = true; });
    check(checked, "ordinary teardown validation still runs");
    bool propagated = false;
    try { ws::check_unless_shutting_down([] { throw std::runtime_error("real diagnostic failure"); }); }
    catch (const std::runtime_error&) { propagated = true; }
    check(propagated, "ordinary diagnostic failures are not hidden");
    // Start shutdown while a post-teardown diagnostic is already in progress.
    // WM_CLOSE signals the same limited-cleanup state without blocking this
    // sender; blocking WM_ENDSESSION is covered by test_notification.
    bool suppressed = true;
    try {
        ws::check_unless_shutting_down([&] {
            send(hwnd, WM_CLOSE, 0, 0);
            throw std::runtime_error("network services disappeared during shutdown");
        });
    } catch (...) { suppressed = false; }
    check(suppressed && stop.requested(), "late shutdown does not turn route diagnostics into an error exit");
    check(removal.remaining() > 0 && removal.remaining() <= 3750,
        "already-started removal wait adopts the new shutdown deadline");
    check(disconnect.remaining() > 0 && disconnect.remaining() <= 3750,
        "already-started NLM wait adopts the new shutdown deadline");
    check(ws::CleanupBudget().remaining() <= 3750,
        "later housekeeping shares the remaining shutdown budget");
    checked = false;
    ws::check_unless_shutting_down([&] { checked = true; });
    check(!checked, "post-teardown route validation is skipped after late shutdown");
    ws::CleanupBudget expired(0);
    check(expired.expired() && expired.remaining() == 0, "exhausted cleanup budget stays exhausted");
    const auto before = ws::now_ms();
    expired.pause(1000);
    check(ws::now_ms() - before < 500, "exhausted cleanup never starts another polling sleep");
}
}
int main(int argc, char** argv) {
    try {
        // Optional cross-account smoke check: run this mode as SYSTEM, then
        // observe Completed and signal Stop from an elevated administrator.
        // It exercises the production controller, never adapters or routes.
        if (argc == 3 && std::string_view(argv[1]) == "--wait-stop") {
            ws::Shutdown owner(false);
            owner.claim_adapter(argv[2]);
            owner.publish_completed();
            return WaitForSingleObject(owner.event(), 15000) == WAIT_OBJECT_0 ? 0 : 2;
        }
        if (argc == 3 && (std::string_view(argv[1]) == "--claim" || std::string_view(argv[1]) == "--abandon")) {
            ws::Shutdown owner(false);
            try { owner.claim_adapter(argv[2]); }
            catch (const std::runtime_error&) { return 1; }
            if (std::string_view(argv[1]) == "--abandon") {
                owner.publish_completed();
                ExitProcess(0); // Intentionally abandon only this test process's mutex.
            }
            return 0;
        }
        check(argc == 1, "valid shutdown test arguments");
        test_notification(0); // Shutdown / restart.
        test_notification(static_cast<LPARAM>(ENDSESSION_LOGOFF));
        test_notification(ENDSESSION_CLOSEAPP);
        test_late_shutdown();
        test_named_event();
        test_completed_event();
        test_instance_mutex();
        test_instance_mutex_security();
        test_control_event_security();
        {
            ws::Shutdown stop(false);
            const auto hwnd = notification_window();
            check(send(hwnd, WM_CLOSE, 0, 0) == 0 && stop.requested(), "graceful external window close requests cleanup");
            check(IsWindow(hwnd), "WM_CLOSE keeps notification window alive until cleanup");
        }
        {
            ws::Shutdown stop(true);
            check(!stop.requested(), "console controller initializes and clears previous shutdown state");
            check(ws::shutdown_cleanup_deadline() == 0, "new controller resets limited-cleanup deadline");
            ws::wait_interruptible(stop.event(), 1);
        }
        check(notification_window() == nullptr, "all notification windows are gone");
        std::cout << "PASS: " << checks << " shutdown checks\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << "FAIL: " << e.what() << '\n'; return 1; }
}
