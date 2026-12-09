#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include "diagnostics.h"
static volatile LONG diagnostics_enabled = 1;
void bridge_set_diagnostics_enabled(int enabled) {
    InterlockedExchange(&diagnostics_enabled, enabled != 0);
}
void bridge_diagnostic(const char* format, ...) {
    if (InterlockedCompareExchange(&diagnostics_enabled, 0, 0)) {
        va_list args;
        va_start(args, format);
        vfprintf(stderr, format, args);
        va_end(args);
    }
}
void bridge_assert(const char* message, const char* file, int line) {
    bridge_diagnostic("lwIP assertion: %s (%s:%d)\n", message, file, line);
    abort();
}
uint32_t sys_now(void) { return (uint32_t)GetTickCount64(); }
uint32_t bridge_random(void) {
    uint32_t value;
    if (BCryptGenRandom(NULL, (PUCHAR)&value, sizeof(value), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        abort();
    return value;
}
