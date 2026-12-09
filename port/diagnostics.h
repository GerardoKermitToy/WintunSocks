#pragma once
#ifdef __cplusplus
extern "C" {
#endif
void bridge_set_diagnostics_enabled(int enabled);
void bridge_diagnostic(const char* format, ...);
void bridge_assert(const char* message, const char* file, int line);
#ifdef __cplusplus
}
#endif
