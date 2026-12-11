#pragma once

#ifdef __cplusplus
extern "C" {
#endif
// Synchronize only on packet/timeout progress. Reassembly timers exist only
// while incomplete datagrams exist; this TUN stack never needs an ND timer.
void ws_lwip_sync_timeouts(void);
#ifdef __cplusplus
}
#endif
