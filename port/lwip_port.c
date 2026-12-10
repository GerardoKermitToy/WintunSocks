#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdlib.h>
uint32_t sys_now(void) { return (uint32_t)GetTickCount64(); }
uint32_t bridge_random(void) {
    uint32_t value;
    if (BCryptGenRandom(NULL, (PUCHAR)&value, sizeof(value), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        abort();
    return value;
}
