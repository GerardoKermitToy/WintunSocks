#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "diagnostics.h"
#define BYTE_ORDER LITTLE_ENDIAN
#define LWIP_NO_UNISTD_H 1
#ifdef __cplusplus
extern "C" {
#endif
uint32_t bridge_random(void);
#ifdef __cplusplus
}
#endif
#define LWIP_RAND() bridge_random()
#define PACK_STRUCT_BEGIN __pragma(pack(push, 1))
#define PACK_STRUCT_END __pragma(pack(pop))
#define PACK_STRUCT_STRUCT
#define PACK_STRUCT_FIELD(x) x
#define LWIP_PLATFORM_DIAG(x) do { bridge_diagnostic x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { bridge_assert(x, __FILE__, __LINE__); } while (0)
