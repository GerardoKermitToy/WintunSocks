#pragma once
#include "wintun.h"

// Keep the upstream function types and calling convention without changing its header.
extern "C" {
__declspec(dllimport) WINTUN_CREATE_ADAPTER_FUNC WintunCreateAdapter;
__declspec(dllimport) WINTUN_OPEN_ADAPTER_FUNC WintunOpenAdapter;
__declspec(dllimport) WINTUN_CLOSE_ADAPTER_FUNC WintunCloseAdapter;
__declspec(dllimport) WINTUN_GET_ADAPTER_LUID_FUNC WintunGetAdapterLUID;
__declspec(dllimport) WINTUN_START_SESSION_FUNC WintunStartSession;
__declspec(dllimport) WINTUN_END_SESSION_FUNC WintunEndSession;
__declspec(dllimport) WINTUN_GET_READ_WAIT_EVENT_FUNC WintunGetReadWaitEvent;
__declspec(dllimport) WINTUN_RECEIVE_PACKET_FUNC WintunReceivePacket;
__declspec(dllimport) WINTUN_RELEASE_RECEIVE_PACKET_FUNC WintunReleaseReceivePacket;
__declspec(dllimport) WINTUN_ALLOCATE_SEND_PACKET_FUNC WintunAllocateSendPacket;
__declspec(dllimport) WINTUN_SEND_PACKET_FUNC WintunSendPacket;
__declspec(dllimport) WINTUN_SET_LOGGER_FUNC WintunSetLogger;
}
