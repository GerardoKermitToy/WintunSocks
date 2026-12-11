#pragma once
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_ALIGNMENT 8
#define LWIP_IPV4 1
#define LWIP_IPV6 1
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_IPV6_MLD 0
// Wintun output needs neither link-layer neighbor queues nor TCP ND hints.
#define LWIP_ND6_QUEUEING 0
#define LWIP_ND6_TCP_REACHABILITY_HINTS 0
#define LWIP_IPV6_REASS 1
// Reassembly bookkeeping contains pointers and does not fit an 8-byte IPv6
// fragment header on x64. Keep a separate header copy (required by lwIP).
#define IPV6_FRAG_COPYHEADER 1
#define LWIP_IPV6_FRAG 1
#define IPV6_REASS_MAXAGE 15
#define LWIP_IPV6_NUM_ADDRESSES 1
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_RAW 0
#define LWIP_UDP 1
#define LWIP_TCP 1
#define LWIP_ICMP 1
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_DNS 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_STATS 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_SINGLE_NETIF 1
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1
#define LWIP_NO_UNISTD_H 1
#define IP_FORWARD 0
#define IP_REASSEMBLY 1
#define IP_FRAG 1
// Reassembly quotas are disabled by the generated ip4_frag/ip6_frag adaptations.
// Do not evict unrelated datagrams when a real heap allocation fails.
#define IP_REASS_MAX_PBUFS 0
#define IP_REASS_FREE_OLDEST 0
#define IP_REASS_MAXAGE 15
#define TCP_MSS 1460
// Use the full RFC 7323 receive-window range, with no smaller application cap.
// Peers without scaling retain 65535; receive storage still grows on demand.
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 14
#define TCP_WND (0xFFFFU << TCP_RCV_SCALE)
// Keep downstream buffering unchanged; raw-API writes still use 16-bit chunks.
#define TCP_SND_BUF 65535
// Keep only lwIP's 16-bit send-queue representation boundary, not a small quota.
#define TCP_SND_QUEUELEN 0xffff
#define TCP_QUEUE_OOSEQ 1
#define TCP_OOSEQ_MAX_BYTES 0
#define TCP_OOSEQ_MAX_PBUFS 0
#define TCP_LISTEN_BACKLOG 0
// With MEMP_MEM_MALLOC=1, PCB/segment/pbuf pools allocate from the heap;
// MEMP_NUM_* and PBUF_POOL_SIZE are not capacity limits and need no overrides.
#define PBUF_POOL_BUFSIZE 1600
