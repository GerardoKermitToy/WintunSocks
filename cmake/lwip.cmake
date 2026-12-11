# Keep the upstream submodule pristine; generate private-stack
# adaptations in the build tree. These exact replacements deliberately fail if
# the pinned upstream changes. They affect the private user-space stack only,
# NOT the Windows TCP/IP stack or Windows routing.
set(LWIP_ROOT "${CMAKE_SOURCE_DIR}/third_party/lwip")
if(NOT EXISTS "${LWIP_ROOT}/src/core/init.c")
  message(FATAL_ERROR "Run git submodule update --init --recursive first")
endif()
function(replace_once variable old new)
  string(FIND "${${variable}}" "${old}" pos)
  if(pos LESS 0)
    message(FATAL_ERROR "lwIP transparent patch does not match pinned sources")
  endif()
  string(REPLACE "${old}" "" without_match "${${variable}}")
  string(LENGTH "${${variable}}" original_length)
  string(LENGTH "${without_match}" remaining_length)
  string(LENGTH "${old}" match_length)
  math(EXPR removed_length "${original_length} - ${remaining_length}")
  if(NOT removed_length EQUAL match_length)
    message(FATAL_ERROR "lwIP transparent patch must match exactly once")
  endif()
  string(REPLACE "${old}" "${new}" value "${${variable}}")
  set(${variable} "${value}" PARENT_SCOPE)
endfunction()
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent")
file(READ "${LWIP_ROOT}/src/core/ipv4/ip4.c" ip4)
replace_once(ip4
  "if (ip4_addr_eq(ip4_current_dest_addr(), netif_ip4_addr(netif)) ||"
  "/* TUN proxy: validated unicast destinations belong to this stack. */\n    if (1 || ip4_addr_eq(ip4_current_dest_addr(), netif_ip4_addr(netif)) ||")
# Bridge admits only TCP/UDP. Keep ICMP error output, not echo/ND input handlers.
replace_once(ip4 "        icmp_input(p, inp);" "        pbuf_free(p); /* ICMP input is not admitted by Bridge. */")
# Reassembly may return the first fragment, whose options/header length can
# differ from the fragment that completed the datagram.
replace_once(ip4
  "    iphdr = (const struct ip_hdr *)p->payload;\n#else /* IP_REASSEMBLY == 0"
  "    iphdr = (const struct ip_hdr *)p->payload;\n    iphdr_hlen = IPH_HL_BYTES(iphdr);\n#else /* IP_REASSEMBLY == 0")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip4.c" "${ip4}")
file(READ "${LWIP_ROOT}/src/core/ipv6/ip6.c" ip6)
replace_once(ip6 "if (ip6_input_accept(inp)) {"
  "/* TUN proxy: validated unicast destinations belong to this stack. */\n    if (1 || ip6_input_accept(inp)) {")
replace_once(ip6 "      icmp6_input(p, inp);" "      pbuf_free(p); /* ICMPv6 input is not admitted by Bridge. */")
# Resume at the extension-loop head after reassembly. The rebuilt chain starts
# at the base header; its original first Hop-by-Hop is not a repeated option.
# The normal post-option guard still rejects every misplaced Hop-by-Hop.
replace_once(ip6
  "        pbuf_remove_header(p, IP6_HLEN);\n\n#else /* LWIP_IPV6_REASS */"
  "        pbuf_remove_header(p, IP6_HLEN);\n        continue; /* restart the rebuilt extension chain */\n\n#else /* LWIP_IPV6_REASS */")
# Reassembly removes Fragment; reject a misplaced Hop-by-Hop following it
# beforehand, so it cannot appear to be the first option in the rebuilt chain.
replace_once(ip6 [=[      hlen_tot = (u16_t)(hlen_tot + hlen);

      /* check payload length is multiple of 8 octets when mbit is set */]=] [=[      if (*nexth == IP6_NEXTH_HOPBYHOP) {
        icmp6_param_problem(p, ICMP6_PP_HEADER, nexth);
        pbuf_free(p);
        IP6_STATS_INC(ip6.drop);
        goto ip6_input_cleanup;
      }
      hlen_tot = (u16_t)(hlen_tot + hlen);

      /* check payload length is multiple of 8 octets when mbit is set */]=])
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip6.c" "${ip6}")
file(READ "${LWIP_ROOT}/src/core/udp.c" udp)
replace_once(udp "if ((pcb->local_port == dest) &&"
  "/* TUN proxy: port zero is the private wildcard listener. */\n    if ((pcb->local_port == 0 || pcb->local_port == dest) &&")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/udp.c" "${udp}")
file(READ "${LWIP_ROOT}/src/core/tcp_in.c" tcp_in)
replace_once(tcp_in "if (lpcb->local_port == tcphdr->dest) {"
  "/* TUN proxy: port zero is the private wildcard listener. */\n      if (lpcb->local_port == 0 || lpcb->local_port == tcphdr->dest) {")
replace_once(tcp_in "npcb->local_port = pcb->local_port;"
  "npcb->local_port = tcphdr->dest; /* preserve original destination */")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/tcp_in.c" "${tcp_in}")
# Heap-backed reassembly has no global pbuf quota. Upstream's global counters
# are only 16-bit, so widen them too: setting a huge limit alone would wrap at
# 65536 queued fragments. Per-packet wire lengths remain unchanged.
foreach(family IN ITEMS 4 6)
  if(family EQUAL 4)
    set(counter ip_reass_pbufcount)
  else()
    set(counter ip6_reass_pbufcount)
  endif()
  file(READ "${LWIP_ROOT}/src/core/ipv${family}/ip${family}_frag.c" reassembly)
  replace_once(reassembly "static u16_t ${counter};" "static size_t ${counter};")
  # Expose only whether timer-owned state exists, not its contents. Keep the
  # upstream submodule untouched, as with the other private adaptations.
  replace_once(reassembly "static size_t ${counter};"
    "static size_t ${counter};\nint ws_ip${family}_reassembly_pending(void) { return reassdatagrams != NULL; }")
  replace_once(reassembly
    "if ((${counter} + clen) > IP_REASS_MAX_PBUFS) {"
    "if (IP_REASS_MAX_PBUFS != 0 && (${counter} + clen) > IP_REASS_MAX_PBUFS) {")
  replace_once(reassembly
    "${counter} = (u16_t)(${counter} + clen);"
    "${counter} += clen;")
  replace_once(reassembly
    "${counter} = (u16_t)(${counter} - clen);"
    "${counter} -= clen;")
  replace_once(reassembly
    "${counter} = (u16_t)(${counter} - pbufs_freed);"
    "${counter} -= pbufs_freed;")
  if(family EQUAL 4)
    # Preserve the first fragment's options in place (the helper overwrites only
    # the base 20 bytes). Every tail can have a different IHL: store it before
    # overwriting the header and strip exactly that many bytes when chaining.
    replace_once(reassembly
      "  PACK_STRUCT_FIELD(u16_t end);\n} PACK_STRUCT_STRUCT;"
      "  PACK_STRUCT_FIELD(u16_t end);\n  PACK_STRUCT_FLD_8(u8_t header_len);\n} PACK_STRUCT_STRUCT;")
    replace_once(reassembly
      "  iprh->start = offset;"
      "  iprh->header_len = hlen;\n  iprh->start = offset;")
    replace_once(reassembly [=[  if (IPH_HL_BYTES(fraghdr) != IP_HLEN) {
    LWIP_DEBUGF(IP_REASS_DEBUG, ("ip4_reass: IP options currently not supported!\n"));
    IPFRAG_STATS_INC(ip_frag.err);
    goto nullreturn;
  }

]=] "")
    replace_once(reassembly
      "  if (hlen > len) {\n    /* invalid datagram */\n    goto nullreturn;"
      "  if (hlen < IP_HLEN || hlen > p->len || hlen > len) {\n    /* invalid datagram */\n    goto nullreturn;")
    replace_once(reassembly
      "  is_last = (IPH_OFFSET(fraghdr) & PP_NTOHS(IP_MF)) == 0;"
      "  if (offset == 0 && (u32_t)ipr->datagram_len + hlen > 0xffff) {\n    goto nullreturn_ipr;\n  }\n  is_last = (IPH_OFFSET(fraghdr) & PP_NTOHS(IP_MF)) == 0;")
    replace_once(reassembly
      "(datagram_len > (0xFFFF - IP_HLEN))"
      "(datagram_len > (0xFFFF - IPH_HL_BYTES(&ipr->iphdr)))")
    replace_once(reassembly
      "    u16_t datagram_len = (u16_t)(ipr->datagram_len + IP_HLEN);"
      "    u16_t datagram_len = (u16_t)(ipr->datagram_len + IPH_HL_BYTES(&ipr->iphdr));")
    replace_once(reassembly
      "inet_chksum(fraghdr, IP_HLEN)"
      "inet_chksum(fraghdr, IPH_HL_BYTES(fraghdr))")
    replace_once(reassembly
      "      pbuf_remove_header(r, IP_HLEN);"
      "      pbuf_remove_header(r, iprh->header_len);")
    replace_once(reassembly "pbufct=%d, clen=%d, MAX=%d" "pbufct=%zu, clen=%d, MAX=%d")
    replace_once(reassembly "ip_reass_pbufcount: %d out" "ip_reass_pbufcount: %zu out")
  endif()
  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip${family}_frag.c" "${reassembly}")
endforeach()
# All enabled non-TCP cyclic timers are either reassembly or ND. ND is unused
# on the raw TUN netif (no input ICMPv6/neighbor cache/autoconfiguration). Arm
# reassembly only while it owns fragments, and cancel it immediately when empty.
file(READ "${LWIP_ROOT}/src/core/timeouts.c" timeouts)
replace_once(timeouts [=[void sys_timeouts_init(void)
{
  size_t i;
  /* tcp_tmr() at index 0 is started on demand */
  for (i = (LWIP_TCP ? 1 : 0); i < LWIP_ARRAYSIZE(lwip_cyclic_timers); i++) {
    /* we have to cast via size_t to get rid of const warning
      (this is OK as cyclic_timer() casts back to const* */
    sys_timeout(lwip_cyclic_timers[i].interval_ms, lwip_cyclic_timer, LWIP_CONST_CAST(void *, &lwip_cyclic_timers[i]));
  }
}]=] [=[void sys_timeouts_init(void)
{
  /* Private TUN stack: all timers start on demand. */
}

extern int ws_ip4_reassembly_pending(void);
extern int ws_ip6_reassembly_pending(void);

void ws_lwip_sync_timeouts(void)
{
  static int armed[LWIP_ARRAYSIZE(lwip_cyclic_timers)];
  size_t i;
  if (tcpip_tcp_timer_active && !tcp_active_pcbs && !tcp_tw_pcbs) {
    sys_untimeout(tcpip_tcp_timer, NULL);
    tcpip_tcp_timer_active = 0;
  }
  for (i = 1; i < LWIP_ARRAYSIZE(lwip_cyclic_timers); ++i) {
    const struct lwip_cyclic_timer *cyclic = &lwip_cyclic_timers[i];
    int needed = (cyclic->handler == ip_reass_tmr && ws_ip4_reassembly_pending()) ||
                 (cyclic->handler == ip6_reass_tmr && ws_ip6_reassembly_pending());
    if (needed && !armed[i]) {
      sys_timeout(cyclic->interval_ms, lwip_cyclic_timer, LWIP_CONST_CAST(void *, cyclic));
    } else if (!needed && armed[i]) {
      sys_untimeout(lwip_cyclic_timer, LWIP_CONST_CAST(void *, cyclic));
    }
    armed[i] = needed;
  }
}]=])
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/timeouts.c" "${timeouts}")
set(lwip_sources
  init.c def.c inet_chksum.c ip.c mem.c memp.c netif.c pbuf.c
  tcp.c tcp_out.c)
list(TRANSFORM lwip_sources PREPEND "${LWIP_ROOT}/src/core/")
add_library(lwip STATIC ${lwip_sources}
  "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/timeouts.c"
  "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip4.c"
  "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/tcp_in.c"
  "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip6.c"
  "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/udp.c"
  "${LWIP_ROOT}/src/core/ipv6/ip6_addr.c"
  "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip6_frag.c"
  "${LWIP_ROOT}/src/core/ipv6/icmp6.c"
  "${LWIP_ROOT}/src/core/ipv6/nd6.c"
  "${LWIP_ROOT}/src/core/ipv4/ip4_addr.c"
  "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip4_frag.c"
  "${LWIP_ROOT}/src/core/ipv4/icmp.c"
  "${CMAKE_SOURCE_DIR}/port/lwip_port.c")
target_include_directories(lwip PUBLIC "${CMAKE_SOURCE_DIR}/port" "${LWIP_ROOT}/src/include")
target_compile_definitions(lwip PRIVATE _CRT_SECURE_NO_WARNINGS)
target_compile_options(lwip PRIVATE /Gy /Gw)
target_link_options(lwip INTERFACE "$<$<CONFIG:Debug>:/OPT:REF;/INCREMENTAL:NO>")
target_link_libraries(lwip PUBLIC bcrypt)
