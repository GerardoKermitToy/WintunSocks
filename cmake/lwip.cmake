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
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip4.c" "${ip4}")
file(READ "${LWIP_ROOT}/src/core/ipv6/ip6.c" ip6)
replace_once(ip6 "if (ip6_input_accept(inp)) {"
  "/* TUN proxy: validated unicast destinations belong to this stack. */\n    if (1 || ip6_input_accept(inp)) {")
replace_once(ip6 "      icmp6_input(p, inp);" "      pbuf_free(p); /* ICMPv6 input is not admitted by Bridge. */")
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
    replace_once(reassembly "pbufct=%d, clen=%d, MAX=%d" "pbufct=%zu, clen=%d, MAX=%d")
    replace_once(reassembly "ip_reass_pbufcount: %d out" "ip_reass_pbufcount: %zu out")
  endif()
  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/lwip-transparent/ip${family}_frag.c" "${reassembly}")
endforeach()
set(lwip_sources
  init.c def.c inet_chksum.c ip.c mem.c memp.c netif.c pbuf.c
  timeouts.c tcp.c tcp_out.c)
list(TRANSFORM lwip_sources PREPEND "${LWIP_ROOT}/src/core/")
add_library(lwip STATIC ${lwip_sources}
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
