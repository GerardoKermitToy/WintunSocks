cmake_minimum_required(VERSION 3.25)
project(wintun_socks VERSION 1.0.0 LANGUAGES C CXX)
if(NOT WIN32 OR NOT MSVC)
  message(FATAL_ERROR "Use Windows and the Visual Studio (MSVC) toolchain")
endif()
enable_language(RC)
set(WINTUN_SOCKS_VERSION_TWEAK 0)
if(NOT PROJECT_VERSION_TWEAK STREQUAL "")
  set(WINTUN_SOCKS_VERSION_TWEAK "${PROJECT_VERSION_TWEAK}")
endif()
configure_file(cmake/version.h.in generated/version.h @ONLY)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
# Keep debug information in optimized objects, including the static libraries.
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT ProgramDatabase)
# CMake emits /GL for C/C++ compilation and /LTCG for optimized links.
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO TRUE)
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_MINSIZEREL TRUE)
include(CheckCompilerFlag)
check_compiler_flag(C "/arch:SSE4.2" WINTUN_C_HAS_SSE42)
check_compiler_flag(CXX "/arch:SSE4.2" WINTUN_CXX_HAS_SSE42)
if(NOT WINTUN_C_HAS_SSE42 OR NOT WINTUN_CXX_HAS_SSE42)
  message(FATAL_ERROR "Use an MSVC C/C++ toolset supporting /arch:SSE4.2")
endif()
add_compile_options("$<$<COMPILE_LANGUAGE:C,CXX>:/arch:SSE4.2>")
add_compile_definitions(WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 UNICODE _UNICODE)
include(cmake/lwip.cmake)
include(cmake/wintun.cmake)
add_library(proxy_support STATIC
  src/common.cpp src/options.cpp src/protocol.cpp src/socks.cpp src/network.cpp src/adapter_reuse.cpp src/routes.cpp
  src/netbios.cpp src/bindings.cpp src/network_profiles.cpp src/network_changes.cpp src/shutdown.cpp src/socket_notifications.cpp src/resolver.cpp)
target_include_directories(proxy_support PUBLIC include api)
# Socket-state IOCP notifications are used on the Windows 11 runtime target.
target_compile_definitions(proxy_support PUBLIC NTDDI_VERSION=0x0A00000B)
target_compile_options(proxy_support PRIVATE /W4 /permissive- /utf-8)
target_link_libraries(proxy_support PUBLIC wintun ws2_32 iphlpapi bcrypt ole32 oleaut32 wbemuuid uuid advapi32 user32 setupapi)
add_library(proxy_core STATIC src/bridge.cpp src/pbuf_queue.cpp src/selftest.cpp)
target_compile_options(proxy_core PRIVATE /W4 /permissive- /utf-8)
target_link_libraries(proxy_core PUBLIC proxy_support lwip)
add_executable(wintun-socks src/main.cpp)
add_executable(wintun-socksw WIN32 src/main.cpp)
target_compile_definitions(wintun-socksw PRIVATE WINTUN_SILENT)
target_link_libraries(wintun-socksw PRIVATE shell32)
foreach(app IN ITEMS wintun-socks wintun-socksw)
  set(app_description "Wintun SOCKS5 bridge (console)")
  if(app STREQUAL "wintun-socksw")
    set(app_description "Wintun SOCKS5 bridge (console-free)")
  endif()
  configure_file(src/version.rc.in "generated/${app}.rc" @ONLY)
  target_sources(${app} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated/${app}.rc")
  target_include_directories(${app} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
  target_compile_options(${app} PRIVATE "$<$<COMPILE_LANGUAGE:CXX>:/W4;/permissive-;/utf-8>")
  target_link_libraries(${app} PRIVATE proxy_core)
  target_link_options(${app} PRIVATE
    "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
    "$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/LTCG;/DEBUG:FULL;/OPT:REF;/OPT:ICF;/INCREMENTAL:NO>")
  if(CMAKE_GENERATOR MATCHES "^Visual Studio ")
    # Expand in MSBuild, after CMake's command-line percent escaping.
    set_property(TARGET ${app} PROPERTY VS_GLOBAL_WintunPdbAltPath "%_PDB%")
    target_link_options(${app} PRIVATE "/PDBALTPATH:$(WintunPdbAltPath)")
  else()
    target_link_options(${app} PRIVATE "/PDBALTPATH:$<TARGET_PDB_FILE_NAME:${app}>")
  endif()
endforeach()
include(CTest)
if(BUILD_TESTING)
  include(cmake/wintun-policy-tests.cmake)
  add_test(NAME app-build-metadata COMMAND ${CMAKE_COMMAND}
    "-DLINKER=${CMAKE_LINKER}" "-DDEBUG_BUILD=$<IF:$<CONFIG:Debug>,1,0>"
    "-DCONSOLE=$<TARGET_FILE:wintun-socks>" "-DCONSOLE_PDB=$<TARGET_PDB_FILE:wintun-socks>"
    "-DSILENT=$<TARGET_FILE:wintun-socksw>" "-DSILENT_PDB=$<TARGET_PDB_FILE:wintun-socksw>"
    -P "${CMAKE_SOURCE_DIR}/tests/build_metadata.cmake")
  find_program(POWERSHELL_EXECUTABLE NAMES powershell.exe REQUIRED)
  add_test(NAME app-version COMMAND "${POWERSHELL_EXECUTABLE}"
    -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass
    -File "${CMAKE_SOURCE_DIR}/tests/version_info.ps1"
    -Console "$<TARGET_FILE:wintun-socks>" -Silent "$<TARGET_FILE:wintun-socksw>"
    -Version "${PROJECT_VERSION}" -DebugBuild "$<IF:$<CONFIG:Debug>,1,0>")
  add_test(NAME wintun-imports COMMAND ${CMAKE_COMMAND}
    "-DLINKER=${CMAKE_LINKER}"
    "-DEXPORTS=${CMAKE_SOURCE_DIR}/api/wintun.def" "-DDLL=${CMAKE_SOURCE_DIR}/wintun.dll"
    "-DCONSOLE=$<TARGET_FILE:wintun-socks>" "-DSILENT=$<TARGET_FILE:wintun-socksw>"
    -P "${CMAKE_SOURCE_DIR}/tests/wintun_imports.cmake")
  add_executable(unit-tests tests/unit_tests.cpp tests/options_tests.cpp tests/packet_tests.cpp tests/pbuf_queue_tests.cpp
    tests/socket_notification_tests.cpp tests/network_change_tests.cpp tests/resolver_tests.cpp tests/route_tests.cpp src/pbuf_queue.cpp)
  target_link_libraries(unit-tests PRIVATE proxy_support lwip)
  target_compile_options(unit-tests PRIVATE /W4 /permissive- /utf-8)
  add_test(NAME unit COMMAND unit-tests)
  # Allocation accounting/fault injection stays in its own executable. These
  # regressions use fake DNS and unconnected sockets, never adapters or traffic.
  add_executable(memory-tests tests/memory_tests.cpp src/pbuf_queue.cpp)
  target_link_libraries(memory-tests PRIVATE proxy_support lwip)
  target_compile_options(memory-tests PRIVATE /W4 /permissive- /utf-8)
  add_test(NAME memory COMMAND memory-tests)
  set_tests_properties(memory PROPERTIES TIMEOUT 30)
  add_executable(shutdown-tests tests/shutdown_tests.cpp)
  target_link_libraries(shutdown-tests PRIVATE proxy_support)
  target_compile_options(shutdown-tests PRIVATE /W4 /permissive- /utf-8)
  add_test(NAME shutdown COMMAND shutdown-tests)
  set_tests_properties(shutdown PROPERTIES TIMEOUT 30)
  # Elevated live-only fixture, never registered with ordinary CTest.
  add_executable(adapter-create-retry tests/adapter_create_retry.cpp)
  target_link_libraries(adapter-create-retry PRIVATE proxy_support)
  target_compile_options(adapter-create-retry PRIVATE /W4 /permissive- /utf-8)
  # Connected regression tests use loopback only; never create adapters/routes.
  add_executable(loopback-tests tests/loopback_tests.cpp tests/proxy_tests.cpp)
  target_link_libraries(loopback-tests PRIVATE proxy_support)
  target_compile_options(loopback-tests PRIVATE /W4 /permissive- /utf-8)
  add_test(NAME loopback COMMAND loopback-tests)
  set_tests_properties(loopback PROPERTIES TIMEOUT 30)
  # TCP idle regressions: production bridge with a memory adapter, loopback
  # CONNECT proxy and test-only bridge clock. No half-close/PCB ownership tests.
  add_executable(tcp-tests tests/tcp_bridge_tests.cpp src/pbuf_queue.cpp)
  target_link_libraries(tcp-tests PRIVATE proxy_support lwip)
  target_compile_options(tcp-tests PRIVATE /W4 /permissive- /utf-8)
  add_test(NAME tcp COMMAND tcp-tests)
  set_tests_properties(tcp PROPERTIES TIMEOUT 30)
  # UDP-only production-bridge regressions: memory adapter, loopback relay and
  # injected DNS. No real Wintun, route mutation, remote traffic or TCP tests.
  add_executable(udp-tests tests/udp_bridge_tests.cpp tests/packet_tests.cpp src/pbuf_queue.cpp)
  target_link_libraries(udp-tests PRIVATE proxy_support lwip)
  target_compile_options(udp-tests PRIVATE /W4 /permissive- /utf-8)
  add_test(NAME udp COMMAND udp-tests)
  set_tests_properties(udp PROPERTIES TIMEOUT 30)
endif()
# Direct imports are resolved before main, including in tests that link adapter code.
if(EXISTS "${CMAKE_SOURCE_DIR}/wintun.dll")
  foreach(binary IN ITEMS wintun-socks wintun-socksw unit-tests memory-tests shutdown-tests adapter-create-retry loopback-tests tcp-tests udp-tests)
    if(TARGET ${binary})
      add_custom_command(TARGET ${binary} POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/wintun.dll" "$<TARGET_FILE_DIR:${binary}>/wintun.dll")
    endif()
  endforeach()
endif()
