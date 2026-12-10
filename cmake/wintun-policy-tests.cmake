# Optional regression target compiles the actual patched user-supplied Wintun
# sources with injected native calls. It never links/loads wintun.dll.
set(WINTUN_SOURCE_DIR "" CACHE PATH "Patched Wintun source tree for offline ownership regression tests")
if(WINTUN_SOURCE_DIR)
  foreach(source IN ITEMS adapter.c adapter.h adapter_win7.h driver.c driver.h main.c exports.def)
    if(NOT EXISTS "${WINTUN_SOURCE_DIR}/api/${source}")
      message(FATAL_ERROR "WINTUN_SOURCE_DIR is missing api/${source}")
    endif()
  endforeach()
  # A fixture version newer than the fake installed package exercises the
  # in-place update without global device removal or shared-INF uninstall.
  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/wintun-policy/wintun-inf.h"
    "#define WINTUN_INF_FILETIME { 0, 2 }\n#define WINTUN_INF_VERSION 0x0000000e00020000ULL\n")
  add_executable(wintun-policy-tests tests/wintun_policy_tests.c
    "${WINTUN_SOURCE_DIR}/api/adapter.c" "${WINTUN_SOURCE_DIR}/api/driver.c" "${WINTUN_SOURCE_DIR}/api/main.c")
  target_include_directories(wintun-policy-tests PRIVATE "${WINTUN_SOURCE_DIR}/api"
    "${CMAKE_CURRENT_BINARY_DIR}/wintun-policy" tests)
  target_compile_options(wintun-policy-tests PRIVATE /W4 /WX /wd4100 /wd4201 /wd4221 /Gy
    "/FI${CMAKE_CURRENT_SOURCE_DIR}/tests/wintun_policy_mocks.h")
  # Keep unused upstream functions out of the test executable. None of the
  # production device-creation/driver-uninstall entry points is exercised.
  target_link_options(wintun-policy-tests PRIVATE /OPT:REF /INCREMENTAL:NO)
  target_link_libraries(wintun-policy-tests PRIVATE cfgmgr32 iphlpapi setupapi shlwapi
    swdevice onecore ntdll version ole32 advapi32 uuid)
  add_test(NAME wintun-policy COMMAND wintun-policy-tests)
  set_tests_properties(wintun-policy PROPERTIES TIMEOUT 10)
endif()
