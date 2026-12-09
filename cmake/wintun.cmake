# Wintun ships a DLL and function typedefs, but no MSVC import library.
# Generate the library without requiring or inspecting the user's DLL at build time.
set(wintun_def "${CMAKE_CURRENT_SOURCE_DIR}/api/wintun.def")
if(CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "X86")
  # stdcall symbols carry @N in the import library, but DLL exports do not.
  set(wintun_def "${CMAKE_CURRENT_SOURCE_DIR}/api/wintun-x86.def")
endif()
set(wintun_implib "${CMAKE_CURRENT_BINARY_DIR}/wintun.lib")
add_custom_command(OUTPUT "${wintun_implib}"
  BYPRODUCTS "${CMAKE_CURRENT_BINARY_DIR}/wintun.exp"
  COMMAND "${CMAKE_AR}" /nologo "/def:${wintun_def}"
    "/machine:${CMAKE_C_COMPILER_ARCHITECTURE_ID}" "/out:${wintun_implib}"
  DEPENDS "${wintun_def}"
  VERBATIM)
add_custom_target(wintun-import-library DEPENDS "${wintun_implib}")
add_library(wintun SHARED IMPORTED)
set_target_properties(wintun PROPERTIES
  IMPORTED_IMPLIB "${wintun_implib}"
  IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/wintun.dll")
add_dependencies(wintun wintun-import-library)
