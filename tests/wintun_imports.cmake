# Inspect PE metadata without loading Wintun, creating an adapter or changing routes.
file(STRINGS "${EXPORTS}" symbols REGEX "^[ \t]+Wintun[A-Za-z]+$")
foreach(executable IN ITEMS "${CONSOLE}" "${SILENT}")
  execute_process(COMMAND "${LINKER}" /dump /imports:wintun.dll "${executable}"
    RESULT_VARIABLE result OUTPUT_VARIABLE imports ERROR_VARIABLE error)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "Cannot inspect ${executable}: ${error}\n${imports}")
  endif()
  if(NOT imports MATCHES "Section contains the following imports:" OR
      NOT imports MATCHES "wintun[.]dll" OR imports MATCHES "delay load imports")
    message(FATAL_ERROR "${executable} must import wintun.dll without delay loading:\n${imports}")
  endif()
  foreach(symbol IN LISTS symbols)
    string(STRIP "${symbol}" symbol)
    if(NOT imports MATCHES "[ \t]${symbol}[\r\n]")
      message(FATAL_ERROR "${executable} does not import ${symbol} by its undecorated name")
    endif()
  endforeach()
endforeach()
