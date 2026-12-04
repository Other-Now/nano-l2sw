cmake_minimum_required(VERSION 3.20)
project(nano_l2sw CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()
add_compile_options(-Wall -Wextra)

option(L2SW_SANITIZE "Build with ASan + UBSan" OFF)
option(L2SW_AGENTX "Build the net-snmp AgentX subagent" ON)
# Root of an unpacked libsnmp-dev (scripts/deps.sh) when it is not installed system-wide.
set(SNMP_ROOT "" CACHE PATH "prefix holding usr/include/net-snmp and usr/lib/x86_64-linux-gnu/libnetsnmp*.so")

if(L2SW_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(l2core STATIC src/mac_table.cpp src/stp.cpp)
target_include_directories(l2core PUBLIC src)

add_executable(l2swd src/main.cpp src/switch.cpp)
target_link_libraries(l2swd l2core)

add_executable(unit_tests tests/unit_tests.cpp)
target_link_libraries(unit_tests l2core)

add_executable(mac_bench bench/mac_bench.cpp)
target_link_libraries(mac_bench l2core)
target_compile_options(mac_bench PRIVATE -O2)

if(L2SW_AGENTX)
  if(SNMP_ROOT)
    set(SNMP_INC ${SNMP_ROOT}/usr/include)
    set(SNMP_LIBDIR ${SNMP_ROOT}/usr/lib/x86_64-linux-gnu)
  endif()
  find_library(NETSNMPAGENT netsnmpagent HINTS ${SNMP_LIBDIR} REQUIRED)
  find_library(NETSNMP netsnmp HINTS ${SNMP_LIBDIR} REQUIRED)
  add_executable(l2sw-agentx agentx/l2sw_agentx.cpp)
  if(SNMP_INC)
    target_include_directories(l2sw-agentx PRIVATE ${SNMP_INC})
  endif()
  target_link_libraries(l2sw-agentx ${NETSNMPAGENT} ${NETSNMP})
  if(SNMP_LIBDIR)
    # libnetsnmpagent needs libwrap/libpci etc.; let the linker find the unpacked copies.
    target_link_options(l2sw-agentx PRIVATE -Wl,-rpath-link,${SNMP_LIBDIR})
  endif()
endif()
