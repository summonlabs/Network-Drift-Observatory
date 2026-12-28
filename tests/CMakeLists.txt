# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Summon Software Labs.

set(NDO_TEST_SUITES
  test_core
  test_value_json
  test_intent_policy
  test_freshness
  test_comparison
  test_ledger
  test_property
  test_adversarial
  test_concurrency
  test_persistence
  test_scale)
if(WIN32)
  # Sockets and processes: the transport exists for Windows in this release.
  list(APPEND NDO_TEST_SUITES test_transport)
  if(NDO_BUILD_TOOLS)
    list(APPEND NDO_TEST_SUITES test_e2e test_multiprocess)
  endif()
endif()

foreach(suite IN LISTS NDO_TEST_SUITES)
  add_executable(${suite} ${suite}.cpp test_main.cpp)
  target_link_libraries(${suite} PRIVATE network_drift_observatory)
  target_include_directories(${suite} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME ${suite} COMMAND ${suite})
endforeach()

if(NDO_BUILD_TOOLS AND WIN32)
  # The process suites launch the real command line tools as independent
  # operating-system processes. The generator says where they are: only some of
  # them put the configuration into the path.
  set(NDO_TOOL_ROOT "$<TARGET_FILE_DIR:ndo_cli>")
  target_compile_definitions(test_multiprocess PRIVATE
    NDO_TOOL_ROOT="${NDO_TOOL_ROOT}" NDO_TOOL_CONFIG=".")
  target_compile_definitions(test_e2e PRIVATE
    NDO_TOOL_ROOT="${NDO_TOOL_ROOT}" NDO_TOOL_CONFIG=".")
  add_dependencies(test_multiprocess ndo_collector)
  add_dependencies(test_e2e ndo_cli)
endif()

# Downstream find_package consumer: proves the installed package from outside
# the build tree.
add_test(NAME test_downstream_package
  COMMAND ${CMAKE_COMMAND}
    -DNDO_SOURCE_DIR=${CMAKE_SOURCE_DIR}
    -DNDO_BINARY_DIR=${CMAKE_BINARY_DIR}
    -DNDO_CONSUMER_DIR=${CMAKE_CURRENT_SOURCE_DIR}/consumer
    -DNDO_CTEST_CONFIG=$<CONFIG>
    -DNDO_GENERATOR=${CMAKE_GENERATOR}
    -DNDO_CXX_COMPILER=${CMAKE_CXX_COMPILER}
    -P ${CMAKE_CURRENT_SOURCE_DIR}/downstream_consumer.cmake)

# One case for each promise that was once broken, an executable for each subject.
foreach(subject IN ITEMS value json time identity intent observation policy
        freshness comparison ledger groups suppression engine query report
        persistence interchange wire net server client cli collector)
  if(NOT WIN32 AND subject MATCHES "^(server|client)$")
    continue()
  endif()
  if(NOT NDO_BUILD_TOOLS AND subject STREQUAL "cli")
    continue()
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/contract/test_contract_${subject}.cpp")
    set(suite "test_contract_${subject}")
    add_executable(${suite} contract/test_contract_${subject}.cpp test_main.cpp)
    target_link_libraries(${suite} PRIVATE network_drift_observatory)
    target_include_directories(${suite} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    if(NDO_BUILD_TOOLS)
      target_compile_definitions(${suite} PRIVATE
        NDO_TEST_CLI="$<TARGET_FILE:ndo_cli>"
        NDO_TEST_COLLECTOR="$<TARGET_FILE:ndo_collector>")
      add_dependencies(${suite} ndo_cli ndo_collector)
    endif()
    add_test(NAME ${suite} COMMAND ${suite})
  endif()
endforeach()
