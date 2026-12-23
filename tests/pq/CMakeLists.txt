# Copyright (c) 2026, The Veylorah Project
#
# Stand-alone build of the PQ payment library and its tests. Needs cargo, a C++17
# compiler and GoogleTest; nothing else from the node.
#
#   cmake -S tests/pq -B build/pq -DCMAKE_BUILD_TYPE=Release
#   cmake --build build/pq -j2
#   ctest --test-dir build/pq --output-on-failure
#
# The same test source, tests/unit_tests/pq_payment.cpp, is meant to be added to the
# node's unit_tests target once the library is wired into the node.

cmake_minimum_required(VERSION 3.16)
project(veylorah_pq_tests C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../src/pq" pq)

find_package(GTest REQUIRED)

add_executable(pq_tests "${CMAKE_CURRENT_SOURCE_DIR}/../unit_tests/pq_payment.cpp")
target_compile_options(pq_tests PRIVATE -Wall -Wextra -Werror)
target_compile_options(pq PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(pq_tests PRIVATE
  PQ_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../data/pq")
target_link_libraries(pq_tests PRIVATE pq GTest::gtest GTest::gtest_main)

enable_testing()
add_test(NAME pq_tests COMMAND pq_tests)
