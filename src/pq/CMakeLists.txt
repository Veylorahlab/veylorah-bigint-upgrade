# Copyright (c) 2026, The Veylorah Project
#
# Post-quantum (experimental, testnet only) payments: verifier library and pool rules.
#
# Used in two ways: from the node's src/CMakeLists.txt (add_subdirectory(pq)), and on its
# own through tests/pq/CMakeLists.txt, which needs nothing else from the node.

set(pq_sources
  pq_payment.cpp
  pq_pool.cpp)

set(pq_headers
  pq_config.h
  pq_payment.h
  pq_pool.h
  pq_rust/veylorah_pq.h)

add_subdirectory(pq_rust)

if(COMMAND veylorah_add_library_with_deps)
  veylorah_add_library_with_deps(
    NAME pq
    DEPENDS pq_rust
    SOURCES
      ${pq_sources}
      ${pq_headers})
else()
  add_library(pq STATIC ${pq_sources} ${pq_headers})
  add_dependencies(pq pq_rust)
endif()

target_include_directories(pq PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

if(WIN32)
  set(PQ_EXTRA_RUST_LIBRARIES ws2_32 ntdll userenv)
else()
  set(PQ_EXTRA_RUST_LIBRARIES ${CMAKE_DL_LIBS})
endif()
find_package(Threads REQUIRED)

target_link_libraries(pq
  PRIVATE
    ${PQ_RUST_LIB}
    Threads::Threads
    ${PQ_EXTRA_RUST_LIBRARIES})

# The C interface header must stay valid C.
try_compile(PQ_FFI_C_COMPAT_RES
  "${CMAKE_CURRENT_BINARY_DIR}/pq_ffi_c"
  "${CMAKE_CURRENT_SOURCE_DIR}/ffi_api_c_compat.c"
  CMAKE_FLAGS -DCMAKE_C_STANDARD=11
  COMPILE_DEFINITIONS -I"${CMAKE_CURRENT_SOURCE_DIR}/pq_rust"
  OUTPUT_VARIABLE PQ_FFI_C_COMPAT_OUTPUT)
if(NOT PQ_FFI_C_COMPAT_RES)
  message(FATAL_ERROR "veylorah_pq.h is not valid C: ${PQ_FFI_C_COMPAT_OUTPUT}")
endif()
