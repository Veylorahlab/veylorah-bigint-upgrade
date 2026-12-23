# Copyright (c) 2026, The Veylorah Project
#
# Builds the PQ payment verifier (Rust, static library) with cargo. Always a locked,
# optimised build: the verifier is far too slow unoptimised, and the lock file pins the
# proof library to the exact release the frames were made with.
#
# Native builds only for now. Cross builds need the target-triple logic of
# src/fcmp_pp/fcmp_pp_rust/CMakeLists.txt; see docs/pq-testnet.md.

find_program(CARGO cargo REQUIRED)

set(PQ_RUST_LIB "${CMAKE_CURRENT_BINARY_DIR}/libveylorah_pq.a")
set(PQ_RUST_LIB "${PQ_RUST_LIB}" PARENT_SCOPE)
set(PQ_RUST_RAW_LIB "${CMAKE_CURRENT_BINARY_DIR}/release/libveylorah_pq.a")

# The functions declared in veylorah_pq.h. Keep the two in step.
set(PQ_RUST_EXPORTS
  vey_pq_frame_len
  vey_pq_parse_public
  vey_pq_verify
  vey_pq_tree_parent
  vey_pq_note_leaf
  vey_pq_selftest)

# A Rust static library carries its own copy of the Rust standard library. The node
# already links one such library (fcmp_pp_rust), and two of them in one binary collide on
# every standard-library symbol. So the cargo output is not used as it is: it is linked
# into a single relocatable object in which every symbol except the C interface is made
# local, and that object is what goes into libveylorah_pq.a. The verifier keeps its own
# private runtime, built with unwinding, whatever the other library was built with.
#
# This needs an ELF linker and objcopy. Elsewhere the cargo output is used directly, which
# works as long as it is the only Rust static library in the binary.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_LINKER AND CMAKE_OBJCOPY AND CMAKE_AR)
  set(PQ_RUST_UNDEFINED "")
  set(PQ_RUST_KEEP "")
  foreach(symbol IN LISTS PQ_RUST_EXPORTS)
    list(APPEND PQ_RUST_UNDEFINED -u ${symbol})
    list(APPEND PQ_RUST_KEEP --keep-global-symbol=${symbol})
  endforeach()
  set(PQ_RUST_OBJECT "${CMAKE_CURRENT_BINARY_DIR}/veylorah_pq.o")
  set(PQ_RUST_PACKAGE
    COMMAND ${CMAKE_LINKER} -r --force-group-allocation ${PQ_RUST_UNDEFINED} ${PQ_RUST_RAW_LIB} -o ${PQ_RUST_OBJECT}
    COMMAND ${CMAKE_OBJCOPY} ${PQ_RUST_KEEP} ${PQ_RUST_OBJECT}
    COMMAND ${CMAKE_COMMAND} -E rm -f ${PQ_RUST_LIB}
    COMMAND ${CMAKE_AR} rcs ${PQ_RUST_LIB} ${PQ_RUST_OBJECT})
else()
  message(WARNING "PQ verifier: symbols are not made local on this platform; it cannot share a binary with another Rust static library")
  set(PQ_RUST_PACKAGE
    COMMAND ${CMAKE_COMMAND} -E copy ${PQ_RUST_RAW_LIB} ${PQ_RUST_LIB})
endif()

file(GLOB PQ_RUST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.rs")

add_custom_command(
  OUTPUT ${PQ_RUST_LIB}
  COMMAND ${CMAKE_COMMAND} -E env CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR} ${CARGO} build --locked --release
  ${PQ_RUST_PACKAGE}
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
  DEPENDS ${PQ_RUST_SOURCES} Cargo.toml Cargo.lock CMakeLists.txt
  COMMENT "Building the PQ payment verifier (cargo, release)"
  VERBATIM)

add_custom_target(pq_rust DEPENDS ${PQ_RUST_LIB})
