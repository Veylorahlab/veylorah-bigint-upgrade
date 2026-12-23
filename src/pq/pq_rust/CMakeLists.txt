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

file(GLOB PQ_RUST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.rs")

add_custom_command(
  OUTPUT ${PQ_RUST_LIB}
  COMMAND ${CMAKE_COMMAND} -E env CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR} ${CARGO} build --locked --release
  COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/release/libveylorah_pq.a ${PQ_RUST_LIB}
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
  DEPENDS ${PQ_RUST_SOURCES} Cargo.toml Cargo.lock
  COMMENT "Building the PQ payment verifier (cargo, release)"
  VERBATIM)

add_custom_target(pq_rust DEPENDS ${PQ_RUST_LIB})
