# Copyright (c) 2024, The Monero Project
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification, are
# permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this list of
#    conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice, this list
#    of conditions and the following disclaimer in the documentation and/or other
#    materials provided with the distribution.
#
# 3. Neither the name of the copyright holder nor the names of its contributors may be
#    used to endorse or promote products derived from this software without specific
#    prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
# EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
# THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
# PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
# STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
# THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

if(ARCH_ID MATCHES "x86-64" OR ARCH_ID MATCHES "amd64")
  set(RUST_ARCH "x86_64")
elseif(ARCH_ID MATCHES "(arm64|armv8a|armv8-a)")
  set(RUST_ARCH "aarch64")
elseif(ARCH_ID MATCHES "armv7-a")
  set(RUST_ARCH "armv7")
elseif(ARCH_ID MATCHES "i386")
  set(RUST_ARCH "i686")
elseif(ARCH_ID MATCHES "riscv64")
  set(RUST_ARCH "riscv64gc")
else()
  set(RUST_ARCH "${ARCH_ID}")
endif()

if(MINGW)
  set(RUST_PLATFORM "pc-windows")
  set(RUST_TOOLCHAIN "-gnu")
elseif(APPLE)
  if(CMAKE_SYSTEM_NAME STREQUAL "iOS")
    if(CMAKE_OSX_SYSROOT MATCHES "i[pP]hone[sS]imulator")
      set(RUST_PLATFORM "apple-ios-sim")
    else()
      set(RUST_PLATFORM "apple-ios")
    endif()
  else()
    set(RUST_PLATFORM "apple-darwin")
  endif()
  set(RUST_TOOLCHAIN "")
elseif(FREEBSD)
  set(RUST_PLATFORM "unknown-freebsd")
  set(RUST_TOOLCHAIN "")
elseif(OPENBSD)
  set(RUST_PLATFORM "unknown-openbsd")
  set(RUST_TOOLCHAIN "")
elseif(ANDROID)
  set(RUST_PLATFORM "linux-android")
  if(RUST_ARCH MATCHES "(arm|armv7)")
    set(RUST_TOOLCHAIN "eabi")
  else()
    set(RUST_TOOLCHAIN "")
  endif()
elseif(DRAGONFLY)
  set(RUST_PLATFORM "unknown-dragonfly")
  set(RUST_TOOLCHAIN "")
elseif(CMAKE_SYSTEM_NAME MATCHES "(SunOS|Solaris)")
  if(RUST_ARCH MATCHES "x86_64")
    set(RUST_PLATFORM "pc-solaris")
    set(RUST_TOOLCHAIN "")
  elseif(RUST_ARCH MATCHES "sparcv9")
    set(RUST_PLATFORM "sun-solaris")
    set(RUST_TOOLCHAIN "")
  endif()
else()
  set(RUST_PLATFORM "unknown-linux")

  if(CMAKE_CXX_COMPILER_TARGET MATCHES "musl")
    set(RUST_TOOLCHAIN "-musl")
  elseif(RUST_ARCH MATCHES "armv7")
    # Rust does support non-HF, yet Veylorah assumes HF for armv7
    set(RUST_TOOLCHAIN "-gnueabihf")
  else()
    set(RUST_TOOLCHAIN "-gnu")
  endif()
endif()

set(RUST_TARGET "${RUST_ARCH}-${RUST_PLATFORM}${RUST_TOOLCHAIN}")
message(STATUS "Using Rust target ${RUST_TARGET}")

# RUSTSEC-2026-0620: curve25519-dalek 4.1.3 compiles its AVX-512 backend (wrong scalar
# multiplication on attacker-chosen points) only with a nightly compiler. Normal builds must
# use a stable rustc. The check resolves the compiler exactly as Cargo would (RUSTC from the
# environment, else rustc via rustup in the crate directory, which honours rust-toolchain
# files and RUSTUP_TOOLCHAIN), then pins Cargo to that compiler's absolute path and disables
# compiler wrappers, so the checked compiler is the one that builds.
set(VEYLORAH_CARGO_ENV "")
if(NOT (CMAKE_BUILD_TYPE STREQUAL "Debug" AND SANITIZE))
  if(DEFINED ENV{RUSTC} AND NOT "$ENV{RUSTC}" STREQUAL "")
    set(VEYLORAH_RUSTC_REQUESTED "$ENV{RUSTC}")
  else()
    set(VEYLORAH_RUSTC_REQUESTED "rustc")
  endif()
  execute_process(COMMAND "${VEYLORAH_RUSTC_REQUESTED}" --print sysroot
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    OUTPUT_VARIABLE VEYLORAH_RUST_SYSROOT OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE VEYLORAH_RUSTC_RESULT ERROR_QUIET)
  if(NOT VEYLORAH_RUSTC_RESULT EQUAL 0 OR VEYLORAH_RUST_SYSROOT STREQUAL "")
    message(FATAL_ERROR "Cannot run the Rust compiler '${VEYLORAH_RUSTC_REQUESTED}'")
  endif()
  # The compiler runs on the build host, so use the host's executable suffix
  # (CMAKE_EXECUTABLE_SUFFIX describes the target, e.g. .exe when cross-compiling to Windows).
  if(CMAKE_HOST_WIN32)
    set(VEYLORAH_HOST_EXE_SUFFIX ".exe")
  else()
    set(VEYLORAH_HOST_EXE_SUFFIX "")
  endif()
  set(VEYLORAH_RUSTC "${VEYLORAH_RUST_SYSROOT}/bin/rustc${VEYLORAH_HOST_EXE_SUFFIX}")
  if(NOT EXISTS "${VEYLORAH_RUSTC}")
    message(FATAL_ERROR "Rust compiler not found at ${VEYLORAH_RUSTC}")
  endif()
  execute_process(COMMAND "${VEYLORAH_RUSTC}" -vV
    OUTPUT_VARIABLE VEYLORAH_RUSTC_VV OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  string(REGEX MATCH "release: [^\n]*" VEYLORAH_RUSTC_RELEASE "${VEYLORAH_RUSTC_VV}")
  if(VEYLORAH_RUSTC_RELEASE STREQUAL "" OR VEYLORAH_RUSTC_RELEASE MATCHES "nightly|dev")
    message(FATAL_ERROR "Veylorah must be built with a stable Rust compiler (${VEYLORAH_RUSTC}: '${VEYLORAH_RUSTC_RELEASE}'). See RUSTSEC-2026-0620.")
  endif()
  message(STATUS "Rust compiler pinned for Cargo: ${VEYLORAH_RUSTC} (${VEYLORAH_RUSTC_RELEASE})")
  # Wrappers are set to empty values, not unset: an unset variable lets Cargo fall back to
  # build.rustc-wrapper / build.rustc-workspace-wrapper from its configuration files.
  set(VEYLORAH_CARGO_ENV "RUSTC=${VEYLORAH_RUSTC}" "RUSTC_WRAPPER=" "RUSTC_WORKSPACE_WRAPPER=" --unset=RUSTUP_TOOLCHAIN)
else()
  # Debug+SANITIZE (nightly): the mandatory flags are passed in RUSTFLAGS, which Cargo ignores
  # whenever CARGO_ENCODED_RUSTFLAGS is set (even to an empty value), so remove it. Wrappers
  # are disabled so they cannot drop the flags.
  set(VEYLORAH_CARGO_ENV --unset=CARGO_ENCODED_RUSTFLAGS "RUSTC_WRAPPER=" "RUSTC_WORKSPACE_WRAPPER=")
endif()

if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  if(SANITIZE)
    message(STATUS "Using Rust ASAN")
    # Rust ASAN is an experimental feature included in nightly at time of writing
    set(CARGO_CMD "RUSTFLAGS=-Zsanitizer=address --cfg curve25519_dalek_backend=\"serial\"" cargo +nightly build --locked --target "${RUST_TARGET}" ${CARGO_OPTIONS})
  else()
    set(CARGO_CMD cargo build --locked --target "${RUST_TARGET}" ${CARGO_OPTIONS})
  endif()
  set(TARGET_DIR "debug")
else ()
  set(CARGO_CMD cargo build --locked --target "${RUST_TARGET}" --release ${CARGO_OPTIONS})
  set(TARGET_DIR "release")
endif ()

set(FCMP_PP_RUST_HEADER_DIR "${VEYLORAH_GENERATED_HEADERS_DIR}/fcmp_pp_rust")
set(FCMP_PP_RUST_HEADER "${FCMP_PP_RUST_HEADER_DIR}/fcmp++.h")
set(FCMP_PP_RUST_LIB "${CMAKE_CURRENT_BINARY_DIR}/libfcmp_pp_rust.a")

# Removing OUTPUT files makes sure custom command runs every time
file(REMOVE_RECURSE "${FCMP_PP_RUST_HEADER_DIR}")
file(MAKE_DIRECTORY "${FCMP_PP_RUST_HEADER_DIR}")

file(REMOVE "${FCMP_PP_RUST_LIB}")

if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.28")
  set(CARGO_JOB_SERVER_AWARE JOB_SERVER_AWARE TRUE)
endif()

add_custom_command(
  COMMENT "Building fcmp++ rust lib"
  OUTPUT ${FCMP_PP_RUST_HEADER}
  OUTPUT ${FCMP_PP_RUST_LIB}
  COMMAND ${CMAKE_COMMAND} -E env ${VEYLORAH_CARGO_ENV} CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR} ${CARGO_CMD}
  COMMAND cp ${CMAKE_CURRENT_SOURCE_DIR}/fcmp++.h ${FCMP_PP_RUST_HEADER}
  COMMAND cp ${CMAKE_CURRENT_BINARY_DIR}/${RUST_TARGET}/${TARGET_DIR}/libfcmp_pp_rust.a ${FCMP_PP_RUST_LIB}
  COMMAND echo "Finished copying fcmp++ rust targets"
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
  ${CARGO_JOB_SERVER_AWARE}
  VERBATIM
)

add_custom_target(fcmp_pp_rust DEPENDS ${FCMP_PP_RUST_LIB})
