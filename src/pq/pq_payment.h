// Copyright (c) 2026, The Veylorah Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

// Post-quantum (experimental, testnet only) payments: the transaction blob and the checks
// that need no chain state.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "pq_config.h"

namespace pq
{
  using digest = std::array<uint8_t, 32>;

  // Outcome of a check. Anything but OK is a consensus rejection.
  enum class verdict
  {
    OK = 0,
    NETWORK_FORBIDDEN,   // not the test network or regtest; always the first check
    NOT_ACTIVE,          // fork version below HF_VERSION_PQ_PAYMENT
    BAD_VERSION,         // first byte is not PQ_TX_VERSION
    BAD_PROFILE,         // unknown profile byte
    PROFILE_DISABLED,    // experimental profile on a network that does not allow it
    BAD_LENGTH,          // blob is not exactly prefix + the profile's frame length
    BAD_HEADER,          // magic, network tag, length prefix, padding or a public value
    BAD_AMOUNT,          // zero deposit, or a non-canonical deposit opening
    EMPTY_OUTPUT,        // an output commitment is the empty leaf
    DOUBLE_SPEND,        // a spent tag is already in the spent set
    DUPLICATE_OUTPUT,    // a commitment is already in the note tree
    UNKNOWN_ANCHOR,      // root is not one of the recent block-end roots
    TREE_FULL,           // no room for the new leaves
    POOL_OVERFLOW,       // a deposit would overflow the pool balance
    POOL_UNDERFLOW,      // the fee exceeds the pool balance
    BAD_PROOF,           // encoding or proof invalid
    NO_BLOCK,            // state change outside begin_block()/end_block()
    INTERNAL             // verifier failure; treated as invalid
  };

  const char *to_string(verdict v);

  // The public values of a payment, read from its frame header.
  struct payment
  {
    uint8_t profile;
    digest anchor;                 // note-tree root the inputs are proven against
    std::array<digest, 2> tags;    // spent tags; both enter the spent set
    std::array<digest, 2> outputs; // payment commitment, then change commitment
    uint64_t fee;                  // leaves the pool; public
    const uint8_t *frame;          // points into the caller's blob
    size_t frame_len;
  };

  // Everything that can be decided without chain state and without the proof, in order:
  // network, activation, version byte, profile, profile policy, exact length, frame header.
  // On OK, out refers to blob, which must outlive it.
  verdict parse_payment(network net, uint8_t hf_version, const uint8_t *blob, size_t len, payment &out);

  // Verifies the proof of a parsed payment. Expensive (milliseconds); call it last.
  verdict verify_payment_proof(network net, const payment &p);

  // parse_payment followed by verify_payment_proof. A payment that passes still has to be
  // checked against the pool: see pool_state.
  verdict check_payment_stateless(network net, uint8_t hf_version, const uint8_t *blob, size_t len, payment &out);

  // True if the verifier library, as built and linked into this binary, turns an internal
  // failure into a rejection instead of stopping the process. The node must call this once
  // on a network that permits PQ payments and refuse to start if it fails.
  bool selftest();

  // Note-tree hashing, from the verifier library. Return false on a non-canonical input.
  bool tree_parent(const digest &left, const digest &right, digest &out);
  bool note_leaf(const digest &opening, uint64_t amount, digest &out);
}
