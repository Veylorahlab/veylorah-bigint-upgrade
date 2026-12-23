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

#include "pq_payment.h"

#include <cstring>

#include "pq_rust/veylorah_pq.h"

namespace pq
{
  static_assert(PROFILE_A8 == VEY_PQ_PROFILE_A8 && PROFILE_A9 == VEY_PQ_PROFILE_A9, "profile bytes out of step with the verifier");
  static_assert(FRAME_LEN_A8 == VEY_PQ_FRAME_LEN_A8 && FRAME_LEN_A9 == VEY_PQ_FRAME_LEN_A9, "frame lengths out of step with the verifier");
  static_assert(sizeof(vey_pq_public) == 168, "unexpected layout of vey_pq_public");

  const char *to_string(verdict v)
  {
    switch (v)
    {
      case verdict::OK: return "ok";
      case verdict::NETWORK_FORBIDDEN: return "PQ payments are not available on this network";
      case verdict::NOT_ACTIVE: return "PQ payments are not active yet";
      case verdict::BAD_VERSION: return "not a PQ payment transaction";
      case verdict::BAD_PROFILE: return "unknown PQ profile";
      case verdict::PROFILE_DISABLED: return "PQ profile not enabled on this network";
      case verdict::BAD_LENGTH: return "wrong PQ frame length";
      case verdict::BAD_HEADER: return "malformed PQ frame header";
      case verdict::BAD_AMOUNT: return "invalid PQ deposit";
      case verdict::EMPTY_OUTPUT: return "empty PQ output commitment";
      case verdict::DOUBLE_SPEND: return "PQ spent tag already used";
      case verdict::DUPLICATE_OUTPUT: return "PQ commitment already in the note tree";
      case verdict::UNKNOWN_ANCHOR: return "PQ root is not a recent root";
      case verdict::TREE_FULL: return "PQ note tree is full";
      case verdict::POOL_OVERFLOW: return "PQ pool balance would overflow";
      case verdict::POOL_UNDERFLOW: return "PQ pool balance would go negative";
      case verdict::BAD_PROOF: return "invalid PQ proof";
      case verdict::NO_BLOCK: return "PQ state change outside a block";
      case verdict::INTERNAL: return "PQ verifier failure";
    }
    return "unknown";
  }

  verdict parse_payment(network net, uint8_t hf_version, const uint8_t *blob, size_t len, payment &out)
  {
    // 1. Network. Deliberately first and independent of every other argument: on mainnet
    //    and stagenet nothing below this line is ever reached.
    if (!network_permitted(net))
      return verdict::NETWORK_FORBIDDEN;
    const char *tag = network_tag(net);
    if (tag == nullptr)
      return verdict::NETWORK_FORBIDDEN;
    // 2. Activation.
    if (!is_active(net, hf_version))
      return verdict::NOT_ACTIVE;
    // 3. Version and profile bytes.
    if (blob == nullptr || len < TX_PREFIX_LEN)
      return verdict::BAD_LENGTH;
    if (blob[0] != PQ_TX_VERSION)
      return verdict::BAD_VERSION;
    const uint8_t profile = blob[1];
    const size_t want = frame_len(profile);
    if (want == 0 || vey_pq_frame_len(profile) != want)
      return verdict::BAD_PROFILE;
    if (!profile_enabled(net, profile))
      return verdict::PROFILE_DISABLED;
    // 4. Exact length.
    if (len != TX_PREFIX_LEN + want)
      return verdict::BAD_LENGTH;
    // 5. Frame header.
    const uint8_t *frame = blob + TX_PREFIX_LEN;
    vey_pq_public pub;
    switch (vey_pq_parse_public(profile, reinterpret_cast<const uint8_t *>(tag), frame, want, &pub))
    {
      case VEY_PQ_OK: break;
      case VEY_PQ_REJECT_LENGTH: return verdict::BAD_LENGTH;
      case VEY_PQ_REJECT_HEADER: return verdict::BAD_HEADER;
      case VEY_PQ_REJECT_ARGUMENT: return verdict::BAD_PROFILE;
      default: return verdict::INTERNAL;
    }
    out.profile = profile;
    std::memcpy(out.anchor.data(), pub.root, 32);
    for (size_t i = 0; i < 2; ++i)
    {
      std::memcpy(out.tags[i].data(), pub.tags[i], 32);
      std::memcpy(out.outputs[i].data(), pub.outputs[i], 32);
    }
    out.fee = pub.fee;
    out.frame = frame;
    out.frame_len = want;
    // The verifier refuses equal tags and equal outputs; the empty leaf is refused here
    // because it is what an unused tree position holds.
    static const digest empty{};
    if (out.outputs[0] == empty || out.outputs[1] == empty)
      return verdict::EMPTY_OUTPUT;
    if (out.tags[0] == out.tags[1] || out.outputs[0] == out.outputs[1])
      return verdict::BAD_HEADER;
    return verdict::OK;
  }

  verdict verify_payment_proof(network net, const payment &p)
  {
    if (!network_permitted(net))
      return verdict::NETWORK_FORBIDDEN;
    const char *tag = network_tag(net);
    if (tag == nullptr || !profile_enabled(net, p.profile))
      return verdict::NETWORK_FORBIDDEN;
    if (p.frame == nullptr || p.frame_len != frame_len(p.profile))
      return verdict::BAD_LENGTH;
    vey_pq_public pub;
    switch (vey_pq_verify(p.profile, reinterpret_cast<const uint8_t *>(tag), p.frame, p.frame_len, &pub))
    {
      case VEY_PQ_OK: break;
      case VEY_PQ_REJECT_LENGTH: return verdict::BAD_LENGTH;
      case VEY_PQ_REJECT_HEADER: return verdict::BAD_HEADER;
      case VEY_PQ_REJECT_ENCODING:
      case VEY_PQ_REJECT_PROOF: return verdict::BAD_PROOF;
      default: return verdict::INTERNAL;
    }
    // The values the pool acts on must be the ones the proof was checked against.
    if (std::memcmp(pub.root, p.anchor.data(), 32) != 0 || pub.fee != p.fee)
      return verdict::BAD_PROOF;
    for (size_t i = 0; i < 2; ++i)
      if (std::memcmp(pub.tags[i], p.tags[i].data(), 32) != 0 || std::memcmp(pub.outputs[i], p.outputs[i].data(), 32) != 0)
        return verdict::BAD_PROOF;
    return verdict::OK;
  }

  verdict check_payment_stateless(network net, uint8_t hf_version, const uint8_t *blob, size_t len, payment &out)
  {
    const verdict v = parse_payment(net, hf_version, blob, len, out);
    if (v != verdict::OK)
      return v;
    return verify_payment_proof(net, out);
  }

  bool selftest()
  {
    return vey_pq_selftest() == VEY_PQ_OK;
  }

  bool tree_parent(const digest &left, const digest &right, digest &out)
  {
    return vey_pq_tree_parent(left.data(), right.data(), out.data()) == VEY_PQ_OK;
  }

  bool note_leaf(const digest &opening, uint64_t amount, digest &out)
  {
    return vey_pq_note_leaf(opening.data(), amount, out.data()) == VEY_PQ_OK;
  }
}
