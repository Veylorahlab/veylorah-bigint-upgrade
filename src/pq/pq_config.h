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

// Post-quantum (experimental, testnet only) payments: activation and network rules.
//
// These are COMPILE-TIME consensus constants, in the manner of
// veylorah_upgrade_heights.h. The feature exists on the test network and on regtest
// only. There is no mainnet or stagenet entry, no command-line or config-file switch,
// and the checks in pq_payment.cpp and pq_pool.cpp refuse both networks whatever fork
// version or height they are handed. The static assertions at the end of this file stop
// the build if any of that is changed.

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

// Height at which the test network starts accepting PQ payments (fork version 19).
// Override at build time with -DVEYLORAH_TESTNET_PQ_HEIGHT=<height>; every node of a
// test network must be built with the same value.
#ifndef VEYLORAH_TESTNET_PQ_HEIGHT
#define VEYLORAH_TESTNET_PQ_HEIGHT 2200
#endif

// The experimental 44,544-byte profile is accepted on regtest. On the test network it is
// refused unless every node is built with -DVEYLORAH_TESTNET_PQ_A9=1.
#ifndef VEYLORAH_TESTNET_PQ_A9
#define VEYLORAH_TESTNET_PQ_A9 0
#endif

namespace pq
{
  // Same values as cryptonote::network_type (cryptonote_config.h). This module is kept
  // free of node headers so it can be built and tested on its own; the node passes its
  // network type through network_from_node().
  enum class network : uint8_t
  {
    MAINNET = 0,
    TESTNET = 1,
    STAGENET = 2,
    FAKECHAIN = 3, // regtest and the test suites
    UNDEFINED = 255
  };

  constexpr network network_from_node(uint8_t cryptonote_network_type)
  {
    switch (cryptonote_network_type)
    {
      case 0: return network::MAINNET;
      case 1: return network::TESTNET;
      case 2: return network::STAGENET;
      case 3: return network::FAKECHAIN;
      default: return network::UNDEFINED;
    }
  }

  // Fork version that carries the feature. One above the FCMP++ versions 17 and 18.
  constexpr uint8_t HF_VERSION_PQ_PAYMENT = 19;

  // Same shape as hardfork_t (hardforks/hardforks.h).
  struct fork_entry
  {
    uint8_t version;
    uint64_t height;
    uint8_t threshold;
    int64_t time;
  };

  // The entry the node appends to testnet_hard_forks[].
  constexpr fork_entry testnet_pq_hard_fork = {HF_VERSION_PQ_PAYMENT, VEYLORAH_TESTNET_PQ_HEIGHT, 0, 1798675200};
  // Regtest reaches the newest mainnet version at height 1; the PQ version follows at 2.
  constexpr fork_entry regtest_pq_hard_fork = {HF_VERSION_PQ_PAYMENT, 2, 0, 1798675201};

  // Networks on which a PQ payment may ever be valid.
  constexpr bool network_permitted(network n)
  {
    return n == network::TESTNET || n == network::FAKECHAIN;
  }

  // The fork entry for a network. Empty means the feature cannot activate there.
  constexpr std::optional<fork_entry> activation(network n)
  {
    switch (n)
    {
      case network::TESTNET: return testnet_pq_hard_fork;
      case network::FAKECHAIN: return regtest_pq_hard_fork;
      case network::MAINNET:
      case network::STAGENET:
      case network::UNDEFINED:
        break;
    }
    return std::nullopt;
  }

  // True if PQ payments are consensus-valid on this network at this fork version.
  // The network test comes first and does not depend on the version.
  constexpr bool is_active(network n, uint8_t hf_version)
  {
    return network_permitted(n) && hf_version >= HF_VERSION_PQ_PAYMENT;
  }

  // --- transaction format -----------------------------------------------------------

  // A PQ payment transaction is: one version byte, one profile byte, one frame.
  // The version is one above CURRENT_TRANSACTION_VERSION (2), so every existing
  // parser, mainnet included, refuses the blob before looking any further.
  constexpr uint8_t PQ_TX_VERSION = 3;
  constexpr uint8_t PROFILE_A8 = 8; // 49,152-byte frame, default
  constexpr uint8_t PROFILE_A9 = 9; // 44,544-byte frame, experimental
  constexpr size_t FRAME_LEN_A8 = 49152;
  constexpr size_t FRAME_LEN_A9 = 44544;
  constexpr size_t TX_PREFIX_LEN = 2;

  // Exact frame length for a profile, 0 for an unknown one.
  constexpr size_t frame_len(uint8_t profile)
  {
    return profile == PROFILE_A8 ? FRAME_LEN_A8 : profile == PROFILE_A9 ? FRAME_LEN_A9 : 0;
  }

  constexpr bool profile_enabled(network n, uint8_t profile)
  {
    if (!network_permitted(n))
      return false;
    if (profile == PROFILE_A8)
      return true;
    if (profile == PROFILE_A9)
      return n == network::FAKECHAIN || VEYLORAH_TESTNET_PQ_A9 != 0;
    return false;
  }

  // Eight-byte network tag every frame must carry after its magic. It is covered by the
  // proof, so a frame made for one network is invalid on another. Regtest uses the tag of
  // the lab's synthetic frames so that those can serve as test vectors.
  constexpr const char *network_tag(network n)
  {
    switch (n)
    {
      case network::TESTNET: return "VEYTEST1";
      case network::FAKECHAIN: return "SYNTH001";
      default: return nullptr;
    }
  }

  // --- pool rules ------------------------------------------------------------------

  // A payment must be proven against the note-tree root at the end of one of this many
  // most recent blocks.
  constexpr size_t ANCHOR_WINDOW = 100;
  constexpr unsigned TREE_DEPTH = 32;
  constexpr uint64_t TREE_CAPACITY = uint64_t(1) << TREE_DEPTH;
  // Blocks that can be disconnected again. Older undo data is dropped.
  constexpr size_t MAX_UNDO_BLOCKS = 1000;

  // --- the mainnet guarantee, enforced by the compiler -------------------------------

  static_assert(!network_permitted(network::MAINNET), "PQ payments must stay impossible on mainnet");
  static_assert(!network_permitted(network::STAGENET), "PQ payments must stay impossible on stagenet");
  static_assert(!network_permitted(network::UNDEFINED), "PQ payments need a known test network");
  static_assert(!activation(network::MAINNET).has_value(), "there must be no mainnet fork entry for PQ payments");
  static_assert(!activation(network::STAGENET).has_value(), "there must be no stagenet fork entry for PQ payments");
  static_assert(!is_active(network::MAINNET, 255) && !is_active(network::STAGENET, 255),
    "no fork version may activate PQ payments on mainnet or stagenet");
  static_assert(!profile_enabled(network::MAINNET, PROFILE_A8) && !profile_enabled(network::MAINNET, PROFILE_A9),
    "no profile may be enabled on mainnet");
  static_assert(network_tag(network::MAINNET) == nullptr && network_tag(network::STAGENET) == nullptr,
    "there must be no mainnet or stagenet network tag");
  static_assert(network_from_node(0) == network::MAINNET && network_from_node(1) == network::TESTNET
    && network_from_node(3) == network::FAKECHAIN, "network values must match cryptonote::network_type");

  static_assert(HF_VERSION_PQ_PAYMENT > 18, "the PQ fork version must follow the FCMP++ versions");
  static_assert(testnet_pq_hard_fork.height > 2120, "the testnet PQ height must follow the default testnet v18 height");
  static_assert(testnet_pq_hard_fork.height < 500000000ULL, "fork heights must stay below CRYPTONOTE_MAX_BLOCK_NUMBER");
  static_assert(testnet_pq_hard_fork.time + 31557600 <= 2147483647, "fork time plus the status interval must fit a 32-bit time_t");
  static_assert(PQ_TX_VERSION > 2, "the PQ transaction version must be unknown to existing parsers");
}
