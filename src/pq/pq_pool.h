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

// Post-quantum (experimental, testnet only) payments: the pool.
//
// The pool is the chain state PQ payments are checked against:
//
//   * the note tree: an append-only Merkle tree of depth 32 over output commitments;
//   * the anchors: the tree root at the end of each of the last ANCHOR_WINDOW blocks;
//   * the spent set: every tag a payment has revealed;
//   * the balance: a public counter of everything deposited minus every fee paid out.
//
// The balance is the supply turnstile. Value enters the pool only through add_deposit,
// with a public amount, and leaves it only as a public fee. A payment moves value inside
// the pool without revealing it, so the counter cannot see inflation created inside the
// pool by a broken proof system; what it guarantees is that no more can ever leave the
// pool than was publicly put in. It can never go below zero.
//
// Phase 1 keeps this state in memory, with undo records for disconnecting blocks. It is
// not thread-safe: the caller serialises access, as the blockchain lock does in the node.

#pragma once

#include <deque>
#include <set>
#include <vector>

#include "pq_payment.h"

namespace pq
{
  class pool_state
  {
  public:
    // A pool for mainnet, stagenet or an undefined network can be constructed, and refuses
    // every state change.
    explicit pool_state(network net);

    network net() const { return m_net; }

    // --- queries -----------------------------------------------------------------
    uint64_t balance() const { return m_balance; }
    uint64_t note_count() const { return m_count; }
    uint64_t blocks() const { return m_blocks; }
    bool in_block() const { return m_in_block; }
    digest root() const;
    bool is_spent(const digest &tag) const { return m_spent.count(tag) != 0; }
    bool has_note(const digest &commitment) const { return m_notes.count(commitment) != 0; }
    bool is_anchor(const digest &root) const;

    // Full check of a payment against the current state, without changing it: every
    // stateless rule, then double spend, duplicate output, anchor, tree room, pool
    // balance, and last the proof. This is the transaction-pool admission check.
    verdict check_payment(uint8_t hf_version, const uint8_t *blob, size_t len, payment *parsed = nullptr) const;

    // --- block processing ----------------------------------------------------------
    // begin_block, then deposits and payments in block order, then end_block. Each
    // add_* either applies completely or changes nothing. abort_block discards a block
    // that turned out invalid; pop_block disconnects the last finished block.
    verdict begin_block(uint8_t hf_version);
    // Credits the pool with a note of public amount. The leaf is computed here from the
    // opening and the amount, so the amount in the note is the amount credited.
    // THE CALLER MUST HAVE DEBITED THE SAME AMOUNT ON THE TRANSPARENT SIDE: this
    // function cannot see where the value comes from.
    verdict add_deposit(const digest &opening, uint64_t amount);
    // check_payment, then: both tags spent, both outputs appended, fee taken from the
    // balance. On OK *fee receives the fee, which the caller adds to the block reward.
    verdict add_payment(const uint8_t *blob, size_t len, uint64_t *fee = nullptr);
    verdict end_block();
    void abort_block();
    bool pop_block();

    // Regtest only: makes `root` an anchor and credits `amount`, as if notes worth that
    // much had been deposited in a tree with that root. Lets the lab's synthetic frames,
    // which were proven against trees that never existed on a chain, be used as test
    // vectors. Refused on every network but FAKECHAIN, and once a block has been processed.
    bool regtest_seed_anchor(const digest &root, uint64_t amount);

  private:
    struct undo
    {
      uint64_t count;
      uint64_t balance;
      std::array<digest, TREE_DEPTH> frontier;
      std::vector<digest> tags;
      std::vector<digest> notes;
      bool evicted;
      digest evicted_anchor;
    };

    bool append(const digest &leaf);
    void rollback(const undo &u);

    const network m_net;
    uint8_t m_hf_version;
    bool m_in_block;
    uint64_t m_blocks;
    uint64_t m_count;
    uint64_t m_balance;
    std::array<digest, TREE_DEPTH> m_frontier;
    std::array<digest, TREE_DEPTH + 1> m_empty;
    std::set<digest> m_spent;
    std::set<digest> m_notes;
    std::deque<digest> m_anchors;
    std::vector<digest> m_seeded_anchors;
    std::deque<undo> m_undo;
    undo m_current;
  };
}
