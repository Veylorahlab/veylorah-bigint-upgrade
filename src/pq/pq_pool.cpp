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

#include "pq_pool.h"

#include <algorithm>
#include <stdexcept>

namespace pq
{
  pool_state::pool_state(network net)
    : m_net(net), m_hf_version(0), m_in_block(false), m_blocks(0), m_count(0), m_balance(0), m_frontier{}, m_empty{}, m_current{}
  {
    // Roots of empty subtrees: the empty leaf is all zero, and each level hashes two
    // equal children.
    for (unsigned r = 0; r < TREE_DEPTH; ++r)
      if (!tree_parent(m_empty[r], m_empty[r], m_empty[r + 1]))
        throw std::runtime_error("PQ note tree: hashing failed");
    // The empty tree's root is the first anchor. Nothing can be proven against it.
    if (network_permitted(m_net))
      m_anchors.push_back(m_empty[TREE_DEPTH]);
  }

  digest pool_state::root() const
  {
    digest node = m_empty[0];
    for (unsigned r = 0; r < TREE_DEPTH; ++r)
    {
      digest parent;
      const bool ok = ((m_count >> r) & 1) ? tree_parent(m_frontier[r], node, parent) : tree_parent(node, m_empty[r], parent);
      if (!ok)
        throw std::runtime_error("PQ note tree: hashing failed");
      node = parent;
    }
    return node;
  }

  bool pool_state::append(const digest &leaf)
  {
    if (m_count >= TREE_CAPACITY)
      return false;
    digest node = leaf;
    for (unsigned r = 0; r < TREE_DEPTH; ++r)
    {
      if (((m_count >> r) & 1) == 0)
      {
        m_frontier[r] = node;
        ++m_count;
        return true;
      }
      digest parent;
      if (!tree_parent(m_frontier[r], node, parent))
        return false;
      node = parent;
    }
    // Only the 2^32-th leaf gets here: the tree is complete and its root is `node`.
    // root() cannot represent a complete tree, so the last position is left unused.
    return false;
  }

  bool pool_state::is_anchor(const digest &root) const
  {
    return std::find(m_anchors.begin(), m_anchors.end(), root) != m_anchors.end()
      || std::find(m_seeded_anchors.begin(), m_seeded_anchors.end(), root) != m_seeded_anchors.end();
  }

  verdict pool_state::check_payment(uint8_t hf_version, const uint8_t *blob, size_t len, payment *parsed) const
  {
    // Network first, before the blob is touched.
    if (!network_permitted(m_net))
      return verdict::NETWORK_FORBIDDEN;
    payment p;
    verdict v = parse_payment(m_net, hf_version, blob, len, p);
    if (v != verdict::OK)
      return v;
    for (const digest &tag : p.tags)
      if (m_spent.count(tag))
        return verdict::DOUBLE_SPEND;
    for (const digest &out : p.outputs)
      if (m_notes.count(out))
        return verdict::DUPLICATE_OUTPUT;
    if (!is_anchor(p.anchor))
      return verdict::UNKNOWN_ANCHOR;
    // Room for two leaves; the very last position is never used (see append).
    if (m_count > TREE_CAPACITY - 3)
      return verdict::TREE_FULL;
    if (p.fee > m_balance)
      return verdict::POOL_UNDERFLOW;
    v = verify_payment_proof(m_net, p);
    if (v != verdict::OK)
      return v;
    if (parsed)
      *parsed = p;
    return verdict::OK;
  }

  verdict pool_state::begin_block(uint8_t hf_version)
  {
    if (!network_permitted(m_net))
      return verdict::NETWORK_FORBIDDEN;
    if (m_in_block)
      return verdict::NO_BLOCK;
    m_hf_version = hf_version;
    m_current = undo{};
    m_current.count = m_count;
    m_current.balance = m_balance;
    m_current.frontier = m_frontier;
    m_in_block = true;
    return verdict::OK;
  }

  verdict pool_state::add_deposit(const digest &opening, uint64_t amount)
  {
    if (!network_permitted(m_net))
      return verdict::NETWORK_FORBIDDEN;
    if (!m_in_block)
      return verdict::NO_BLOCK;
    if (!is_active(m_net, m_hf_version))
      return verdict::NOT_ACTIVE;
    if (amount == 0)
      return verdict::BAD_AMOUNT;
    digest leaf;
    if (!note_leaf(opening, amount, leaf))
      return verdict::BAD_AMOUNT;
    static const digest empty{};
    if (leaf == empty)
      return verdict::EMPTY_OUTPUT;
    if (m_notes.count(leaf))
      return verdict::DUPLICATE_OUTPUT;
    if (m_count > TREE_CAPACITY - 2)
      return verdict::TREE_FULL;
    if (amount > UINT64_MAX - m_balance)
      return verdict::POOL_OVERFLOW;
    if (!append(leaf))
      return verdict::INTERNAL;
    m_notes.insert(leaf);
    m_current.notes.push_back(leaf);
    m_balance += amount;
    return verdict::OK;
  }

  verdict pool_state::add_payment(const uint8_t *blob, size_t len, uint64_t *fee)
  {
    if (!network_permitted(m_net))
      return verdict::NETWORK_FORBIDDEN;
    if (!m_in_block)
      return verdict::NO_BLOCK;
    payment p;
    const verdict v = check_payment(m_hf_version, blob, len, &p);
    if (v != verdict::OK)
      return v;
    // Nothing below can fail: check_payment established room in the tree, a sufficient
    // balance, unused tags and new, distinct, canonical commitments.
    for (const digest &out : p.outputs)
    {
      if (!append(out))
        throw std::logic_error("PQ note tree: append failed after a successful check");
      m_notes.insert(out);
      m_current.notes.push_back(out);
    }
    for (const digest &tag : p.tags)
    {
      m_spent.insert(tag);
      m_current.tags.push_back(tag);
    }
    m_balance -= p.fee;
    if (fee)
      *fee = p.fee;
    return verdict::OK;
  }

  verdict pool_state::end_block()
  {
    if (!network_permitted(m_net))
      return verdict::NETWORK_FORBIDDEN;
    if (!m_in_block)
      return verdict::NO_BLOCK;
    m_anchors.push_back(root());
    if (m_anchors.size() > ANCHOR_WINDOW)
    {
      m_current.evicted = true;
      m_current.evicted_anchor = m_anchors.front();
      m_anchors.pop_front();
    }
    m_undo.push_back(std::move(m_current));
    if (m_undo.size() > MAX_UNDO_BLOCKS)
      m_undo.pop_front();
    m_current = undo{};
    m_in_block = false;
    ++m_blocks;
    return verdict::OK;
  }

  void pool_state::rollback(const undo &u)
  {
    for (const digest &tag : u.tags)
      m_spent.erase(tag);
    for (const digest &note : u.notes)
      m_notes.erase(note);
    m_count = u.count;
    m_balance = u.balance;
    m_frontier = u.frontier;
  }

  void pool_state::abort_block()
  {
    if (!m_in_block)
      return;
    rollback(m_current);
    m_current = undo{};
    m_in_block = false;
  }

  bool pool_state::pop_block()
  {
    if (!network_permitted(m_net) || m_in_block || m_undo.empty())
      return false;
    const undo &u = m_undo.back();
    m_anchors.pop_back();
    if (u.evicted)
      m_anchors.push_front(u.evicted_anchor);
    rollback(u);
    m_undo.pop_back();
    --m_blocks;
    return true;
  }

  bool pool_state::regtest_seed_anchor(const digest &root, uint64_t amount)
  {
    if (m_net != network::FAKECHAIN || m_in_block || m_blocks != 0)
      return false;
    digest probe;
    if (!tree_parent(root, root, probe)) // canonical field elements only
      return false;
    if (amount > UINT64_MAX - m_balance)
      return false;
    m_seeded_anchors.push_back(root);
    m_balance += amount;
    return true;
  }
}
