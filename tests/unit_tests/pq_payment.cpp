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

// Tests for the post-quantum (experimental, testnet only) payment rules.
//
// The frames under tests/data/pq are public test vectors:
//   pilot.a8, two.a8, padded.a8, capacity.a8, standalone.a9
//       saved by VEY Lab 06 R5, proven against synthetic trees (regtest network tag);
//   chain.a8, chain-respend.a8, chain-dupout.a8 (regtest tag),
//   testnet.a8, testnet-respend.a8 (testnet tag)
//       made with tools/pq-fixtures/generate.py: a payment whose two input notes are
//       public deposits, a second valid payment spending the same two notes, and a
//       third valid payment creating the same two output commitments as the first.

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "gtest/gtest.h"

#include "pq_pool.h"

#ifndef PQ_TEST_DATA_DIR
#error "define PQ_TEST_DATA_DIR to the directory holding the PQ test frames"
#endif

namespace
{
  using pq::digest;
  using pq::network;
  using pq::pool_state;
  using pq::verdict;

  const uint8_t HF = pq::HF_VERSION_PQ_PAYMENT;
  const char *const LAB_A8[] = {"pilot.a8", "two.a8", "padded.a8", "capacity.a8"};
  const char *const LAB_A9 = "standalone.a9";

  std::vector<uint8_t> read_frame(const std::string &name)
  {
    std::ifstream in(std::string(PQ_TEST_DATA_DIR) + "/" + name, std::ios::binary);
    EXPECT_TRUE(in.good()) << name;
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  }

  // version byte, profile byte, frame
  std::vector<uint8_t> tx_blob(uint8_t profile, const std::vector<uint8_t> &frame)
  {
    std::vector<uint8_t> blob{pq::PQ_TX_VERSION, profile};
    blob.insert(blob.end(), frame.begin(), frame.end());
    return blob;
  }
  std::vector<uint8_t> tx_from_file(const std::string &name)
  {
    const bool a9 = name.size() > 3 && name.compare(name.size() - 3, 3, ".a9") == 0;
    return tx_blob(a9 ? pq::PROFILE_A9 : pq::PROFILE_A8, read_frame(name));
  }

  digest from_hex(const std::string &hex)
  {
    digest d{};
    EXPECT_EQ(hex.size(), 64u);
    for (size_t i = 0; i < 32 && 2 * i + 1 < hex.size(); ++i)
      d[i] = static_cast<uint8_t>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
    return d;
  }

  verdict parse(network net, uint8_t hf, const std::vector<uint8_t> &blob)
  {
    pq::payment p;
    return pq::parse_payment(net, hf, blob.data(), blob.size(), p);
  }
  verdict stateless(network net, uint8_t hf, const std::vector<uint8_t> &blob, pq::payment *out = nullptr)
  {
    pq::payment p;
    const verdict v = pq::check_payment_stateless(net, hf, blob.data(), blob.size(), p);
    if (out)
      *out = p;
    return v;
  }
  verdict add(pool_state &pool, const std::vector<uint8_t> &blob, uint64_t *fee = nullptr)
  {
    return pool.add_payment(blob.data(), blob.size(), fee);
  }
  verdict check(const pool_state &pool, const std::vector<uint8_t> &blob, uint8_t hf = HF)
  {
    return pool.check_payment(hf, blob.data(), blob.size());
  }

  struct deposit { const char *opening; uint64_t amount; };
  struct scenario
  {
    const char *frame;
    const char *respend;
    std::array<deposit, 2> deposits;
    const char *root_after_deposits;
    std::array<const char *, 2> tags;
    std::array<const char *, 2> outputs;
    uint64_t fee;
  };
  // tests/data/pq/chain.json
  const scenario CHAIN = {
    "chain.a8", "chain-respend.a8",
    {{ {"a7c94f7262d33f2ee3a311bed775fca9e7f7ce81a8c2df2f362dab44ca8dedb6", 61},
       {"d7995d227dbf47f148b6fe400ea151af344c3d7891abf18e7756a2f80b7fc71a", 47} }},
    "d80ecc0ddcfb8ef933945c89764090a11a4963273f4ef86c5e4a4a1916222d11",
    {{"a5802a327310e9c46e61c864fe58a42e2e18209bcd961c03b0c7555276ad1fc7", "6becf30cad18cd1f2a84b076c20a51b59dbcc4aecee3246582eb1eaeeb39fa10"}},
    {{"4ddd764916c98ccde060f39d87916eb3821803b98d6e283a856da7dfd3290385", "03e175cad86ae5ffdc85271deb270f366a79772df003f1ab8b422d1ce82b636a"}},
    7
  };
  // tests/data/pq/testnet.json
  const scenario TESTNET = {
    "testnet.a8", "testnet-respend.a8",
    {{ {"b4574e4071cff8a5407dc737194de0f655ab76f68888bc94fde6563ea94ce1d7", 61},
       {"18c6d106df7b30325e6e31b6d47f9739c2a8aed98461b868609b3558a17cb94b", 47} }},
    "b8ba030706af1826d1fc7e895e682c18ffb38b75f1df17eb36a0b27a2f65d405",
    {{"311e09e13cb788b72541f5abe651e1a750942c8af1a8fc60a3e4a3007ab5e043", "37d0d7aae06cfae270c32c64d216e6f3cde6591426da5b0243ba0510f3eeda39"}},
    {{"bbc62f03ed810b62a418a411ae07efb8a27d8031ddd7cd929eda2d1021126fdd", "78494835894d436870ae4bb4dd66359b6ecb8a2ee257332711041fc5e9755ced"}},
    7
  };

  // One block holding the scenario's two deposits.
  void fund(pool_state &pool, const scenario &s)
  {
    ASSERT_EQ(pool.begin_block(HF), verdict::OK);
    for (const deposit &d : s.deposits)
      ASSERT_EQ(pool.add_deposit(from_hex(d.opening), d.amount), verdict::OK);
    ASSERT_EQ(pool.end_block(), verdict::OK);
  }
  void empty_block(pool_state &pool)
  {
    ASSERT_EQ(pool.begin_block(HF), verdict::OK);
    ASSERT_EQ(pool.end_block(), verdict::OK);
  }
  // A regtest pool in which a lab frame's synthetic root is an anchor.
  void seed_for(pool_state &pool, const std::vector<uint8_t> &blob, uint64_t amount)
  {
    pq::payment p;
    ASSERT_EQ(stateless(network::FAKECHAIN, HF, blob, &p), verdict::OK);
    ASSERT_TRUE(pool.regtest_seed_anchor(p.anchor, amount));
  }
}

// ---------------------------------------------------------------------------------
// Mainnet
// ---------------------------------------------------------------------------------

TEST(pq_payment, mainnet_has_no_activation)
{
  EXPECT_FALSE(pq::activation(network::MAINNET).has_value());
  EXPECT_FALSE(pq::activation(network::STAGENET).has_value());
  EXPECT_FALSE(pq::activation(network::UNDEFINED).has_value());
  EXPECT_FALSE(pq::network_permitted(network::MAINNET));
  EXPECT_EQ(pq::network_tag(network::MAINNET), nullptr);
  for (unsigned hf = 0; hf <= 255; ++hf)
  {
    EXPECT_FALSE(pq::is_active(network::MAINNET, static_cast<uint8_t>(hf)));
    EXPECT_FALSE(pq::is_active(network::STAGENET, static_cast<uint8_t>(hf)));
    EXPECT_FALSE(pq::is_active(network::UNDEFINED, static_cast<uint8_t>(hf)));
  }
  EXPECT_FALSE(pq::profile_enabled(network::MAINNET, pq::PROFILE_A8));
  EXPECT_FALSE(pq::profile_enabled(network::MAINNET, pq::PROFILE_A9));
  // cryptonote::network_type values as the node passes them
  EXPECT_EQ(pq::network_from_node(0), network::MAINNET);
  EXPECT_EQ(pq::network_from_node(1), network::TESTNET);
  EXPECT_EQ(pq::network_from_node(2), network::STAGENET);
  EXPECT_EQ(pq::network_from_node(3), network::FAKECHAIN);
  for (unsigned raw = 4; raw <= 255; ++raw)
    EXPECT_EQ(pq::network_from_node(static_cast<uint8_t>(raw)), network::UNDEFINED);
}

// Frames that are fully valid on a test network are refused on mainnet at every fork
// version, by every entry point, and leave a mainnet pool untouched.
TEST(pq_payment, mainnet_rejects_valid_payments)
{
  const std::vector<std::string> frames = {"pilot.a8", "two.a8", "padded.a8", "capacity.a8", "standalone.a9", "chain.a8", "testnet.a8"};
  ASSERT_EQ(stateless(network::FAKECHAIN, HF, tx_from_file("chain.a8")), verdict::OK);
  ASSERT_EQ(stateless(network::TESTNET, HF, tx_from_file("testnet.a8")), verdict::OK);

  for (network net : {network::MAINNET, network::STAGENET, network::UNDEFINED})
  {
    pool_state pool(net);
    const digest empty_root = pool.root();
    for (const std::string &name : frames)
    {
      const std::vector<uint8_t> blob = tx_from_file(name);
      for (unsigned hf : {0u, 1u, 16u, 17u, 18u, 19u, 20u, 127u, 255u})
      {
        const uint8_t v = static_cast<uint8_t>(hf);
        EXPECT_EQ(parse(net, v, blob), verdict::NETWORK_FORBIDDEN) << name << " hf " << hf;
        EXPECT_EQ(stateless(net, v, blob), verdict::NETWORK_FORBIDDEN) << name << " hf " << hf;
        EXPECT_EQ(check(pool, blob, v), verdict::NETWORK_FORBIDDEN) << name << " hf " << hf;
        EXPECT_EQ(pool.begin_block(v), verdict::NETWORK_FORBIDDEN);
        EXPECT_EQ(add(pool, blob), verdict::NETWORK_FORBIDDEN);
      }
      // A payment parsed on a test network cannot be handed to mainnet for the proof step.
      pq::payment p;
      const network home = name == "testnet.a8" ? network::TESTNET : network::FAKECHAIN;
      ASSERT_EQ(pq::parse_payment(home, HF, blob.data(), blob.size(), p), verdict::OK) << name;
      EXPECT_EQ(pq::verify_payment_proof(net, p), verdict::NETWORK_FORBIDDEN) << name;
      EXPECT_FALSE(pool.regtest_seed_anchor(p.anchor, 1000));
    }
    EXPECT_EQ(pool.add_deposit(from_hex(CHAIN.deposits[0].opening), 61), verdict::NETWORK_FORBIDDEN);
    EXPECT_EQ(pool.end_block(), verdict::NETWORK_FORBIDDEN);
    EXPECT_FALSE(pool.pop_block());
    // Untouched: no balance, no notes, no blocks, and not even the empty root is an anchor.
    EXPECT_EQ(pool.balance(), 0u);
    EXPECT_EQ(pool.note_count(), 0u);
    EXPECT_EQ(pool.blocks(), 0u);
    EXPECT_FALSE(pool.in_block());
    EXPECT_EQ(pool.root(), empty_root);
    EXPECT_FALSE(pool.is_anchor(empty_root));
  }
}

// ---------------------------------------------------------------------------------
// Activation
// ---------------------------------------------------------------------------------

TEST(pq_payment, activation_entries)
{
  const auto testnet = pq::activation(network::TESTNET);
  ASSERT_TRUE(testnet.has_value());
  EXPECT_EQ(testnet->version, 19);
  EXPECT_EQ(testnet->height, uint64_t(VEYLORAH_TESTNET_PQ_HEIGHT));
  EXPECT_EQ(testnet->threshold, 0);
  const auto regtest = pq::activation(network::FAKECHAIN);
  ASSERT_TRUE(regtest.has_value());
  EXPECT_EQ(regtest->version, 19);
}

TEST(pq_payment, inactive_before_the_fork)
{
  const std::vector<uint8_t> blob = tx_from_file("chain.a8");
  for (unsigned hf = 0; hf < HF; ++hf)
  {
    EXPECT_EQ(parse(network::FAKECHAIN, static_cast<uint8_t>(hf), blob), verdict::NOT_ACTIVE) << hf;
    EXPECT_EQ(parse(network::TESTNET, static_cast<uint8_t>(hf), tx_from_file("testnet.a8")), verdict::NOT_ACTIVE) << hf;
  }
  EXPECT_EQ(parse(network::FAKECHAIN, HF, blob), verdict::OK);
  EXPECT_EQ(parse(network::FAKECHAIN, HF + 1, blob), verdict::OK);

  // Deposits and payments in a block below the fork version are refused.
  pool_state pool(network::FAKECHAIN);
  ASSERT_EQ(pool.begin_block(HF - 1), verdict::OK);
  EXPECT_EQ(pool.add_deposit(from_hex(CHAIN.deposits[0].opening), 61), verdict::NOT_ACTIVE);
  EXPECT_EQ(add(pool, blob), verdict::NOT_ACTIVE);
  ASSERT_EQ(pool.end_block(), verdict::OK);
  EXPECT_EQ(pool.balance(), 0u);
  EXPECT_EQ(pool.note_count(), 0u);
}

// ---------------------------------------------------------------------------------
// Verifier on the saved frames
// ---------------------------------------------------------------------------------

TEST(pq_payment, verifier_failures_are_contained)
{
  EXPECT_TRUE(pq::selftest());
}

TEST(pq_payment, lab_frames_verify_on_regtest)
{
  for (const char *name : LAB_A8)
  {
    const std::vector<uint8_t> blob = tx_from_file(name);
    EXPECT_EQ(blob.size(), 2u + 49152u);
    pq::payment p;
    EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob, &p), verdict::OK) << name;
    EXPECT_EQ(p.profile, pq::PROFILE_A8);
    EXPECT_EQ(p.fee, 7u);
  }
  const std::vector<uint8_t> a9 = tx_from_file(LAB_A9);
  EXPECT_EQ(a9.size(), 2u + 44544u);
  EXPECT_EQ(stateless(network::FAKECHAIN, HF, a9), verdict::OK);
}

TEST(pq_payment, frames_are_bound_to_their_network)
{
  // Lab frames carry the regtest tag.
  for (const char *name : LAB_A8)
    EXPECT_EQ(stateless(network::TESTNET, HF, tx_from_file(name)), verdict::BAD_HEADER) << name;
  EXPECT_EQ(stateless(network::TESTNET, HF, tx_from_file("chain.a8")), verdict::BAD_HEADER);
  // A testnet frame is valid on the test network only.
  const std::vector<uint8_t> testnet = tx_from_file("testnet.a8");
  EXPECT_EQ(stateless(network::TESTNET, HF, testnet), verdict::OK);
  EXPECT_EQ(stateless(network::FAKECHAIN, HF, testnet), verdict::BAD_HEADER);
  // Rewriting the tag does not move a frame: the tag is covered by the proof.
  std::vector<uint8_t> moved = tx_from_file("chain.a8");
  const char tag[] = "VEYTEST1";
  std::copy(tag, tag + 8, moved.begin() + 2 + 8);
  EXPECT_EQ(parse(network::TESTNET, HF, moved), verdict::OK);
  EXPECT_EQ(stateless(network::TESTNET, HF, moved), verdict::BAD_PROOF);
}

TEST(pq_payment, experimental_profile_policy)
{
  EXPECT_TRUE(pq::profile_enabled(network::FAKECHAIN, pq::PROFILE_A9));
  EXPECT_EQ(pq::profile_enabled(network::TESTNET, pq::PROFILE_A9), VEYLORAH_TESTNET_PQ_A9 != 0);
  if (!pq::profile_enabled(network::TESTNET, pq::PROFILE_A9))
  {
    EXPECT_EQ(parse(network::TESTNET, HF, tx_from_file(LAB_A9)), verdict::PROFILE_DISABLED);
  }
}

TEST(pq_payment, wrong_length_is_rejected)
{
  const std::vector<uint8_t> a8 = tx_from_file("two.a8");
  const std::vector<uint8_t> a9 = tx_from_file(LAB_A9);
  for (const std::vector<uint8_t> *good : {&a8, &a9})
  {
    ASSERT_EQ(stateless(network::FAKECHAIN, HF, *good), verdict::OK);
    std::vector<uint8_t> blob = *good;
    blob.pop_back();
    EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob), verdict::BAD_LENGTH);
    blob = *good;
    blob.push_back(0);
    EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob), verdict::BAD_LENGTH);
    blob = *good;
    blob.insert(blob.begin() + 2, 0);
    EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob), verdict::BAD_LENGTH);
    for (size_t n : {size_t(0), size_t(1), size_t(2), size_t(3), size_t(2590), good->size() / 2})
    {
      blob.assign(good->begin(), good->begin() + n);
      EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob), verdict::BAD_LENGTH) << n;
    }
  }
  pq::payment unused;
  EXPECT_EQ(pq::parse_payment(network::FAKECHAIN, HF, nullptr, 0, unused), verdict::BAD_LENGTH);

  // The profile byte fixes the length: an A8 frame under the A9 byte and the reverse.
  std::vector<uint8_t> blob = a8;
  blob[1] = pq::PROFILE_A9;
  EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob), verdict::BAD_LENGTH);
  blob = a9;
  blob[1] = pq::PROFILE_A8;
  EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob), verdict::BAD_LENGTH);
  // Even at the other profile's exact length, a frame is not accepted under it.
  blob = a9;
  blob[1] = pq::PROFILE_A8;
  blob.resize(2 + 49152, 0);
  EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob), verdict::BAD_HEADER);
  blob = a8;
  blob[1] = pq::PROFILE_A9;
  blob.resize(2 + 44544);
  EXPECT_EQ(stateless(network::FAKECHAIN, HF, blob), verdict::BAD_HEADER);

  // Version and profile bytes.
  for (unsigned v = 0; v <= 255; ++v)
  {
    blob = a8;
    blob[0] = static_cast<uint8_t>(v);
    EXPECT_EQ(parse(network::FAKECHAIN, HF, blob), v == pq::PQ_TX_VERSION ? verdict::OK : verdict::BAD_VERSION) << v;
    blob = a8;
    blob[1] = static_cast<uint8_t>(v);
    const verdict got = parse(network::FAKECHAIN, HF, blob);
    if (v == pq::PROFILE_A8)
      EXPECT_EQ(got, verdict::OK);
    else if (v == pq::PROFILE_A9)
      EXPECT_EQ(got, verdict::BAD_LENGTH);
    else
      EXPECT_EQ(got, verdict::BAD_PROFILE) << v;
  }
}

// Bit flips anywhere in a transaction are rejected, by the stateless check and by a pool
// that would accept the untouched transaction.
TEST(pq_payment, tampering_is_rejected)
{
  for (const std::string name : {"pilot.a8", "two.a8", "padded.a8", "capacity.a8", "standalone.a9"})
  {
    const std::vector<uint8_t> good = tx_from_file(name);
    pool_state pool(network::FAKECHAIN);
    seed_for(pool, good, 7);
    ASSERT_EQ(check(pool, good), verdict::OK) << name;
    const size_t proof_len = good[2 + 2584] | good[2 + 2585] << 8 | good[2 + 2586] << 16 | size_t(good[2 + 2587]) << 24;
    size_t tested = 0;
    auto flip = [&](size_t at, unsigned bit)
    {
      std::vector<uint8_t> bad = good;
      bad[at] ^= uint8_t(1u << bit);
      EXPECT_NE(stateless(network::FAKECHAIN, HF, bad), verdict::OK) << name << " byte " << at;
      EXPECT_NE(check(pool, bad), verdict::OK) << name << " byte " << at;
      ++tested;
    };
    // version and profile bytes, every bit
    for (size_t at = 0; at < 2; ++at)
      for (unsigned bit = 0; bit < 8; ++bit)
        flip(at, bit);
    // header: magic, network, context, root, tags, outputs, fee: every byte
    for (size_t at = 2; at < 2 + 208; ++at)
      flip(at, at % 8);
    // encrypted notes, length prefix
    for (size_t at = 2 + 208; at < 2 + 2588; at += 7)
      flip(at, at % 8);
    // proof
    for (size_t at = 2 + 2588; at < 2 + 2588 + proof_len; at += 211)
      flip(at, (at / 211) % 8);
    flip(2 + 2588 + proof_len - 1, 7);
    // padding
    for (size_t at = 2 + 2588 + proof_len; at < good.size(); at += 13)
      flip(at, at % 8);
    flip(good.size() - 1, 0);
    EXPECT_GT(tested, 700u);
    // The pool is unchanged by all of it and still accepts the original.
    EXPECT_EQ(pool.note_count(), 0u);
    EXPECT_EQ(pool.balance(), 7u);
    EXPECT_EQ(check(pool, good), verdict::OK) << name;
  }
}

// ---------------------------------------------------------------------------------
// Note tree
// ---------------------------------------------------------------------------------

// Roots after each of five deposits, from the lab's independent Python model
// (model.Tree with leaves H(opening, limbs(amount), 4)).
TEST(pq_pool, note_tree_matches_reference_model)
{
  const struct { const char *opening; uint64_t amount; const char *root; } vectors[] = {
    {"0100000000000000020000000000000003000000000000000400000000000000", 1000003, "c3fda389ce0f3fc6871526099e26393484d66d6fa9184ed91eb36d804518fe2b"},
    {"e903000000000000ea03000000000000eb03000000000000ec03000000000000", 2000006, "056111692e4177ceb4420bda104aa6498ea78eebf7732208c976c57f704e1d58"},
    {"d107000000000000d207000000000000d307000000000000d407000000000000", 3000009, "e4802154ba4ac91f172815333da056d65bc9048f03f342d33b9796b3e93a2585"},
    {"b90b000000000000ba0b000000000000bb0b000000000000bc0b000000000000", 4000012, "dd6ac068d1b88abe091ef987fbee91ea694de4dad2b90d5c447b62f79c8b3afb"},
    {"a10f000000000000a20f000000000000a30f000000000000a40f000000000000", 5000015, "d37ccea273434b72de98b4954a76c83741ae07ce4b5822708dfcd47252bca492"},
  };
  pool_state pool(network::FAKECHAIN);
  // empty tree: 32 levels of H(x, x) over the zero leaf
  digest node{};
  for (unsigned r = 0; r < pq::TREE_DEPTH; ++r)
  {
    digest parent;
    ASSERT_TRUE(pq::tree_parent(node, node, parent));
    node = parent;
  }
  EXPECT_EQ(pool.root(), node);
  EXPECT_TRUE(pool.is_anchor(node));

  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  uint64_t total = 0;
  for (const auto &v : vectors)
  {
    ASSERT_EQ(pool.add_deposit(from_hex(v.opening), v.amount), verdict::OK);
    EXPECT_EQ(pool.root(), from_hex(v.root));
    total += v.amount;
  }
  ASSERT_EQ(pool.end_block(), verdict::OK);
  EXPECT_EQ(pool.note_count(), 5u);
  EXPECT_EQ(pool.balance(), total);
}

// ---------------------------------------------------------------------------------
// Pool rules on a funded chain
// ---------------------------------------------------------------------------------

class pq_chain : public ::testing::TestWithParam<int> {};

TEST_P(pq_chain, deposit_pay_and_double_spend)
{
  const bool testnet = GetParam() == 1;
  const scenario &s = testnet ? TESTNET : CHAIN;
  const network net = testnet ? network::TESTNET : network::FAKECHAIN;
  const std::vector<uint8_t> pay = tx_from_file(s.frame);
  const std::vector<uint8_t> respend = tx_from_file(s.respend);

  pool_state pool(net);
  EXPECT_FALSE(testnet && pool.regtest_seed_anchor(from_hex(s.root_after_deposits), 1));
  // Nothing to spend yet: the payment's root is unknown.
  EXPECT_EQ(check(pool, pay), verdict::UNKNOWN_ANCHOR);

  // Block 1: the two deposits. The payment cannot ride in the same block, because the
  // root it was proven against only becomes an anchor when the block ends.
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  ASSERT_EQ(pool.add_deposit(from_hex(s.deposits[0].opening), s.deposits[0].amount), verdict::OK);
  ASSERT_EQ(pool.add_deposit(from_hex(s.deposits[1].opening), s.deposits[1].amount), verdict::OK);
  EXPECT_EQ(pool.root(), from_hex(s.root_after_deposits));
  EXPECT_EQ(add(pool, pay), verdict::UNKNOWN_ANCHOR);
  ASSERT_EQ(pool.end_block(), verdict::OK);
  EXPECT_EQ(pool.balance(), 108u);
  EXPECT_EQ(pool.note_count(), 2u);
  EXPECT_TRUE(pool.is_anchor(from_hex(s.root_after_deposits)));

  // Both payments are admissible now; they conflict with each other.
  EXPECT_EQ(check(pool, pay), verdict::OK);
  EXPECT_EQ(check(pool, respend), verdict::OK);
  // No state change outside a block.
  EXPECT_EQ(add(pool, pay), verdict::NO_BLOCK);

  // Block 2: the payment.
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  uint64_t fee = 0;
  ASSERT_EQ(add(pool, pay, &fee), verdict::OK);
  EXPECT_EQ(fee, s.fee);
  // In the same block: the same transaction again, and the conflicting one.
  EXPECT_EQ(add(pool, pay), verdict::DOUBLE_SPEND);
  EXPECT_EQ(add(pool, respend), verdict::DOUBLE_SPEND);
  ASSERT_EQ(pool.end_block(), verdict::OK);

  EXPECT_EQ(pool.balance(), 101u);
  EXPECT_EQ(pool.note_count(), 4u);
  for (const char *tag : s.tags)
    EXPECT_TRUE(pool.is_spent(from_hex(tag)));
  for (const char *out : s.outputs)
    EXPECT_TRUE(pool.has_note(from_hex(out)));
  EXPECT_NE(pool.root(), from_hex(s.root_after_deposits));

  // Later blocks: still a double spend, for the pool check and for a block.
  EXPECT_EQ(check(pool, pay), verdict::DOUBLE_SPEND);
  EXPECT_EQ(check(pool, respend), verdict::DOUBLE_SPEND);
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  EXPECT_EQ(add(pool, respend), verdict::DOUBLE_SPEND);
  EXPECT_EQ(add(pool, pay), verdict::DOUBLE_SPEND);
  ASSERT_EQ(pool.end_block(), verdict::OK);
  EXPECT_EQ(pool.balance(), 101u);
  EXPECT_EQ(pool.note_count(), 4u);

  // Reorganisation: disconnect back to the deposits and connect the other payment.
  ASSERT_TRUE(pool.pop_block());
  ASSERT_TRUE(pool.pop_block());
  EXPECT_EQ(pool.balance(), 108u);
  EXPECT_EQ(pool.note_count(), 2u);
  EXPECT_EQ(pool.root(), from_hex(s.root_after_deposits));
  for (const char *tag : s.tags)
    EXPECT_FALSE(pool.is_spent(from_hex(tag)));
  for (const char *out : s.outputs)
    EXPECT_FALSE(pool.has_note(from_hex(out)));
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  ASSERT_EQ(add(pool, respend), verdict::OK);
  EXPECT_EQ(add(pool, pay), verdict::DOUBLE_SPEND);
  ASSERT_EQ(pool.end_block(), verdict::OK);
  EXPECT_EQ(pool.balance(), 101u);

  // Disconnect everything: an empty pool again.
  ASSERT_TRUE(pool.pop_block());
  ASSERT_TRUE(pool.pop_block());
  EXPECT_FALSE(pool.pop_block());
  EXPECT_EQ(pool.balance(), 0u);
  EXPECT_EQ(pool.note_count(), 0u);
  EXPECT_EQ(pool.blocks(), 0u);
  EXPECT_FALSE(pool.is_anchor(from_hex(s.root_after_deposits)));
  EXPECT_EQ(check(pool, pay), verdict::UNKNOWN_ANCHOR);
}

INSTANTIATE_TEST_SUITE_P(networks, pq_chain, ::testing::Values(0, 1));

TEST(pq_pool, abort_block_changes_nothing)
{
  pool_state pool(network::FAKECHAIN);
  fund(pool, CHAIN);
  const digest root = pool.root();
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  ASSERT_EQ(add(pool, tx_from_file(CHAIN.frame)), verdict::OK);
  ASSERT_EQ(pool.add_deposit(from_hex(TESTNET.deposits[0].opening), 5), verdict::OK);
  EXPECT_EQ(pool.note_count(), 5u);
  EXPECT_EQ(pool.balance(), 106u);
  EXPECT_EQ(pool.begin_block(HF), verdict::NO_BLOCK);
  EXPECT_FALSE(pool.pop_block());
  pool.abort_block();
  EXPECT_FALSE(pool.in_block());
  EXPECT_EQ(pool.note_count(), 2u);
  EXPECT_EQ(pool.balance(), 108u);
  EXPECT_EQ(pool.root(), root);
  EXPECT_EQ(pool.blocks(), 1u);
  EXPECT_FALSE(pool.is_spent(from_hex(CHAIN.tags[0])));
  EXPECT_EQ(check(pool, tx_from_file(CHAIN.frame)), verdict::OK);
}

TEST(pq_pool, anchor_window)
{
  pool_state pool(network::FAKECHAIN);
  fund(pool, CHAIN);
  const std::vector<uint8_t> pay = tx_from_file(CHAIN.frame);
  const digest anchor = from_hex(CHAIN.root_after_deposits);
  // While the tree does not change, every block ends on the same root.
  for (size_t i = 0; i < 2 * pq::ANCHOR_WINDOW; ++i)
    empty_block(pool);
  EXPECT_EQ(check(pool, pay), verdict::OK);
  // A further deposit changes the root. The old root stays valid for the rest of the
  // window and not one block longer.
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  ASSERT_EQ(pool.add_deposit(from_hex(TESTNET.deposits[0].opening), 5), verdict::OK);
  ASSERT_EQ(pool.end_block(), verdict::OK);
  for (size_t i = 0; i + 1 < pq::ANCHOR_WINDOW; ++i)
  {
    ASSERT_TRUE(pool.is_anchor(anchor)) << i;
    empty_block(pool);
  }
  EXPECT_FALSE(pool.is_anchor(anchor));
  EXPECT_EQ(check(pool, pay), verdict::UNKNOWN_ANCHOR);
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  EXPECT_EQ(add(pool, pay), verdict::UNKNOWN_ANCHOR);
  ASSERT_EQ(pool.end_block(), verdict::OK);
  // Disconnecting blocks brings the anchor back.
  ASSERT_TRUE(pool.pop_block());
  ASSERT_TRUE(pool.pop_block());
  EXPECT_TRUE(pool.is_anchor(anchor));
  EXPECT_EQ(check(pool, pay), verdict::OK);
}

// ---------------------------------------------------------------------------------
// Turnstile
// ---------------------------------------------------------------------------------

TEST(pq_pool, balance_cannot_go_negative)
{
  const std::vector<uint8_t> pay = tx_from_file("pilot.a8"); // fee 7
  {
    pool_state pool(network::FAKECHAIN);
    seed_for(pool, pay, 6);
    EXPECT_EQ(check(pool, pay), verdict::POOL_UNDERFLOW);
    ASSERT_EQ(pool.begin_block(HF), verdict::OK);
    EXPECT_EQ(add(pool, pay), verdict::POOL_UNDERFLOW);
    ASSERT_EQ(pool.end_block(), verdict::OK);
    EXPECT_EQ(pool.balance(), 6u);
    EXPECT_EQ(pool.note_count(), 0u);
  }
  {
    pool_state pool(network::FAKECHAIN);
    seed_for(pool, pay, 7);
    ASSERT_EQ(pool.begin_block(HF), verdict::OK);
    uint64_t fee = 0;
    EXPECT_EQ(add(pool, pay, &fee), verdict::OK);
    ASSERT_EQ(pool.end_block(), verdict::OK);
    EXPECT_EQ(fee, 7u);
    EXPECT_EQ(pool.balance(), 0u);
    EXPECT_EQ(pool.note_count(), 2u);
    // An empty pool pays no further fee.
    const std::vector<uint8_t> other = tx_from_file("two.a8");
    pq::payment p;
    ASSERT_EQ(stateless(network::FAKECHAIN, HF, other, &p), verdict::OK);
    EXPECT_FALSE(pool.regtest_seed_anchor(p.anchor, 0)); // seeding is for a fresh pool only
    EXPECT_EQ(check(pool, other), verdict::UNKNOWN_ANCHOR);
  }
  {
    // Fees of several payments are taken one after the other.
    pool_state pool(network::FAKECHAIN);
    const std::vector<uint8_t> second = tx_from_file("two.a8");
    seed_for(pool, pay, 7);
    seed_for(pool, second, 6);
    ASSERT_EQ(pool.begin_block(HF), verdict::OK);
    EXPECT_EQ(add(pool, pay), verdict::OK);
    EXPECT_EQ(add(pool, second), verdict::POOL_UNDERFLOW);
    ASSERT_EQ(pool.end_block(), verdict::OK);
    EXPECT_EQ(pool.balance(), 6u);
  }
}

TEST(pq_pool, deposit_rules)
{
  pool_state pool(network::FAKECHAIN);
  const digest opening = from_hex(CHAIN.deposits[0].opening);
  EXPECT_EQ(pool.add_deposit(opening, 61), verdict::NO_BLOCK);
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  EXPECT_EQ(pool.add_deposit(opening, 0), verdict::BAD_AMOUNT);
  digest bad;
  bad.fill(0xFF); // not canonical field elements
  EXPECT_EQ(pool.add_deposit(bad, 61), verdict::BAD_AMOUNT);
  ASSERT_EQ(pool.add_deposit(opening, 61), verdict::OK);
  // The same note twice is refused; the same opening with another amount is another note.
  EXPECT_EQ(pool.add_deposit(opening, 61), verdict::DUPLICATE_OUTPUT);
  EXPECT_EQ(pool.add_deposit(opening, UINT64_MAX), verdict::POOL_OVERFLOW);
  ASSERT_EQ(pool.add_deposit(opening, UINT64_MAX - 61), verdict::OK);
  EXPECT_EQ(pool.balance(), UINT64_MAX);
  EXPECT_EQ(pool.add_deposit(opening, 1), verdict::POOL_OVERFLOW);
  ASSERT_EQ(pool.end_block(), verdict::OK);
  EXPECT_EQ(pool.note_count(), 2u);
}

TEST(pq_pool, lab_frames_accepted_once)
{
  for (const std::string name : {"pilot.a8", "two.a8", "padded.a8", "capacity.a8", "standalone.a9"})
  {
    const std::vector<uint8_t> blob = tx_from_file(name);
    pool_state pool(network::FAKECHAIN);
    // Not an anchor: a valid proof alone is not enough.
    EXPECT_EQ(check(pool, blob), verdict::UNKNOWN_ANCHOR) << name;
    seed_for(pool, blob, 100);
    ASSERT_EQ(pool.begin_block(HF), verdict::OK);
    uint64_t fee = 0;
    EXPECT_EQ(add(pool, blob, &fee), verdict::OK) << name;
    EXPECT_EQ(add(pool, blob), verdict::DOUBLE_SPEND) << name;
    ASSERT_EQ(pool.end_block(), verdict::OK);
    EXPECT_EQ(fee, 7u);
    EXPECT_EQ(pool.balance(), 93u);
    EXPECT_EQ(pool.note_count(), 2u);
    EXPECT_EQ(check(pool, blob), verdict::DOUBLE_SPEND) << name;
  }
}

// A commitment that is already a leaf cannot be created again, even by a payment with
// unused tags, a known root and a valid proof. chain-dupout.a8 spends two other notes
// into the output commitments of chain.a8.
TEST(pq_pool, duplicate_output_is_rejected)
{
  const std::vector<uint8_t> pay = tx_from_file(CHAIN.frame);
  const std::vector<uint8_t> dup = tx_from_file("chain-dupout.a8");
  pq::payment first, second;
  ASSERT_EQ(stateless(network::FAKECHAIN, HF, pay, &first), verdict::OK);
  ASSERT_EQ(stateless(network::FAKECHAIN, HF, dup, &second), verdict::OK);
  ASSERT_EQ(first.outputs, second.outputs);
  ASSERT_NE(first.tags[0], second.tags[0]);
  ASSERT_NE(first.tags[1], second.tags[1]);
  ASSERT_NE(first.anchor, second.anchor);

  pool_state pool(network::FAKECHAIN);
  ASSERT_TRUE(pool.regtest_seed_anchor(second.anchor, 108));
  fund(pool, CHAIN);
  // Before the first payment the second is acceptable on its own.
  EXPECT_EQ(check(pool, dup), verdict::OK);
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  ASSERT_EQ(add(pool, pay), verdict::OK);
  // Same block, and later blocks.
  EXPECT_EQ(add(pool, dup), verdict::DUPLICATE_OUTPUT);
  ASSERT_EQ(pool.end_block(), verdict::OK);
  EXPECT_EQ(check(pool, dup), verdict::DUPLICATE_OUTPUT);
  EXPECT_FALSE(pool.is_spent(second.tags[0]));
  EXPECT_EQ(pool.note_count(), 4u);
  // The other order: the second first, then the original is the duplicate.
  ASSERT_TRUE(pool.pop_block());
  ASSERT_EQ(pool.begin_block(HF), verdict::OK);
  ASSERT_EQ(add(pool, dup), verdict::OK);
  EXPECT_EQ(add(pool, pay), verdict::DUPLICATE_OUTPUT);
  ASSERT_EQ(pool.end_block(), verdict::OK);
}
