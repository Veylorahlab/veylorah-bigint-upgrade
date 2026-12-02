// Copyright (c) 2026, The Veylorah Project
//
// C ABI of the Veylorah FCMP++ multisig module (src/fcmp_pp/fcmp_pp_rust/src/msig.rs).
// FROST threshold signing of FCMP++ SA/L proofs for legacy-format (cryptonote kex) multisig
// accounts, using the unmodified upstream monero-oxide SalLegacyAlgorithm.
//
// All functions are stateless and return 0 on success or a negative FCMP_PP_MSIG_E_* code.
// Every secret output (serialized keys, nonce seeds) must be wiped by the caller after use.
//
// Nonce rule (enforced by the wallet, see docs/veylorah/MULTISIG-STATUS.md): a seed returned by
// fcmp_pp_msig_sal_preprocess is single use. The wallet erases it, and persists the erasure, before
// it releases a share or a completed SA/L proof computed from it. The FFI additionally binds every
// seed to (signable tx hash, re-randomized output, y, offset group key, participant index): a seed
// replayed for anything else yields a different preprocess and is refused with
// FCMP_PP_MSIG_E_PREPROCESS_MISMATCH.

#pragma once

#include <stddef.h>
#include <stdint.h>

#define FCMP_PP_MSIG_PREPROCESS_SIZE 256
#define FCMP_PP_MSIG_SHARE_SIZE 32
#define FCMP_PP_MSIG_SEED_SIZE 32
#define FCMP_PP_MSIG_MAX_SIGNERS 16

#define FCMP_PP_MSIG_E_OK 0
#define FCMP_PP_MSIG_E_NULL (-1)
#define FCMP_PP_MSIG_E_PARAMS (-2)
#define FCMP_PP_MSIG_E_ENCODING (-3)
#define FCMP_PP_MSIG_E_SHARE_SET (-4)
#define FCMP_PP_MSIG_E_GROUP_KEY (-5)
#define FCMP_PP_MSIG_E_OWN_SHARES (-6)
#define FCMP_PP_MSIG_E_KEYS (-7)
#define FCMP_PP_MSIG_E_BUFFER (-8)
#define FCMP_PP_MSIG_E_OPENING (-9)
#define FCMP_PP_MSIG_E_PREPROCESS_MISMATCH (-10)
#define FCMP_PP_MSIG_E_FROST (-11)
#define FCMP_PP_MSIG_E_INVALID_SHARE (-12)
#define FCMP_PP_MSIG_E_SIGNING_SET (-13)

#ifdef __cplusplus
extern "C" {
#endif

/// Size of serialized threshold keys for n signers.
uintptr_t fcmp_pp_msig_keys_size(uint16_t n);
uintptr_t fcmp_pp_msig_preprocess_size(void);

/**
 * Convert cryptonote multisig key shares (replicated additive shares s_E) into threshold keys.
 * held_secrets: n_held * 32 bytes, the local account's multisig private keys
 * share_pubkeys: n_shares * 32 bytes, S_E = s_E G for every share of the account (C(n, t-1) shares)
 * holder_masks: n_shares masks; bit (j-1) set iff signer j (1-based, sorted signer order) holds S_E
 * expected_group_key: the account's multisig spend public key K_s (must equal sum S_E)
 * keys_out: receives serialized threshold keys (SECRET), *keys_out_len its length
 */
int fcmp_pp_msig_keys_from_replicated(uint16_t threshold,
    uint16_t n,
    uint16_t my_index,
    const uint8_t *held_secrets,
    uintptr_t n_held,
    const uint8_t *share_pubkeys,
    const uint32_t *holder_masks,
    uintptr_t n_shares,
    const uint8_t expected_group_key[32],
    uint8_t *keys_out,
    uintptr_t keys_out_cap,
    uintptr_t *keys_out_len);

/// Validate serialized keys and read (t, n, own index, group key).
int fcmp_pp_msig_keys_info(const uint8_t *keys,
    uintptr_t keys_len,
    uint16_t *t_out,
    uint16_t *n_out,
    uint16_t *i_out,
    uint8_t group_key_out[32]);

/**
 * Session parameters shared by the three calls below:
 * offset: x - k_s for the spent output (derivable from the view key), 32-byte scalar
 * signable_tx_hash: FCMP++ signable transaction hash
 * rerandomized_output: FcmpRerandomizedOutputCompressed (8*32 bytes)
 * y: T-component opening of the output (0 for pre-Carrot outputs)
 * The opening O = (K_s + offset) G + y T is checked against the re-randomized output first.
 */

/// Round 1: preprocess_out receives FCMP_PP_MSIG_PREPROCESS_SIZE bytes (public), seed_out 32 bytes
/// (SECRET, single use).
int fcmp_pp_msig_sal_preprocess(const uint8_t *keys,
    uintptr_t keys_len,
    const uint8_t offset[32],
    const uint8_t signable_tx_hash[32],
    const uint8_t rerandomized_output[256],
    const uint8_t y[32],
    uint8_t preprocess_out[FCMP_PP_MSIG_PREPROCESS_SIZE],
    uint8_t seed_out[32]);

/// Round 2: share_out receives this signer's share. other_preprocesses: n_others *
/// FCMP_PP_MSIG_PREPROCESS_SIZE bytes in the order of other_indices (1-based participant indices).
/// n_others + 1 must equal the threshold.
int fcmp_pp_msig_sal_sign(const uint8_t *keys,
    uintptr_t keys_len,
    const uint8_t offset[32],
    const uint8_t signable_tx_hash[32],
    const uint8_t rerandomized_output[256],
    const uint8_t y[32],
    const uint8_t seed[32],
    const uint8_t own_preprocess[FCMP_PP_MSIG_PREPROCESS_SIZE],
    uintptr_t n_others,
    const uint16_t *other_indices,
    const uint8_t *other_preprocesses,
    uint8_t share_out[32]);

/// Aggregation: verifies all other shares (FCMP_PP_MSIG_E_INVALID_SHARE + *blamed_out on failure)
/// and the final SA/L. sal_proof_out: 12*32 bytes; key_image_out: L = x Hp(O).
int fcmp_pp_msig_sal_complete(const uint8_t *keys,
    uintptr_t keys_len,
    const uint8_t offset[32],
    const uint8_t signable_tx_hash[32],
    const uint8_t rerandomized_output[256],
    const uint8_t y[32],
    const uint8_t seed[32],
    const uint8_t own_preprocess[FCMP_PP_MSIG_PREPROCESS_SIZE],
    uintptr_t n_others,
    const uint16_t *other_indices,
    const uint8_t *other_preprocesses,
    const uint8_t *other_shares,
    uint8_t sal_proof_out[384],
    uint8_t key_image_out[32],
    uint16_t *blamed_out);

#ifdef __cplusplus
} //extern "C"
#endif
