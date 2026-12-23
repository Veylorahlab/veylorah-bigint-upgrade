/* Copyright (c) 2026, The Veylorah Project
 *
 * C interface of the veylorah_pq crate: verifier for the post-quantum (experimental,
 * testnet only) payment frame. See src/lib.rs and docs/pq-testnet.md.
 *
 * Every function returns VEY_PQ_OK (0) on success and one of the codes below otherwise.
 * None of them aborts or unwinds on malformed input, and none writes to its output
 * unless it returns VEY_PQ_OK. They may be called from any thread.
 */
#ifndef VEYLORAH_PQ_H
#define VEYLORAH_PQ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VEY_PQ_PROFILE_A8 8 /* 49,152-byte frame, default */
#define VEY_PQ_PROFILE_A9 9 /* 44,544-byte frame, experimental */

#define VEY_PQ_FRAME_LEN_A8 49152
#define VEY_PQ_FRAME_LEN_A9 44544
#define VEY_PQ_NETWORK_TAG_LEN 8
#define VEY_PQ_DIGEST_LEN 32

#define VEY_PQ_OK 0
#define VEY_PQ_REJECT_ARGUMENT 1 /* unknown profile or null pointer */
#define VEY_PQ_REJECT_LENGTH 2   /* not exactly the profile's frame length */
#define VEY_PQ_REJECT_HEADER 3   /* magic, network tag, length prefix, padding or public value */
#define VEY_PQ_REJECT_ENCODING 4 /* proof bytes are not the canonical encoding */
#define VEY_PQ_REJECT_PROOF 5    /* proof does not verify against the header */
#define VEY_PQ_REJECT_INTERNAL 6 /* verifier failed internally; treat as invalid */

/* Public values of a frame. Digests are four little-endian u64 field elements. */
typedef struct vey_pq_public
{
  uint8_t root[VEY_PQ_DIGEST_LEN];       /* note-tree root the inputs are proven against */
  uint8_t tags[2][VEY_PQ_DIGEST_LEN];    /* spent tags, input order; both are spent */
  uint8_t outputs[2][VEY_PQ_DIGEST_LEN]; /* payment commitment, then change commitment */
  uint64_t fee;                          /* public fee, atomic units */
} vey_pq_public;

/* Exact frame length for a profile byte, 0 if the profile is unknown. */
size_t vey_pq_frame_len(uint8_t profile);

/* Header checks only (length, magic, network tag, length prefix, zero padding, canonical
 * values, distinct tags, distinct outputs). Fills *out. Does NOT check the proof. */
int32_t vey_pq_parse_public(uint8_t profile, const uint8_t network[VEY_PQ_NETWORK_TAG_LEN],
                            const uint8_t *frame, size_t len, vey_pq_public *out);

/* Full verification. VEY_PQ_OK only if the frame has the exact length of the profile,
 * carries the network tag, is canonically encoded and its proof verifies. out may be NULL.
 *
 * A valid proof does not show that the root is a recent chain root, that the tags are
 * unspent or that the outputs are new. The caller must check all three. */
int32_t vey_pq_verify(uint8_t profile, const uint8_t network[VEY_PQ_NETWORK_TAG_LEN],
                      const uint8_t *frame, size_t len, vey_pq_public *out);

/* out = parent of two note-tree nodes. Fails if either input is not canonical. */
int32_t vey_pq_tree_parent(const uint8_t left[VEY_PQ_DIGEST_LEN],
                           const uint8_t right[VEY_PQ_DIGEST_LEN],
                           uint8_t out[VEY_PQ_DIGEST_LEN]);

/* out = leaf of a note whose amount is public. Fails if the opening is not canonical. */
int32_t vey_pq_note_leaf(const uint8_t opening[VEY_PQ_DIGEST_LEN], uint64_t amount,
                         uint8_t out[VEY_PQ_DIGEST_LEN]);

/* Start-up check of the library as built and linked: VEY_PQ_OK if an internal failure of
 * the verifier is caught and reported as a rejection. Call once before enabling PQ
 * payments; do not enable them if it returns anything else. */
int32_t vey_pq_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* VEYLORAH_PQ_H */
