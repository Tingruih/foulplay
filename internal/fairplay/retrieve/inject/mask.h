/* mask.h — fairplayd 18.6.2 output-mask derivation and keybag unmasking.
 *
 * DESIGN.md sections 1, 3.2 and 3.3. This is the single self-contained,
 * dependency-free unit required by the design: it links into the arm64e inject
 * dylib. No
 * IOKit, no CommonCrypto, no malloc -- just byte math over caller buffers, so
 * it is safe to call from a signal/hunt context.
 *
 * fairplayd decrypts the uid-layer in place with a white-box AES-CBC and stores
 * the plaintext XORed with one fixed 16-byte value M that repeats every block.
 * We never hard-code M: the plaintext keybag begins with 12 zero bytes followed
 * by a big-endian atom size and the tag 'sean', which pins M once the true size
 * is found (the largest size whose unmasked buffer parses as a complete atom
 * tree).
 */
#ifndef FAIRPLAY_RETRIEVE_MASK_H
#define FAIRPLAY_RETRIEVE_MASK_H

#include <stddef.h>
#include <stdint.h>

/* Does `block` (at least 40 bytes) look like the head of a masked OR plaintext
 * keybag? Uses only XOR relations between positions that share a mask lane, so
 * it needs no knowledge of M and is correct when M is zero (older, unmasked
 * builds). Checks the 12 known-plaintext bytes: 'sean', 'vers' and the vers
 * atom size. Returns 1 on match, 0 otherwise. (DESIGN 3.3) */
int mask_keybag_shape(const uint8_t *block, size_t len);

/* Derive M from a masked capture. `len` must be the full keybag length. On
 * success writes the 16-byte mask and the recovered atom size and returns 1.
 * Returns 0 if no 'sean'-consistent, fully-parsing mask exists. Pure. */
int mask_derive(const uint8_t *masked, size_t len, uint8_t out_mask[16], uint32_t *out_size);

/* Unmask into out_plain (len bytes, caller-owned): derive M, XOR, and verify
 * the atom tree. Returns 1 only when the result is a valid plaintext keybag
 * (12 zero bytes, 'sean', PARSE OK). If out_mask is non-NULL it receives the
 * derived M. Pure. */
int mask_unmask(const uint8_t *masked, size_t len, uint8_t *out_plain, uint8_t out_mask[16]);

#endif
