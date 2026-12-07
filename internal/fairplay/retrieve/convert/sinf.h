/* sinf.h — SINF (the SC_Info sinf box) parsing and shared byte helpers.
 *
 * DESIGN.md section 4.2. The SINF is an atom container: a top-level 'sinf' box
 * wrapping an 'schi' box that holds the leaf records. We only need the 'user'
 * and 'key ' selector ids (4 bytes each) and, for the host pipeline, the 'priv'
 * record size check. 'priv' itself is decrypted on the Mac, not here.
 *
 * SINF atoms use an 8-byte header [be32 size][4-byte tag]; this is a different
 * layout from the keybag's 20-byte atom header (see license.c).
 */
#ifndef FAIRPLAY_RETRIEVE_SINF_H
#define FAIRPLAY_RETRIEVE_SINF_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *data;
    size_t size;
} Bytes;

static inline uint32_t fp_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static inline uint32_t fp_le32(const uint8_t *p) {
    return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0];
}

/* Find the single `tag` leaf inside the SINF's schi box. On success points
 * `field` at the payload (inside sinf.data, not copied) and returns 0. Returns
 * -1 if the SINF is malformed or the tag is absent or appears more than once. */
int sinf_field(const Bytes sinf, const char tag[4], Bytes *field);

#endif
