/* license.h — select the licence records from the plaintext keybag.
 *
 * DESIGN.md section 4.3. The plaintext keybag is an atom tree
 * (sean > grup > {head, user x N}, tail) with a 20-byte atom header
 * [be32 size][4-byte tag][12 bytes], payload at +20, the tree starting at
 * offset 12 (after the 12 zero pad bytes). Given a SINF's 'user'/'key ' ids we
 * select exactly one user and key and extract the session, scra and value.
 */
#ifndef FAIRPLAY_RETRIEVE_LICENSE_H
#define FAIRPLAY_RETRIEVE_LICENSE_H

#include "sinf.h"

typedef struct {
    const uint8_t *session; /* 256 bytes */
    const uint8_t *scra;    /* 49 bytes  */
    const uint8_t *value;   /* 16 bytes  */
    unsigned users, keys, sessions, scras, values;
} Selection;

/* Validates the plaintext keybag shape, walks it, and selects by SINF ids.
 * Returns 0 only when exactly one of each record was found. The pointers in
 * `selected` reference bytes inside `clear`. */
int license_select(const Bytes clear, const Bytes sinf, Selection *selected);

#endif
