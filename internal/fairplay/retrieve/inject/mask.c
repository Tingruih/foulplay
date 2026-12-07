/* mask.c — see mask.h. Pure byte math; no external dependencies. */
#include "mask.h"

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* The container tags that have children (mirrors credential.c atom_container
 * and keybag_unmask.py CONTAINERS). */
static int is_container(const uint8_t tag[4]) {
    static const char tags[6][4] = {
        {'s', 'e', 'a', 'n'}, {'g', 'r', 'u', 'p'}, {'h', 'e', 'a', 'd'},
        {'u', 's', 'e', 'r'}, {'k', 'e', 'y', ' '}, {'t', 'a', 'i', 'l'},
    };
    for (int i = 0; i < 6; i++) {
        int j = 0;
        while (j < 4 && tag[j] == (uint8_t)tags[i][j]) {
            j++;
        }
        if (j == 4) {
            return 1;
        }
    }
    return 0;
}

/* Plaintext byte at absolute offset i, computed lazily from masked ^ M. */
static uint8_t pt(const uint8_t *masked, const uint8_t m[16], size_t i) {
    return (uint8_t)(masked[i] ^ m[i & 15]);
}

/* Validate the atom tree over plaintext[start, end). 20-byte atom header:
 * [be32 size][4-byte tag][12 bytes]; container children begin at +20. Matches
 * credential.c scan_atoms and keybag_unmask.py walk(). */
static int walk(const uint8_t *masked, const uint8_t m[16], size_t start, size_t end, unsigned depth) {
    if (depth > 16) {
        return 0;
    }
    size_t at = start;
    while (at < end) {
        if (at + 20 > end) {
            return 0;
        }
        uint8_t header[8];
        for (int i = 0; i < 8; i++) {
            header[i] = pt(masked, m, at + (size_t)i);
        }
        uint32_t size = be32(header);
        if (size < 20 || size > end - at) {
            return 0;
        }
        for (int i = 4; i < 8; i++) {
            if (header[i] < 32 || header[i] >= 127) {
                return 0;
            }
        }
        if (is_container(header + 4) && !walk(masked, m, at + 20, at + size, depth + 1)) {
            return 0;
        }
        at += size;
    }
    return 1;
}

int mask_keybag_shape(const uint8_t *block, size_t len) {
    if (!block || len < 40) {
        return 0;
    }
    /* All three use positions that share a mask lane, so M cancels:
     *   'sean' at pt[16:20], pad at pt[0:4]           (lanes 0..3)
     *   vers size 0x00000018 at pt[32:36], pad pt[0:4] (lanes 0..3)
     *   'vers' at pt[36:40], pad at pt[4:8]            (lanes 4..7) */
    static const uint8_t sean[4] = {'s', 'e', 'a', 'n'};
    static const uint8_t vers[4] = {'v', 'e', 'r', 's'};
    static const uint8_t vsz[4] = {0x00, 0x00, 0x00, 0x18};
    for (int i = 0; i < 4; i++) {
        if ((uint8_t)(block[16 + i] ^ block[i]) != sean[i]) {
            return 0;
        }
        if ((uint8_t)(block[32 + i] ^ block[i]) != vsz[i]) {
            return 0;
        }
        if ((uint8_t)(block[36 + i] ^ block[4 + i]) != vers[i]) {
            return 0;
        }
    }
    return 1;
}

int mask_derive(const uint8_t *masked, size_t len, uint8_t out_mask[16], uint32_t *out_size) {
    if (!masked || len < 32) {
        return 0;
    }
    int found = 0;
    uint8_t best[16];
    uint32_t best_size = 0;

    /* M[0:12] = masked[0:12] (plaintext there is zero). M[12:16] =
     * masked[12:16] ^ be32(size). The real size is the LARGEST whose unmasked
     * buffer parses fully: 0x14 (empty payload) passes trivially, too-large
     * runs into the zero padding, too-small truncates an atom. */
    for (uint32_t size = 20; size + 12 <= len; size++) {
        uint8_t m[16];
        for (int i = 0; i < 12; i++) {
            m[i] = masked[i];
        }
        m[12] = (uint8_t)(masked[12] ^ (uint8_t)(size >> 24));
        m[13] = (uint8_t)(masked[13] ^ (uint8_t)(size >> 16));
        m[14] = (uint8_t)(masked[14] ^ (uint8_t)(size >> 8));
        m[15] = (uint8_t)(masked[15] ^ (uint8_t)size);

        if (pt(masked, m, 16) != 's' || pt(masked, m, 17) != 'e' ||
            pt(masked, m, 18) != 'a' || pt(masked, m, 19) != 'n') {
            continue;
        }
        if (walk(masked, m, 12, 12 + (size_t)size, 0)) {
            for (int i = 0; i < 16; i++) {
                best[i] = m[i];
            }
            best_size = size;
            found = 1;
        }
    }

    if (found) {
        if (out_mask) {
            for (int i = 0; i < 16; i++) {
                out_mask[i] = best[i];
            }
        }
        if (out_size) {
            *out_size = best_size;
        }
    }
    return found;
}

int mask_unmask(const uint8_t *masked, size_t len, uint8_t *out_plain, uint8_t out_mask[16]) {
    uint8_t m[16];
    if (!out_plain || !mask_derive(masked, len, m, NULL)) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        out_plain[i] = (uint8_t)(masked[i] ^ m[i & 15]);
    }
    /* Final guard: 12 zero bytes + 'sean' (walk already passed in derive). */
    for (int i = 0; i < 12; i++) {
        if (out_plain[i] != 0) {
            return 0;
        }
    }
    if (out_plain[16] != 's' || out_plain[17] != 'e' || out_plain[18] != 'a' || out_plain[19] != 'n') {
        return 0;
    }
    if (out_mask) {
        for (int i = 0; i < 16; i++) {
            out_mask[i] = m[i];
        }
    }
    return 1;
}
