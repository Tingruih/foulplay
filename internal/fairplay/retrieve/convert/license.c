/* license.c — see license.h. Clean reimplementation of scan_atoms/select. */
#include "license.h"

#include <string.h>

static int is_container(const uint8_t tag[4]) {
    static const char tags[6][4] = {
        {'s', 'e', 'a', 'n'}, {'g', 'r', 'u', 'p'}, {'h', 'e', 'a', 'd'},
        {'u', 's', 'e', 'r'}, {'k', 'e', 'y', ' '}, {'t', 'a', 'i', 'l'},
    };
    for (int i = 0; i < 6; i++) {
        if (!memcmp(tag, tags[i], 4)) {
            return 1;
        }
    }
    return 0;
}

/* Recursively walk [start, end). `in_user`/`in_key` track whether we are inside
 * the user / key that the SINF ids selected, so session/scra attach to the
 * chosen user and value to the chosen key. Returns -1 on a malformed tree. */
static int scan(const Bytes clear, size_t start, size_t end, const uint8_t account[4],
                const uint8_t index[4], Selection *found, int in_user, int in_key, unsigned depth) {
    if (depth > 16 || start > end || end > clear.size) {
        return -1;
    }

    size_t at = start;
    while (at < end) {
        if (at + 20 > end) {
            return -1;
        }
        const uint8_t *node = clear.data + at;
        uint32_t size = fp_be32(node);
        if (size < 20 || size > end - at) {
            return -1;
        }
        for (int i = 4; i < 8; i++) {
            if (node[i] < 32 || node[i] >= 127) {
                return -1;
            }
        }

        int user = in_user, key = in_key;
        const uint8_t *payload = node + 20;
        size_t payload_size = size - 20;
        if (!memcmp(node + 4, "user", 4)) {
            user = !memcmp(node + 8, account, 4);
            key = 0;
            if (user) {
                found->users++;
            }
        } else if (!memcmp(node + 4, "key ", 4)) {
            key = user && !memcmp(node + 8, index, 4);
            if (key) {
                found->keys++;
            }
        } else if (user && !memcmp(node + 4, "sess", 4)) {
            if (payload_size != 256) {
                return -1;
            }
            found->session = payload;
            found->sessions++;
        } else if (user && !memcmp(node + 4, "scra", 4)) {
            if (payload_size != 49) {
                return -1;
            }
            found->scra = payload;
            found->scras++;
        } else if (key && !memcmp(node + 4, "valu", 4)) {
            if (payload_size != 16) {
                return -1;
            }
            found->value = payload;
            found->values++;
        }

        if (is_container(node + 4) && scan(clear, at + 20, at + size, account, index, found, user, key, depth + 1)) {
            return -1;
        }
        at += size;
    }

    return 0;
}

int license_select(const Bytes clear, const Bytes sinf, Selection *selected) {
    Bytes account = {0}, index = {0};
    if (sinf_field(sinf, "user", &account) || sinf_field(sinf, "key ", &index) ||
        account.size != 4 || index.size != 4 || clear.size < 32 ||
        memcmp(clear.data, "\0\0\0\0\0\0\0\0\0\0\0\0", 12)) {
        return -1;
    }

    uint32_t size = fp_be32(clear.data + 12);
    if (size < 20 || size > clear.size - 12) {
        return -1;
    }

    memset(selected, 0, sizeof(*selected));
    if (scan(clear, 12, 12 + (size_t)size, account.data, index.data, selected, 0, 0, 0)) {
        return -1;
    }

    return selected->users == 1 && selected->keys == 1 && selected->sessions == 1 &&
                   selected->scras == 1 && selected->values == 1
               ? 0
               : -1;
}
