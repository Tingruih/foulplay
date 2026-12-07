/* sinf.c — see sinf.h. Clean reimplementation of the SINF schi walk. */
#include "sinf.h"

#include <string.h>

int sinf_field(const Bytes sinf, const char tag[4], Bytes *field) {
    if (!sinf.data || sinf.size < 16 || fp_be32(sinf.data) != sinf.size ||
        memcmp(sinf.data + 4, "sinf", 4)) {
        return -1;
    }

    /* First pass: locate the single schi box among the top-level atoms. */
    size_t at = 8;
    size_t schi_start = 0, schi_end = 0;
    while (at < sinf.size) {
        if (at + 8 > sinf.size) {
            return -1;
        }
        uint32_t size = fp_be32(sinf.data + at);
        if (size < 8 || size > sinf.size - at) {
            return -1;
        }
        if (!memcmp(sinf.data + at + 4, "schi", 4)) {
            if (schi_end) {
                return -1; /* more than one schi */
            }
            schi_start = at + 8;
            schi_end = at + size;
        }
        at += size;
    }

    if (!schi_end) {
        return -1;
    }

    /* Second pass: the single matching leaf inside schi. */
    at = schi_start;
    int matches = 0;
    while (at < schi_end) {
        if (at + 8 > schi_end) {
            return -1;
        }
        uint32_t size = fp_be32(sinf.data + at);
        if (size < 8 || size > schi_end - at) {
            return -1;
        }
        if (!memcmp(sinf.data + at + 4, tag, 4)) {
            if (field) {
                *field = (Bytes){sinf.data + at + 8, size - 8};
            }
            matches++;
        }
        at += size;
    }

    return matches == 1 ? 0 : -1;
}
