/* derive.c — see derive.h. */
/* Declares memset_s (C11 Annex K); must precede every include. */
#define __STDC_WANT_LIB_EXT1__ 1
#include "derive.h"
#include "core4_native.h"
#include "selector_native.h"

#include <CommonCrypto/CommonCryptor.h>
#include <string.h>

/* RE constant: the selector IV stored XOR 0x30 (DESIGN section 5). */
static const uint8_t SELECTOR_IV_OBFUSCATED[16] = {
    0xbf, 0x8c, 0x63, 0x26, 0x06, 0xed, 0xd0, 0xb0,
    0x02, 0xd6, 0x10, 0x0e, 0x0a, 0x0a, 0x7d, 0xfc,
};

/* RE constant: finish() output map, driven by static-key-table (DESIGN 5). */
static void tail(const uint8_t source[16], const uint8_t table[STATIC_KEY_TABLE_SIZE], uint8_t credential[16]) {
    for (size_t i = 0; i < 16; i++) {
        uint8_t first = (uint8_t)(((source[i] ^ 0x30) * -13) - 111);
        uint8_t index = (uint8_t)(first * 59 - 107);
        uint8_t second = (uint8_t)(table[i * 256 + index] * -13 - 111);
        credential[i] = (uint8_t)(second * 59 - ((second * 118 + 42) & 96) - 59);
    }
}

int derive_core3(const Selection *selected, const uint8_t sidewrite[16], uint8_t output[16]) {
    size_t written = 0;
    CCCryptorStatus status = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode,
                                     sidewrite, 16, NULL, selected->value, 16, output, 16, &written);
    if (status != kCCSuccess || written != 16) {
        return -1;
    }
    for (size_t i = 0; i < 16; i++) {
        output[i] ^= 0x30;
    }
    return 0;
}

static void append_bytes(uint8_t *dst, size_t *at, const uint8_t *src, size_t len) {
    memcpy(dst + *at, src, len);
    *at += len;
}

/* Assemble the 160-byte selector body (before the white-box 160->552 step).
 * The control blocks and expected_mask are RE constants (DESIGN section 5). */
static int selector_body(const Selection *selected, uint64_t body_address, uint8_t output[160]) {
    static const uint8_t control_a[16] = {
        0x00, 0xfb, 0x19, 0x58, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0xfb, 0x19, 0x58,
    };
    static const uint8_t control_b[16] = {
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5f, 0xc0, 0x88, 0x00, 0x00, 0x00, 0x31,
    };
    static const uint8_t post_scra[8] = {0x00, 0x5f, 0xc0, 0x88, 0, 0, 0, 0x10};
    static const uint8_t after_iv[7] = {0x00, 0xfb, 0x19, 0x58, 0, 0, 0};
    static const uint8_t prefix[4] = {8, 0, 0, 0};
    static const uint8_t ending[16] = {
        4, 0, 0, 0, 0x10, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    };
    static const uint8_t expected_mask[16] = {
        0x01, 0xfc, 0x9c, 0xbf, 0xc0, 0x02, 0xdf, 0x61, 0xa1, 0x64, 0x4e, 0xf2, 0x57, 0x92, 0xd8, 0xeb,
    };
    if (body_address < 384 || body_address >= (UINT64_C(1) << 40)) {
        return -1;
    }

    uint8_t plain[160];
    size_t at = 0;
    append_bytes(plain, &at, control_a, 16);
    append_bytes(plain, &at, control_b, 16);
    append_bytes(plain, &at, selected->scra, 49);
    append_bytes(plain, &at, post_scra, 8);
    for (size_t i = 0; i < 16; i++) {
        plain[at++] = SELECTOR_IV_OBFUSCATED[i] ^ 0x30;
    }
    for (size_t part = 0; part < 2; part++) {
        append_bytes(plain, &at, after_iv, 7);
        append_bytes(plain, &at, prefix, 4);
        uint64_t pointer = body_address - (part ? 384 : 319);
        for (int byte = 4; byte >= 0; byte--) {
            plain[at++] = (uint8_t)(pointer >> (byte * 8));
        }
    }
    append_bytes(plain, &at, after_iv, 7);
    append_bytes(plain, &at, ending, 16);
    if (at != sizeof(plain)) {
        return -1;
    }

    for (size_t i = 0; i < sizeof(plain); i++) {
        output[i] = plain[i] ^ expected_mask[i & 15];
    }
    return 0;
}

int derive_selector_request(const Selection *selected, uint64_t body_address, uint8_t output[552]) {
    uint8_t body[160];
    if (selector_body(selected, body_address, body)) {
        return -1;
    }
    return selector_request_native(body, output);
}

int derive_core4_context(const Bytes sinf, const uint8_t udid[20], const FairPlayVersion *version, uint8_t output[16]) {
    Bytes account = {0}, index_raw = {0};
    if (sinf_field(sinf, "user", &account) || sinf_field(sinf, "key ", &index_raw) ||
        account.size != 4 || index_raw.size != 4) {
        return -1;
    }
    if (!version->core4_word_table || version->core4_word_table_len != CORE4_WORD_TABLE_SIZE) {
        return -1;
    }

    uint8_t message[16];
    memcpy(message, udid, 8);
    memcpy(message + 8, index_raw.data, 4);
    memcpy(message + 12, account.data, 4);
    return core4_context_native(message, version->core4_word_table, output);
}

int derive_finish(const uint8_t core3_block[16], const uint8_t context[16], const FairPlayVersion *version, uint8_t credential[16]) {
    if (!version->static_key_table || version->static_key_table_len != STATIC_KEY_TABLE_SIZE) {
        return -1;
    }

    uint8_t key[16], input[16], source[16];
    for (size_t i = 0; i < 16; i++) {
        key[i] = context[i] ^ 0x30;
        input[i] = core3_block[i] ^ 0x30;
    }

    size_t written = 0;
    CCCryptorStatus status = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode,
                                     key, 16, NULL, input, 16, source, 16, &written);
    memset_s(key, sizeof(key), 0, sizeof(key));
    if (status != kCCSuccess || written != 16) {
        return -1;
    }
    for (size_t i = 0; i < 16; i++) {
        source[i] ^= 0x30;
    }

    tail(source, version->static_key_table, credential);
    memset_s(source, sizeof(source), 0, sizeof(source));
    return 0;
}
