/* version.h — the one place where iOS / fairplayd-build-specific values live.
 *
 * Per DESIGN.md section 7: values that are bound to a particular iOS release or
 * fairplayd build are collected in a single table keyed by the fairplayd
 * Mach-O LC_UUID. Nothing here is selected by a CLI flag or by uname(); the
 * program reads the actual fairplayd UUID (on disk for convert, or its own main
 * image for inject) and looks it up. A UUID that is not in the table is a hard
 * refusal -- we never guess (requirement [D2]).
 *
 * The output mask M is deliberately NOT a field that drives behaviour: it is
 * auto-derived at run time (see inject/mask.c). `expected_mask` is only an
 * advisory value compared against the derived M to emit a warning; an all-zero
 * expected_mask disables the comparison.
 */
#ifndef FAIRPLAY_RETRIEVE_VERSION_H
#define FAIRPLAY_RETRIEVE_VERSION_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;                /* human label, e.g. "ios18.6.2-22G100" */
    uint8_t uuid[16];                /* fairplayd LC_UUID (the lookup key)    */
    const char *daemon_name;         /* "fairplayd.A2"                        */
    uint32_t selector;               /* FairPlayIOKit struct selector (21)    */
    uint32_t artifact_len_ok[2];     /* accepted success lengths, e.g. 0x20/0x200 */
    uint8_t keybag_iv[16];           /* inject runtime anchor + injection guard */
    uint8_t expected_mask[16];       /* advisory M; all-zero = do not compare */
    const uint8_t *static_key_table; /* finish() lookup table (RE constant)   */
    size_t static_key_table_len;
    const uint8_t *core4_word_table; /* core4_context word table (RE constant) */
    size_t core4_word_table_len;
} FairPlayVersion;

/* Expected table sizes (used to validate the embedded blobs at init). */
enum {
    STATIC_KEY_TABLE_SIZE = 4096,
    CORE4_WORD_TABLE_SIZE_BYTES = 65536u * 4u,
};

/* Look an entry up by raw 16-byte UUID. Returns NULL if unknown. */
const FairPlayVersion *version_lookup_by_uuid(const uint8_t uuid[16]);

/* Read a Mach-O LC_UUID from `path`. Handles a thin file or a fat archive;
 * when fat, prefers the arm64e slice, then arm64. Returns 0 on success. */
int version_macho_uuid(const char *path, uint8_t out[16]);

/* convert side: find the installed fairplayd whose UUID is in the table.
 * Tries /usr/sbin/<daemon_name> for each table entry. Returns NULL if none
 * match (unknown device -> refuse). */
const FairPlayVersion *version_for_device(void);

/* inject side: match the UUID of this process's own main executable (we are
 * injected into fairplayd, so the main image IS fairplayd). Returns NULL if the
 * running fairplayd build is not in the table. */
const FairPlayVersion *version_for_self(void);

#endif
