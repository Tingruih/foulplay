/* driver.h — the FairPlayIOKit selector-21 call and artifact validation.
 *
 * DESIGN.md section 4.4. Upstream shelled out to a separate driver.ios helper;
 * the design folds the IOKit call into convert (so convert is one arm64e binary
 * carrying the FairPlayIOKit entitlement). The request is 552 bytes; the kernel
 * writes a 920-byte artifact (0x160 'Z' prefix + 552 output + 16 side result).
 */
#ifndef FAIRPLAY_RETRIEVE_DRIVER_H
#define FAIRPLAY_RETRIEVE_DRIVER_H

#include <stdint.h>

#include "../version/version.h"

enum {
    DRIVER_PREFIX = 0x160,
    DRIVER_OUTPUT = 552,
    DRIVER_SIDE = DRIVER_PREFIX + DRIVER_OUTPUT, /* 0x388 */
    DRIVER_ARTIFACT_LEN = DRIVER_SIDE + 16,      /* 920   */
};

/* Perform the selector call for `slot`. Maps a page so that `slot` is backed,
 * writes source16 at slot+0x41, calls the driver, and copies the 920-byte
 * artifact out. Returns 0 on a completed call, 2 if the slot page could not be
 * allocated at the required address (caller should retry a new slot), or 1 on
 * any other failure. */
int driver_selector21(const FairPlayVersion *version, const uint8_t request[552],
                      const uint8_t source16[16], uint64_t slot, uint8_t artifact_out[920]);

/* Returns 0 if the artifact indicates success for this version (status==0,
 * length in the accepted set, side result written). */
int driver_check_artifact(const FairPlayVersion *version, const uint8_t *artifact);

#endif
