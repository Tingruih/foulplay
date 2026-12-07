/* derive.h — credential math: core3, selector request, core4 context, finish.
 *
 * DESIGN.md sections 4.4/4.5 and 5. These wrap the white-box RE units
 * (selector_request_native, core4_context_native) and the AES-ECB steps that
 * surround them. The RE constants here (SELECTOR_IV_OBFUSCATED, the selector
 * control blocks and expected_mask, and the finish tail()) are copied verbatim
 * and must not be "simplified" -- see DESIGN section 5.
 */
#ifndef FAIRPLAY_RETRIEVE_DERIVE_H
#define FAIRPLAY_RETRIEVE_DERIVE_H

#include "../version/version.h"
#include "license.h"
#include "sinf.h"

/* AES-ECB decrypt the selected key value under the artifact side result,
 * ^0x30. Produces the 16-byte core3 block. */
int derive_core3(const Selection *selected, const uint8_t sidewrite[16], uint8_t output[16]);

/* Build the 552-byte selector-21 request for the given body address. */
int derive_selector_request(const Selection *selected, uint64_t body_address, uint8_t output[552]);

/* core4_context from the SINF ids and the device UDID (first 8 bytes). */
int derive_core4_context(const Bytes sinf, const uint8_t udid[20], const FairPlayVersion *version, uint8_t output[16]);

/* Final step: AES-ECB + tail lookup -> 16-byte credential. */
int derive_finish(const uint8_t core3_block[16], const uint8_t context[16], const FairPlayVersion *version, uint8_t credential[16]);

#endif
