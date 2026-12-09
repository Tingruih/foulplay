/* convert.c — plaintext keybag + SINF -> credential.bin (DESIGN.md section 4).
 *
 * The second half of retrieval: the stable, cross-version credential math. It
 * takes an ALREADY-plaintext keybag (produced by inject; convert never unmasks
 * and never uses the old descriptor_key path) plus the target account's SINF,
 * and emits the 16-byte credential. The FairPlayIOKit selector-21 call is made
 * in-process (see driver.c), so no helper binary or temp files are needed.
 *
 * usage: convert.ios KEYBAG_PLAINTEXT SINF_OR_IPA [CREDENTIAL_OUT]
 */
/* Declares memset_s (C11 Annex K) so secrets are wiped with a call the
 * optimizer may not drop; must precede every include. */
#define __STDC_WANT_LIB_EXT1__ 1
#include "../version/version.h"
#include "derive.h"
#include "driver.h"
#include "license.h"
#include "sinf.h"

#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { FILE_LIMIT = 32 * 1024 * 1024 };

static int read_file(const char *path, Bytes *out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    struct stat info;
    if (fstat(fd, &info) || info.st_size < 0 || info.st_size > FILE_LIMIT) {
        close(fd);
        return -1;
    }
    size_t size = (size_t)info.st_size;
    uint8_t *data = malloc(size ? size : 1);
    if (!data) {
        close(fd);
        return -1;
    }
    size_t at = 0;
    while (at < size) {
        ssize_t got = read(fd, data + at, size - at);
        if (got <= 0) {
            free(data);
            close(fd);
            return -1;
        }
        at += (size_t)got;
    }
    if (close(fd)) {
        free(data);
        return -1;
    }
    *out = (Bytes){data, size};
    return 0;
}

static int write_new(const char *path, const uint8_t *data, size_t size) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        return -1;
    }
    size_t at = 0;
    while (at < size) {
        ssize_t wrote = write(fd, data + at, size - at);
        if (wrote <= 0) {
            close(fd);
            return -1;
        }
        at += (size_t)wrote;
    }
    return (fsync(fd) | close(fd)) ? -1 : 0;
}

static int hex_byte(char hi, char lo, uint8_t *value) {
    int pair[2];
    char chars[2] = {hi, lo};
    for (int i = 0; i < 2; i++) {
        if (chars[i] >= '0' && chars[i] <= '9') {
            pair[i] = chars[i] - '0';
        } else if (chars[i] >= 'a' && chars[i] <= 'f') {
            pair[i] = chars[i] - 'a' + 10;
        } else if (chars[i] >= 'A' && chars[i] <= 'F') {
            pair[i] = chars[i] - 'A' + 10;
        } else {
            return -1;
        }
    }
    *value = (uint8_t)((pair[0] << 4) | pair[1]);
    return 0;
}

/* Parse the MobileGestalt UniqueDeviceID into the 20-byte UDID that fairplayd
 * uses as the sole descriptor input. The new 25-char format maps to a fixed
 * 8-byte namespace prefix followed by the 12 decoded bytes (verified against
 * fairplayd at 0x1002789d4); the legacy 40-hex format decodes straight. */
static int parse_udid(const char *hex, uint8_t udid[20]) {
    if (strlen(hex) == 25 && hex[8] == '-') {
        static const uint8_t prefix[8] = {0x60, 0x97, 0xa4, 0xb0, 0xc2, 0x0a, 0x0a, 0x9f};
        memcpy(udid, prefix, sizeof(prefix));
        for (size_t i = 0; i < 12; i++) {
            size_t at = i * 2 + (i >= 4);
            if (hex_byte(hex[at], hex[at + 1], &udid[8 + i])) {
                return -1;
            }
        }
        return 0;
    }
    if (strlen(hex) != 40) {
        return -1;
    }
    for (size_t i = 0; i < 20; i++) {
        if (hex_byte(hex[i * 2], hex[i * 2 + 1], &udid[i])) {
            return -1;
        }
    }
    return 0;
}

static int device_udid(uint8_t udid[20]) {
    void *library = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
    if (!library) {
        return -1;
    }
    CFTypeRef (*copy_answer)(CFStringRef) = dlsym(library, "MGCopyAnswer");
    if (!copy_answer) {
        dlclose(library);
        return -1;
    }
    CFStringRef name = CFStringCreateWithCString(NULL, "UniqueDeviceID", kCFStringEncodingUTF8);
    if (!name) {
        dlclose(library);
        return -1;
    }
    CFTypeRef answer = copy_answer(name);
    CFRelease(name);
    char hex[64] = {0};
    int status = -1;
    if (answer && CFGetTypeID(answer) == CFStringGetTypeID() &&
        CFStringGetCString((CFStringRef)answer, hex, sizeof(hex), kCFStringEncodingUTF8)) {
        status = parse_udid(hex, udid);
    }
    if (answer) {
        CFRelease(answer);
    }
    dlclose(library);
    return status;
}

/* The design's required input check: the keybag must already be plaintext. */
static int is_plaintext_keybag(const Bytes clear) {
    if (clear.size < 32 || memcmp(clear.data, "\0\0\0\0\0\0\0\0\0\0\0\0", 12)) {
        return 0;
    }
    uint32_t size = fp_be32(clear.data + 12);
    return size >= 20 && size <= clear.size - 12 && !memcmp(clear.data + 16, "sean", 4);
}

int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) {
        fprintf(stderr, "usage: %s KEYBAG_PLAINTEXT SINF [CREDENTIAL_OUT]\n", argv[0]);
        return 2;
    }
    const char *output = argc == 4 ? argv[3] : "credential.bin";

    const FairPlayVersion *version = version_for_device();
    if (!version) {
        fprintf(stderr, "unknown fairplayd build (UUID not in version table); refusing\n");
        return 1;
    }

    Bytes sinf = {0}, keybag = {0};
    uint8_t udid[20], request[552], core3_block[16], context[16], credential[16];
    uint8_t artifact[DRIVER_ARTIFACT_LEN];
    Selection selected = {0};
    int status = 1;
    const char *stage = "output path";

    if (access(output, F_OK) == 0) {
        fprintf(stderr, "output already exists: %s\n", output);
        return 1;
    }

    stage = "SINF";
    Bytes priv = {0};
    if (read_file(argv[2], &sinf) || sinf_field(sinf, "user", NULL) || sinf_field(sinf, "key ", NULL)) {
        goto end;
    }
    if (sinf_field(sinf, "priv", &priv) ||
        (priv.size != 448 && !(priv.size == 440 && !memcmp(priv.data + 432, "\0\0\0\0\0\0\0\0", 8)))) {
        fprintf(stderr, "unsupported SINF priv layout\n");
        goto end;
    }

    stage = "keybag";
    if (read_file(argv[1], &keybag)) {
        goto end;
    }
    if (!is_plaintext_keybag(keybag)) {
        fprintf(stderr, "keybag is not plaintext; run inject to unmask it first\n");
        goto end;
    }

    stage = "device identifier";
    if (device_udid(udid)) {
        goto end;
    }

    stage = "license selection";
    if (license_select(keybag, sinf, &selected)) {
        goto end;
    }

    for (unsigned attempt = 0; attempt < 3; attempt++) {
        uint64_t slot = UINT64_C(0x16b000000) + (uint64_t)arc4random_uniform(0x4000) * 0x4000 + 0x14f0;

        stage = "driver request";
        if (derive_selector_request(&selected, slot + 0x180, request)) {
            goto end;
        }

        stage = "driver call";
        int result = driver_selector21(version, request, selected.session, slot, artifact);
        if (result == 2) {
            continue; /* slot page unavailable; try a fresh slot */
        }
        if (result != 0) {
            goto end;
        }

        for (int i = 0; i < DRIVER_PREFIX; i++) {
            if (artifact[i] != 'Z') {
                goto end;
            }
        }

        stage = "driver result";
        if (driver_check_artifact(version, artifact)) {
            goto end;
        }

        stage = "credential derivation";
        if (derive_core3(&selected, artifact + DRIVER_SIDE, core3_block) ||
            derive_core4_context(sinf, udid, version, context) ||
            derive_finish(core3_block, context, version, credential) ||
            write_new(output, credential, sizeof(credential))) {
            goto end;
        }
        status = 0;
        break;
    }

end:
    if (status) {
        fprintf(stderr, "convert failed at %s\n", stage);
    }
    free(sinf.data);
    free(keybag.data);
    /* memset_s, not memset: these are dead stores at -O2 and would be removed. */
    memset_s(core3_block, sizeof(core3_block), 0, sizeof(core3_block));
    memset_s(context, sizeof(context), 0, sizeof(context));
    memset_s(credential, sizeof(credential), 0, sizeof(credential));
    memset_s(udid, sizeof(udid), 0, sizeof(udid));
    return status;
}
