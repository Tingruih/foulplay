/* version.c — the FairPlay version table and UUID lookup.
 *
 * See version.h and DESIGN.md section 7. Only 22G100 (iOS 18.6.2, iPad11,3) is
 * known today. Supporting another build is one more table entry plus that
 * build's reverse-engineered white-box tables; no other code changes.
 *
 * The white-box constant tables are embedded by convert/tables.S and linked
 * into convert only. inject does not use them, so it is compiled without
 * FP_WITH_TABLES and the table pointers stay NULL there.
 */
#include "version.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <libkern/OSByteOrder.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <mach-o/dyld.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <mach/machine.h>

#ifdef FP_WITH_TABLES
extern const uint8_t static_key_table[];
extern const uint8_t core4_word_table[];
#define SKT (static_key_table)
#define CWT (core4_word_table)
#else
#define SKT (NULL)
#define CWT (NULL)
#endif

static const FairPlayVersion VERSIONS[] = {
    {
        .name = "ios18.6.2-22G100",
        /* /usr/sbin/fairplayd.A2 LC_UUID (arm64e slice, device-authoritative) */
        .uuid = {0x18, 0xfb, 0xe7, 0x38, 0x9e, 0x49, 0x37, 0x8a,
                 0xbf, 0x7b, 0xb8, 0x78, 0x02, 0x85, 0x3d, 0x92},
        .daemon_name = "fairplayd.A2",
        .selector = 21,
        .artifact_len_ok = {0x20, 0x200},
        /* KEYBAG_IV: fairplayd __const, identical across 16.3.1 and 18.6.2 */
        .keybag_iv = {0x2c, 0x67, 0xd5, 0xc1, 0x0c, 0xf4, 0x27, 0x3d,
                      0xd4, 0x06, 0xce, 0x0f, 0x8f, 0xd0, 0x42, 0xa6},
        /* advisory only; the real M is auto-derived in inject/mask.c */
        .expected_mask = {0x08, 0xc7, 0x33, 0xfb, 0x76, 0x85, 0xfa, 0xd8,
                          0xd7, 0x84, 0x4f, 0xae, 0x17, 0x0a, 0xdf, 0x53},
        .static_key_table = SKT,
        .static_key_table_len = STATIC_KEY_TABLE_SIZE,
        .core4_word_table = CWT,
        .core4_word_table_len = CORE4_WORD_TABLE_SIZE_BYTES,
    },
};

const FairPlayVersion *version_lookup_by_uuid(const uint8_t uuid[16]) {
    for (size_t i = 0; i < sizeof(VERSIONS) / sizeof(VERSIONS[0]); i++) {
        if (!memcmp(VERSIONS[i].uuid, uuid, 16)) {
            return &VERSIONS[i];
        }
    }
    return NULL;
}

/* Walk the load commands of an in-memory 64-bit Mach-O header for LC_UUID. */
static int uuid_from_header(const struct mach_header_64 *header, size_t limit, uint8_t out[16]) {
    if (limit < sizeof(*header) || header->magic != MH_MAGIC_64) {
        return -1;
    }

    const uint8_t *base = (const uint8_t *)header;
    size_t at = sizeof(*header);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        if (at + sizeof(struct load_command) > limit) {
            return -1;
        }

        const struct load_command *lc = (const struct load_command *)(base + at);
        if (lc->cmdsize < sizeof(struct load_command) || at + lc->cmdsize > limit) {
            return -1;
        }

        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command *uc = (const struct uuid_command *)lc;
            memcpy(out, uc->uuid, 16);
            return 0;
        }

        at += lc->cmdsize;
    }

    return -1;
}

/* Rank a fat slice so arm64e is preferred, then arm64, then nothing. */
static int slice_rank(cpu_type_t type, cpu_subtype_t subtype) {
    if (type != CPU_TYPE_ARM64) {
        return 0;
    }
    if ((subtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E) {
        return 2;
    }
    return 1;
}

int version_macho_uuid(const char *path, uint8_t out[16]) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    struct stat info;
    if (fstat(fd, &info) || info.st_size < (off_t)sizeof(struct mach_header_64)) {
        close(fd);
        return -1;
    }

    size_t size = (size_t)info.st_size;
    void *map = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        return -1;
    }

    const uint8_t *base = map;
    uint32_t magic = *(const uint32_t *)base;
    int status = -1;

    if (magic == MH_MAGIC_64) {
        status = uuid_from_header((const struct mach_header_64 *)base, size, out);
    } else if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        /* fat_header/fat_arch are big-endian on disk. */
        const struct fat_header *fh = (const struct fat_header *)base;
        uint32_t count = OSSwapBigToHostInt32(fh->nfat_arch);
        size_t arch_at = sizeof(*fh);
        int best_rank = 0;
        uint32_t best_offset = 0, best_size = 0;
        for (uint32_t i = 0; i < count; i++) {
            if (arch_at + sizeof(struct fat_arch) > size) {
                break;
            }
            const struct fat_arch *fa = (const struct fat_arch *)(base + arch_at);
            cpu_type_t type = (cpu_type_t)OSSwapBigToHostInt32((uint32_t)fa->cputype);
            cpu_subtype_t subtype = (cpu_subtype_t)OSSwapBigToHostInt32((uint32_t)fa->cpusubtype);
            uint32_t offset = OSSwapBigToHostInt32(fa->offset);
            uint32_t slice = OSSwapBigToHostInt32(fa->size);
            int rank = slice_rank(type, subtype);
            if (rank > best_rank && offset + sizeof(struct mach_header_64) <= size && (size_t)offset + slice <= size) {
                best_rank = rank;
                best_offset = offset;
                best_size = slice;
            }
            arch_at += sizeof(struct fat_arch);
        }
        if (best_rank > 0) {
            status = uuid_from_header((const struct mach_header_64 *)(base + best_offset), best_size, out);
        }
    }

    munmap(map, size);
    return status;
}

const FairPlayVersion *version_for_device(void) {
    uint8_t uuid[16];
    char path[256];
    for (size_t i = 0; i < sizeof(VERSIONS) / sizeof(VERSIONS[0]); i++) {
        int n = snprintf(path, sizeof(path), "/usr/sbin/%s", VERSIONS[i].daemon_name);
        if (n <= 0 || n >= (int)sizeof(path)) {
            continue;
        }
        if (!version_macho_uuid(path, uuid) && !memcmp(uuid, VERSIONS[i].uuid, 16)) {
            return &VERSIONS[i];
        }
    }
    return NULL;
}

const FairPlayVersion *version_for_self(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (!mh || mh->filetype != MH_EXECUTE || mh->magic != MH_MAGIC_64) {
            continue;
        }
        uint8_t uuid[16];
        /* The image is mapped; its load commands are within the first segment.
         * Use a generous bound -- uuid_from_header stops at ncmds anyway. */
        if (!uuid_from_header((const struct mach_header_64 *)mh, (size_t)mh->sizeofcmds + sizeof(struct mach_header_64), uuid)) {
            return version_lookup_by_uuid(uuid);
        }
    }
    return NULL;
}
