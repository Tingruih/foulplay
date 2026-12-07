/* driver.c — see driver.h. Clean port of the FairPlayIOKit call. */
#include "driver.h"
#include "sinf.h" /* fp_le32 */

#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

static void alarm_expired(int signum) {
    (void)signum;
    const char text[] = "driver: IOKit call timed out\n";
    (void)write(STDERR_FILENO, text, sizeof(text) - 1);
    _exit(124);
}

int driver_selector21(const FairPlayVersion *version, const uint8_t request[552],
                      const uint8_t source16[16], uint64_t slot, uint8_t artifact_out[920]) {
    if (slot < 0x100000000ULL || slot >= (1ULL << 40) || (slot & 0xf)) {
        return 1;
    }

    io_service_t service = IOServiceGetMatchingService(MACH_PORT_NULL,
                                                       IOServiceMatching("com_apple_driver_FairPlayIOKit"));
    if (service == IO_OBJECT_NULL) {
        return 1;
    }

    io_connect_t connection = IO_OBJECT_NULL;
    kern_return_t status = IOServiceOpen(service, mach_task_self(), 0, &connection);
    IOObjectRelease(service);
    if (status != KERN_SUCCESS) {
        return 1;
    }

    vm_size_t page = (vm_size_t)getpagesize();
    if ((slot & (page - 1)) + 0x80 > page) {
        IOServiceClose(connection);
        return 1; /* slot + 0x80 would cross a VM page */
    }

    vm_address_t want = (vm_address_t)(slot & ~(uint64_t)(page - 1));
    vm_address_t mapped = want;
    kern_return_t allocation = vm_allocate(mach_task_self(), &mapped, page, 0);
    if (allocation != KERN_SUCCESS || mapped != want) {
        IOServiceClose(connection);
        return 2; /* ask the caller to retry with a fresh slot */
    }

    uint8_t *known_slot = (uint8_t *)(uintptr_t)slot;
    memset(known_slot, 0x5a, 0x80);
    memcpy(known_slot + 0x41, source16, 16);

    uint8_t region[DRIVER_PREFIX + DRIVER_OUTPUT] __attribute__((aligned(16)));
    memset(region, 0x5a, sizeof(region));
    memcpy(region + DRIVER_PREFIX, request, DRIVER_OUTPUT);

    signal(SIGALRM, alarm_expired);
    alarm(8);
    size_t output_size = DRIVER_OUTPUT;
    status = IOConnectCallStructMethod(connection, version->selector, region + DRIVER_PREFIX,
                                       DRIVER_OUTPUT, region + DRIVER_PREFIX, &output_size);
    alarm(0);

    uint8_t side[16];
    memcpy(side, known_slot, sizeof(side));
    vm_deallocate(mach_task_self(), mapped, page);
    IOServiceClose(connection);

    memcpy(artifact_out, region, sizeof(region));
    memcpy(artifact_out + sizeof(region), side, sizeof(side));
    return status == KERN_SUCCESS ? 0 : 1;
}

int driver_check_artifact(const FairPlayVersion *version, const uint8_t *artifact) {
    uint32_t length = fp_le32(artifact + DRIVER_PREFIX + 0x220);
    uint32_t status = fp_le32(artifact + DRIVER_PREFIX + 0x224);

    int touched = 0;
    for (int i = 0; i < 16; i++) {
        if (artifact[DRIVER_SIDE + i] != 0x5a) {
            touched = 1;
            break;
        }
    }

    int length_ok = 0;
    for (int i = 0; i < 2; i++) {
        if (version->artifact_len_ok[i] && length == version->artifact_len_ok[i]) {
            length_ok = 1;
        }
    }

    if (status != 0 || !length_ok || !touched) {
        return -1;
    }
    return 0;
}
