/*
 * inject.c — in-process FairPlay keybag grab + unmask for fairplayd (iOS 18).
 *
 * DESIGN.md section 3. Injected into fairplayd via TweakInject. It plants ARM64
 * hardware read-watchpoints to catch where fairplayd white-box-decrypts the
 * uid-layer in place, snapshots the resulting MASKED keybag before the buffer is
 * freed, de-masks it with mask.c, and writes the plaintext keybag. Faults are
 * delivered as in-process SIGTRAP (no exception-port swap -> no EXC_GUARD).
 *
 *   slot 0  KEYBAG_IV load  -- armed in the constructor at the __const IV found
 *                              by searching for the version table's IV bytes.
 *   slot 1  sidb body       -- armed from the read() hook the instant a read
 *                              returns bytes whose prefix is the on-disk sidb.
 *   slots 2/3  x27 chunk     -- the heap chunk (x27 at the IV hit) that holds the
 *                              uid-layer; head and last block, armed at the IV
 *                              hit so the decrypt routine traps.
 *
 * Products (/tmp):
 *   fp_keybag_masked.bin  masked keybag (plaintext ^ M), device-constant
 *   fp_keybag_plain.bin   plaintext keybag (mask.c de-masked + atom-verified)
 *   fp_inject.log         per-hit diagnostics
 *
 * This is the clean reimplementation: the research-era memory dumps, the
 * unmasked-'sean' hunt nets, the hardcoded IV address and the Swift-mangled
 * ellekit symbol are all gone (DESIGN 3.3).
 *
 * Build: ../Makefile (arm64e dylib, ldid-signed; inherits fairplayd's rights).
 */
#include "mask.h"
#include "../version/version.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/arm/thread_status.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <sys/ucontext.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

_Static_assert(sizeof(vm_address_t) == 8, "requires 64-bit VM addresses");

/* ===================================================================== *
 * 1. Configuration & shared state
 * ===================================================================== */

#define SIDB_PATH  "/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sidb"
#define OUT_LOG    "/tmp/fp_inject.log"
#define OUT_MASKED "/tmp/fp_keybag_masked.bin"
#define OUT_PLAIN  "/tmp/fp_keybag_plain.bin"

#define SIDB_BODY_OFFSET 0x14        /* 20-byte sidb header precedes the body   */
#define X27_FALLBACK_OFFSET 0x760    /* sidb_base - 0x14 + 0x760, last resort    */
#define CHUNK_MAX 0x10000            /* static buffer cap; uid-layer is ~1840    */
#define NSLOTS 4                     /* 0 IV, 1 SIDB, 2 X27 head, 3 X27 tail     */
#define EVENT_COUNT 8
#define REG_COUNT 30

/* WCR skeleton: E=1, PAC=EL0, LSC=load; BAS filled per slot. */
#define WCR_BASE (UINT64_C(1) | (UINT64_C(2) << 1) | (UINT64_C(1) << 3))

static const FairPlayVersion *g_version;
static uint64_t                   g_iv_addr;      /* slot 0 target (runtime)     */
static _Atomic unsigned long long g_sidb_addr;    /* slot 1 target, 0 until hook */
static _Atomic unsigned long long g_chunk_addr;   /* best-guess at IV, then the
                                                   * shape-verified base at tail  */
static size_t                     g_chunk_len;    /* uid-layer length = sidb-20  */
static size_t                     g_tail_offset;  /* g_chunk_len - 16            */

/* Candidate chunk bases collected at the IV hit: every plausible-heap register
 * plus the malloc-adjacency fallback. At the IV hit the chunk is still
 * ciphertext so we cannot verify it; the tail hit (post-decrypt) picks the
 * candidate whose bytes parse as a keybag, so we never hardcode that x27 holds
 * the uid-layer pointer (DESIGN 3.3 / C2). */
#define NCAND 36
static _Atomic unsigned long long g_cand[NCAND];
static atomic_uint                g_ncand;
static intptr_t                   g_slide;
static int                        g_log = -1;
static struct sigaction           g_previous;
static atomic_uint                g_next_event, g_slot_hits[NSLOTS], g_lost_events, g_rearm;

/* Masked keybag snapshotted in-handler at the tail hit: body [0, tail) is
 * decrypted, the last 16-byte block is still ciphertext (the faulting load has
 * not retired). state: 0 none, 1 captured, 2 drained. */
static uint8_t     g_x27out[CHUNK_MAX];
static atomic_uint g_x27out_state;
/* Complete masked keybag: g_x27out with the last block replaced once the hunt
 * thread sees it settle (DESIGN 3.1 step 4). */
static uint8_t     g_masked[CHUNK_MAX];
static atomic_uint g_masked_state;   /* 0 none, 1 captured, 2 written */

static uint8_t g_sidb_head[64];
static size_t  g_sidb_len;
static size_t  g_sidb_filesize;   /* full sidb size (fstat); the chunk_len source */

/* Parked in g_sidb_addr while the CAS winner fills g_chunk_len/g_tail_offset,
 * before it release-stores the real body address. Makes the winner the sole
 * writer of those fields and publishes them with the address. Not a valid
 * heap pointer, so slot_addr() ignores it. */
#define SIDB_CLAIMING  UINT64_C(1)

struct event {
    atomic_uint ready;
    uint32_t    esr, slot_mask, hit;
    uint64_t    far, pc, lr, sp, thread, x27;
};
static struct event g_events[EVENT_COUNT];

#define THREAD_RECORDS 1024
struct thread_record { _Atomic unsigned long long id; atomic_uint consumed; };
static struct thread_record g_threads[THREAD_RECORDS];

/* ===================================================================== *
 * 2. Low-level helpers
 *
 * write_all/logline/untag/plausible_heap are genuinely async-signal-safe.
 * read_memory and thread_record_for issue Mach RPCs (vm_read_overwrite,
 * thread_info), which are NOT guaranteed async-signal-safe. Calling them from
 * the SIGTRAP handler is a deliberate, widely-used trade-off -- the trap is
 * synchronous on this thread and these kernel endpoints do not take locks the
 * interrupted code could hold -- not a true guarantee.
 * ===================================================================== */

static void write_all(int fd, const void *data, size_t len) {
    const uint8_t *p = data;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        p += (size_t)n; len -= (size_t)n;
    }
}
static void logline(const char *s) { if (g_log >= 0) write_all(g_log, s, strlen(s)); }

static uint64_t untag(uint64_t a) { return a & UINT64_C(0x00ffffffffffffff); }
static bool read_memory(uint64_t a, void *out, size_t n) {
    vm_size_t got = 0;
    return vm_read_overwrite(mach_task_self(), untag(a), n,
        (vm_address_t)(uintptr_t)out, &got) == KERN_SUCCESS && got == n;
}
static bool plausible_heap(uint64_t v) {
    v = untag(v);
    return v >= 0x100000000ULL && v <= 0x7fffffffffffULL;
}

/* Record a plausible-heap pointer as a chunk-base candidate. Called only from
 * the single IV hit (no concurrent writer); dedup keeps the list short.
 * async-signal-safe (plain integer compares + atomic stores). */
static void add_candidate(uint64_t v) {
    v = untag(v);
    if (!plausible_heap(v)) return;
    unsigned n = atomic_load_explicit(&g_ncand, memory_order_relaxed);
    for (unsigned i = 0; i < n; i++)
        if (atomic_load_explicit(&g_cand[i], memory_order_relaxed) == v) return;
    if (n < NCAND) {
        atomic_store_explicit(&g_cand[n], v, memory_order_relaxed);
        atomic_store_explicit(&g_ncand, n + 1, memory_order_release);
    }
}

/* Hash-probe the one-shot table for a thread's record. XNU never reuses a
 * thread id, so this is race-free without locks. */
static struct thread_record *thread_record_for(thread_t t) {
    thread_identifier_info_data_t info;
    mach_msg_type_number_t count = THREAD_IDENTIFIER_INFO_COUNT;
    if (thread_info(t, THREAD_IDENTIFIER_INFO, (thread_info_t)&info, &count) != KERN_SUCCESS || !info.thread_id)
        return NULL;
    for (unsigned n = 0; n < THREAD_RECORDS; n++) {
        struct thread_record *r = &g_threads[(info.thread_id + n) % THREAD_RECORDS];
        unsigned long long id = atomic_load_explicit(&r->id, memory_order_acquire);
        if (id == info.thread_id) return r;
        if (!id && atomic_compare_exchange_strong_explicit(&r->id, &id, info.thread_id,
                memory_order_acq_rel, memory_order_acquire)) return r;
        if (id == info.thread_id) return r;
    }
    return NULL;
}

/* ===================================================================== *
 * 3. Debug-register (watchpoint) arming
 * ===================================================================== */

static uint64_t slot_addr(unsigned slot) {
    if (slot == 0) return g_iv_addr;
    if (slot == 1) {
        uint64_t a = atomic_load_explicit(&g_sidb_addr, memory_order_acquire);
        return a > SIDB_CLAIMING ? a : 0;   /* ignore the claim sentinel */
    }
    uint64_t c = atomic_load_explicit(&g_chunk_addr, memory_order_acquire);
    return c ? c + (slot == 3 ? g_tail_offset : 0) : 0;
}
static uint64_t slot_wcr(unsigned slot, uint64_t addr) {
    uint64_t bas = slot ? UINT64_C(1) << (addr & 7) : 0xff;
    return WCR_BASE | (bas << 5);
}
static bool owned(const arm_debug_state64_t *ds, unsigned slot) {
    uint64_t a = slot_addr(slot);
    return a && ds->__wvr[slot] == (a & ~UINT64_C(7)) &&
        (ds->__wcr[slot] & ~UINT64_C(1)) == (slot_wcr(slot, a) & ~UINT64_C(1));
}
static kern_return_t merge_slots(arm_debug_state64_t *ds, unsigned consumed) {
    for (unsigned i = 0; i < NSLOTS; i++) {
        uint64_t a = slot_addr(i);
        if (!a) continue;
        if (consumed & (1u << i)) {
            if (owned(ds, i)) ds->__wcr[i] &= ~UINT64_C(1);
            continue;
        }
        if (owned(ds, i)) continue;
        if (ds->__wcr[i] & 1) return KERN_NO_SPACE; /* foreign watchpoint */
        ds->__wvr[i] = a & ~UINT64_C(7);
        ds->__wcr[i] = slot_wcr(i, a);
    }
    return KERN_SUCCESS;
}
static kern_return_t get_debug(thread_t t, arm_debug_state64_t *ds) {
    mach_msg_type_number_t n = ARM_DEBUG_STATE64_COUNT;
    return thread_get_state(t, ARM_DEBUG_STATE64, (thread_state_t)ds, &n);
}
static kern_return_t set_debug(thread_t t, arm_debug_state64_t *ds) {
    return thread_set_state(t, ARM_DEBUG_STATE64, (thread_state_t)ds, ARM_DEBUG_STATE64_COUNT);
}
static kern_return_t arm_thread(thread_t t, bool current) {
    kern_return_t kr;
    if (!current && (kr = thread_suspend(t)) != KERN_SUCCESS) return kr;
    arm_debug_state64_t ds, check;
    struct thread_record *record = thread_record_for(t);
    unsigned consumed = record ? atomic_load_explicit(&record->consumed, memory_order_acquire) : 0;
    kr = record ? get_debug(t, &ds) : KERN_RESOURCE_SHORTAGE;
    if (kr == KERN_SUCCESS) kr = merge_slots(&ds, consumed);
    if (kr == KERN_SUCCESS) kr = set_debug(t, &ds);
    if (kr == KERN_SUCCESS) kr = get_debug(t, &check);
    if (kr == KERN_SUCCESS) for (unsigned i = 0; i < NSLOTS; i++) {
        if (!(consumed & (1u << i)) && slot_addr(i) && (!owned(&check, i) || check.__wcr[i] != ds.__wcr[i]))
            kr = KERN_FAILURE;
    }
    if (!current) {
        kern_return_t resumed = thread_resume(t);
        if (resumed != KERN_SUCCESS) kr = resumed;
    }
    return kr;
}
static bool arm_all_threads(bool exclude_self) {
    arm_debug_state64_t ds;
    mach_msg_type_number_t count = ARM_DEBUG_STATE64_COUNT;
    kern_return_t kr = task_get_state(mach_task_self(), ARM_DEBUG_STATE64, (thread_state_t)&ds, &count);
    if (kr == KERN_SUCCESS) kr = merge_slots(&ds, 0);
    if (kr == KERN_SUCCESS) kr = task_set_state(mach_task_self(), ARM_DEBUG_STATE64,
        (thread_state_t)&ds, ARM_DEBUG_STATE64_COUNT);
    if (kr != KERN_SUCCESS) { logline("task defaults FAILED\n"); return false; }

    thread_act_array_t threads = NULL; mach_msg_type_number_t n = 0;
    if (task_threads(mach_task_self(), &threads, &n) != KERN_SUCCESS) {
        logline("task_threads FAILED\n"); return false;
    }
    thread_t self = mach_thread_self();
    unsigned ok = 0, failed = 0;
    for (mach_msg_type_number_t i = 0; i < n; i++) {
        if (!MACH_PORT_VALID(threads[i])) continue;
        if (!(exclude_self && threads[i] == self)) {
            kr = arm_thread(threads[i], threads[i] == self);
            if (kr == KERN_SUCCESS) ok++;
            else if (kr != MACH_SEND_INVALID_DEST && kr != KERN_TERMINATED) failed++;
        }
        mach_port_deallocate(mach_task_self(), threads[i]);
    }
    mach_port_deallocate(mach_task_self(), self);
    vm_deallocate(mach_task_self(), (vm_address_t)(uintptr_t)threads, n * sizeof(thread_t));
    char b[96]; snprintf(b, sizeof b, "armed ok=%u failed=%u\n", ok, failed); logline(b);
    return failed == 0;
}

/* ===================================================================== *
 * 4. SIGTRAP handler — classify, disable one-shot, capture
 * ===================================================================== */

static void forward_trap(int sig, siginfo_t *info, void *context) {
    if (g_previous.sa_handler == SIG_IGN) return;
    if (g_previous.sa_handler != SIG_DFL) {
        if (g_previous.sa_flags & SA_SIGINFO) g_previous.sa_sigaction(sig, info, context);
        else g_previous.sa_handler(sig);
        return;
    }
    sigaction(sig, &g_previous, NULL);
    raise(sig);
}

static void on_sigtrap(int sig, siginfo_t *info, void *context) {
    int saved_errno = errno;
    ucontext_t *uc = context;
    _STRUCT_MCONTEXT64 *mc = uc ? uc->uc_mcontext : NULL;
    if (!mc || ((mc->__es.__esr >> 26) & 0x3f) != 0x34) { /* EC 0x34 == watchpoint */
        forward_trap(sig, info, context); errno = saved_errno; return;
    }
    uint32_t esr = mc->__es.__esr;
    uint64_t far = untag(mc->__es.__far);
    thread_t self = mach_thread_self();
    arm_debug_state64_t ds;
    kern_return_t kr = get_debug(self, &ds);

    unsigned mask = 0, active = 0;
    if (kr == KERN_SUCCESS) {
        for (unsigned i = 0; i < NSLOTS; i++)
            if (owned(&ds, i) && (ds.__wcr[i] & 1)) active |= 1u << i;
        if (esr & (1u << 17)) {
            unsigned slot = (esr >> 18) & 0x3f;
            if (slot < NSLOTS) mask = active & (1u << slot);
        } else if (!(esr & (1u << 10))) {
            for (unsigned i = 0; i < NSLOTS; i++) if (active & (1u << i)) {
                uint64_t base = slot_addr(i) & ~UINT64_C(7);
                if (far >= base && far - base < 8) mask |= 1u << i;
            }
        }
    }
    if (kr == KERN_SUCCESS && (!active || ((esr & (1u << 17)) && !mask))) {
        mach_port_deallocate(mach_task_self(), self);
        forward_trap(sig, info, context); errno = saved_errno; return;
    }

    if (kr == KERN_SUCCESS) {
        unsigned stop = mask ? mask : active;
        struct thread_record *record = thread_record_for(self);
        unsigned consumed = stop;
        if (record) consumed |= atomic_fetch_or_explicit(&record->consumed, stop, memory_order_release);
        for (unsigned i = 0; i < NSLOTS; i++) if (stop & (1u << i)) ds.__wcr[i] &= ~UINT64_C(1);

        uint64_t body = atomic_load_explicit(&g_sidb_addr, memory_order_acquire);
        if ((mask & 1u) && body) {
            /* Chunk base = the actual x27 at the IV hit (the uid-layer pointer in
             * every capture). Fall back to sidb_base+0x760 only if x27 is not a
             * plausible heap pointer (DESIGN 3.3). A wrong base is caught later
             * by mask_keybag_shape, so nothing downstream trusts garbage. */
            uint64_t x27 = untag(mc->__ss.__x[27]);
            uint64_t fallback = body - SIDB_BODY_OFFSET + X27_FALLBACK_OFFSET;
            /* x27 first (preferred), then every other register, then the
             * malloc-adjacency fallback. The tail hit verifies which is right. */
            add_candidate(x27);
            for (unsigned r = 0; r <= 28; r++) add_candidate(untag(mc->__ss.__x[r]));
            add_candidate(fallback);
            uint64_t chunk = plausible_heap(x27) ? x27 : fallback;
            unsigned long long none = 0;
            atomic_compare_exchange_strong(&g_chunk_addr, &none, chunk);
            arm_debug_state64_t nd = ds;
            if (merge_slots(&nd, consumed) == KERN_SUCCESS) ds = nd;
            atomic_store_explicit(&g_rearm, 1, memory_order_release);
        }
        kr = set_debug(self, &ds);
    }

    unsigned index = atomic_fetch_add_explicit(&g_next_event, 1, memory_order_relaxed);
    if (index < EVENT_COUNT) {
        struct event *e = &g_events[index];
        e->esr = esr; e->far = mc->__es.__far; e->slot_mask = mask; e->thread = self;
        e->pc = arm_thread_state64_get_pc(mc->__ss);
        e->lr = arm_thread_state64_get_lr(mc->__ss);
        e->sp = arm_thread_state64_get_sp(mc->__ss);
        e->x27 = mc->__ss.__x[27];
        for (unsigned i = 0; i < NSLOTS; i++) if (mask & (1u << i))
            e->hit = atomic_fetch_add_explicit(&g_slot_hits[i], 1, memory_order_relaxed);

        /* Tail read: the body [0, tail) is decrypted in place, the last block is
         * still ciphertext. Snapshot the whole chunk; publish only if it has a
         * (masked) keybag head -- proof the chunk address is right. */
        if ((mask & 8u) && atomic_load_explicit(&g_x27out_state, memory_order_acquire) == 0 &&
            g_chunk_len && g_chunk_len <= CHUNK_MAX) {
            /* C2: the decrypt thread is frozen in this handler, so the chunk is
             * alive while we test candidates. Pick the one whose bytes parse as
             * a (masked) keybag and commit it as the verified base. */
            unsigned nc = atomic_load_explicit(&g_ncand, memory_order_acquire);
            uint64_t found = 0;
            for (unsigned i = 0; i < nc; i++) {
                uint64_t c = atomic_load_explicit(&g_cand[i], memory_order_relaxed);
                if (c && read_memory(c, g_x27out, g_chunk_len) &&
                    mask_keybag_shape(g_x27out, g_chunk_len)) { found = c; break; }
            }
            if (found) {
                atomic_store_explicit(&g_chunk_addr, found, memory_order_release);
                atomic_store_explicit(&g_x27out_state, 1, memory_order_release);
            } else if (g_log >= 0) {
                static const char m[] = "x27_out: no candidate base parses as keybag; rejected\n";
                write(g_log, m, sizeof m - 1);
            }
        }
        atomic_store_explicit(&e->ready, 1, memory_order_release);
    } else {
        atomic_fetch_add_explicit(&g_lost_events, 1, memory_order_relaxed);
    }

    mach_port_deallocate(mach_task_self(), self);
    if (kr != KERN_SUCCESS) {
        static const char msg[] = "watchpoint disable FAILED; restoring SIGTRAP\n";
        if (g_log >= 0) write(g_log, msg, sizeof msg - 1);
        forward_trap(sig, info, context);
    }
    errno = saved_errno;
}

/* ===================================================================== *
 * 5. Capture completion, unmask, and logging (off the signal path)
 * ===================================================================== */

static const char *source_name(unsigned mask) {
    switch (mask) {
    case 1: return "IV";  case 2: return "SIDB"; case 4: return "X27HEAD";
    case 8: return "X27TAIL"; case 0: return "UNKNOWN"; default: return "MULTI";
    }
}

static void write_file(const char *path, const uint8_t *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) { write_all(fd, data, len); close(fd); }
}

/* Drain hit log + flush products once captured. */
static void drain(void) {
    for (unsigned i = 0; i < EVENT_COUNT; i++) {
        struct event *e = &g_events[i];
        if (atomic_load_explicit(&e->ready, memory_order_acquire) != 1) continue;
        char b[256];
        snprintf(b, sizeof b,
            "[HIT %u] source=%s thread=%#llx pc=%#llx static=%#llx FAR=%#llx x27=%#llx\n",
            i, source_name(e->slot_mask), (unsigned long long)e->thread,
            (unsigned long long)e->pc, (unsigned long long)(e->pc - g_slide),
            (unsigned long long)e->far, (unsigned long long)e->x27);
        logline(b);
        atomic_store_explicit(&e->ready, 2, memory_order_release);
    }
    if (atomic_load_explicit(&g_masked_state, memory_order_acquire) == 1) {
        uint8_t plain[CHUNK_MAX], m[16];
        write_file(OUT_MASKED, g_masked, g_chunk_len);
        if (mask_unmask(g_masked, g_chunk_len, plain, m)) {
            write_file(OUT_PLAIN, plain, g_chunk_len);
            char b[160];
            char mh[33]; for (unsigned i = 0; i < 16; i++) snprintf(mh + i * 2, 3, "%02x", m[i]);
            snprintf(b, sizeof b, "unmasked OK -> %s ; derived M=%s\n", OUT_PLAIN, mh);
            logline(b);
            if (g_version && memcmp(m, g_version->expected_mask, 16) &&
                memcmp(g_version->expected_mask, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16)) {
                logline("WARNING: derived M differs from version table expected_mask\n");
            }
        } else {
            logline("mask_unmask FAILED on captured masked keybag\n");
        }
        memset(plain, 0, sizeof plain);
        atomic_store_explicit(&g_masked_state, 2, memory_order_release);
    }
}

/* Complete the masked keybag: reuse the reliable body from the in-handler tail
 * snapshot and race ONLY the last block, accepting it once it has settled (two
 * identical reads) while block0 still holds the keybag header (chunk not yet
 * freed). This is DESIGN 3.1 step 4 -- not the discarded "accept on first
 * change" byte race. */
static void complete_masked(void) {
    if (!g_chunk_len || atomic_load_explicit(&g_masked_state, memory_order_acquire) != 0)
        return;
    for (unsigned w = 0; w < 200000 &&
         atomic_load_explicit(&g_x27out_state, memory_order_acquire) == 0; w++) { }
    if (atomic_load_explicit(&g_x27out_state, memory_order_acquire) == 0) return;
    /* The tail hit has committed the shape-verified base (C2); read it now. */
    uint64_t c = atomic_load_explicit(&g_chunk_addr, memory_order_acquire);
    if (!c) return;

    uint8_t ct_last[16], head0[16], cur[16], prev[16];
    memcpy(ct_last, g_x27out + g_tail_offset, 16);
    memcpy(head0, g_x27out, 16);
    unsigned have_prev = 0, stable = 0;
    mach_timebase_info_data_t tb; mach_timebase_info(&tb);
    uint64_t deadline = mach_absolute_time() + (uint64_t)50 * 1000 * 1000 * tb.denom / tb.numer;
    while (mach_absolute_time() < deadline) {
        uint8_t b0[16];
        if (!read_memory(c, b0, 16) || memcmp(b0, head0, 16)) { have_prev = 0; continue; }
        if (!read_memory(c + g_tail_offset, cur, 16)) { have_prev = 0; continue; }
        if (!memcmp(cur, ct_last, 16)) { have_prev = 0; continue; } /* last block not yet decrypted */
        if (have_prev && !memcmp(cur, prev, 16)) {
            if (++stable >= 2) {
                memcpy(g_masked, g_x27out, g_chunk_len);
                memcpy(g_masked + g_tail_offset, cur, 16);
                atomic_store_explicit(&g_masked_state, 1, memory_order_release);
                return;
            }
        } else {
            stable = 0;
        }
        memcpy(prev, cur, 16); have_prev = 1;
    }
    /* Last block never settled (freed too fast): fall back to the in-handler
     * body with the ciphertext last block. convert does not need the tail, and
     * mask_unmask derives M from the head regardless. */
    memcpy(g_masked, g_x27out, g_chunk_len);
    atomic_store_explicit(&g_masked_state, 1, memory_order_release);
    logline("note: last block did not settle; using in-handler body\n");
}

static void *worker_thread(void *unused) {
    (void)unused;
    thread_t self = mach_thread_self();
    arm_debug_state64_t ds;
    if (get_debug(self, &ds) == KERN_SUCCESS) {
        for (unsigned i = 0; i < NSLOTS; i++) if (owned(&ds, i)) ds.__wcr[i] &= ~UINT64_C(1);
        set_debug(self, &ds);
    }
    mach_port_deallocate(mach_task_self(), self);
    for (;;) {
        if (atomic_exchange_explicit(&g_rearm, 0, memory_order_acq_rel)) {
            uint64_t c = atomic_load(&g_chunk_addr);
            char b[128]; snprintf(b, sizeof b, "x27 chunk=%#llx len=%zu; arming slots 2/3\n",
                (unsigned long long)c, g_chunk_len); logline(b);
            complete_masked();     /* race the last block before free */
            arm_all_threads(true); /* extend slots 2/3 to other threads */
        }
        drain();
        unsigned lost = atomic_exchange(&g_lost_events, 0);
        if (lost) { char b[64]; snprintf(b, sizeof b, "lost events=%u\n", lost); logline(b); }
        usleep(2000);
    }
    return NULL;
}

/* ===================================================================== *
 * 6. sidb read hooks — the slot-1 trigger (ellekit MSHookFunction)
 * ===================================================================== */

static ssize_t (*orig_read)(int, void *, size_t);
static ssize_t (*orig_read_nc)(int, void *, size_t);
static ssize_t (*orig_pread)(int, void *, size_t, off_t);
static ssize_t (*orig_pread_nc)(int, void *, size_t, off_t);
static void *(*orig_mmap)(void *, size_t, int, int, int, off_t);

/* Arm slot 1 given a pointer to the sidb FILE START (its 20-byte header).
 * chunk_len comes from the fstat'd file size (DESIGN 3.3), so it no longer
 * depends on HOW fairplayd read the file -- read/pread/mmap all funnel here.
 * The CAS winner parks SIDB_CLAIMING, is then the sole writer of
 * g_chunk_len/g_tail_offset, and release-stores the real body address last so
 * those fields are published with it (no concurrent non-atomic writers). */
static void arm_sidb_at(const void *sidb_base) {
    if (atomic_load_explicit(&g_sidb_addr, memory_order_acquire)) return;
    size_t total = g_sidb_filesize;
    if (total < 36) return;
    size_t chunk_len = total - SIDB_BODY_OFFSET;
    if (chunk_len < 32 || chunk_len > CHUNK_MAX) return;

    unsigned long long zero = 0;
    if (!atomic_compare_exchange_strong_explicit(&g_sidb_addr, &zero, SIDB_CLAIMING,
            memory_order_acq_rel, memory_order_acquire)) return;
    g_chunk_len = chunk_len;
    g_tail_offset = chunk_len - 16;
    unsigned long long body = (uintptr_t)sidb_base + SIDB_BODY_OFFSET;
    atomic_store_explicit(&g_sidb_addr, body, memory_order_release);

    char b[160]; snprintf(b, sizeof b,
        "sidb seen: base=%p body=%#llx chunk_len=%zu; arming slot1\n",
        sidb_base, body, chunk_len); logline(b);
    arm_all_threads(false);
}

/* read()/pread() path: confirm the bytes are the sidb by header prefix. */
static void maybe_arm_sidb(const void *buf, ssize_t ret) {
    if (ret <= 0 || !g_sidb_len || (size_t)ret < g_sidb_len) return;
    if (atomic_load_explicit(&g_sidb_addr, memory_order_acquire)) return;
    if (memcmp(buf, g_sidb_head, g_sidb_len)) return;
    arm_sidb_at(buf);
}
static ssize_t hook_read(int fd, void *buf, size_t n) { ssize_t r = orig_read(fd, buf, n); maybe_arm_sidb(buf, r); return r; }
static ssize_t hook_read_nc(int fd, void *buf, size_t n) { ssize_t r = orig_read_nc(fd, buf, n); maybe_arm_sidb(buf, r); return r; }
static ssize_t hook_pread(int fd, void *buf, size_t n, off_t o) { ssize_t r = orig_pread(fd, buf, n, o); maybe_arm_sidb(buf, r); return r; }
static ssize_t hook_pread_nc(int fd, void *buf, size_t n, off_t o) { ssize_t r = orig_pread_nc(fd, buf, n, o); maybe_arm_sidb(buf, r); return r; }

/* mmap() path: fairplayd may map the sidb instead of read()ing it (DESIGN 3.3).
 * Identify it by the fd's path (F_GETPATH), NOT its contents -- a fresh mapping
 * is lazily paged so the bytes may not be present yet. chunk_len comes from
 * g_sidb_filesize, so no read return value is needed. Only whole-file,
 * readable, offset-0 mappings qualify. */
static bool fd_is_sidb(int fd) {
    if (fd < 0) return false;
    char path[1024];
    if (fcntl(fd, F_GETPATH, path) != 0) return false;
    return strcmp(path, SIDB_PATH) == 0;
}
static void *hook_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    void *r = orig_mmap(addr, len, prot, flags, fd, off);
    if (r != MAP_FAILED && off == 0 && (prot & PROT_READ) &&
        !atomic_load_explicit(&g_sidb_addr, memory_order_acquire) && fd_is_sidb(fd)) {
        arm_sidb_at(r);
    }
    return r;
}

static void install_read_hooks(void) {
    /* C-linkage MSHookFunction (DESIGN 3.3): ellekit exports it and libsubstrate
     * symlinks to ellekit, so RTLD_DEFAULT resolves it without a Swift-mangled
     * name. dlopen ellekit explicitly only as a fallback. */
    void (*MSHookFunction)(void *, void *, void **) = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (!MSHookFunction) {
        void *ek = dlopen("/var/jb/usr/lib/libellekit.dylib", RTLD_NOW);
        if (!ek) ek = dlopen("/var/jb/usr/lib/ellekit/libellekit.dylib", RTLD_NOW);
        if (ek) MSHookFunction = dlsym(ek, "MSHookFunction");
    }
    if (!MSHookFunction) { logline("MSHookFunction unavailable; slot1 cannot arm\n"); return; }

    struct { const char *name; void *repl; void **orig; } h[] = {
        {"read",             (void *)hook_read,    (void **)&orig_read},
        {"__read_nocancel",  (void *)hook_read_nc, (void **)&orig_read_nc},
        {"pread",            (void *)hook_pread,   (void **)&orig_pread},
        {"__pread_nocancel", (void *)hook_pread_nc,(void **)&orig_pread_nc},
    };
    unsigned hooked = 0;
    for (unsigned i = 0; i < 4; i++) {
        void *t = dlsym(RTLD_DEFAULT, h[i].name);
        if (!t) continue;
        MSHookFunction(t, h[i].repl, h[i].orig); hooked++;
    }
    void *mt = dlsym(RTLD_DEFAULT, "mmap");
    if (mt) { MSHookFunction(mt, (void *)hook_mmap, (void **)&orig_mmap); hooked++; }
    char b[64]; snprintf(b, sizeof b, "sidb hooks installed=%u\n", hooked); logline(b);
}

static void load_sidb_head(void) {
    int fd = open(SIDB_PATH, O_RDONLY);
    if (fd < 0) { logline("sidb open failed; slot1 cannot arm\n"); return; }
    /* Full size, so chunk_len does not depend on how fairplayd reads the file. */
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size >= 36) g_sidb_filesize = (size_t)st.st_size;
    while (g_sidb_len < sizeof g_sidb_head) {
        ssize_t n = read(fd, g_sidb_head + g_sidb_len, sizeof g_sidb_head - g_sidb_len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        g_sidb_len += (size_t)n;
    }
    close(fd);
    if (g_sidb_len < 36) { g_sidb_len = 0; logline("sidb too small; slot1 cannot arm\n"); }
    if (!g_sidb_filesize) logline("sidb size unknown; slot1 cannot arm\n");
}

/* ===================================================================== *
 * 7. KEYBAG_IV anchor: search the main image's const sections for the
 *    version table's IV bytes (DESIGN 3.3; removes the hardcoded address).
 * ===================================================================== */

static uint64_t find_iv(const struct mach_header_64 *mh) {
    static const char *const sects[][2] = {
        {"__TEXT", "__const"}, {"__DATA_CONST", "__const"}, {"__DATA", "__const"},
    };
    for (unsigned s = 0; s < sizeof sects / sizeof sects[0]; s++) {
        unsigned long size = 0;
        uint8_t *base = getsectiondata((void *)mh, sects[s][0], sects[s][1], &size);
        if (!base || size < 16) continue;
        for (unsigned long off = 0; off + 16 <= size; off++) {
            if (!memcmp(base + off, g_version->keybag_iv, 16)) {
                return (uint64_t)(uintptr_t)(base + off);
            }
        }
    }
    return 0;
}

/* ===================================================================== *
 * 8. Constructor
 * ===================================================================== */

__attribute__((constructor)) static void init(void) {
    g_log = open(OUT_LOG, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    logline("fp inject loaded\n");

    uint32_t idx = UINT32_MAX;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header *h = _dyld_get_image_header(i);
        if (h && h->filetype == MH_EXECUTE) { idx = i; break; }
    }
    if (idx == UINT32_MAX) { logline("main executable not found; aborting\n"); return; }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(idx);
    g_slide = _dyld_get_image_vmaddr_slide(idx);

    /* Refuse unless the running fairplayd build is in the version table. */
    g_version = version_for_self();
    if (!g_version) { logline("fairplayd build not in version table; refusing\n"); return; }

    g_iv_addr = find_iv(mh);
    if (!g_iv_addr) { logline("KEYBAG_IV not found in const sections; no watchpoints\n"); return; }
    char b[160];
    snprintf(b, sizeof b, "version=%s slide=%#llx IV=%#llx (static %#llx)\n",
        g_version->name, (unsigned long long)g_slide, (unsigned long long)g_iv_addr,
        (unsigned long long)(g_iv_addr - g_slide)); logline(b);

    struct sigaction sa = {0};
    sa.sa_sigaction = on_sigtrap; sa.sa_flags = SA_SIGINFO; sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTRAP, &sa, &g_previous) != 0) { logline("sigaction FAILED\n"); return; }

    if (!arm_all_threads(false)) logline("initial coverage incomplete\n");
    load_sidb_head();
    install_read_hooks();

    pthread_t th;
    if (pthread_create(&th, NULL, worker_thread, NULL)) logline("worker thread create FAILED\n");
    else pthread_detach(th);
}
