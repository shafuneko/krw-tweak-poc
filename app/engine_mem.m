#import "engine_mem.h"

#import "demo_target.h"
#import "krw.h"
#import "krw_private.h"
#import "pm_walk.h"

#import <errno.h>
#import <limits.h>
#import <mach/mach_time.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

// Live task/pmap offsets verified by Terminus's socket carrier setup
// (sources/krw/krw_socket.m) on the supported 24B156 kernels.
static const uint64_t kKRETaskMapOffset = 0x28;
static const uint64_t kKREVMMapPmapOffset = 0x58;
static const uint64_t kKREPmapRootVAOffset = 0;
static const uint64_t kKREPmapRootPAOffset = 8;

// vm_map / vm_map_entry layout of the 24B156 kernel (XNU xnu-12377 layout:
// ilock 0x10, unlink_timestamp 0x8, vm_map_header at +0x18, vm_map_store_root
// 0x10, pmap at +0x58; vm_map_links is 0x28 bytes with next at +0).
static const uint64_t kKREMapHdrOffset = 0x18;
static const uint64_t kKREMapHdrNextOffset = 0x18;
static const uint64_t kKREMapHdrNEntriesOffset = 0x40;
static const uint64_t kKREEntryNextOffset = 0x00;
static const uint64_t kKREEntryStartOffset = 0x10;
static const uint64_t kKREEntryEndOffset = 0x18;
static const uint64_t kKREEntryObjectOffset = 0x28;
static const uint64_t kKREEntryFlagsOffset = 0x38;
static const uint64_t kKREEntryProtShift = 7;
static const uint64_t kKREEntryProtMask = 0x7;
static const uint32_t kKREMaxRegions = 2000000;
static const uint64_t kKREMaxUserAddress = 0x10000000000ULL;

static const uint64_t kKREPageSize = 0x4000ULL;
static const uint64_t kKREPageMask = 0x3fffULL;
static const uint64_t kKRETableMask = 0x0000ffffffffc000ULL;
static const uint64_t kKREBlockMask = 0x0000fffffe000000ULL;
static const uint64_t kKREBlockOffsetMask = 0x1ffffffULL;
static const uint64_t kKRETagMask = 0x0f00000000000000ULL;
static const uint64_t kKREUserVAMax = 0x7fffffffffULL;
static const uint64_t kKREAperturePrefix = 0xfffffdULL;
static const uint64_t kKREMaxTransfer = 1ULL << 20;
static const unsigned kKREMaxApertureRanges = 64;

static const uint64_t kKREScanDefaultBudget = 8ULL << 20;
static const uint64_t kKREScanMaxBudget = 256ULL << 20;
static const uint64_t kKREScanScriptMaxBudget = 64ULL << 20;
static const uint64_t kKREScanChunkSize = 1ULL << 20;
static const uint64_t kKREScanTimeLimitMs = 90ULL * 1000ULL;
static const NSUInteger kKREScanMaxCandidates = 100000;
static const NSUInteger kKREScriptMaxResults = 5000;

static _Atomic BOOL gKREWriteAccessAllowed = NO;

void KRESetWriteAccess(BOOL enabled) {
    atomic_store_explicit(&gKREWriteAccessAllowed, enabled ? YES : NO,
                          memory_order_release);
}

BOOL KREWriteAccessEnabled(void) {
    return atomic_load_explicit(&gKREWriteAccessAllowed, memory_order_acquire);
}

typedef struct {
    uint64_t physicalStart;
    uint64_t virtualStart;
    uint64_t pageCount;
    BOOL loaded;
} KREApertureRange;

typedef struct {
    uint32_t vaBits;
    uint64_t countPointerAddress;
    uint64_t tablePointerAddress;
    uint64_t tablePointer;
    unsigned rangeCount;
    BOOL rangeCountLoaded;
    KREApertureRange ranges[kKREMaxApertureRanges];
    KREWalkState walk;
} KREPMContext;

static volatile uint64_t gKREPMSelfTestWord = 0x4b6e697665734855ULL;

static BOOL KREPMFail(NSString **error, NSString *message) {
    if (error) *error = message;
    return NO;
}

static uint64_t KREPMCanonicalize(uint64_t raw, uint32_t bits) {
    if (bits != 39 && bits != 42) return 0;
    const uint64_t mask = (UINT64_C(1) << bits) - 1;
    uint64_t value = raw & mask;
    if (value & (UINT64_C(1) << (bits - 1))) value |= ~mask;
    return value;
}

static uint64_t KREPMPointerForAccess(uint64_t raw, uint32_t bits) {
    const uint64_t canonical = KREPMCanonicalize(raw, bits);
    return bits == 42 ?
        (canonical & ~kKRETagMask) | (raw & kKRETagMask) : canonical;
}

static BOOL KREPMIsAperturePointer(uint64_t value, uint32_t bits) {
    return bits == 42 && value != 0 && value != UINT64_MAX &&
        (value >> 40) == kKREAperturePrefix;
}

static BOOL KREPMIsKernelPointer(uint64_t value, uint32_t bits) {
    const uint64_t canonical = KREPMCanonicalize(value, bits);
    if (!canonical) return NO;
    const uint64_t top = canonical >> 32;
    return bits == 39 ?
        (top >= UINT64_C(0xffffffc0) && top <= UINT64_C(0xfffffff0)) :
        (top >= UINT64_C(0xfffffc00) && top <= UINT64_C(0xfffffeff));
}

static uint64_t KREPMMappingPointer(uint64_t raw, uint32_t bits) {
    return KREPMIsAperturePointer(raw, bits) ?
        raw : KREPMPointerForAccess(raw, bits);
}

static BOOL KREPMIsMappingPointer(uint64_t value, uint32_t bits) {
    return KREPMIsAperturePointer(value, bits) ||
        KREPMIsKernelPointer(value, bits);
}

static BOOL KREPMRead64(uint64_t address, uint64_t *value) {
    return krw_kreadbuf(address, value, sizeof(*value)) == KRWStatusOK;
}

static BOOL KREPMRead32(uint64_t address, uint32_t *value) {
    return krw_kreadbuf(address, value, sizeof(*value)) == KRWStatusOK;
}

static BOOL KREPMReadPointer(uint64_t address, uint32_t bits,
                             uint64_t *value) {
    uint64_t raw = 0;
    if (!KREPMRead64(address, &raw)) return NO;
    uint64_t resolved = KREPMPointerForAccess(raw, bits);
    if (!KREPMIsKernelPointer(resolved, bits)) return NO;
    *value = resolved;
    return YES;
}

static BOOL KREPMLoadApertureRanges(KREPMContext *context, NSString **error) {
    if (context->rangeCountLoaded) return YES;
    uint64_t countPointer = 0, countWord = 0;
    uint64_t tablePointer = 0;
    if (!KREPMReadPointer(context->countPointerAddress, context->vaBits,
                          &countPointer) ||
        !KREPMRead64(countPointer, &countWord) ||
        !KREPMReadPointer(context->tablePointerAddress, context->vaBits,
                          &tablePointer)) {
        return KREPMFail(error,
            @"physical-aperture globals could not be read");
    }
    if (countWord == 0 || countWord > kKREMaxApertureRanges) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"physical-aperture range count is invalid: %llu", countWord]);
    }
    if (!KREPMIsMappingPointer(tablePointer, context->vaBits)) {
        return KREPMFail(error,
            @"physical-aperture range table pointer is invalid");
    }
    context->tablePointer = tablePointer;
    context->rangeCount = (unsigned)countWord;
    context->rangeCountLoaded = YES;
    return YES;
}

static BOOL KREPMMapPhysicalAny(KREPMContext *context, uint64_t physical,
                                uint64_t *alias, NSString **error) {
    if (!physical || (physical >> 48) != 0) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"physical address 0x%016llx is invalid", physical]);
    }
    uint64_t pagePhysical = physical & ~kKREPageMask;
    uint64_t pageOffset = physical & kKREPageMask;
    if (!KREPMLoadApertureRanges(context, error)) return NO;
    for (unsigned index = 0; index < context->rangeCount; ++index) {
        KREApertureRange *range = &context->ranges[index];
        uint64_t entry = context->tablePointer + (uint64_t)index * 24;
        if (!range->loaded) {
            uint64_t start = 0, virtualStartRaw = 0, pageCount = 0;
            if (!KREPMRead64(entry, &start) ||
                !KREPMRead64(entry + 8, &virtualStartRaw) ||
                !KREPMRead64(entry + 16, &pageCount)) {
                return KREPMFail(error,
                    @"physical-aperture range entry could not be read");
            }
            uint64_t virtualStart =
                KREPMMappingPointer(virtualStartRaw, context->vaBits);
            if (!KREPMIsMappingPointer(virtualStart, context->vaBits) ||
                (virtualStart & kKREPageMask) != 0) {
                return KREPMFail(error,
                    @"physical-aperture mapped start is invalid");
            }
            range->physicalStart = start;
            range->virtualStart = virtualStart;
            range->pageCount = pageCount;
            range->loaded = YES;
        }
        uint64_t span = 0, end = 0;
        if (!range->physicalStart ||
            (range->physicalStart & kKREPageMask) != 0 ||
            range->pageCount == 0 || range->pageCount > 0x100000 ||
            __builtin_mul_overflow(range->pageCount, kKREPageSize, &span) ||
            __builtin_add_overflow(range->physicalStart, span, &end)) {
            return KREPMFail(error,
                @"physical-aperture range bounds are invalid");
        }
        if (pagePhysical < range->physicalStart || pagePhysical >= end) continue;
        uint64_t mapped = 0;
        if (__builtin_add_overflow(range->virtualStart,
                                   pagePhysical - range->physicalStart,
                                   &mapped) ||
            __builtin_add_overflow(mapped, pageOffset, &mapped) ||
            !KREPMIsMappingPointer(mapped, context->vaBits)) {
            return KREPMFail(error,
                @"physical-aperture alias is outside the kernel space");
        }
        *alias = mapped;
        return YES;
    }
    return KREPMFail(error, [NSString stringWithFormat:
        @"physical page 0x%016llx is absent from the aperture ranges",
        pagePhysical]);
}

static BOOL KREPMMapPhysical(KREPMContext *context, uint64_t physical,
                             uint64_t *alias, NSString **error) {
    if (!physical || (physical & kKREPageMask) != 0) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"physical address 0x%016llx is not a 16 KiB page", physical]);
    }
    return KREPMMapPhysicalAny(context, physical, alias, error);
}

static BOOL KREPMAddRoot(KREPMContext *context, uint64_t candidate) {
    if (!candidate || !KREPMIsMappingPointer(candidate, context->vaBits)) {
        return NO;
    }
    return krewalk_add_root(&context->walk, candidate) == 0;
}

static BOOL KREPMResolveRoot(KREPMContext *context, uint64_t task,
                             NSString **error) {
    uint64_t map = 0, pmap = 0, rawRootVA = 0, rawRootPA = 0;
    if (!KREPMReadPointer(task + kKRETaskMapOffset, context->vaBits, &map) ||
        !KREPMReadPointer(map + kKREVMMapPmapOffset, context->vaBits, &pmap) ||
        !KREPMRead64(pmap + kKREPmapRootVAOffset, &rawRootVA) ||
        !KREPMRead64(pmap + kKREPmapRootPAOffset, &rawRootPA)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"task 0x%016llx map/pmap root did not resolve", task]);
    }
    if (!rawRootVA && !rawRootPA) {
        return KREPMFail(error, @"pmap root is empty");
    }
    krewalk_state_init(&context->walk, context->vaBits);

    // Candidate 1: stored root VA normalized for 42-bit top-byte tags while
    // preserving the tag (or kept verbatim when it is an aperture pointer).
    // On 42-bit MTE kernels this pointer can carry low offset bits such as
    // 0x3800; the walk uses it as the table base exactly as stored.
    if (rawRootVA) {
        uint64_t rootVirtual = KREPMMappingPointer(rawRootVA, context->vaBits);
        KREPMAddRoot(context, rootVirtual);
    }
    // Candidate 2: PTOV/aperture alias of the raw root PA. The raw PA may not
    // be 16 KiB aligned; mapping it preserves the low offset so reads land at
    // the same bytes as the original mapping (lara-f2 krw_ptov(root_pa)).
    if (rawRootPA) {
        uint64_t physicalAlias = 0;
        if (KREPMMapPhysicalAny(context, rawRootPA, &physicalAlias, NULL)) {
            KREPMAddRoot(context, physicalAlias);
        }
    }
    // Candidate 3: PTOV alias of the 16 KiB-aligned root PA page
    // (lara-f2 krw_ptov(root_pa & 0x0000ffffffffc000)).
    if (rawRootPA) {
        uint64_t pageAlias = 0;
        if (KREPMMapPhysical(context, rawRootPA & kKRETableMask, &pageAlias,
                             NULL)) {
            KREPMAddRoot(context, pageAlias);
        }
    }
    if (context->walk.root_count == 0) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"pmap root is invalid raw=0x%016llx pa=0x%016llx",
            rawRootVA, rawRootPA]);
    }
    return YES;
}

static BOOL KREPMResolveContext(pid_t pid, const RCDemoLayout *layout,
                                KREPMContext *context, uint64_t *taskOut,
                                uint64_t *mapOut, NSString **error) {
    if (!krw_is_ready()) {
        return KREPMFail(error, @"KRW is not initialized");
    }
    if (!layout || RCDemoCurrentTarget() == RCDemoTargetUnsupported) {
        return KREPMFail(error, @"target layout is not resolved");
    }
    if (pid <= 0) {
        return KREPMFail(error,
            @"kernel_task (pid 0) has no user address space; attach an app process such as SpringBoard or the game");
    }
    if (layout->kernel_va_bits != 42) {
        return KREPMFail(error,
            @"process memory requires the 42-bit kernel target");
    }
    memset(context, 0, sizeof(*context));
    context->vaBits = layout->kernel_va_bits;

    uint64_t proc = 0, task = 0, map = 0;
    NSString *resolveError = nil;
    if (!RCDemoResolveProcByPID(pid, &proc, &resolveError)) {
        return KREPMFail(error, resolveError ?:
            [NSString stringWithFormat:@"PID %d was not found", pid]);
    }
    uint64_t procRO = 0;
    if (!KREPMReadPointer(proc + layout->proc_ro, context->vaBits, &procRO) ||
        !KREPMReadPointer(procRO + layout->proc_ro_task, context->vaBits,
                          &task) ||
        !KREPMReadPointer(task + kKRETaskMapOffset, context->vaBits, &map)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"proc 0x%016llx -> proc_ro -> task -> map did not resolve", proc]);
    }
    if (krw_physical_aperture_globals(&context->countPointerAddress,
                                      &context->tablePointerAddress) !=
        KRWStatusOK) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"physical aperture is unavailable: %@", krw_last_error()]);
    }
    if (!KREPMResolveRoot(context, task, error)) return NO;
    if (taskOut) *taskOut = task;
    if (mapOut) *mapOut = map;
    return YES;
}

static uint64_t KREPMWalkRead64(void *rawContext, uint64_t address,
                                uint64_t *value) {
    (void)rawContext;
    return KREPMRead64(address, value) ? 1 : 0;
}

static int KREPMWalkMapPhysical(void *rawContext, uint64_t physical,
                                uint64_t *alias) {
    KREPMContext *context = rawContext;
    return KREPMMapPhysicalAny(context, physical, alias, NULL) ? 0 : -1;
}

static BOOL KREPMTranslate(KREPMContext *context, uint64_t va,
                           uint64_t *physical, NSString **error) {
    KREWalkOps ops = {
        .read64 = KREPMWalkRead64,
        .map_physical = KREPMWalkMapPhysical,
        .ctx = context,
    };
    uint64_t result = 0;
    int status = krewalk_translate(&context->walk, &ops, va, &result);
    if (status != KREWALK_OK) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"page-table walk failed for 0x%016llx: %s", va,
            krewalk_error_string(status)]);
    }
    *physical = result;
    return YES;
}

BOOL KREPMApertureAliasForUserAddress(pid_t pid, uint64_t userAddress,
                                      uint64_t *alias, uint64_t *physical,
                                      NSString **error) {
    if (error) *error = nil;
    if (!alias) return KREPMFail(error, @"missing aperture alias output");
    if (!krw_is_ready()) return KREPMFail(error, @"KRW is not initialized");
    const RCDemoLayout *layout = RCDemoCurrentLayout();
    if (!layout || RCDemoCurrentTarget() == RCDemoTargetUnsupported) {
        return KREPMFail(error, @"target layout is not resolved");
    }
    KREPMContext context;
    if (!KREPMResolveContext(pid, layout, &context, NULL, NULL, error))
        return NO;
    uint64_t translated = 0;
    if (!KREPMTranslate(&context, userAddress, &translated, error))
        return NO;
    uint64_t pageAlias = 0;
    if (!KREPMMapPhysicalAny(&context, translated & ~kKREPageMask,
                             &pageAlias, error)) return NO;
    *alias = pageAlias + (userAddress & kKREPageMask);
    if (physical) *physical = translated;
    return YES;
}

static BOOL KREPMReadRangeWithContext(KREPMContext *context,
                                      uint64_t address, size_t length,
                                      void *output, NSString **error) {
    uint8_t *bytes = output;
    size_t done = 0;
    while (done < length) {
        uint64_t va = address + done;
        size_t pageOffset = (size_t)(va & kKREPageMask);
        size_t chunk = length - done;
        size_t room = (size_t)(kKREPageSize - pageOffset);
        if (chunk > room) chunk = room;
        uint64_t physical = 0, pageAlias = 0;
        NSString *stepError = nil;
        if (!KREPMTranslate(context, va, &physical, &stepError) ||
            !KREPMMapPhysical(context, physical & ~kKREPageMask, &pageAlias,
                              &stepError)) {
            if (error) *error = stepError ?: @"page translation failed";
            return NO;
        }
        if (krw_kreadbuf(pageAlias + pageOffset, bytes + done, chunk) !=
            KRWStatusOK) {
            if (error) {
                *error = [NSString stringWithFormat:
                    @"page read at 0x%016llx failed: %@", va, krw_last_error()];
            }
            return NO;
        }
        done += chunk;
    }
    return YES;
}

static BOOL KREPMWriteRangeWithContext(KREPMContext *context,
                                       uint64_t address, const void *input,
                                       size_t length, NSString **error) {
    const uint8_t *bytes = input;
    size_t done = 0;
    uint8_t verify[0x4000];
    while (done < length) {
        uint64_t va = address + done;
        size_t pageOffset = (size_t)(va & kKREPageMask);
        size_t chunk = length - done;
        size_t room = (size_t)(kKREPageSize - pageOffset);
        if (chunk > room) chunk = room;
        uint64_t physical = 0, pageAlias = 0;
        NSString *stepError = nil;
        if (!KREPMTranslate(context, va, &physical, &stepError) ||
            !KREPMMapPhysical(context, physical & ~kKREPageMask, &pageAlias,
                              &stepError)) {
            if (error) *error = stepError ?: @"page translation failed";
            return NO;
        }
        uint64_t alias = pageAlias + pageOffset;
        if (krw_kwritebuf(alias, bytes + done, chunk) != KRWStatusOK) {
            if (error) {
                *error = [NSString stringWithFormat:
                    @"page write at 0x%016llx failed: %@", va, krw_last_error()];
            }
            return NO;
        }
        if (krw_kreadbuf(alias, verify, chunk) != KRWStatusOK ||
            memcmp(verify, bytes + done, chunk) != 0) {
            if (error) {
                *error = [NSString stringWithFormat:
                    @"write readback mismatch at 0x%016llx", va];
            }
            return NO;
        }
        done += chunk;
    }
    return YES;
}

BOOL KREPMRead(pid_t pid, uint64_t address, size_t length, NSData **output,
               NSString **error) {
    if (output) *output = nil;
    if (error) *error = nil;
    if (!krw_is_ready()) return KREPMFail(error, @"KRW is not initialized");
    if (length == 0) {
        if (output) *output = [NSData data];
        return YES;
    }
    if (length > kKREMaxTransfer) {
        return KREPMFail(error, @"length exceeds the 1 MiB transfer limit");
    }
    uint64_t end = 0;
    if (__builtin_add_overflow(address, (uint64_t)length - 1, &end)) {
        return KREPMFail(error, @"address range overflows");
    }

    // Canonical kernel addresses use the kernel R/W primitive directly.
    if (address >= UINT64_C(0xffff000000000000)) {
        NSMutableData *data = [NSMutableData dataWithLength:length];
        if (!data) return KREPMFail(error, @"allocation failed");
        int status = krw_kreadbuf(address, data.mutableBytes, length);
        if (status != KRWStatusOK) {
            return KREPMFail(error, [NSString stringWithFormat:
                @"kernel read at 0x%016llx failed: %@", address,
                krw_last_error()]);
        }
        if (output) *output = [data copy];
        return YES;
    }
    if (end > kKREUserVAMax) {
        return KREPMFail(error, @"address range is not a user virtual address");
    }
    const RCDemoLayout *layout = RCDemoCurrentLayout();
    KREPMContext context;
    if (!KREPMResolveContext(pid, layout, &context, NULL, NULL,
                             error)) return NO;

    NSMutableData *data = [NSMutableData dataWithLength:length];
    if (!data) return KREPMFail(error, @"allocation failed");
    if (!KREPMReadRangeWithContext(&context, address, length,
                                   data.mutableBytes, error)) return NO;
    if (output) *output = [data copy];
    return YES;
}

BOOL KREPMWrite(pid_t pid, uint64_t address, NSData *data, NSString **error) {
    if (error) *error = nil;
    if (!KREWriteAccessEnabled()) {
        return KREPMFail(error,
            @"read-only mode: enable write access to modify process memory");
    }
    if (!data) return KREPMFail(error, @"missing write data");
    size_t length = data.length;
    if (length == 0) return YES;
    if (!krw_is_ready()) return KREPMFail(error, @"KRW is not initialized");
    if (length > kKREMaxTransfer) {
        return KREPMFail(error, @"length exceeds the 1 MiB transfer limit");
    }
    uint64_t end = 0;
    if (__builtin_add_overflow(address, (uint64_t)length - 1, &end)) {
        return KREPMFail(error, @"address range overflows");
    }
    if (address < UINT64_C(0x1000) || end > kKREUserVAMax) {
        return KREPMFail(error,
            @"pm_write accepts user virtual addresses only");
    }
    const RCDemoLayout *layout = RCDemoCurrentLayout();
    KREPMContext context;
    if (!KREPMResolveContext(pid, layout, &context, NULL, NULL,
                             error)) return NO;
    return KREPMWriteRangeWithContext(&context, address, data.bytes,
                                      length, error);
}

void KREPMReadBatch(pid_t pid, const uint64_t *addresses, size_t count,
                    size_t size, uint8_t *output8, uint8_t *ok) {
    if (!addresses || !output8 || !ok) return;
    memset(ok, 0, count);
    if (count == 0 || size == 0 || size > 8 || !krw_is_ready()) return;
    const RCDemoLayout *layout = RCDemoCurrentLayout();
    KREPMContext context;
    if (!KREPMResolveContext(pid, layout, &context, NULL, NULL,
                             NULL)) return;
    for (size_t i = 0; i < count; ++i) {
        uint64_t address = addresses[i];
        uint64_t end = 0;
        if (__builtin_add_overflow(address, (uint64_t)size - 1, &end) ||
            address < 0x1000 || end > kKREUserVAMax) continue;
        uint8_t *destination = output8 + i * 8;
        memset(destination, 0, 8);
        if (KREPMReadRangeWithContext(&context, address, size,
                                      destination, NULL)) {
            ok[i] = 1;
        }
    }
}

static BOOL KREPMReadSelfTest(NSString **error) {
    const uint64_t original = gKREPMSelfTestWord;
    const uint64_t address = (uint64_t)(uintptr_t)&gKREPMSelfTestWord;
    NSData *output = nil;
    NSString *reason = nil;
    if (!KREPMRead(getpid(), address, sizeof(original), &output, &reason) ||
        output.length != sizeof(original)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"pm_read self-test failed: %@", reason ?: @"no data"]);
    }
    uint64_t observed = 0;
    [output getBytes:&observed length:sizeof(observed)];
    if (observed != original) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"pm_read self-test mismatch: got=0x%016llx expected=0x%016llx",
            observed, original]);
    }
    return YES;
}

BOOL KREPMWriteSelfTest(NSString **error) {
    if (error) *error = nil;
    if (!KREWriteAccessEnabled()) {
        return KREPMFail(error, @"read-only mode: write access is disabled");
    }
    NSString *reason = nil;
    if (!KREPMReadSelfTest(&reason)) return KREPMFail(error, reason);
    const uint64_t original = gKREPMSelfTestWord;
    const uint64_t address = (uint64_t)(uintptr_t)&gKREPMSelfTestWord;
    uint64_t changed = original ^ UINT64_C(0x0101010101010101);
    NSData *changedData = [NSData dataWithBytes:&changed length:sizeof(changed)];
    if (!KREPMWrite(getpid(), address, changedData, &reason)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"pm_write self-test failed: %@", reason ?: @"unknown"]);
    }
    if (gKREPMSelfTestWord != changed) {
        return KREPMFail(error,
            @"pm_write self-test did not update the marker");
    }
    NSData *restoreData =
        [NSData dataWithBytes:&original length:sizeof(original)];
    if (!KREPMWrite(getpid(), address, restoreData, &reason)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"pm_write self-test restore failed: %@", reason ?: @"unknown"]);
    }
    if (gKREPMSelfTestWord != original) {
        return KREPMFail(error, @"pm_write self-test restore mismatch");
    }
    return YES;
}

BOOL KREPMSelfTest(NSString **error) {
    if (error) *error = nil;
    NSString *reason = nil;
    if (!KREPMReadSelfTest(&reason)) return KREPMFail(error, reason);
    if (!KREWriteAccessEnabled()) return YES;
    return KREPMWriteSelfTest(error);
}

#pragma mark - Regions

static NSString *KREProtectionString(uint32_t prot) {
    char text[4] = {'-', '-', '-'};
    if (prot & 1) text[0] = 'r';
    if (prot & 2) text[1] = 'w';
    if (prot & 4) text[2] = 'x';
    return [[NSString alloc] initWithBytes:text length:3
                                  encoding:NSASCIIStringEncoding];
}

static BOOL KREReadRegions(KREPMContext *context, uint64_t map,
                           NSArray<NSDictionary<NSString *, id> *> **out,
                           NSString **error) {
    uint64_t sentinel = map + kKREMapHdrOffset;
    uint32_t nentries = 0;
    if (!KREPMRead32(map + kKREMapHdrNEntriesOffset, &nentries) ||
        nentries > kKREMaxRegions) {
        return KREPMFail(error, @"vm_map header did not validate");
    }
    uint64_t entry = 0;
    if (!KREPMReadPointer(map + kKREMapHdrNextOffset, context->vaBits,
                          &entry)) {
        return KREPMFail(error, @"vm_map first entry pointer is invalid");
    }
    NSMutableArray<NSDictionary<NSString *, id> *> *regions =
        [NSMutableArray array];
    uint64_t limit = (uint64_t)nentries + 16;
    if (limit < 16) limit = 16;
    if (limit > kKREMaxRegions) limit = kKREMaxRegions;
    uint64_t previousAddress = 0;
    for (uint64_t index = 0; index < limit; ++index) {
        if (!entry || entry == sentinel) break;
        if (!KREPMIsKernelPointer(entry, context->vaBits)) {
            if (regions.count == 0) {
                return KREPMFail(error,
                    @"vm_map entry pointer did not validate");
            }
            break;
        }
        uint64_t start = 0, end = 0, next = 0;
        uint32_t flags = 0, objectBits = 0;
        if (!KREPMRead64(entry + kKREEntryStartOffset, &start) ||
            !KREPMRead64(entry + kKREEntryEndOffset, &end) ||
            !KREPMRead32(entry + kKREEntryFlagsOffset, &flags) ||
            !KREPMRead32(entry + kKREEntryObjectOffset, &objectBits)) {
            if (regions.count == 0) {
                return KREPMFail(error, @"vm_map entry fields were unreadable");
            }
            break;
        }
        if (start < 0x1000 || start >= end || end > kKREMaxUserAddress) {
            if (regions.count == 0) {
                return KREPMFail(error, [NSString stringWithFormat:
                    @"vm_map entry bounds did not validate (0x%016llx-0x%016llx)",
                    start, end]);
            }
            break;
        }
        uint32_t prot = (uint32_t)((flags >> kKREEntryProtShift) &
                                   kKREEntryProtMask);
        [regions addObject:@{
            @"start": @(start),
            @"end": @(end),
            @"size": @(end - start),
            @"prot": @(prot),
            @"protString": KREProtectionString(prot),
            @"isSubMap": @((objectBits & 2U) != 0),
        }];
        if (!KREPMReadPointer(entry + kKREEntryNextOffset, context->vaBits,
                              &next) || next == entry ||
            next == previousAddress) {
            break;
        }
        previousAddress = entry;
        entry = next;
    }
    if (out) *out = [regions copy];
    return YES;
}

NSArray<NSDictionary<NSString *, id> *> *
KRERegions(pid_t pid, NSString **error) {
    if (error) *error = nil;
    if (!krw_is_ready()) {
        KREPMFail(error, @"KRW is not initialized");
        return nil;
    }
    const RCDemoLayout *layout = RCDemoCurrentLayout();
    KREPMContext context;
    uint64_t map = 0;
    if (!KREPMResolveContext(pid, layout, &context, NULL, &map,
                             error)) return nil;
    NSArray<NSDictionary<NSString *, id> *> *regions = nil;
    if (!KREReadRegions(&context, map, &regions, error)) return nil;
    return regions ?: @[];
}

#pragma mark - Value encoding

static BOOL KREParseIntegerValue(NSString *valueText, KREValueType type,
                                 uint8_t out[8], NSString **error) {
    NSString *trimmed = [valueText stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0 || trimmed.length > 64) {
        return KREPMFail(error, @"empty or oversized integer value");
    }
    const char *text = trimmed.UTF8String;
    if (!text) return KREPMFail(error, @"integer value is not valid UTF-8");
    errno = 0;
    char *end = NULL;
    long long signedValue = strtoll(text, &end, 0);
    unsigned long long unsignedValue = 0;
    BOOL negative = NO;
    if (errno == ERANGE || (end && *end != '\0')) {
        errno = 0;
        end = NULL;
        unsignedValue = strtoull(text, &end, 0);
        if (errno == ERANGE || !end || *end != '\0' || end == text) {
            return KREPMFail(error, @"integer value could not be parsed");
        }
    } else {
        if (!end || end == text) {
            return KREPMFail(error, @"integer value could not be parsed");
        }
        negative = signedValue < 0;
        unsignedValue = (unsigned long long)signedValue;
    }
    if (type == KREValueTypeU8) {
        if (negative || unsignedValue > 0xffULL) {
            return KREPMFail(error, @"u8 value must be 0..255");
        }
        out[0] = (uint8_t)unsignedValue;
        return YES;
    }
    if (type == KREValueTypeI32) {
        if (negative) {
            if (signedValue < INT32_MIN) {
                return KREPMFail(error, @"i32 value is out of range");
            }
            int32_t value = (int32_t)signedValue;
            memcpy(out, &value, sizeof(value));
        } else {
            if (unsignedValue > UINT32_MAX) {
                return KREPMFail(error, @"i32 value is out of range");
            }
            uint32_t value = (uint32_t)unsignedValue;
            memcpy(out, &value, sizeof(value));
        }
        return YES;
    }
    // i64: two's complement in 8 bytes.
    uint64_t value = negative ? (uint64_t)signedValue : (uint64_t)unsignedValue;
    memcpy(out, &value, sizeof(value));
    return YES;
}

NSData *KREEncodeValue(KREValueType type, NSString *valueText,
                       NSString **error) {
    if (error) *error = nil;
    if (!valueText) {
        KREPMFail(error, @"missing value");
        return nil;
    }
    NSString *trimmed = [valueText stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) {
        KREPMFail(error, @"missing value");
        return nil;
    }
    uint8_t bytes[8] = {0};
    switch (type) {
        case KREValueTypeI32:
        case KREValueTypeI64:
        case KREValueTypeU8:
            if (!KREParseIntegerValue(trimmed, type, bytes, error)) return nil;
            break;
        case KREValueTypeF32: {
            const char *text = trimmed.UTF8String;
            errno = 0;
            char *end = NULL;
            float value = strtof(text, &end);
            if (!text || errno == ERANGE || !end || *end != '\0' ||
                end == text) {
                KREPMFail(error, @"f32 value could not be parsed");
                return nil;
            }
            memcpy(bytes, &value, sizeof(value));
            break;
        }
        case KREValueTypeF64: {
            const char *text = trimmed.UTF8String;
            errno = 0;
            char *end = NULL;
            double value = strtod(text, &end);
            if (!text || errno == ERANGE || !end || *end != '\0' ||
                end == text) {
                KREPMFail(error, @"f64 value could not be parsed");
                return nil;
            }
            memcpy(bytes, &value, sizeof(value));
            break;
        }
        default:
            KREPMFail(error, @"unsupported value type");
            return nil;
    }
    NSUInteger size = (type == KREValueTypeI64 || type == KREValueTypeF64) ?
        8 : (type == KREValueTypeU8 ? 1 : 4);
    return [NSData dataWithBytes:bytes length:size];
}

NSString *KREFormatValue(KREValueType type, NSData *bytes) {
    if (!bytes) return @"?";
    const uint8_t *raw = bytes.bytes;
    if (type == KREValueTypeU8) {
        if (bytes.length < 1) return @"?";
        return [NSString stringWithFormat:@"%u", raw[0]];
    }
    if (type == KREValueTypeI32) {
        if (bytes.length < 4) return @"?";
        int32_t value = 0;
        memcpy(&value, raw, sizeof(value));
        return [NSString stringWithFormat:@"%d", value];
    }
    if (type == KREValueTypeI64) {
        if (bytes.length < 8) return @"?";
        int64_t value = 0;
        memcpy(&value, raw, sizeof(value));
        return [NSString stringWithFormat:@"%lld", value];
    }
    if (type == KREValueTypeF32) {
        if (bytes.length < 4) return @"?";
        float value = 0;
        memcpy(&value, raw, sizeof(value));
        return [NSString stringWithFormat:@"%.9g", value];
    }
    if (type == KREValueTypeF64) {
        if (bytes.length < 8) return @"?";
        double value = 0;
        memcpy(&value, raw, sizeof(value));
        return [NSString stringWithFormat:@"%.17g", value];
    }
    return @"?";
}

static NSUInteger KREValueSize(KREValueType type) {
    switch (type) {
        case KREValueTypeI64:
        case KREValueTypeF64:
            return 8;
        case KREValueTypeU8:
            return 1;
        case KREValueTypeF32:
        case KREValueTypeI32:
        default:
            return 4;
    }
}

#pragma mark - Scanner

typedef struct {
    uint64_t address;
    uint8_t value[8];
} KREScanEntry;

typedef struct {
    KREScanEntry *entries;
    NSUInteger count;
    NSUInteger capacity;
    BOOL truncated;
} KREScanStore;

typedef struct {
    pid_t pid;
    KREValueType type;
    KREScanStore store;
} KREScannerState;

static KREScannerState gKREScanner;

static void KREScanStoreInit(KREScanStore *store) {
    memset(store, 0, sizeof(*store));
}

static void KREScanStoreFree(KREScanStore *store) {
    if (!store) return;
    free(store->entries);
    memset(store, 0, sizeof(*store));
}

static BOOL KREScanStoreAppend(KREScanStore *store, uint64_t address,
                               const uint8_t *value, size_t valueSize) {
    if (store->count >= kKREScanMaxCandidates) {
        store->truncated = YES;
        return NO;
    }
    if (store->count == store->capacity) {
        NSUInteger capacity = store->capacity ? store->capacity * 2 : 1024;
        if (capacity > kKREScanMaxCandidates) capacity = kKREScanMaxCandidates;
        KREScanEntry *grown = realloc(store->entries,
                                      capacity * sizeof(*grown));
        if (!grown) {
            store->truncated = YES;
            return NO;
        }
        store->entries = grown;
        store->capacity = capacity;
    }
    KREScanEntry *entry = &store->entries[store->count++];
    memset(entry, 0, sizeof(*entry));
    entry->address = address;
    memcpy(entry->value, value, valueSize);
    return YES;
}

static uint64_t KREMonotonicMs(void) {
    static mach_timebase_info_data_t timebase;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        mach_timebase_info(&timebase);
    });
    uint64_t ticks = mach_absolute_time();
    __uint128_t nanoseconds = (__uint128_t)ticks * timebase.numer /
        timebase.denom;
    return (uint64_t)(nanoseconds / 1000000ULL);
}

// Returns YES when the scan should stop because the time limit was reached.
static BOOL KREMaybeScanTimedOut(uint64_t startedMs, BOOL *truncated) {
    uint64_t now = KREMonotonicMs();
    if (startedMs && now >= startedMs &&
        now - startedMs >= kKREScanTimeLimitMs) {
        if (truncated) *truncated = YES;
        return YES;
    }
    return NO;
}

static BOOL KREScanBuffer(KREScanStore *store, uint64_t base,
                          const uint8_t *buffer, size_t length,
                          size_t valueSize, const uint8_t *pattern) {
    size_t index = (size_t)((valueSize - (base & (valueSize - 1))) &
                            (valueSize - 1));
    for (; index + valueSize <= length; index += valueSize) {
        if (memcmp(buffer + index, pattern, valueSize) == 0) {
            if (!KREScanStoreAppend(store, base + index, pattern, valueSize))
                return NO;
        }
    }
    return YES;
}

static BOOL KREScanRun(pid_t pid, KREValueType type, const uint8_t *pattern,
                       size_t valueSize, const KREScanStore *previous,
                       KREScanStore *output, KREScanScope scope,
                       uint64_t rangeStart, uint64_t rangeEnd,
                       uint64_t maxBytes, NSMutableDictionary *stats,
                       NSString **error) {
    uint64_t startedMs = KREMonotonicMs();
    BOOL truncated = NO;
    uint64_t bytesScanned = 0, pagesRead = 0, pagesSkipped = 0,
             regionsConsidered = 0;
    const RCDemoLayout *layout = RCDemoCurrentLayout();
    KREPMContext context;
    uint64_t map = 0;
    if (!KREPMResolveContext(pid, layout, &context, NULL, &map,
                             error)) return NO;

    if (previous) {
        // Next scan: re-read each previous candidate and keep exact matches.
        for (NSUInteger i = 0; i < previous->count; ++i) {
            if ((i & 0x3ff) == 0 &&
                KREMaybeScanTimedOut(startedMs, &truncated)) break;
            const KREScanEntry *entry = &previous->entries[i];
            uint8_t current[8] = {0};
            NSString *stepError = nil;
            if (!KREPMReadRangeWithContext(&context, entry->address,
                                           valueSize, current, &stepError)) {
                pagesSkipped++;
                continue;
            }
            bytesScanned += valueSize;
            pagesRead++;
            if (memcmp(current, pattern, valueSize) == 0) {
                if (!KREScanStoreAppend(output, entry->address, current,
                                        valueSize)) {
                    truncated = YES;
                    break;
                }
            }
        }
    } else {
        NSArray<NSDictionary<NSString *, id> *> *regions = nil;
        if (!KREReadRegions(&context, map, &regions, error)) return NO;

        uint8_t *chunkBuffer = malloc((size_t)kKREScanChunkSize);
        if (!chunkBuffer) {
            KREPMFail(error, @"scanner chunk allocation failed");
            return NO;
        }
        BOOL stop = NO;
        for (NSDictionary<NSString *, id> *region in regions) {
            if (stop) break;
            uint64_t start = [region[@"start"] unsignedLongLongValue];
            uint64_t end = [region[@"end"] unsignedLongLongValue];
            uint32_t prot = [region[@"prot"] unsignedIntValue];
            uint64_t scanStart = start, scanEnd = end;
            if (scope == KREScanScopeRange) {
                if (rangeStart > scanStart) scanStart = rangeStart;
                if (rangeEnd < scanEnd) scanEnd = rangeEnd;
                if (scanStart >= scanEnd) continue;
            } else if (scope == KREScanScopeReadWrite) {
                if ((prot & 3U) != 3U || (prot & 4U) != 0) continue;
            } else {
                if ((prot & 1U) == 0) continue;
            }
            regionsConsidered++;
            if (scanStart < 0x1000) scanStart = 0x1000;
            if (scanStart >= scanEnd) continue;
            // Align the start to the value size.
            scanStart = (scanStart + valueSize - 1) &
                ~((uint64_t)valueSize - 1);
            uint64_t cursor = scanStart;
            while (cursor < scanEnd && !stop) {
                if (KREMaybeScanTimedOut(startedMs, &truncated)) {
                    stop = YES;
                    break;
                }
                uint64_t remainingBudget = maxBytes > bytesScanned ?
                    maxBytes - bytesScanned : 0;
                if (remainingBudget < valueSize) {
                    truncated = YES;
                    stop = YES;
                    break;
                }
                uint64_t chunk = scanEnd - cursor;
                if (chunk > kKREScanChunkSize) chunk = kKREScanChunkSize;
                if (chunk > remainingBudget) chunk = remainingBudget;
                chunk &= ~((uint64_t)valueSize - 1);
                if (chunk < valueSize) {
                    truncated = YES;
                    stop = YES;
                    break;
                }
                NSString *chunkError = nil;
                if (KREPMReadRangeWithContext(&context, cursor, chunk,
                                              chunkBuffer, &chunkError)) {
                    bytesScanned += chunk;
                    pagesRead += (chunk + kKREPageSize - 1) / kKREPageSize;
                    if (!KREScanBuffer(output, cursor, chunkBuffer,
                                       (size_t)chunk, valueSize, pattern)) {
                        truncated = YES;
                        stop = YES;
                        break;
                    }
                    cursor += chunk;
                } else {
                    // A page inside this chunk is unmapped; fall back to
                    // page-by-page reads so sparse regions can still be
                    // scanned without aborting the whole range.
                    uint64_t targetEnd = cursor + chunk;
                    uint64_t pagePos = cursor;
                    while (pagePos < targetEnd && !stop) {
                        if (KREMaybeScanTimedOut(startedMs, &truncated)) {
                            stop = YES;
                            break;
                        }
                        remainingBudget = maxBytes > bytesScanned ?
                            maxBytes - bytesScanned : 0;
                        if (remainingBudget < valueSize) {
                            truncated = YES;
                            stop = YES;
                            break;
                        }
                        uint64_t inPage = 0x4000 - (pagePos & kKREPageMask);
                        uint64_t pageLen = targetEnd - pagePos;
                        if (pageLen > inPage) pageLen = inPage;
                        if (pageLen > remainingBudget) pageLen = remainingBudget;
                        pageLen &= ~((uint64_t)valueSize - 1);
                        if (pageLen < valueSize) {
                            truncated = YES;
                            stop = YES;
                            break;
                        }
                        NSString *pageError = nil;
                        if (KREPMReadRangeWithContext(&context, pagePos,
                                                      pageLen, chunkBuffer,
                                                      &pageError)) {
                            bytesScanned += pageLen;
                            pagesRead++;
                            if (!KREScanBuffer(output, pagePos, chunkBuffer,
                                               (size_t)pageLen, valueSize,
                                               pattern)) {
                                truncated = YES;
                                stop = YES;
                                break;
                            }
                        } else {
                            pagesSkipped++;
                        }
                        pagePos += pageLen;
                    }
                    cursor = pagePos;
                }
            }
            if (output->truncated) {
                truncated = YES;
                stop = YES;
            }
        }
        free(chunkBuffer);
    }
    if (output->truncated) truncated = YES;
    if (stats) {
        stats[@"count"] = @(output->count);
        stats[@"truncated"] = @(truncated);
        stats[@"bytesScanned"] = @(bytesScanned);
        stats[@"pagesRead"] = @(pagesRead);
        stats[@"pagesSkipped"] = @(pagesSkipped);
        stats[@"regions"] = @(regionsConsidered);
        stats[@"type"] = @((NSInteger)type);
        stats[@"value"] = KREFormatValue(type,
            [NSData dataWithBytes:pattern length:valueSize]);
    }
    return YES;
}

static uint64_t KRENormalizeBudget(uint64_t maxBytes, uint64_t cap) {
    if (maxBytes == 0) maxBytes = kKREScanDefaultBudget;
    if (maxBytes > cap) maxBytes = cap;
    // Keep chunks aligned to the 16 KiB page size so aligned values never
    // straddle a budget boundary.
    maxBytes &= ~(kKREPageSize - 1);
    if (maxBytes < kKREPageSize) maxBytes = kKREPageSize;
    return maxBytes;
}

NSDictionary<NSString *, id> *KREScanStart(pid_t pid, KREValueType type,
                                           NSString *valueText,
                                           KREScanScope scope,
                                           uint64_t rangeStart,
                                           uint64_t rangeEnd, uint64_t maxBytes,
                                           NSString **error) {
    if (error) *error = nil;
    if (!krw_is_ready()) {
        KREPMFail(error, @"KRW is not initialized");
        return nil;
    }
    if (scope == KREScanScopeRange) {
        if (rangeStart < 0x1000 || rangeStart >= rangeEnd ||
            rangeEnd > kKREMaxUserAddress) {
            KREPMFail(error, @"selected scan range is invalid");
            return nil;
        }
    }
    NSData *patternData = KREEncodeValue(type, valueText, error);
    if (!patternData) return nil;
    size_t valueSize = patternData.length;
    maxBytes = KRENormalizeBudget(maxBytes, kKREScanMaxBudget);

    KREScanStore store;
    KREScanStoreInit(&store);
    NSMutableDictionary<NSString *, id> *stats = [NSMutableDictionary dictionary];
    NSString *scanError = nil;
    if (!KREScanRun(pid, type, patternData.bytes, valueSize, NULL, &store,
                    scope, rangeStart, rangeEnd, maxBytes, stats,
                    &scanError)) {
        KREScanStoreFree(&store);
        if (error) *error = scanError ?: @"scan failed";
        return nil;
    }
    KREScanStoreFree(&gKREScanner.store);
    gKREScanner.pid = pid;
    gKREScanner.type = type;
    gKREScanner.store = store;
    return [stats copy];
}

NSDictionary<NSString *, id> *KREScanNext(pid_t pid, KREValueType type,
                                          NSString *valueText,
                                          NSString **error) {
    if (error) *error = nil;
    if (!krw_is_ready()) {
        KREPMFail(error, @"KRW is not initialized");
        return nil;
    }
    if (gKREScanner.pid != pid || gKREScanner.type != type ||
        gKREScanner.store.count == 0) {
        KREPMFail(error,
            @"no matching candidate set: run a new scan first");
        return nil;
    }
    NSData *patternData = KREEncodeValue(type, valueText, error);
    if (!patternData) return nil;
    KREScanStore store;
    KREScanStoreInit(&store);
    NSMutableDictionary<NSString *, id> *stats = [NSMutableDictionary dictionary];
    NSString *scanError = nil;
    if (!KREScanRun(pid, type, patternData.bytes, patternData.length,
                    &gKREScanner.store, &store, KREScanScopeReadWrite, 0, 0, 0,
                    stats, &scanError)) {
        KREScanStoreFree(&store);
        if (error) *error = scanError ?: @"next scan failed";
        return nil;
    }
    KREScanStoreFree(&gKREScanner.store);
    gKREScanner.store = store;
    return [stats copy];
}

static NSArray<NSDictionary<NSString *, id> *> *
KREScanStoreSnapshot(const KREScanStore *store, KREValueType type,
                     NSUInteger limit, BOOL *truncated) {
    NSUInteger count = store->count;
    if (limit == 0) limit = kKREScriptMaxResults;
    NSUInteger emit = count < limit ? count : limit;
    NSMutableArray<NSDictionary<NSString *, id> *> *rows =
        [NSMutableArray arrayWithCapacity:emit];
    for (NSUInteger i = 0; i < emit; ++i) {
        const KREScanEntry *entry = &store->entries[i];
        NSData *bytes = [NSData dataWithBytes:entry->value
                                       length:KREValueSize(type)];
        [rows addObject:@{
            @"address": @(entry->address),
            @"addressHex": [NSString stringWithFormat:@"0x%llx",
                            entry->address],
            @"value": KREFormatValue(type, bytes),
            @"bytes": bytes,
            @"type": @((NSInteger)type),
        }];
    }
    if (truncated) *truncated = count > emit;
    return rows;
}

NSArray<NSDictionary<NSString *, id> *> *
KREScanCandidates(NSUInteger limit, BOOL *truncated) {
    if (truncated) *truncated = NO;
    if (gKREScanner.store.count == 0) return @[];
    return KREScanStoreSnapshot(&gKREScanner.store, gKREScanner.type, limit,
                                truncated);
}

NSInteger KREScanCandidateCount(void) {
    return (NSInteger)gKREScanner.store.count;
}

void KREScanReset(void) {
    KREScanStoreFree(&gKREScanner.store);
    gKREScanner.pid = 0;
}

NSArray<NSDictionary<NSString *, id> *> *
KREScriptScan(pid_t pid, KREValueType type, NSString *valueText,
              uint64_t maxBytes, NSString **error) {
    if (error) *error = nil;
    if (!krw_is_ready()) {
        KREPMFail(error, @"KRW is not initialized");
        return nil;
    }
    NSData *patternData = KREEncodeValue(type, valueText, error);
    if (!patternData) return nil;
    maxBytes = KRENormalizeBudget(maxBytes, kKREScanScriptMaxBudget);
    KREScanStore store;
    KREScanStoreInit(&store);
    NSMutableDictionary<NSString *, id> *stats = [NSMutableDictionary dictionary];
    NSString *scanError = nil;
    if (!KREScanRun(pid, type, patternData.bytes, patternData.length, NULL,
                    &store, KREScanScopeReadWrite, 0, 0, maxBytes, stats,
                    &scanError)) {
        KREScanStoreFree(&store);
        if (error) *error = scanError ?: @"scan failed";
        return nil;
    }
    NSArray<NSDictionary<NSString *, id> *> *rows =
        KREScanStoreSnapshot(&store, type, kKREScriptMaxResults, NULL);
    KREScanStoreFree(&store);
    return rows ?: @[];
}
