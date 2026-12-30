// engine_mem.m
//
// Process memory read/write + vm_map region listing for the H5GG bridge.
//
// Ported from krw-engine-v2 engine/engine_mem.m (the iOS 27 / xnu-13432
// vm_map layout and 42-bit pmap walk), but connected to the *vendored Cyanide*
// Terminus KRW stack instead of the standalone krw-engine:
//   - reads/writes use krw_kreadbuf / krw_kwritebuf (terminus/sources/krw/krw.h)
//   - proc resolution uses Cyanide kutils proc_find / proc_task /
//     task_get_vm_map (no RCDemoLayout / demo_target dependency)
//   - the physical-aperture count/table globals come from Cyanide's KRWContext
//     target (socketApertureCountPointer / socketApertureTablePointer + slide),
//     the same way app/krw_entitlement.m accesses them.
// No krw-engine source is linked; nothing here mixes the two KRW stacks.

#import "engine_mem.h"

#import "pm_walk.h"

#import "../vendor/cyanide/Cyanide/kexploit/krw.h"
#import "../vendor/cyanide/Cyanide/kexploit/kutils.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_backend.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw_api_internal.h"

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <stdatomic.h>
#import <string.h>
#import <unistd.h>

// Live task/pmap offsets verified by Terminus's socket carrier setup
// (terminus/sources/krw/krw_socket.m) on the supported 24B156 kernels.
static const uint64_t kKRETaskMapOffset = 0x28;
static const uint64_t kKREVMMapPmapOffset = 0x58;
static const uint64_t kKREPmapRootVAOffset = 0;
static const uint64_t kKREPmapRootPAOffset = 8;

// vm_map / vm_map_entry layout of the iOS 27 (xnu-13432) 24B156 kernel, as
// verified by the iPhone18,3 offset profile and live dumps (see
// krw-engine-v2 engine/engine_mem.m and vendor offsets.m):
//   vm_map:  header at +0, hdr.links.next at +0, nentries at +0x28,
//            lock at +0x30, pmap at +0x58.
//   entry:   links.next at +0x8, start +0x10, end +0x18, object word +0x28
//            (low 2 bits: 0 direct object, 1 kernel object, 3 submap),
//            compacted flags at +0x38 with protection in bits 4..6.
// The old xnu-12377 offsets (header +0x18, next +0x18/+0x00, nentries +0x40,
// protection shift 7) produced "vm_map first entry pointer is invalid" on
// real hardware even though the pm self-test passed.
static const uint64_t kKREMapHdrOffset = 0x0;
static const uint64_t kKREMapHdrNextOffset = 0x0;
static const uint64_t kKREMapHdrNEntriesOffset = 0x28;
static const uint64_t kKREEntryNextOffset = 0x08;
static const uint64_t kKREEntryStartOffset = 0x10;
static const uint64_t kKREEntryEndOffset = 0x18;
static const uint64_t kKREEntryObjectOffset = 0x28;
static const uint64_t kKREEntryFlagsOffset = 0x38;
static const uint64_t kKREEntryProtShift = 4;
static const uint64_t kKREEntryProtMask = 0x7;
static const uint32_t kKREMaxRegions = 2000000;
static const uint64_t kKREMaxUserAddress = 0x10000000000ULL;

static const uint64_t kKREPageSize = 0x4000ULL;
static const uint64_t kKREPageMask = 0x3fffULL;
static const uint64_t kKRETableMask = 0x0000ffffffffc000ULL;
static const uint64_t kKRETagMask = 0x0f00000000000000ULL;
static const uint64_t kKREUserVAMax = 0x7fffffffffULL;
static const uint64_t kKREAperturePrefix = 0xfffffdULL;
static const uint64_t kKREMaxTransfer = 1ULL << 20;
static const unsigned kKREMaxApertureRanges = 64;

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

static BOOL KREPMIsKernelAddress(uint64_t address) {
    if (!address || address == UINT64_MAX) return NO;
    uint64_t normalized = address | 0x0f00000000000000ULL;
    return (normalized & 0xffff800000000000ULL) == 0xffff800000000000ULL;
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

static uint32_t KREPMKernelVABits(void) {
    KRWInfo info = krw_info();
    return (info.kernelBase >> 40) == 0xffffff ? 39 : 42;
}

// Reads the physical-aperture count/table global *addresses* from Cyanide's
// active KRWContext target (socketApertureCountPointer /
// socketApertureTablePointer) plus the runtime KASLR slide. Same access
// pattern as app/krw_entitlement.m (KRWAPILock + KRWAPIContext + _target).
static BOOL KREPMPhysicalApertureGlobals(uint64_t *countPtrAddrOut,
                                         uint64_t *tablePtrAddrOut,
                                         NSString **error) {
    if (countPtrAddrOut) *countPtrAddrOut = 0;
    if (tablePtrAddrOut) *tablePtrAddrOut = 0;
    if (!krw_is_ready()) {
        return KREPMFail(error, @"KRW is not ready");
    }
    uint64_t countUnslid = 0, tableUnslid = 0, slide = 0;
    BOOL ok = NO;
    NSString *fail = nil;
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        KRWContext *ctx = KRWAPIContext();
        if (!ctx) {
            fail = @"KRW context unavailable";
        } else {
            slide = ctx.slide;
            Ivar targetIvar = class_getInstanceVariable(
                objc_getClass("KRWContext"), "_target");
            if (!targetIvar) {
                fail = @"KRWContext _target ivar not found";
            } else {
                const uint8_t *base = (const uint8_t *)(__bridge const void *)ctx;
                const KRWTarget *target =
                    (const KRWTarget *)(base + ivar_getOffset(targetIvar));
                countUnslid = target->socketApertureCountPointer;
                tableUnslid = target->socketApertureTablePointer;
                ok = YES;
            }
        }
    } @catch (NSException *exception) {
        fail = [NSString stringWithFormat:@"exception %@", exception.name];
        ok = NO;
    } @finally {
        [lock unlock];
    }
    if (!ok) {
        return KREPMFail(error, fail ?: @"KRW context unavailable");
    }
    if (!countUnslid || !tableUnslid) {
        return KREPMFail(error,
            @"Cyanide KRW target has no socket aperture globals (unsupported carrier?)");
    }
    if (countPtrAddrOut) *countPtrAddrOut = countUnslid + slide;
    if (tablePtrAddrOut) *tablePtrAddrOut = tableUnslid + slide;
    return YES;
}

static BOOL KREPMLoadApertureRanges(KREPMContext *context, NSString **error) {
    if (context->rangeCountLoaded) return YES;
    uint64_t countPointer = 0, countWord = 0, tablePointer = 0;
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
    if (!alias) {
        return KREPMFail(error, @"missing alias output");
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

static BOOL KREPMResolveRoot(KREPMContext *context, uint64_t map,
                             NSString **error) {
    uint64_t pmap = 0, rawRootVA = 0, rawRootPA = 0;
    if (!KREPMReadPointer(map + kKREVMMapPmapOffset, context->vaBits, &pmap) ||
        !KREPMRead64(pmap + kKREPmapRootVAOffset, &rawRootVA) ||
        !KREPMRead64(pmap + kKREPmapRootPAOffset, &rawRootPA)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"vm_map 0x%016llx pmap root did not resolve", map]);
    }
    if (!rawRootVA && !rawRootPA) {
        return KREPMFail(error, @"pmap root is empty");
    }
    krewalk_state_init(&context->walk, context->vaBits);

    // Candidate 1: stored root VA normalized for 42-bit top-byte tags while
    // preserving the tag (or kept verbatim when it is an aperture pointer).
    if (rawRootVA) {
        uint64_t rootVirtual = KREPMMappingPointer(rawRootVA, context->vaBits);
        KREPMAddRoot(context, rootVirtual);
    }
    // Candidate 2: PTOV/aperture alias of the raw root PA (keeps low offset).
    if (rawRootPA) {
        uint64_t physicalAlias = 0;
        if (KREPMMapPhysicalAny(context, rawRootPA, &physicalAlias, NULL)) {
            KREPMAddRoot(context, physicalAlias);
        }
    }
    // Candidate 3: PTOV alias of the 16 KiB-aligned root PA page.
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

static BOOL KREPMResolveContext(pid_t pid, KREPMContext *context,
                                uint64_t *taskOut, uint64_t *mapOut,
                                NSString **error) {
    if (!krw_is_ready()) {
        return KREPMFail(error, @"KRW is not initialized");
    }
    if (pid <= 0) {
        return KREPMFail(error,
            @"kernel_task (pid 0) has no user address space; attach an app process such as SpringBoard or the game");
    }
    memset(context, 0, sizeof(*context));
    context->vaBits = KREPMKernelVABits();
    if (context->vaBits != 42) {
        return KREPMFail(error,
            @"process memory requires the 42-bit kernel target");
    }
    if (!KREPMPhysicalApertureGlobals(&context->countPointerAddress,
                                      &context->tablePointerAddress, error)) {
        return NO;
    }
    uint64_t proc = proc_find(pid);
    if (!KREPMIsKernelAddress(proc)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"proc_find(%d) failed", pid]);
    }
    uint64_t task = proc_task(proc);
    if (!KREPMIsKernelAddress(task)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"proc 0x%016llx -> task did not resolve", proc]);
    }
    uint64_t map = task_get_vm_map(task);
    if (!KREPMIsMappingPointer(map, context->vaBits)) {
        return KREPMFail(error, [NSString stringWithFormat:
            @"task 0x%016llx vm_map did not resolve", task]);
    }
    if (!KREPMResolveRoot(context, map, error)) return NO;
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

    // Canonical kernel addresses (including physical-aperture aliases) use
    // the kernel R/W primitive directly.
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
    KREPMContext context;
    if (!KREPMResolveContext(pid, &context, NULL, NULL, error)) return NO;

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
            @"read-only mode: write access is disabled (enable via MCP h5gg_write_gate)");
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
    KREPMContext context;
    if (!KREPMResolveContext(pid, &context, NULL, NULL, error)) return NO;
    return KREPMWriteRangeWithContext(&context, address, data.bytes,
                                      length, error);
}

void KREPMReadBatch(pid_t pid, const uint64_t *addresses, size_t count,
                    size_t size, uint8_t *output8, uint8_t *ok) {
    if (!addresses || !output8 || !ok) return;
    memset(ok, 0, count);
    if (count == 0 || size == 0 || size > 8 || !krw_is_ready()) return;
    KREPMContext context;
    if (!KREPMResolveContext(pid, &context, NULL, NULL, NULL)) return;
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
            @"isSubMap": @((objectBits & 3U) == 3U),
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
    KREPMContext context;
    uint64_t map = 0;
    if (!KREPMResolveContext(pid, &context, NULL, &map, error)) return nil;
    NSArray<NSDictionary<NSString *, id> *> *regions = nil;
    if (!KREReadRegions(&context, map, &regions, error)) return nil;
    return regions ?: @[];
}
