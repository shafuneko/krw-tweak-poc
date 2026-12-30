#import "engine_process.h"

#import "demo_target.h"
#import "krw.h"
#import "krw_private.h"

#import <limits.h>
#import <string.h>
#import <unistd.h>

static NSString *gKREProcessSource = @"none";

static uint64_t KREProcCanonicalize(uint64_t raw, uint32_t bits) {
    if (bits != 39 && bits != 42) return 0;
    const uint64_t mask = (UINT64_C(1) << bits) - 1;
    uint64_t value = raw & mask;
    if (value & (UINT64_C(1) << (bits - 1))) value |= ~mask;
    return value;
}

static uint64_t KREProcPointerForAccess(uint64_t raw, uint32_t bits) {
    const uint64_t canonical = KREProcCanonicalize(raw, bits);
    const uint64_t tagMask = UINT64_C(0x0f00000000000000);
    return bits == 42 ?
        (canonical & ~tagMask) | (raw & tagMask) : canonical;
}

static BOOL KREProcIsKernelPointer(uint64_t value, uint32_t bits) {
    const uint64_t canonical = KREProcCanonicalize(value, bits);
    if (!canonical) return NO;
    const uint64_t top = canonical >> 32;
    return bits == 39 ?
        (top >= UINT64_C(0xffffffc0) && top <= UINT64_C(0xfffffff0)) :
        (top >= UINT64_C(0xfffffc00) && top <= UINT64_C(0xfffffeff));
}

static BOOL KREProcRead64(uint64_t address, uint64_t *value) {
    return krw_kreadbuf(address, value, sizeof(*value)) == KRWStatusOK;
}

static BOOL KREProcReadPointer(uint64_t address, uint32_t bits,
                               uint64_t *value) {
    uint64_t raw = 0;
    if (!KREProcRead64(address, &raw)) return NO;
    uint64_t resolved = KREProcPointerForAccess(raw, bits);
    if (!KREProcIsKernelPointer(resolved, bits)) return NO;
    *value = resolved;
    return YES;
}

static NSString *KREProcReadName(const RCDemoLayout *layout, uint64_t proc) {
    NSString *best = nil;
    NSUInteger bestLength = 0;
    for (uint32_t index = 0;
         index < layout->proc_name_count && index < 4; ++index) {
        uint8_t raw[32] = {0};
        if (krw_kreadbuf(proc + layout->proc_name[index], raw,
                         sizeof(raw)) != KRWStatusOK) {
            continue;
        }
        NSUInteger length = strnlen((const char *)raw, sizeof(raw));
        if (length == 0) continue;
        BOOL printable = YES;
        for (NSUInteger i = 0; i < length; ++i) {
            if (raw[i] < 0x20 || raw[i] > 0x7e) {
                printable = NO;
                break;
            }
        }
        if (!printable) continue;
        if (length > bestLength) {
            NSString *candidate = [[NSString alloc]
                initWithBytes:raw
                       length:length
                     encoding:NSUTF8StringEncoding];
            if (candidate.length) {
                best = candidate;
                bestLength = length;
            }
        }
    }
    return best ?: @"?";
}

static NSDictionary<NSString *, id> *KREProcEntry(const RCDemoLayout *layout,
                                                  uint64_t proc) {
    uint32_t pid = UINT32_MAX;
    if (krw_kreadbuf(proc + layout->proc_pid, &pid, sizeof(pid)) !=
        KRWStatusOK) {
        return nil;
    }
    if (pid > 99999) return nil;
    return @{
        @"pid": @(pid),
        @"name": KREProcReadName(layout, proc),
        @"proc": [NSString stringWithFormat:@"0x%llx", proc],
    };
}

static NSArray<NSDictionary<NSString *, id> *> *
KREWalkAllProc(const RCDemoLayout *layout) {
    uint64_t selfProc = 0;
    NSString *resolveError = nil;
    if (!RCDemoResolveProcByPID(getpid(), &selfProc, &resolveError)) {
        return nil;
    }
    const uint32_t bits = layout->kernel_va_bits;

    // struct proc starts with LIST_ENTRY(proc) p_list: le_next at +0,
    // le_prev at +8. Walk le_prev towards the list head, validating the
    // back-link on every step so the &allproc head pointer is not mistaken
    // for a proc.
    uint64_t head = selfProc;
    for (unsigned step = 0; step < 8192; ++step) {
        uint64_t rawPrev = 0;
        if (!KREProcRead64(head + 8, &rawPrev)) break;
        uint64_t prev = KREProcPointerForAccess(rawPrev, bits);
        if (!KREProcIsKernelPointer(prev, bits)) break;
        uint64_t prevNext = 0;
        if (!KREProcRead64(prev, &prevNext)) break;
        if (KREProcPointerForAccess(prevNext, bits) != head) break;
        uint32_t prevPid = UINT32_MAX;
        if (krw_kreadbuf(prev + layout->proc_pid, &prevPid,
                         sizeof(prevPid)) != KRWStatusOK ||
            prevPid > 99999) {
            break;
        }
        // The list head's le_prev points at &allproc, whose following bytes
        // can look like a plausible PID. Require a printable proc name so the
        // sentinel is never accepted as a process entry.
        NSString *prevName = KREProcReadName(layout, prev);
        if (!prevName.length || [prevName isEqualToString:@"?"]) break;
        head = prev;
    }

    NSMutableArray<NSDictionary<NSString *, id> *> *out =
        [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    uint64_t proc = head;
    for (unsigned step = 0; step < 16384 && proc; ++step) {
        NSString *key = [NSString stringWithFormat:@"%llu", proc];
        if ([seen containsObject:key]) break;
        [seen addObject:key];
        NSDictionary *entry = KREProcEntry(layout, proc);
        if (entry) [out addObject:entry];
        uint64_t next = 0;
        if (!KREProcReadPointer(proc, bits, &next) || !next) break;
        proc = next;
    }
    if (out.count < 2) return nil;
    return out;
}

static NSArray<NSDictionary<NSString *, id> *> *
KREWalkPIDHash(const RCDemoLayout *layout) {
    const uint32_t bits = layout->kernel_va_bits;
    uint64_t descriptor = 0;
    if (!KREProcRead64(layout->pid_hash_descriptor, &descriptor)) return nil;
    unsigned shift = (unsigned)((descriptor >> 48) & 0xff);
    if (shift < 32 || shift > 63) return nil;
    uint64_t mask = UINT64_MAX >> shift;
    if (mask < 7 || mask > UINT32_MAX || (mask & (mask + 1)) != 0) return nil;
    // Bound the scan so a malformed descriptor cannot stall the UI thread.
    if (mask + 1 > 65536) return nil;
    uint64_t table = KREProcPointerForAccess(descriptor, bits);
    if (!KREProcIsKernelPointer(table, bits) || (table & 7)) return nil;

    NSMutableArray<NSDictionary<NSString *, id> *> *out =
        [NSMutableArray array];
    NSMutableSet<NSString *> *seenProc = [NSMutableSet set];
    NSMutableSet<NSString *> *seenPid = [NSMutableSet set];
    for (uint64_t bucket = 0; bucket <= mask; ++bucket) {
        uint64_t rawLink = 0;
        if (!KREProcRead64(table + bucket * 8, &rawLink)) return nil;
        for (unsigned depth = 0; depth < 64 && rawLink; ++depth) {
            uint64_t link = KREProcPointerForAccess(rawLink, bits);
            if (!KREProcIsKernelPointer(link, bits) ||
                link < layout->proc_pid_hash_link) {
                break;
            }
            uint64_t proc = link - layout->proc_pid_hash_link;
            NSString *procKey = [NSString stringWithFormat:@"%llu", proc];
            if (![seenProc containsObject:procKey]) {
                [seenProc addObject:procKey];
                NSDictionary *entry = KREProcEntry(layout, proc);
                if (entry) {
                    NSString *pidKey = [NSString stringWithFormat:@"%@",
                        entry[@"pid"]];
                    if (![seenPid containsObject:pidKey]) {
                        [seenPid addObject:pidKey];
                        [out addObject:entry];
                    }
                }
            }
            uint64_t nextRaw = 0;
            if (!KREProcRead64(link, &nextRaw)) break;
            rawLink = nextRaw;
        }
    }
    return out.count ? out : nil;
}

static NSArray<NSDictionary<NSString *, id> *> *
KRESortProcesses(NSArray<NSDictionary<NSString *, id> *> *list) {
    return [list sortedArrayUsingComparator:^NSComparisonResult(id leftObj,
                                                                id rightObj) {
        NSDictionary<NSString *, id> *left = leftObj;
        NSDictionary<NSString *, id> *right = rightObj;
        uint32_t lp = [left[@"pid"] unsignedIntValue];
        uint32_t rp = [right[@"pid"] unsignedIntValue];
        if (lp < rp) return NSOrderedAscending;
        if (lp > rp) return NSOrderedDescending;
        return NSOrderedSame;
    }];
}

NSArray<NSDictionary<NSString *, id> *> *
KRESnapshotProcesses(NSString **error) {
    gKREProcessSource = @"none";
    if (!krw_is_ready()) {
        if (error) *error = @"KRW is not initialized";
        return nil;
    }
    const RCDemoLayout *layout = RCDemoCurrentLayout();
    if (!layout || RCDemoCurrentTarget() == RCDemoTargetUnsupported) {
        if (error) *error = @"target layout is not resolved";
        return nil;
    }

    NSArray<NSDictionary<NSString *, id> *> *list = KREWalkAllProc(layout);
    if (list.count) {
        gKREProcessSource = @"allproc";
    } else {
        list = KREWalkPIDHash(layout);
        if (list.count) gKREProcessSource = @"pidhash";
    }
    if (!list.count) {
        if (error) {
            *error = [NSString stringWithFormat:
                @"process enumeration failed (allproc and pid hash): %@",
                krw_last_error()];
        }
        return nil;
    }
    return KRESortProcesses(list);
}

NSString *KREProcessSnapshotSource(void) {
    return gKREProcessSource;
}
