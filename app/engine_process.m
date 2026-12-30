// engine_process.m
//
// Process enumeration for the H5GG bridge. Uses the vendored Cyanide Terminus
// KRW stack only:
//   - allproc head address: terminus_backend_allproc() (+ slide)
//   - list links / pid / name fields: krw_kreadbuf + kutils_decode_kernel_ptr
//     with Cyanide's resolved offsets (off_proc_p_list_le_next / _prev,
//     off_proc_p_pid, off_proc_p_name -> p_comm 17 bytes, p_name +17)
//   - PID-hash based resolution is left to kutils proc_find() at read/attach
//     time; a sysctl(KERN_PROC_ALL) list is used only as a last-resort fallback
//     when the allproc walk yields nothing.
// No krw-engine krw_physical_aperture_globals / RCDemoLayout code is linked.

#import "engine_process.h"

#import "../vendor/cyanide/Cyanide/kexploit/krw.h"
#import "../vendor/cyanide/Cyanide/kexploit/kutils.h"
#import "../vendor/cyanide/Cyanide/kexploit/offsets.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_backend.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw.h"

#import <Foundation/Foundation.h>
#import <limits.h>
#import <stdlib.h>
#import <string.h>
#import <sys/sysctl.h>
#import <unistd.h>

static const NSUInteger kKREProcessMaxResults = 2048;
static const uint32_t kKREProcessMaxWalk = 8192;
static const uint32_t kKREProcessMaxPid = 99999;

static NSString *gKREProcessSource = @"none";

static NSString *KREProcessHex(uint64_t value) {
    return [NSString stringWithFormat:@"0x%llx", value];
}

static BOOL KREProcessReadRaw(uint64_t address, void *output, size_t length) {
    if (!address || !output || length == 0) return NO;
    return krw_kreadbuf(address, output, length) == KRWStatusOK;
}

static uint64_t KREProcessReadPointer(uint64_t fieldAddress) {
    uint64_t raw = 0;
    if (!KREProcessReadRaw(fieldAddress, &raw, sizeof(raw))) return 0;
    if (!raw) return 0;
    return kutils_decode_kernel_ptr(raw);
}

static BOOL KREProcessIsKernelPointer(uint64_t address) {
    if (!address) return NO;
    return is_kaddr_valid(address) ? YES : NO;
}

static NSString *KREProcessValidatedName(const uint8_t *raw, size_t maxLen) {
    size_t length = strnlen((const char *)raw, maxLen);
    if (length == 0) return nil;
    for (size_t i = 0; i < length; ++i) {
        if (raw[i] < 0x20 || raw[i] > 0x7e) return nil;
    }
    NSString *name = [[NSString alloc] initWithBytes:raw
                                              length:length
                                            encoding:NSUTF8StringEncoding];
    return name.length ? name : nil;
}

// p_comm is the always-populated executable name (17 bytes) on iPhone18,3 /
// 24B156 (off_proc_p_name = 0x55c, p_name follows at +0x56d). Fall back to
// p_name if p_comm is empty or non-printable.
static NSString *KREProcessReadName(uint64_t proc, NSString **sourceOut) {
    uint32_t commOffset = off_proc_p_name;
    if (commOffset != 0) {
        uint8_t raw[17] = {0};
        if (KREProcessReadRaw(proc + commOffset, raw, sizeof(raw))) {
            NSString *name = KREProcessValidatedName(raw, sizeof(raw));
            if (name.length) {
                if (sourceOut) *sourceOut = @"p_comm";
                return name;
            }
        }
        uint8_t nameRaw[33] = {0};
        if (KREProcessReadRaw(proc + commOffset + 17, nameRaw,
                              sizeof(nameRaw))) {
            NSString *name = KREProcessValidatedName(nameRaw, sizeof(nameRaw));
            if (name.length) {
                if (sourceOut) *sourceOut = @"p_name";
                return name;
            }
        }
    }
    if (sourceOut) *sourceOut = @"unknown";
    return nil;
}

static NSDictionary<NSString *, id> *KREProcessEntry(uint64_t proc) {
    if (!KREProcessIsKernelPointer(proc)) return nil;
    uint32_t pid = UINT32_MAX;
    if (!KREProcessReadRaw(proc + off_proc_p_pid, &pid, sizeof(pid))) {
        return nil;
    }
    // kernel_task (pid 0) has no user pmap and is never a valid target.
    if (pid == 0 || pid > kKREProcessMaxPid) return nil;
    NSString *nameSource = nil;
    NSString *name = KREProcessReadName(proc, &nameSource);
    if (!name.length) return nil;
    return @{
        @"pid": @(pid),
        @"name": name,
        @"uid": @0,
        @"gid": @0,
        @"proc": KREProcessHex(proc),
        @"nameSource": nameSource ?: @"unknown",
    };
}

static NSArray<NSDictionary<NSString *, id> *> *
KREWalkAllProc(NSUInteger *invalidOut) {
    uint64_t allproc = terminus_backend_allproc();
    if (!allproc) return nil;
    uint64_t proc = KREProcessReadPointer(allproc);
    if (!KREProcessIsKernelPointer(proc)) return nil;
    NSMutableArray<NSDictionary<NSString *, id> *> *out =
        [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (uint32_t step = 0; step < kKREProcessMaxWalk && proc; ++step) {
        if (!KREProcessIsKernelPointer(proc)) break;
        NSString *key = [NSString stringWithFormat:@"%llu",
                         (unsigned long long)proc];
        if ([seen containsObject:key]) break;
        [seen addObject:key];
        NSDictionary<NSString *, id> *entry = KREProcessEntry(proc);
        if (entry) {
            [out addObject:entry];
        } else if (invalidOut) {
            (*invalidOut)++;
        }
        uint64_t next = KREProcessReadPointer(
            proc + off_proc_p_list_le_next);
        if (!KREProcessIsKernelPointer(next) || next == proc) break;
        proc = next;
    }
    return out.count ? out : nil;
}

// Last-resort fallback only: libproc/sysctl pid+comm list (no kernel pointer
// needed). setTargetProc still attaches by pid through kutils proc_find().
static NSArray<NSDictionary<NSString *, id> *> *KRESysctlProcesses(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return nil;
    NSMutableData *buffer = [NSMutableData dataWithLength:size];
    if (!buffer) return nil;
    if (sysctl(mib, 4, buffer.mutableBytes, &size, NULL, 0) != 0 || size == 0) {
        return nil;
    }
    struct kinfo_proc *entries = (struct kinfo_proc *)buffer.mutableBytes;
    size_t count = size / sizeof(struct kinfo_proc);
    NSMutableArray<NSDictionary<NSString *, id> *> *out =
        [NSMutableArray array];
    NSMutableSet<NSString *> *seenPid = [NSMutableSet set];
    for (size_t i = 0; i < count; ++i) {
        struct kinfo_proc *kp = &entries[i];
        pid_t pid = kp->kp_proc.p_pid;
        if (pid <= 0) continue;
        NSString *pidKey = [NSString stringWithFormat:@"%d", (int)pid];
        if ([seenPid containsObject:pidKey]) continue;
        const char *comm = kp->kp_proc.p_comm;
        size_t length = strnlen(comm, sizeof(kp->kp_proc.p_comm));
        if (length == 0) continue;
        NSString *name = [[NSString alloc] initWithBytes:comm
                                                  length:length
                                                encoding:NSUTF8StringEncoding];
        if (!name.length) continue;
        [seenPid addObject:pidKey];
        [out addObject:@{
            @"pid": @((uint32_t)pid),
            @"name": name,
            @"uid": @0,
            @"gid": @0,
            @"proc": @"0x0",
            @"nameSource": @"sysctl",
        }];
        if (out.count >= kKREProcessMaxResults) break;
    }
    return out.count ? out : nil;
}

static uint64_t KREProcessEntryKaddr(NSDictionary<NSString *, id> *entry) {
    NSString *hex = entry[@"proc"];
    if (![hex isKindOfClass:NSString.class] || hex.length == 0) return 0;
    return strtoull(hex.UTF8String, NULL, 0);
}

static NSArray<NSDictionary<NSString *, id> *> *
KREFilterAndSortProcesses(NSArray<NSDictionary<NSString *, id> *> *list,
                          NSString *search) {
    NSString *trimmed = @"";
    if ([search isKindOfClass:NSString.class]) {
        trimmed = [search stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
    }
    NSMutableArray<NSDictionary<NSString *, id> *> *out =
        [NSMutableArray arrayWithCapacity:MIN(list.count,
                                             kKREProcessMaxResults)];
    for (NSDictionary<NSString *, id> *entry in list) {
        NSString *name = entry[@"name"] ?: @"?";
        uint32_t pid = [entry[@"pid"] unsignedIntValue];
        uint64_t kaddr = KREProcessEntryKaddr(entry);
        if (trimmed.length) {
            BOOL matches = [name localizedCaseInsensitiveContainsString:trimmed];
            if (!matches) {
                matches = [[NSString stringWithFormat:@"%u", pid]
                    localizedCaseInsensitiveContainsString:trimmed];
            }
            if (!matches && kaddr) {
                NSString *hex = [NSString stringWithFormat:@"0x%llx", kaddr];
                NSString *hexNoPrefix = [NSString stringWithFormat:@"%llx", kaddr];
                matches = [hex localizedCaseInsensitiveContainsString:trimmed] ||
                          [hexNoPrefix localizedCaseInsensitiveContainsString:trimmed];
            }
            if (!matches) {
                NSString *source = entry[@"nameSource"];
                if ([source isKindOfClass:NSString.class]) {
                    matches = [source localizedCaseInsensitiveContainsString:trimmed];
                }
            }
            if (!matches) continue;
        }
        [out addObject:entry];
        if (out.count >= kKREProcessMaxResults) break;
    }
    return [out sortedArrayUsingComparator:^NSComparisonResult(id leftObj,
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
KRESnapshotProcessesMatching(NSString *search, NSString **error) {
    gKREProcessSource = @"none";
    if (error) *error = nil;
    if (!krw_is_ready()) {
        if (error) *error = @"KRW is not initialized (run run_exploit first)";
        return nil;
    }
    if (!terminus_backend_is_active()) {
        if (error) *error = @"Cyanide Terminus backend is not active";
        return nil;
    }
    NSUInteger invalid = 0;
    NSArray<NSDictionary<NSString *, id> *> *raw = KREWalkAllProc(&invalid);
    if (raw.count) {
        gKREProcessSource = @"allproc";
    } else {
        raw = KRESysctlProcesses();
        if (raw.count) gKREProcessSource = @"sysctl";
    }
    if (!raw.count) {
        if (error) {
            *error = [NSString stringWithFormat:
                @"process enumeration failed (allproc + sysctl fallback): %@",
                krw_last_error()];
        }
        return nil;
    }
    return KREFilterAndSortProcesses(raw, search) ?: @[];
}

NSArray<NSDictionary<NSString *, id> *> *
KRESnapshotProcesses(NSString **error) {
    return KRESnapshotProcessesMatching(nil, error);
}

NSString *KREProcessSnapshotSource(void) {
    return gKREProcessSource;
}
