#import "h5gg_engine.h"

#import "engine_bridge.h"
#import "engine_log.h"
#import "engine_mem.h"
#import "engine_process.h"
#import "h5gg_ui.h"

#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw.h"

#import <errno.h>
#import <mach-o/loader.h>
#import <mach/mach_time.h>
#import <math.h>
#import <stdlib.h>
#import <string.h>

typedef NS_ENUM(NSInteger, KREH5GGType) {
    KREH5GGTypeError = 0,
    KREH5GGTypeI8 = 1,
    KREH5GGTypeU8 = 2,
    KREH5GGTypeI16 = 3,
    KREH5GGTypeU16 = 4,
    KREH5GGTypeI32 = 5,
    KREH5GGTypeU32 = 6,
    KREH5GGTypeI64 = 7,
    KREH5GGTypeU64 = 8,
    KREH5GGTypeF32 = 9,
    KREH5GGTypeF64 = 10,
};

static const double kKREH5GGVersionNumber = 7.9;
static const NSUInteger kKREH5GGMaxResults = 200000;
static const NSUInteger kKREH5GGGetResultsLimit = 10000;
static const uint64_t kKREH5GGDefaultScanBudget = 16ULL << 20;
static const uint64_t kKREH5GGMaxScanBudget = 256ULL << 20;
static const uint64_t kKREH5GGScanChunkSize = 1ULL << 20;
static const uint64_t kKREH5GGScanTimeLimitMs = 90ULL * 1000ULL;
static const uint64_t kKREH5GGPageSize = 0x4000ULL;

typedef struct {
    KREH5GGType type;
    BOOL isFloat;
    BOOL isUnsigned;
    int64_t loI, hiI;
    uint64_t loU, hiU;
    float loF, hiF;
    double loD, hiD;
} KREH5GGMatch;

static NSRecursiveLock *gH5Lock = nil;
static uint64_t *gH5Results = NULL;
static NSUInteger gH5ResultCount = 0;
static NSUInteger gH5ResultCap = 0;
static BOOL gH5FirstSearchDone = NO;
static KREH5GGType gH5LastSearchType = KREH5GGTypeI32;
static float gH5FloatTolerance = 0.0f;
static uint64_t gH5ScanBudget = kKREH5GGDefaultScanBudget;
static NSArray<NSDictionary<NSString *, id> *> *gH5RangesCache = nil;
static pid_t gH5RangesPid = 0;
static NSString *gH5LastError = @"";

static NSRecursiveLock *KREH5GGLock(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gH5Lock = [NSRecursiveLock new];
        gH5Lock.name = @"KRWEngine.h5gg";
    });
    return gH5Lock;
}

static BOOL KREH5GGFail(NSString **error, NSString *message) {
    if (error) *error = message;
    return NO;
}

static void KREH5GGSetLastErrorLocked(NSString *message) {
    gH5LastError = [message copy] ?: @"";
}

NSString *KREH5GGLatestError(void) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        return gH5LastError ?: @"";
    } @finally {
        [lock unlock];
    }
}

double KREH5GGVersion(void) {
    return kKREH5GGVersionNumber;
}

static size_t KREH5GGTypeSize(KREH5GGType type) {
    switch (type) {
        case KREH5GGTypeI8:
        case KREH5GGTypeU8:
            return 1;
        case KREH5GGTypeI16:
        case KREH5GGTypeU16:
            return 2;
        case KREH5GGTypeI32:
        case KREH5GGTypeU32:
        case KREH5GGTypeF32:
            return 4;
        case KREH5GGTypeI64:
        case KREH5GGTypeU64:
        case KREH5GGTypeF64:
            return 8;
        default:
            return 0;
    }
}

static NSString *KREH5GGTypeName(KREH5GGType type) {
    switch (type) {
        case KREH5GGTypeI8: return @"I8";
        case KREH5GGTypeU8: return @"U8";
        case KREH5GGTypeI16: return @"I16";
        case KREH5GGTypeU16: return @"U16";
        case KREH5GGTypeI32: return @"I32";
        case KREH5GGTypeU32: return @"U32";
        case KREH5GGTypeI64: return @"I64";
        case KREH5GGTypeU64: return @"U64";
        case KREH5GGTypeF32: return @"F32";
        case KREH5GGTypeF64: return @"F64";
        default: return @"";
    }
}

static BOOL KREH5GGTypeFromString(NSString *text, KREH5GGType *type) {
    if (!text) return NO;
    NSString *upper = [[text stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString];
    if ([upper isEqualToString:@"I8"]) *type = KREH5GGTypeI8;
    else if ([upper isEqualToString:@"U8"]) *type = KREH5GGTypeU8;
    else if ([upper isEqualToString:@"I16"]) *type = KREH5GGTypeI16;
    else if ([upper isEqualToString:@"U16"]) *type = KREH5GGTypeU16;
    else if ([upper isEqualToString:@"I32"]) *type = KREH5GGTypeI32;
    else if ([upper isEqualToString:@"U32"]) *type = KREH5GGTypeU32;
    else if ([upper isEqualToString:@"I64"]) *type = KREH5GGTypeI64;
    else if ([upper isEqualToString:@"U64"]) *type = KREH5GGTypeU64;
    else if ([upper isEqualToString:@"F32"]) *type = KREH5GGTypeF32;
    else if ([upper isEqualToString:@"F64"]) *type = KREH5GGTypeF64;
    else return NO;
    return YES;
}

static NSString *KREH5GGTrim(NSString *text) {
    if (!text) return @"";
    return [text stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static BOOL KREH5GGParseSigned(NSString *text, int64_t *out) {
    NSString *trimmed = KREH5GGTrim(text);
    if (trimmed.length == 0 || trimmed.length > 64) return NO;
    const char *c = trimmed.UTF8String;
    int base = ([trimmed hasPrefix:@"0x"] || [trimmed hasPrefix:@"0X"]) ? 16 : 10;
    errno = 0;
    char *end = NULL;
    long long value = strtoll(c, &end, base);
    if (errno == ERANGE || !end || end == c || *end != '\0') return NO;
    *out = (int64_t)value;
    return YES;
}

static BOOL KREH5GGParseUnsigned(NSString *text, uint64_t *out) {
    NSString *trimmed = KREH5GGTrim(text);
    if (trimmed.length == 0 || trimmed.length > 64) return NO;
    const char *c = trimmed.UTF8String;
    int base = ([trimmed hasPrefix:@"0x"] || [trimmed hasPrefix:@"0X"]) ? 16 : 10;
    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(c, &end, base);
    if (errno == ERANGE || !end || end == c || *end != '\0') return NO;
    *out = (uint64_t)value;
    return YES;
}

static BOOL KREH5GGParseDouble(NSString *text, double *out) {
    NSString *trimmed = KREH5GGTrim(text);
    if (trimmed.length == 0 || trimmed.length > 128) return NO;
    const char *c = trimmed.UTF8String;
    errno = 0;
    char *end = NULL;
    double value = strtod(c, &end);
    if (errno == ERANGE || !end || end == c || *end != '\0') return NO;
    *out = value;
    return YES;
}

static BOOL KREH5GGParseFloat(NSString *text, float *out) {
    NSString *trimmed = KREH5GGTrim(text);
    if (trimmed.length == 0 || trimmed.length > 128) return NO;
    const char *c = trimmed.UTF8String;
    errno = 0;
    char *end = NULL;
    float value = strtof(c, &end);
    if (errno == ERANGE || !end || end == c || *end != '\0') return NO;
    *out = value;
    return YES;
}

static BOOL KREH5GGParseAddress(NSString *text, uint64_t *address) {
    NSString *trimmed = KREH5GGTrim(text);
    if (trimmed.length == 0) return NO;
    if ([trimmed hasPrefix:@"0x"] || [trimmed hasPrefix:@"0X"]) {
        return KREParseHexUInt64(trimmed, address);
    }
    return KREH5GGParseUnsigned(trimmed, address);
}

// Parses "value" or "low~high" (ASCII or full-width tilde) for the given type.
static BOOL KREH5GGParseTarget(NSString *value, NSString *typeText,
                               KREH5GGMatch *match, NSString **error) {
    memset(match, 0, sizeof(*match));
    KREH5GGType type = KREH5GGTypeError;
    if (!KREH5GGTypeFromString(typeText, &type)) {
        return KREH5GGFail(error, [NSString stringWithFormat:
            @"unsupported value type: %@", typeText ?: @"(null)"]);
    }
    match->type = type;
    match->isFloat = (type == KREH5GGTypeF32 || type == KREH5GGTypeF64);
    match->isUnsigned = (type == KREH5GGTypeU8 || type == KREH5GGTypeU16 ||
                         type == KREH5GGTypeU32 || type == KREH5GGTypeU64);
    NSString *trimmed = KREH5GGTrim(value);
    if (trimmed.length == 0 || trimmed.length > 160) {
        return KREH5GGFail(error, @"missing search value");
    }
    NSArray<NSString *> *parts = [trimmed componentsSeparatedByCharactersInSet:
        [NSCharacterSet characterSetWithCharactersInString:@"~～"]];
    if (parts.count == 0 || parts.count > 2) {
        return KREH5GGFail(error, @"invalid value range");
    }
    NSString *first = KREH5GGTrim(parts[0]);
    NSString *second = parts.count == 2 ? KREH5GGTrim(parts[1]) : first;
    if (first.length == 0 || second.length == 0) {
        return KREH5GGFail(error, @"invalid value range");
    }
    if (type == KREH5GGTypeF32) {
        float a = 0, b = 0;
        if (!KREH5GGParseFloat(first, &a) ||
            !KREH5GGParseFloat(second, &b)) {
            return KREH5GGFail(error, @"F32 value could not be parsed");
        }
        float tolerance = gH5FloatTolerance > 0 ? gH5FloatTolerance : 0;
        if (tolerance > 0 && isfinite(tolerance)) {
            a -= tolerance;
            b += tolerance;
        }
        match->loF = a;
        match->hiF = b;
        return YES;
    }
    if (type == KREH5GGTypeF64) {
        double a = 0, b = 0;
        if (!KREH5GGParseDouble(first, &a) ||
            !KREH5GGParseDouble(second, &b)) {
            return KREH5GGFail(error, @"F64 value could not be parsed");
        }
        float tolerance = gH5FloatTolerance > 0 ? gH5FloatTolerance : 0;
        if (tolerance > 0 && isfinite(tolerance)) {
            a -= (double)tolerance;
            b += (double)tolerance;
        }
        match->loD = a;
        match->hiD = b;
        return YES;
    }
    if (match->isUnsigned) {
        uint64_t a = 0, b = 0;
        if (!KREH5GGParseUnsigned(first, &a) ||
            !KREH5GGParseUnsigned(second, &b)) {
            return KREH5GGFail(error, @"unsigned value could not be parsed");
        }
        match->loU = a;
        match->hiU = b;
        return YES;
    }
    int64_t a = 0, b = 0;
    if (!KREH5GGParseSigned(first, &a) ||
        !KREH5GGParseSigned(second, &b)) {
        return KREH5GGFail(error, @"signed value could not be parsed");
    }
    match->loI = a;
    match->hiI = b;
    return YES;
}

static BOOL KREH5GGParseValueBytes(NSString *value, KREH5GGType type,
                                   uint8_t out[8], NSString **error) {
    memset(out, 0, 8);
    NSString *trimmed = KREH5GGTrim(value);
    if (trimmed.length == 0 || trimmed.length > 128) {
        return KREH5GGFail(error, @"missing value");
    }
    if ([trimmed rangeOfCharacterFromSet:[NSCharacterSet
            characterSetWithCharactersInString:@"~～"]].location != NSNotFound) {
        return KREH5GGFail(error, @"a single value is required here");
    }
    switch (type) {
        case KREH5GGTypeI8: {
            int64_t v = 0;
            if (!KREH5GGParseSigned(trimmed, &v)) break;
            int8_t x = (int8_t)v;
            memcpy(out, &x, 1);
            return YES;
        }
        case KREH5GGTypeU8: {
            uint64_t v = 0;
            if (!KREH5GGParseUnsigned(trimmed, &v)) break;
            uint8_t x = (uint8_t)v;
            memcpy(out, &x, 1);
            return YES;
        }
        case KREH5GGTypeI16: {
            int64_t v = 0;
            if (!KREH5GGParseSigned(trimmed, &v)) break;
            int16_t x = (int16_t)v;
            memcpy(out, &x, 2);
            return YES;
        }
        case KREH5GGTypeU16: {
            uint64_t v = 0;
            if (!KREH5GGParseUnsigned(trimmed, &v)) break;
            uint16_t x = (uint16_t)v;
            memcpy(out, &x, 2);
            return YES;
        }
        case KREH5GGTypeI32: {
            int64_t v = 0;
            if (!KREH5GGParseSigned(trimmed, &v)) break;
            int32_t x = (int32_t)v;
            memcpy(out, &x, 4);
            return YES;
        }
        case KREH5GGTypeU32: {
            uint64_t v = 0;
            if (!KREH5GGParseUnsigned(trimmed, &v)) break;
            uint32_t x = (uint32_t)v;
            memcpy(out, &x, 4);
            return YES;
        }
        case KREH5GGTypeI64: {
            int64_t v = 0;
            if (!KREH5GGParseSigned(trimmed, &v)) break;
            memcpy(out, &v, 8);
            return YES;
        }
        case KREH5GGTypeU64: {
            uint64_t v = 0;
            if (!KREH5GGParseUnsigned(trimmed, &v)) break;
            memcpy(out, &v, 8);
            return YES;
        }
        case KREH5GGTypeF32: {
            float v = 0;
            if (!KREH5GGParseFloat(trimmed, &v)) break;
            memcpy(out, &v, 4);
            return YES;
        }
        case KREH5GGTypeF64: {
            double v = 0;
            if (!KREH5GGParseDouble(trimmed, &v)) break;
            memcpy(out, &v, 8);
            return YES;
        }
        default:
            break;
    }
    return KREH5GGFail(error, [NSString stringWithFormat:
        @"value does not match type %@", KREH5GGTypeName(type)]);
}

static NSString *KREH5GGFormatValue(const uint8_t *bytes,
                                    KREH5GGType type) {
    switch (type) {
        case KREH5GGTypeI8: {
            int8_t v = 0;
            memcpy(&v, bytes, 1);
            return [NSString stringWithFormat:@"%d", (int)v];
        }
        case KREH5GGTypeU8: {
            uint8_t v = bytes[0];
            return [NSString stringWithFormat:@"%u", (unsigned)v];
        }
        case KREH5GGTypeI16: {
            int16_t v = 0;
            memcpy(&v, bytes, 2);
            return [NSString stringWithFormat:@"%d", (int)v];
        }
        case KREH5GGTypeU16: {
            uint16_t v = 0;
            memcpy(&v, bytes, 2);
            return [NSString stringWithFormat:@"%u", (unsigned)v];
        }
        case KREH5GGTypeI32: {
            int32_t v = 0;
            memcpy(&v, bytes, 4);
            return [NSString stringWithFormat:@"%d", v];
        }
        case KREH5GGTypeU32: {
            uint32_t v = 0;
            memcpy(&v, bytes, 4);
            return [NSString stringWithFormat:@"%u", v];
        }
        case KREH5GGTypeI64: {
            int64_t v = 0;
            memcpy(&v, bytes, 8);
            return [NSString stringWithFormat:@"%lld", v];
        }
        case KREH5GGTypeU64: {
            uint64_t v = 0;
            memcpy(&v, bytes, 8);
            return [NSString stringWithFormat:@"%llu", v];
        }
        case KREH5GGTypeF32: {
            uint32_t bits = 0;
            memcpy(&bits, bytes, 4);
            float v = 0;
            memcpy(&v, bytes, 4);
            NSString *fmt = (bits && fabsf(v) < 1.0f) ? @"%g" : @"%f";
            return [NSString stringWithFormat:fmt, v];
        }
        case KREH5GGTypeF64: {
            uint64_t bits = 0;
            memcpy(&bits, bytes, 8);
            double v = 0;
            memcpy(&v, bytes, 8);
            NSString *fmt = (bits && fabs(v) < 1.0) ? @"%g" : @"%f";
            return [NSString stringWithFormat:fmt, v];
        }
        default:
            return @"";
    }
}

static BOOL KREH5GGMatches(const KREH5GGMatch *match, const uint8_t *p) {
    switch (match->type) {
        case KREH5GGTypeI8: {
            int8_t v = 0;
            memcpy(&v, p, 1);
            return v >= match->loI && v <= match->hiI;
        }
        case KREH5GGTypeU8: {
            uint8_t v = p[0];
            return v >= match->loU && v <= match->hiU;
        }
        case KREH5GGTypeI16: {
            int16_t v = 0;
            memcpy(&v, p, 2);
            return v >= match->loI && v <= match->hiI;
        }
        case KREH5GGTypeU16: {
            uint16_t v = 0;
            memcpy(&v, p, 2);
            return v >= match->loU && v <= match->hiU;
        }
        case KREH5GGTypeI32: {
            int32_t v = 0;
            memcpy(&v, p, 4);
            return v >= match->loI && v <= match->hiI;
        }
        case KREH5GGTypeU32: {
            uint32_t v = 0;
            memcpy(&v, p, 4);
            return v >= match->loU && v <= match->hiU;
        }
        case KREH5GGTypeI64: {
            int64_t v = 0;
            memcpy(&v, p, 8);
            return v >= match->loI && v <= match->hiI;
        }
        case KREH5GGTypeU64: {
            uint64_t v = 0;
            memcpy(&v, p, 8);
            return v >= match->loU && v <= match->hiU;
        }
        case KREH5GGTypeF32: {
            float v = 0;
            memcpy(&v, p, 4);
            return v >= match->loF && v <= match->hiF;
        }
        case KREH5GGTypeF64: {
            double v = 0;
            memcpy(&v, p, 8);
            return v >= match->loD && v <= match->hiD;
        }
        default:
            return NO;
    }
}

static uint64_t KREH5GGNowMs(void) {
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

static BOOL KREH5GGAppendResult(uint64_t address) {
    if (gH5ResultCount >= kKREH5GGMaxResults) return NO;
    if (gH5ResultCount == gH5ResultCap) {
        NSUInteger capacity = gH5ResultCap ? gH5ResultCap * 2 : 1024;
        if (capacity > kKREH5GGMaxResults) capacity = kKREH5GGMaxResults;
        uint64_t *grown = realloc(gH5Results, capacity * sizeof(uint64_t));
        if (!grown) return NO;
        gH5Results = grown;
        gH5ResultCap = capacity;
    }
    gH5Results[gH5ResultCount++] = address;
    return YES;
}

// Caller must hold the recursive lock.
static void KREH5GGResetResultsLocked(void) {
    free(gH5Results);
    gH5Results = NULL;
    gH5ResultCount = 0;
    gH5ResultCap = 0;
    gH5FirstSearchDone = NO;
}

static BOOL KREH5GGScanBufferLocked(uint64_t base, const uint8_t *buffer,
                                    size_t length, size_t valueSize,
                                    const KREH5GGMatch *match,
                                    BOOL *capReached) {
    size_t index = (size_t)((valueSize - (base & (valueSize - 1))) &
                            (valueSize - 1));
    for (; index + valueSize <= length; index += valueSize) {
        if (KREH5GGMatches(match, buffer + index)) {
            if (!KREH5GGAppendResult(base + index)) {
                if (capReached) *capReached = YES;
                return NO;
            }
        }
    }
    return YES;
}

static NSDictionary<NSString *, id> *KREH5GGFirstScanLocked(
    pid_t pid, const KREH5GGMatch *match, uint64_t from, uint64_t to,
    uint64_t maxBytes, NSString **error) {
    if (!KREExploitReady()) {
        KREH5GGFail(error, @"KRW is not ready; run the exploit first");
        return nil;
    }
    if (pid <= 0) {
        KREH5GGFail(error, @"no target process attached");
        return nil;
    }
    if (to <= from || from >= 0x10000000000ULL) {
        KREH5GGFail(error, @"invalid search range");
        return nil;
    }
    size_t valueSize = KREH5GGTypeSize(match->type);
    if (valueSize == 0) {
        KREH5GGFail(error, @"unsupported value type");
        return nil;
    }
    NSString *regionError = nil;
    NSArray<NSDictionary<NSString *, id> *> *regions =
        KRERegions(pid, &regionError);
    if (!regions) {
        KREH5GGFail(error, regionError ?: @"region listing failed");
        return nil;
    }
    uint64_t budget = maxBytes ? maxBytes : gH5ScanBudget;
    if (budget > kKREH5GGMaxScanBudget) budget = kKREH5GGMaxScanBudget;
    if (budget < kKREH5GGPageSize) budget = kKREH5GGPageSize;
    budget &= ~(kKREH5GGPageSize - 1);

    KREH5GGResetResultsLocked();
    uint8_t *chunkBuffer = malloc((size_t)kKREH5GGScanChunkSize);
    if (!chunkBuffer) {
        KREH5GGFail(error, @"scanner allocation failed");
        return nil;
    }
    uint64_t started = KREH5GGNowMs();
    BOOL truncated = NO, stop = NO, capReached = NO;
    uint64_t bytesScanned = 0, pagesRead = 0, pagesSkipped = 0;
    NSUInteger regionsConsidered = 0;

    for (NSDictionary<NSString *, id> *region in regions) {
        if (stop) break;
        uint64_t regionStart = [region[@"start"] unsignedLongLongValue];
        uint64_t regionEnd = [region[@"end"] unsignedLongLongValue];
        uint32_t prot = [region[@"prot"] unsignedIntValue];
        if ((prot & 2U) == 0) continue;  // H5GG scans writable regions only
        uint64_t scanStart = regionStart > from ? regionStart : from;
        uint64_t scanEnd = regionEnd < to ? regionEnd : to;
        if (scanStart >= scanEnd) continue;
        regionsConsidered++;
        scanStart = (scanStart + valueSize - 1) & ~((uint64_t)valueSize - 1);
        uint64_t cursor = scanStart;
        while (cursor < scanEnd && !stop) {
            if (KREH5GGNowMs() - started >= kKREH5GGScanTimeLimitMs) {
                truncated = YES;
                stop = YES;
                break;
            }
            uint64_t remainingBudget = budget > bytesScanned ?
                budget - bytesScanned : 0;
            if (remainingBudget < valueSize) {
                truncated = YES;
                stop = YES;
                break;
            }
            uint64_t chunk = scanEnd - cursor;
            if (chunk > kKREH5GGScanChunkSize) chunk = kKREH5GGScanChunkSize;
            if (chunk > remainingBudget) chunk = remainingBudget;
            chunk &= ~((uint64_t)valueSize - 1);
            if (chunk < valueSize) {
                truncated = YES;
                stop = YES;
                break;
            }
            NSData *data = nil;
            NSString *readError = nil;
            if (KREPMRead(pid, cursor, (size_t)chunk, &data, &readError) &&
                data.length == chunk) {
                bytesScanned += chunk;
                pagesRead += (chunk + kKREH5GGPageSize - 1) / kKREH5GGPageSize;
                if (!KREH5GGScanBufferLocked(cursor, data.bytes,
                                             (size_t)data.length, valueSize,
                                             match, &capReached)) {
                    truncated = YES;
                    stop = YES;
                    break;
                }
                cursor += chunk;
            } else {
                uint64_t targetEnd = cursor + chunk;
                uint64_t pos = cursor;
                while (pos < targetEnd && !stop) {
                    if (KREH5GGNowMs() - started >= kKREH5GGScanTimeLimitMs) {
                        truncated = YES;
                        stop = YES;
                        break;
                    }
                    uint64_t remBudget = budget > bytesScanned ?
                        budget - bytesScanned : 0;
                    if (remBudget < valueSize) {
                        truncated = YES;
                        stop = YES;
                        break;
                    }
                    uint64_t inPage = kKREH5GGPageSize - (pos & 0x3fff);
                    uint64_t pageLen = targetEnd - pos;
                    if (pageLen > inPage) pageLen = inPage;
                    if (pageLen > remBudget) pageLen = remBudget;
                    pageLen &= ~((uint64_t)valueSize - 1);
                    if (pageLen < valueSize) {
                        truncated = YES;
                        stop = YES;
                        break;
                    }
                    NSData *pageData = nil;
                    NSString *pageError = nil;
                    if (KREPMRead(pid, pos, (size_t)pageLen, &pageData,
                                  &pageError) &&
                        pageData.length == pageLen) {
                        bytesScanned += pageLen;
                        pagesRead++;
                        if (!KREH5GGScanBufferLocked(pos, pageData.bytes,
                                                     (size_t)pageData.length,
                                                     valueSize, match,
                                                     &capReached)) {
                            truncated = YES;
                            stop = YES;
                            break;
                        }
                    } else {
                        pagesSkipped++;
                    }
                    pos += pageLen;
                }
                cursor = pos;
            }
        }
    }
    free(chunkBuffer);
    gH5FirstSearchDone = YES;
    gH5LastSearchType = match->type;
    if (capReached) truncated = YES;
    return @{
        @"count": @(gH5ResultCount),
        @"truncated": @(truncated),
        @"firstScan": @YES,
        @"bytesScanned": @(bytesScanned),
        @"pagesRead": @(pagesRead),
        @"pagesSkipped": @(pagesSkipped),
        @"regions": @(regionsConsidered),
    };
}

static NSDictionary<NSString *, id> *KREH5GGNextScanLocked(
    pid_t pid, const KREH5GGMatch *match, NSString **error) {
    if (!KREExploitReady()) {
        KREH5GGFail(error, @"KRW is not ready; run the exploit first");
        return nil;
    }
    if (pid <= 0) {
        KREH5GGFail(error, @"no target process attached");
        return nil;
    }
    size_t valueSize = KREH5GGTypeSize(match->type);
    if (valueSize == 0) {
        KREH5GGFail(error, @"unsupported value type");
        return nil;
    }
    NSUInteger oldCount = gH5ResultCount;
    if (oldCount == 0) {
        gH5LastSearchType = match->type;
        return @{@"count": @0, @"truncated": @NO, @"firstScan": @NO};
    }
    const NSUInteger batchSize = 4096;
    uint64_t *batchAddresses = malloc(batchSize * sizeof(uint64_t));
    uint8_t *batchOutput = malloc(batchSize * 8);
    uint8_t *batchOK = malloc(batchSize);
    if (!batchAddresses || !batchOutput || !batchOK) {
        free(batchAddresses);
        free(batchOutput);
        free(batchOK);
        KREH5GGFail(error, @"scanner allocation failed");
        return nil;
    }
    uint64_t started = KREH5GGNowMs();
    BOOL truncated = NO;
    NSUInteger newCount = 0;
    for (NSUInteger offset = 0; offset < oldCount; offset += batchSize) {
        if (KREH5GGNowMs() - started >= kKREH5GGScanTimeLimitMs) {
            truncated = YES;
            break;
        }
        NSUInteger count = oldCount - offset;
        if (count > batchSize) count = batchSize;
        memcpy(batchAddresses, gH5Results + offset,
               count * sizeof(uint64_t));
        KREPMReadBatch(pid, batchAddresses, count, valueSize, batchOutput,
                       batchOK);
        for (NSUInteger index = 0; index < count; ++index) {
            if (batchOK[index] &&
                KREH5GGMatches(match, batchOutput + index * 8)) {
                gH5Results[newCount++] = batchAddresses[index];
            }
        }
    }
    free(batchAddresses);
    free(batchOutput);
    free(batchOK);
    gH5ResultCount = newCount;
    gH5LastSearchType = match->type;
    return @{
        @"count": @(newCount),
        @"truncated": @(truncated),
        @"firstScan": @NO,
    };
}

static NSArray<NSDictionary<NSString *, id> *> *KREH5GGBuildModulesLocked(
    pid_t pid, NSString **error) {
    if (!KREExploitReady()) {
        KREH5GGFail(error, @"KRW is not ready; run the exploit first");
        return nil;
    }
    if (pid <= 0) {
        KREH5GGFail(error, @"no target process attached");
        return nil;
    }
    NSString *regionError = nil;
    NSArray<NSDictionary<NSString *, id> *> *regions =
        KRERegions(pid, &regionError);
    if (!regions) {
        KREH5GGFail(error, regionError ?: @"region listing failed");
        return nil;
    }
    NSMutableArray<NSDictionary<NSString *, id> *> *modules =
        [NSMutableArray array];
    NSMutableSet<NSString *> *seenStarts = [NSMutableSet set];
    for (NSDictionary<NSString *, id> *region in regions) {
        uint64_t base = [region[@"start"] unsignedLongLongValue];
        uint32_t prot = [region[@"prot"] unsignedIntValue];
        if ((prot & 1U) == 0 || base < 0x1000) continue;
        NSData *headerData = nil;
        if (!KREPMRead(pid, base, 32, &headerData, NULL) ||
            headerData.length < 32) continue;
        const uint8_t *header = headerData.bytes;
        uint32_t magic = 0, filetype = 0, ncmds = 0, sizeofcmds = 0;
        memcpy(&magic, header, 4);
        if (magic != MH_MAGIC_64) continue;
        memcpy(&filetype, header + 12, 4);
        memcpy(&ncmds, header + 16, 4);
        memcpy(&sizeofcmds, header + 20, 4);
        if (ncmds == 0 || ncmds > 20000 || sizeofcmds < 8 ||
            sizeofcmds > (1U << 20)) continue;
        NSData *commands = nil;
        if (!KREPMRead(pid, base + 32, sizeofcmds, &commands, NULL) ||
            commands.length != sizeofcmds) continue;
        const uint8_t *bytes = commands.bytes;
        size_t length = commands.length;
        uint64_t vmEnd = 0;
        int64_t headerVaddr = -1;
        BOOL multiHeader = NO;
        NSString *dylibPath = nil;
        size_t offset = 0;
        for (uint32_t index = 0; index < ncmds && offset + 8 <= length;
             ++index) {
            uint32_t cmd = 0, cmdsize = 0;
            memcpy(&cmd, bytes + offset, 4);
            memcpy(&cmdsize, bytes + offset + 4, 4);
            if (cmdsize < 8 || offset + cmdsize > length) break;
            if (cmd == LC_SEGMENT_64 && cmdsize >= 72) {
                uint64_t vmaddr = 0, vmsize = 0, fileoff = 0, filesize = 0;
                memcpy(&vmaddr, bytes + offset + 24, 8);
                memcpy(&vmsize, bytes + offset + 32, 8);
                memcpy(&fileoff, bytes + offset + 40, 8);
                memcpy(&filesize, bytes + offset + 48, 8);
                if (fileoff == 0 && filesize > 0) {
                    if (headerVaddr != -1) {
                        multiHeader = YES;
                        break;
                    }
                    headerVaddr = (int64_t)vmaddr;
                }
                if (vmsize && vmEnd < vmaddr + vmsize) {
                    vmEnd = vmaddr + vmsize;
                }
            } else if (cmd == LC_ID_DYLIB && cmdsize >= 24 && !dylibPath) {
                uint32_t nameOffset = 0;
                memcpy(&nameOffset, bytes + offset + 8, 4);
                if (nameOffset < cmdsize) {
                    const char *nameBytes =
                        (const char *)(bytes + offset + nameOffset);
                    size_t maxLength = cmdsize - nameOffset;
                    size_t nameLength = strnlen(nameBytes, maxLength);
                    if (nameLength > 0 && nameLength < maxLength) {
                        NSString *path = [[NSString alloc]
                            initWithBytes:nameBytes
                                   length:nameLength
                                 encoding:NSUTF8StringEncoding];
                        if (path.length) dylibPath = path;
                    }
                }
            }
            offset += cmdsize;
        }
        if (multiHeader || vmEnd == 0 || headerVaddr < 0) continue;
        if (vmEnd <= (uint64_t)headerVaddr) continue;
        uint64_t size = vmEnd - (uint64_t)headerVaddr;
        if (size == 0 || size > (1ULL << 32)) continue;
        NSString *key = [NSString stringWithFormat:@"%llu", base];
        if ([seenStarts containsObject:key]) continue;
        [seenStarts addObject:key];
        BOOL isMain = (filetype == MH_EXECUTE);
        NSString *name = dylibPath;
        if (!name.length) {
            if (isMain) {
                NSString *processName = KREAttachedName();
                name = [@"/" stringByAppendingString:
                    processName.length ? processName : @"main"];
            } else {
                name = @"<Unknown>";
            }
        }
        [modules addObject:@{
            @"name": name,
            @"startNum": @(base),
            @"endNum": @(base + size),
            @"filetype": @(filetype),
            @"isMain": @(isMain),
        }];
    }
    [modules sortUsingComparator:^NSComparisonResult(id left, id right) {
        NSDictionary *a = left;
        NSDictionary *b = right;
        BOOL mainA = [a[@"isMain"] boolValue];
        BOOL mainB = [b[@"isMain"] boolValue];
        if (mainA != mainB) return mainA ? NSOrderedAscending : NSOrderedDescending;
        uint64_t startA = [a[@"startNum"] unsignedLongLongValue];
        uint64_t startB = [b[@"startNum"] unsignedLongLongValue];
        if (startA < startB) return NSOrderedAscending;
        if (startA > startB) return NSOrderedDescending;
        return NSOrderedSame;
    }];
    return [modules copy];
}

static NSDictionary<NSString *, id> *KREH5GGAnnotateStats(
    NSDictionary<NSString *, id> *stats, const KREH5GGMatch *match,
    NSString *value) {
    NSMutableDictionary<NSString *, id> *out = [stats mutableCopy];
    out[@"type"] = KREH5GGTypeName(match->type);
    out[@"value"] = value ?: @"";
    return [out copy];
}

static NSDictionary<NSString *, id> *KREH5GGSearchNumberLocked(
    NSString *value, NSString *type, NSString *memoryFrom, NSString *memoryTo,
    uint64_t maxBytes, NSString **error) {
    if (!KREExploitReady()) {
        KREH5GGFail(error, @"KRW is not ready; run the exploit first");
        return nil;
    }
    pid_t pid = KREAttachedPID();
    if (pid <= 0) {
        KREH5GGFail(error, @"no target process attached");
        return nil;
    }
    KREH5GGMatch match;
    NSString *reason = nil;
    if (!KREH5GGParseTarget(value, type, &match, &reason)) {
        if (error) *error = reason ?: @"invalid value or type";
        KRELogFormat(@"[h5gg] searchNumber rejected: %@", reason ?: @"invalid");
        return nil;
    }
    NSDictionary<NSString *, id> *stats = nil;
    if (!gH5FirstSearchDone) {
        uint64_t from = 0, to = 0;
        NSString *fromText = KREH5GGTrim(memoryFrom);
        NSString *toText = KREH5GGTrim(memoryTo);
        if (fromText.length == 0) fromText = @"0x0";
        if (toText.length == 0) toText = @"0x8000000000";
        if (!KREH5GGParseAddress(fromText, &from) ||
            !KREH5GGParseAddress(toText, &to) || to <= from) {
            NSString *message = @"invalid search range (hex 0x...)";
            if (error) *error = message;
            KRELogFormat(@"[h5gg] searchNumber: %@", message);
            return nil;
        }
        stats = KREH5GGFirstScanLocked(pid, &match, from, to, maxBytes,
                                       &reason);
    } else {
        stats = KREH5GGNextScanLocked(pid, &match, &reason);
    }
    if (!stats) {
        if (error) *error = reason ?: @"scan failed";
        KRELogFormat(@"[h5gg] search failed: %@", reason ?: @"unknown");
        return nil;
    }
    stats = KREH5GGAnnotateStats(stats, &match, value);
    KRELogFormat(@"[h5gg] searchNumber %@=%@ [%@..%@] -> %@ hit(s)%@",
        type, value, memoryFrom, memoryTo, stats[@"count"],
        [stats[@"truncated"] boolValue] ? @" (incomplete: budget/time/cap)" : @"");
    return stats;
}

NSDictionary<NSString *, id> *KREH5GGSearchNumber(
    NSString *value, NSString *type, NSString *memoryFrom, NSString *memoryTo,
    uint64_t maxBytes, NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        return KREH5GGSearchNumberLocked(value, type, memoryFrom, memoryTo,
                                         maxBytes, error);
    } @finally {
        [lock unlock];
    }
}

NSDictionary<NSString *, id> *KREH5GGNext(NSString *value, NSString *type,
                                          NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        if (!KREExploitReady()) {
            KREH5GGFail(error, @"KRW is not ready; run the exploit first");
            return nil;
        }
        pid_t pid = KREAttachedPID();
        if (pid <= 0) {
            KREH5GGFail(error, @"no target process attached");
            return nil;
        }
        if (!gH5FirstSearchDone) {
            KREH5GGFail(error, @"no previous search; call searchNumber first");
            return nil;
        }
        KREH5GGMatch match;
        NSString *reason = nil;
        if (!KREH5GGParseTarget(value, type, &match, &reason)) {
            if (error) *error = reason ?: @"invalid value or type";
            return nil;
        }
        NSDictionary<NSString *, id> *stats =
            KREH5GGNextScanLocked(pid, &match, &reason);
        if (!stats) {
            if (error) *error = reason ?: @"next scan failed";
            return nil;
        }
        stats = KREH5GGAnnotateStats(stats, &match, value);
        KRELogFormat(@"[h5gg] next %@=%@ -> %@ hit(s)%@",
            type, value, stats[@"count"],
            [stats[@"truncated"] boolValue] ? @" (time limit)" : @"");
        return stats;
    } @finally {
        [lock unlock];
    }
}

NSDictionary<NSString *, id> *KREH5GGSearchNearby(
    NSString *value, NSString *type, NSString *rangeHex, NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        if (!KREExploitReady()) {
            KREH5GGFail(error, @"KRW is not ready; run the exploit first");
            return nil;
        }
        pid_t pid = KREAttachedPID();
        if (pid <= 0) {
            KREH5GGFail(error, @"no target process attached");
            return nil;
        }
        if (!gH5FirstSearchDone || gH5ResultCount == 0) {
            KREH5GGFail(error, @"nearby search needs existing results");
            return nil;
        }
        KREH5GGMatch match;
        NSString *reason = nil;
        if (!KREH5GGParseTarget(value, type, &match, &reason)) {
            if (error) *error = reason ?: @"invalid value or type";
            return nil;
        }
        uint64_t range = 0;
        if (!KREParseHexUInt64(rangeHex ?: @"", &range) ||
            range < 2 || range > 4096) {
            KREH5GGFail(error, @"nearby range must be 2..4096 (hex)");
            return nil;
        }
        size_t valueSize = KREH5GGTypeSize(match.type);
        NSString *regionError = nil;
        NSArray<NSDictionary<NSString *, id> *> *regions =
            KRERegions(pid, &regionError);
        if (!regions) {
            KREH5GGFail(error, regionError ?: @"region listing failed");
            return nil;
        }
        uint64_t started = KREH5GGNowMs();
        BOOL truncated = NO;
        NSUInteger newCount = 0, regionIndex = 0, skipped = 0;
        for (NSUInteger index = 0; index < gH5ResultCount; ++index) {
            if ((index & 0xff) == 0 &&
                KREH5GGNowMs() - started >= kKREH5GGScanTimeLimitMs) {
                truncated = YES;
                break;
            }
            uint64_t address = gH5Results[index];
            while (regionIndex < regions.count &&
                   [regions[regionIndex][@"end"] unsignedLongLongValue] <=
                       address) {
                regionIndex++;
            }
            if (regionIndex >= regions.count) {
                skipped++;
                continue;
            }
            uint64_t regionStart =
                [regions[regionIndex][@"start"] unsignedLongLongValue];
            uint64_t regionEnd =
                [regions[regionIndex][@"end"] unsignedLongLongValue];
            if (address < regionStart || address >= regionEnd) {
                skipped++;
                continue;
            }
            uint64_t relative = address - regionStart;
            uint64_t windowStartRel = relative > range ? relative - range : 0;
            windowStartRel &= ~((uint64_t)valueSize - 1);
            uint64_t windowEndRel = relative + range + valueSize;
            if (windowEndRel > regionEnd - regionStart) {
                windowEndRel = regionEnd - regionStart;
            }
            if (windowEndRel <= windowStartRel) {
                skipped++;
                continue;
            }
            uint64_t windowLength = windowEndRel - windowStartRel;
            if (windowLength < valueSize) {
                skipped++;
                continue;
            }
            NSData *window = nil;
            NSString *windowError = nil;
            if (!KREPMRead(pid, regionStart + windowStartRel,
                           (size_t)windowLength, &window, &windowError) ||
                window.length < valueSize) {
                skipped++;
                continue;
            }
            BOOL found = NO;
            const uint8_t *bytes = window.bytes;
            for (NSUInteger offset = 0;
                 offset + valueSize <= window.length; offset += valueSize) {
                if (KREH5GGMatches(&match, bytes + offset)) {
                    found = YES;
                    break;
                }
            }
            if (found) gH5Results[newCount++] = address;
        }
        gH5ResultCount = newCount;
        gH5LastSearchType = match.type;
        KRELogFormat(@"[h5gg] searchNearby %@=%@ range=0x%llx -> %lu hit(s)%@",
            type, value, range, (unsigned long)newCount,
            truncated ? @" (time limit)" : @"");
        return @{
            @"count": @(newCount),
            @"truncated": @(truncated),
            @"firstScan": @NO,
            @"pagesSkipped": @(skipped),
        };
    } @finally {
        [lock unlock];
    }
}

NSInteger KREH5GGResultsCount(void) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        return (NSInteger)gH5ResultCount;
    } @finally {
        [lock unlock];
    }
}

NSArray<NSDictionary<NSString *, id> *> *
KREH5GGGetResults(NSInteger maxCount, NSInteger skipCount) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        if (skipCount < 0) skipCount = 0;
        if (maxCount < 0) maxCount = 0;
        if (maxCount > (NSInteger)kKREH5GGGetResultsLimit) {
            maxCount = (NSInteger)kKREH5GGGetResultsLimit;
        }
        pid_t pid = KREAttachedPID();
        KREH5GGType type = gH5LastSearchType;
        size_t valueSize = KREH5GGTypeSize(type);
        if (pid <= 0 || valueSize == 0 || !KREExploitReady() ||
            (NSUInteger)skipCount >= gH5ResultCount || maxCount == 0) {
            return @[];
        }
        NSUInteger count = (NSUInteger)maxCount;
        if ((NSUInteger)skipCount + count > gH5ResultCount) {
            count = gH5ResultCount - (NSUInteger)skipCount;
        }
        uint64_t *addresses = malloc(count * sizeof(uint64_t));
        uint8_t *output = malloc(count * 8);
        uint8_t *ok = malloc(count);
        if (!addresses || !output || !ok) {
            free(addresses);
            free(output);
            free(ok);
            return @[];
        }
        memcpy(addresses, gH5Results + skipCount, count * sizeof(uint64_t));
        KREPMReadBatch(pid, addresses, count, valueSize, output, ok);
        NSMutableArray<NSDictionary<NSString *, id> *> *rows =
            [NSMutableArray arrayWithCapacity:count];
        for (NSUInteger index = 0; index < count; ++index) {
            NSString *value = ok[index] ?
                KREH5GGFormatValue(output + index * 8, type) : @"";
            [rows addObject:@{
                @"address": [NSString stringWithFormat:@"0x%llX",
                             addresses[index]],
                @"value": value ?: @"",
                @"type": KREH5GGTypeName(type),
            }];
        }
        free(addresses);
        free(output);
        free(ok);
        return rows;
    } @finally {
        [lock unlock];
    }
}

void KREH5GGClearResults(void) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        KREH5GGResetResultsLocked();
        gH5RangesCache = nil;
        gH5RangesPid = 0;
    } @finally {
        [lock unlock];
    }
}

NSString *KREH5GGGetValue(pid_t pid, NSString *address, NSString *typeText,
                          NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        if (!KREExploitReady()) {
            KREH5GGFail(error, @"KRW is not ready; run the exploit first");
            return @"";
        }
        if (pid <= 0) pid = KREAttachedPID();
        if (pid <= 0) {
            KREH5GGFail(error, @"no target process attached");
            return @"";
        }
        KREH5GGType type = KREH5GGTypeError;
        if (!KREH5GGTypeFromString(typeText, &type)) {
            KREH5GGFail(error, @"unsupported value type");
            return @"";
        }
        size_t valueSize = KREH5GGTypeSize(type);
        uint64_t addr = 0;
        if (!KREH5GGParseAddress(address, &addr) || addr == 0) {
            KREH5GGFail(error, @"invalid address");
            return @"";
        }
        NSData *data = nil;
        NSString *reason = nil;
        if (!KREPMRead(pid, addr, valueSize, &data, &reason) ||
            data.length < valueSize) {
            KREH5GGFail(error, reason ?: @"memory read failed");
            return @"";
        }
        return KREH5GGFormatValue(data.bytes, type) ?: @"";
    } @finally {
        [lock unlock];
    }
}

BOOL KREH5GGSetValue(pid_t pid, NSString *address, NSString *value,
                     NSString *typeText, NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        if (!KREWriteAccessEnabled()) {
            KREH5GGFail(error,
                @"read-only mode: write access is disabled (enable via MCP h5gg_write_gate)");
            return NO;
        }
        if (!KREExploitReady()) {
            KREH5GGFail(error, @"KRW is not ready; run the exploit first");
            return NO;
        }
        if (pid <= 0) pid = KREAttachedPID();
        if (pid <= 0) {
            KREH5GGFail(error, @"no target process attached");
            return NO;
        }
        KREH5GGType type = KREH5GGTypeError;
        if (!KREH5GGTypeFromString(typeText, &type)) {
            KREH5GGFail(error, @"unsupported value type");
            return NO;
        }
        size_t valueSize = KREH5GGTypeSize(type);
        uint64_t addr = 0;
        if (!KREH5GGParseAddress(address, &addr) || addr == 0) {
            KREH5GGFail(error, @"invalid address");
            return NO;
        }
        uint8_t bytes[8] = {0};
        NSString *reason = nil;
        if (!KREH5GGParseValueBytes(value, type, bytes, &reason)) {
            if (error) *error = reason ?: @"invalid value";
            return NO;
        }
        NSData *data = [NSData dataWithBytes:bytes length:valueSize];
        if (!KREPMWrite(pid, addr, data, &reason)) {
            if (error) *error = reason ?: @"memory write failed";
            return NO;
        }
        return YES;
    } @finally {
        [lock unlock];
    }
}

NSInteger KREH5GGEditAll(NSString *value, NSString *typeText,
                         NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        if (!KREWriteAccessEnabled()) {
            KREH5GGFail(error,
                @"read-only mode: write access is disabled (enable via MCP h5gg_write_gate)");
            return 0;
        }
        if (!KREExploitReady()) {
            KREH5GGFail(error, @"KRW is not ready; run the exploit first");
            return 0;
        }
        pid_t pid = KREAttachedPID();
        if (pid <= 0) {
            KREH5GGFail(error, @"no target process attached");
            return 0;
        }
        KREH5GGType type = KREH5GGTypeError;
        if (!KREH5GGTypeFromString(typeText, &type)) {
            KREH5GGFail(error, @"unsupported value type");
            return 0;
        }
        size_t valueSize = KREH5GGTypeSize(type);
        uint8_t bytes[8] = {0};
        NSString *reason = nil;
        if (!KREH5GGParseValueBytes(value, type, bytes, &reason)) {
            if (error) *error = reason ?: @"invalid value";
            return 0;
        }
        if (gH5ResultCount == 0) return 0;
        NSData *data = [NSData dataWithBytes:bytes length:valueSize];
        NSInteger written = 0;
        for (NSUInteger index = 0; index < gH5ResultCount; ++index) {
            if (KREPMWrite(pid, gH5Results[index], data, NULL)) written++;
        }
        KRELogFormat(@"[h5gg] editAll %@=%@ -> %ld/%lu written",
            KREH5GGTypeName(type), value,
            (long)written, (unsigned long)gH5ResultCount);
        return written;
    } @finally {
        [lock unlock];
    }
}

NSArray<NSDictionary<NSString *, id> *> *
KREH5GGRangesList(pid_t pid, NSString *filter, NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        if (!KREExploitReady()) {
            KREH5GGFail(error, @"KRW is not ready; run the exploit first");
            return nil;
        }
        if (pid <= 0) pid = KREAttachedPID();
        if (pid <= 0) {
            KREH5GGFail(error, @"no target process attached");
            return nil;
        }
        if (gH5RangesPid != pid || !gH5RangesCache) {
            NSString *reason = nil;
            NSArray<NSDictionary<NSString *, id> *> *built =
                KREH5GGBuildModulesLocked(pid, &reason);
            if (!built) {
                if (error) *error = reason ?: @"module listing failed";
                return nil;
            }
            gH5RangesCache = built;
            gH5RangesPid = pid;
        }
        NSString *trimmed = filter ? KREH5GGTrim(filter) : @"";
        NSMutableArray<NSDictionary<NSString *, id> *> *rows =
            [NSMutableArray array];
        NSArray<NSDictionary<NSString *, id> *> *modules = gH5RangesCache;
        for (NSDictionary<NSString *, id> *module in modules) {
            NSString *name = module[@"name"] ?: @"";
            uint64_t start = [module[@"startNum"] unsignedLongLongValue];
            uint64_t end = [module[@"endNum"] unsignedLongLongValue];
            BOOL include = YES;
            if (trimmed.length) {
                if ([trimmed isEqualToString:@"0"]) {
                    include = [module[@"isMain"] boolValue];
                } else {
                    include = [[name lastPathComponent] isEqualToString:trimmed] ||
                              [name isEqualToString:trimmed];
                }
            }
            if (include) {
                [rows addObject:@{
                    @"name": name,
                    @"start": [NSString stringWithFormat:@"0x%llX", start],
                    @"end": [NSString stringWithFormat:@"0x%llX", end],
                }];
            }
        }
        if ([trimmed isEqualToString:@"0"] && rows.count == 0 &&
            modules.count > 0) {
            NSDictionary<NSString *, id> *module = modules.firstObject;
            [rows addObject:@{
                @"name": module[@"name"] ?: @"",
                @"start": [NSString stringWithFormat:@"0x%llX",
                    [module[@"startNum"] unsignedLongLongValue]],
                @"end": [NSString stringWithFormat:@"0x%llX",
                    [module[@"endNum"] unsignedLongLongValue]],
            }];
        }
        return rows;
    } @finally {
        [lock unlock];
    }
}

void KREH5GGSetScanBudget(uint64_t maxBytes) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        if (maxBytes == 0) maxBytes = kKREH5GGDefaultScanBudget;
        if (maxBytes > kKREH5GGMaxScanBudget) maxBytes = kKREH5GGMaxScanBudget;
        if (maxBytes < kKREH5GGPageSize) maxBytes = kKREH5GGPageSize;
        gH5ScanBudget = maxBytes & ~(kKREH5GGPageSize - 1);
    } @finally {
        [lock unlock];
    }
}

uint64_t KREH5GGScanBudget(void) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        return gH5ScanBudget;
    } @finally {
        [lock unlock];
    }
}

NSArray<NSDictionary<NSString *, id> *> *KREH5GGLocalScripts(void) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        // Documents/scripts (+ www/Documents) AND the bundled default_scripts
        // directory; /ui/scripts returns the same catalog with loopback URLs.
        return KREH5GGUIListScripts();
    } @finally {
        [lock unlock];
    }
}

#pragma mark - Prompt bridge

static NSString *KREH5GGStringArg(NSArray *args, NSUInteger index) {
    if (index >= args.count) return @"";
    id value = args[index];
    if ([value isKindOfClass:NSString.class]) return value;
    if ([value isKindOfClass:NSNumber.class]) return [value stringValue];
    return @"";
}

static double KREH5GGNumberArg(NSArray *args, NSUInteger index) {
    if (index >= args.count) return 0;
    id value = args[index];
    if ([value isKindOfClass:NSNumber.class]) return [value doubleValue];
    if ([value isKindOfClass:NSString.class]) return [value doubleValue];
    return 0;
}

static NSString *KREH5GGNormalizeCommand(NSString *raw) {
    if (![raw isKindOfClass:NSString.class]) return @"";
    NSString *cmd = KREH5GGTrim(raw);
    if (!cmd.length) return @"";
    if ([cmd hasPrefix:@"h5gg."] || [cmd hasPrefix:@"krw."]) return cmd;
    return [@"h5gg." stringByAppendingString:cmd];
}

static id KREH5GGDictValue(NSDictionary *dict, NSArray<NSString *> *keys) {
    for (NSString *key in keys) {
        id value = dict[key];
        if (value && ![value isKindOfClass:NSNull.class]) return value;
    }
    return nil;
}

// Accepts H5GG-style positional arrays ("args":[...]) as well as named
// objects ({"value":"100","type":"I32","low":"0x0","high":"0x80000000"}) or
// top-level request fields, and maps them to the positional array that the
// command handlers below expect.
static NSArray *KREH5GGNormalizeArgs(NSString *cmd, id rawArgs) {
    if ([rawArgs isKindOfClass:NSArray.class]) return rawArgs;
    if ([rawArgs isKindOfClass:NSDictionary.class]) {
        NSDictionary *d = rawArgs;
        if ([cmd isEqualToString:@"h5gg.searchNumber"] ||
            [cmd isEqualToString:@"h5gg.searchExact"]) {
            return @[
                KREH5GGDictValue(d, @[@"value", @"val", @"number"]) ?: @"",
                KREH5GGDictValue(d, @[@"type", @"datatype"]) ?: @"",
                KREH5GGDictValue(d, @[@"low", @"from", @"memoryFrom", @"start"]) ?: @"",
                KREH5GGDictValue(d, @[@"high", @"to", @"memoryTo", @"end"]) ?: @"",
            ];
        }
        if ([cmd isEqualToString:@"h5gg.next"] ||
            [cmd isEqualToString:@"h5gg.searchNearby"]) {
            NSMutableArray *out = [NSMutableArray array];
            [out addObject:KREH5GGDictValue(d, @[@"value", @"val"]) ?: @""];
            [out addObject:KREH5GGDictValue(d, @[@"type", @"datatype"]) ?: @""];
            if ([cmd isEqualToString:@"h5gg.searchNearby"]) {
                [out addObject:KREH5GGDictValue(d, @[@"range", @"rangeHex", @"nearbyRange"]) ?: @""];
            }
            return out;
        }
        if ([cmd isEqualToString:@"h5gg.getValue"]) {
            return @[
                KREH5GGDictValue(d, @[@"addr", @"address"]) ?: @"",
                KREH5GGDictValue(d, @[@"type", @"datatype"]) ?: @"",
            ];
        }
        if ([cmd isEqualToString:@"h5gg.setValue"]) {
            return @[
                KREH5GGDictValue(d, @[@"addr", @"address"]) ?: @"",
                KREH5GGDictValue(d, @[@"value", @"val"]) ?: @"",
                KREH5GGDictValue(d, @[@"type", @"datatype"]) ?: @"",
            ];
        }
        if ([cmd isEqualToString:@"h5gg.editAll"]) {
            return @[
                KREH5GGDictValue(d, @[@"value", @"val"]) ?: @"",
                KREH5GGDictValue(d, @[@"type", @"datatype"]) ?: @"",
            ];
        }
        if ([cmd isEqualToString:@"h5gg.getResults"]) {
            return @[
                KREH5GGDictValue(d, @[@"count", @"maxCount", @"max"]) ?: @0,
                KREH5GGDictValue(d, @[@"skip", @"skipCount"]) ?: @0,
            ];
        }
        if ([cmd isEqualToString:@"h5gg.getRangesList"]) {
            return @[KREH5GGDictValue(d, @[@"filter", @"module", @"name"]) ?: @""];
        }
        if ([cmd isEqualToString:@"h5gg.getProcList"]) {
            return @[KREH5GGDictValue(d, @[@"filter", @"name", @"search"]) ?: @""];
        }
        if ([cmd isEqualToString:@"h5gg.setTargetProc"]) {
            id value = KREH5GGDictValue(d, @[@"pid", @"name", @"process", @"target"]);
            return value ? @[value] : @[];
        }
        if ([cmd isEqualToString:@"h5gg.setFloatTolerance"]) {
            return @[KREH5GGDictValue(d, @[@"tolerance", @"value"]) ?: @""];
        }
        if ([cmd isEqualToString:@"h5gg.require"]) {
            return @[KREH5GGDictValue(d, @[@"minver", @"version", @"min"]) ?: @0];
        }
        if ([cmd isEqualToString:@"h5gg.overlayLog"]) {
            return @[KREH5GGDictValue(d, @[@"message", @"msg"]) ?: @""];
        }
        return @[];
    }
    if (rawArgs && ![rawArgs isKindOfClass:NSNull.class]) return @[rawArgs];
    return @[];
}

static id KREH5GGDispatchCommandLocked(NSString *cmd, NSArray *args) {
    if (![cmd isKindOfClass:NSString.class]) return NSNull.null;
    KREH5GGSetLastErrorLocked(@"");

    if ([cmd isEqualToString:@"h5gg.require"]) {
        double minimum = KREH5GGNumberArg(args, 0);
        if (kKREH5GGVersionNumber < minimum) {
            NSString *message = [NSString stringWithFormat:
                @"require(%g) failed: engine version is %g",
                minimum, kKREH5GGVersionNumber];
            KREH5GGSetLastErrorLocked(message);
            KRELogFormat(@"[h5gg] %@", message);
            return @NO;
        }
        return @YES;
    }
    if ([cmd isEqualToString:@"h5gg.setFloatTolerance"]) {
        NSString *text = KREH5GGStringArg(args, 0);
        float tolerance = 0;
        if (!KREH5GGParseFloat(text, &tolerance) || !(tolerance >= 0) ||
            isinf(tolerance)) {
            KREH5GGSetLastErrorLocked(@"invalid float tolerance");
            KRELogWrite(@"[h5gg] setFloatTolerance: invalid value");
            return NSNull.null;
        }
        gH5FloatTolerance = tolerance;
        return NSNull.null;
    }
    if ([cmd isEqualToString:@"h5gg.searchNumber"] ||
        [cmd isEqualToString:@"h5gg.searchExact"]) {
        NSString *error = nil;
        NSDictionary<NSString *, id> *stats = KREH5GGSearchNumberLocked(
            KREH5GGStringArg(args, 0), KREH5GGStringArg(args, 1),
            KREH5GGStringArg(args, 2), KREH5GGStringArg(args, 3), 0, &error);
        if (!stats) {
            KREH5GGSetLastErrorLocked(error ?: @"scan failed");
            return NSNull.null;
        }
        return stats;
    }
    if ([cmd isEqualToString:@"h5gg.next"]) {
        NSString *error = nil;
        NSDictionary<NSString *, id> *stats = KREH5GGNext(
            KREH5GGStringArg(args, 0), KREH5GGStringArg(args, 1), &error);
        if (!stats) {
            KREH5GGSetLastErrorLocked(error ?: @"next scan failed");
            return NSNull.null;
        }
        return stats;
    }
    if ([cmd isEqualToString:@"h5gg.searchNearby"]) {
        NSString *error = nil;
        NSDictionary<NSString *, id> *stats = KREH5GGSearchNearby(
            KREH5GGStringArg(args, 0), KREH5GGStringArg(args, 1),
            KREH5GGStringArg(args, 2), &error);
        if (!stats) {
            KREH5GGSetLastErrorLocked(error ?: @"nearby scan failed");
            return NSNull.null;
        }
        return stats;
    }
    if ([cmd isEqualToString:@"h5gg.getValue"]) {
        NSString *error = nil;
        NSString *value = KREH5GGGetValue(0, KREH5GGStringArg(args, 0),
                                          KREH5GGStringArg(args, 1), &error);
        if (error.length) {
            KREH5GGSetLastErrorLocked(error);
            return @"";
        }
        return value ?: @"";
    }
    if ([cmd isEqualToString:@"h5gg.setValue"]) {
        NSString *error = nil;
        BOOL ok = KREH5GGSetValue(0, KREH5GGStringArg(args, 0),
                                  KREH5GGStringArg(args, 1),
                                  KREH5GGStringArg(args, 2), &error);
        if (!ok) {
            KREH5GGSetLastErrorLocked(error ?: @"setValue failed");
        }
        return @(ok);
    }
    if ([cmd isEqualToString:@"h5gg.editAll"]) {
        NSString *error = nil;
        NSInteger count = KREH5GGEditAll(KREH5GGStringArg(args, 0),
                                         KREH5GGStringArg(args, 1), &error);
        if (error.length) {
            KREH5GGSetLastErrorLocked(error);
        }
        return @(count);
    }
    if ([cmd isEqualToString:@"h5gg.getResults"]) {
        NSInteger maxCount = (NSInteger)KREH5GGNumberArg(args, 0);
        NSInteger skipCount = (NSInteger)KREH5GGNumberArg(args, 1);
        return KREH5GGGetResults(maxCount, skipCount) ?: @[];
    }
    if ([cmd isEqualToString:@"h5gg.getResultsCount"]) {
        return @(gH5ResultCount);
    }
    if ([cmd isEqualToString:@"h5gg.clearResults"]) {
        KREH5GGResetResultsLocked();
        gH5RangesCache = nil;
        gH5RangesPid = 0;
        return NSNull.null;
    }
    if ([cmd isEqualToString:@"h5gg.getRangesList"]) {
        NSString *error = nil;
        NSArray<NSDictionary<NSString *, id> *> *rows =
            KREH5GGRangesList(0, KREH5GGStringArg(args, 0), &error);
        if (!rows) {
            KREH5GGSetLastErrorLocked(error ?: @"getRangesList failed");
            KRELogFormat(@"[h5gg] getRangesList failed: %@",
                         error ?: @"unknown");
            return @[];
        }
        return rows;
    }
    if ([cmd isEqualToString:@"h5gg.getLocalScripts"]) {
        return KREH5GGLocalScripts() ?: @[];
    }
    if ([cmd isEqualToString:@"h5gg.getVmRegions"]) {
        if (!KREExploitReady()) {
            KREH5GGSetLastErrorLocked(@"KRW is not ready; run run_exploit first");
            return @[];
        }
        pid_t pid = KREAttachedPID();
        if (pid <= 0) {
            KREH5GGSetLastErrorLocked(@"no target process attached");
            return @[];
        }
        NSString *error = nil;
        NSArray<NSDictionary<NSString *, id> *> *regions =
            KRERegions(pid, &error);
        if (!regions) {
            KREH5GGSetLastErrorLocked(error ?: @"region listing failed");
            KRELogFormat(@"[h5gg] getVmRegions failed: %@",
                         error ?: @"unknown");
            return @[];
        }
        NSMutableArray<NSDictionary<NSString *, id> *> *rows =
            [NSMutableArray arrayWithCapacity:regions.count];
        for (NSDictionary<NSString *, id> *region in regions) {
            uint64_t start = [region[@"start"] unsignedLongLongValue];
            uint64_t end = [region[@"end"] unsignedLongLongValue];
            [rows addObject:@{
                @"start": [NSString stringWithFormat:@"0x%llX", start],
                @"end": [NSString stringWithFormat:@"0x%llX", end],
                @"size": region[@"size"] ?: @0,
                @"prot": region[@"prot"] ?: @0,
                @"protString": region[@"protString"] ?: @"---",
                @"isSubMap": region[@"isSubMap"] ?: @NO,
            }];
        }
        return rows;
    }
    if ([cmd isEqualToString:@"h5gg.pickScriptFile"]) {
        KREH5GGSetLastErrorLocked(@"pickScriptFile is not supported; use MCP load_js/save_script or Documents/scripts");
        KRELogWrite(@"[h5gg] pickScriptFile is not supported; use Documents/scripts or MCP load_js");
        return NSNull.null;
    }
    if ([cmd isEqualToString:@"h5gg.getProcList"]) {
        if (!KREExploitReady()) {
            KREH5GGSetLastErrorLocked(@"KRW is not ready; run the exploit first");
            return NSNull.null;
        }
        NSString *error = nil;
        NSString *filter = KREH5GGTrim(KREH5GGStringArg(args, 0));
        NSArray<NSDictionary<NSString *, id> *> *list =
            KRESnapshotProcessesMatching(filter.length ? filter : nil, &error);
        if (!list) {
            KREH5GGSetLastErrorLocked(error ?: @"process listing failed");
            KRELogFormat(@"[h5gg] getProcList failed: %@", error ?: @"unknown");
            return NSNull.null;
        }
        NSMutableArray<NSDictionary<NSString *, id> *> *rows =
            [NSMutableArray arrayWithCapacity:list.count];
        for (NSDictionary<NSString *, id> *process in list) {
            NSString *name = process[@"name"] ?: @"?";
            NSNumber *pid = process[@"pid"] ?: @0;
            if ([pid intValue] <= 0) continue;
            [rows addObject:@{
                @"pid": pid,
                @"name": name,
                @"uid": process[@"uid"] ?: @0,
                @"gid": process[@"gid"] ?: @0,
                @"kaddr": process[@"proc"] ?: @"0x0",
            }];
        }
        return rows;
    }
    if ([cmd isEqualToString:@"h5gg.setTargetProc"]) {
        if (!KREExploitReady()) {
            KREH5GGSetLastErrorLocked(@"KRW is not ready; run the exploit first");
            return @NO;
        }
        NSString *argText = KREH5GGTrim(KREH5GGStringArg(args, 0));
        if (!argText.length) {
            KREH5GGSetLastErrorLocked(@"missing pid or process name");
            return @NO;
        }
        long long numericPid = 0;
        BOOL numeric = NO;
        {
            const char *text = argText.UTF8String;
            int base = ([argText hasPrefix:@"0x"] || [argText hasPrefix:@"0X"])
                ? 16 : 10;
            errno = 0;
            char *end = NULL;
            numericPid = strtoll(text, &end, base);
            if (errno == 0 && end && end != text && *end == '\0') {
                numeric = YES;
            }
        }
        if (numeric && numericPid <= 0) {
            NSString *message = @"kernel_task (pid 0) is not supported; select an app process";
            KREH5GGSetLastErrorLocked(message);
            KRELogFormat(@"[h5gg] %@", message);
            return @NO;
        }
        NSString *error = nil;
        NSArray<NSDictionary<NSString *, id> *> *list =
            KRESnapshotProcessesMatching(nil, &error);
        if (!list) {
            KREH5GGSetLastErrorLocked(error ?: @"process listing failed");
            return @NO;
        }
        NSDictionary<NSString *, id> *chosen = nil;
        if (numeric) {
            for (NSDictionary<NSString *, id> *process in list) {
                if ([process[@"pid"] longLongValue] == numericPid) {
                    chosen = process;
                    break;
                }
            }
        } else {
            // Name lookup: exact match first, then case-insensitive exact,
            // then case-insensitive substring (first pid-sorted match).
            for (int pass = 0; pass < 3 && !chosen; ++pass) {
                for (NSDictionary<NSString *, id> *process in list) {
                    NSString *name = [process[@"name"] isKindOfClass:NSString.class]
                        ? process[@"name"] : @"";
                    if (pass == 0 && [name isEqualToString:argText]) {
                        chosen = process;
                        break;
                    }
                    if (pass == 1 &&
                        [name caseInsensitiveCompare:argText] == NSOrderedSame) {
                        chosen = process;
                        break;
                    }
                    if (pass == 2 &&
                        [name localizedCaseInsensitiveContainsString:argText]) {
                        chosen = process;
                        break;
                    }
                }
            }
        }
        if (!chosen) {
            NSString *message = [NSString stringWithFormat:
                @"process not found: %@", argText];
            KREH5GGSetLastErrorLocked(message);
            KRELogFormat(@"[h5gg] setTargetProc %@", message);
            return @NO;
        }
        pid_t pid = (pid_t)[chosen[@"pid"] intValue];
        if (pid <= 0) {
            KREH5GGSetLastErrorLocked(@"invalid target pid");
            return @NO;
        }
        NSString *foundName = chosen[@"name"] ?: @"?";
        NSNumber *foundUID = chosen[@"uid"] ?: @0;
        NSNumber *foundGID = chosen[@"gid"] ?: @0;
        uint64_t foundKaddr = 0;
        {
            NSString *kaddrText = chosen[@"proc"];
            if ([kaddrText isKindOfClass:NSString.class]) {
                KREParseHexUInt64(kaddrText, &foundKaddr);
            }
        }
        KREH5GGResetResultsLocked();
        gH5RangesCache = nil;
        gH5RangesPid = 0;
        KRESetAttachedProcessInfo(pid, foundName,
                                  foundUID.unsignedIntValue,
                                  foundGID.unsignedIntValue, foundKaddr);
        KRELogFormat(@"[h5gg] setTargetProc pid=%d name=%@ (arg=%@)",
            (int)pid, foundName, argText);
        return @YES;
    }
    if ([cmd isEqualToString:@"h5gg.makeTweak"]) {
        return @"KRW Engine is a non-jailbreak external engine and cannot build dylib tweaks. Use Documents/scripts or MCP load_js/save_script.";
    }
    if ([cmd isEqualToString:@"h5gg.loadPlugin"]) {
        KREH5GGSetLastErrorLocked(@"loadPlugin is not supported");
        KRELogWrite(@"[h5gg] loadPlugin is not supported");
        return NSNull.null;
    }
    if ([cmd isEqualToString:@"h5gg.setWindowVisible"]) {
        return NSNull.null;
    }
    if ([cmd isEqualToString:@"h5gg.overlayLog"]) {
        NSString *message = KREH5GGStringArg(args, 0);
        if (message.length > 1024) {
            message = [message substringToIndex:1024];
        }
        KRELogFormat(@"[h5gg] ui: %@", message ?: @"");
        return @YES;
    }
    if ([cmd isEqualToString:@"krw.status"]) {
        KRWInfo info = krw_info();
        return @{
            @"version": KREEngineVersion(),
            @"h5ggVersion": @(kKREH5GGVersionNumber),
            @"exploitReady": @(KREExploitReady()),
            @"krwActive": @(krw_is_ready()),
            @"writeEnabled": @(KREWriteAccessEnabled()),
            @"attachedPid": @(KREAttachedPID()),
            @"attachedName": KREAttachedName() ?: @"",
            @"attachedUid": @(KREAttachedUID()),
            @"attachedGid": @(KREAttachedGID()),
            @"attachedKaddr": [NSString stringWithFormat:@"0x%llx",
                KREAttachedKaddr()],
            @"kernelBase": @(info.kernelBase),
            @"kernelSlide": @(info.kernelSlide),
            @"resultCount": @(gH5ResultCount),
            @"scanBudget": @(gH5ScanBudget),
            @"lastError": gH5LastError ?: @"",
        };
    }
    if ([cmd isEqualToString:@"krw.setScanBudget"]) {
        uint64_t bytes = (uint64_t)KREH5GGNumberArg(args, 0);
        if (bytes == 0) bytes = kKREH5GGDefaultScanBudget;
        if (bytes > kKREH5GGMaxScanBudget) bytes = kKREH5GGMaxScanBudget;
        if (bytes < kKREH5GGPageSize) bytes = kKREH5GGPageSize;
        gH5ScanBudget = bytes & ~(kKREH5GGPageSize - 1);
        return @(gH5ScanBudget);
    }
    if ([cmd isEqualToString:@"krw.scanBudget"]) {
        return @(gH5ScanBudget);
    }
    if ([cmd isEqualToString:@"krw.lastError"]) {
        return gH5LastError ?: @"";
    }
    if ([cmd isEqualToString:@"krw.pmSelfTest"]) {
        NSString *error = nil;
        BOOL passed = KREPMSelfTest(&error);
        if (!passed) {
            KREH5GGSetLastErrorLocked(error ?: @"pm self-test failed");
        }
        return @{
            @"ok": @(passed),
            @"error": error ?: @"",
            @"writeEnabled": @(KREWriteAccessEnabled()),
            @"attachedPid": @(KREAttachedPID()),
            @"attachedName": KREAttachedName() ?: @"",
        };
    }
    KREH5GGSetLastErrorLocked([NSString stringWithFormat:@"unknown command: %@", cmd]);
    KRELogFormat(@"[h5gg] unknown command: %@", cmd);
    return NSNull.null;
}

id KREH5GGDispatchCommand(NSString *cmd, id args) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        NSString *normalized = KREH5GGNormalizeCommand(cmd);
        if (!normalized.length) return NSNull.null;
        NSArray *array = KREH5GGNormalizeArgs(normalized, args);
        return KREH5GGDispatchCommandLocked(normalized, array) ?: NSNull.null;
    } @finally {
        [lock unlock];
    }
}

id KREH5GGCall(NSString *cmd, id args) {
    return KREH5GGDispatchCommand(cmd, args) ?: NSNull.null;
}

void KREH5GGResetEngineState(void) {
    NSRecursiveLock *lock = KREH5GGLock();
    [lock lock];
    @try {
        KREH5GGResetResultsLocked();
        gH5RangesCache = nil;
        gH5RangesPid = 0;
        gH5FloatTolerance = 0.0f;
        gH5ScanBudget = kKREH5GGDefaultScanBudget;
        KREH5GGSetLastErrorLocked(@"");
    } @finally {
        [lock unlock];
    }
    KRESetWriteAccess(NO);
    KRESetAttachedProcess(0, nil);
}

NSString *KREH5GGHandlePrompt(NSString *payload) {
    id result = NSNull.null;
    NSData *data = [payload dataUsingEncoding:NSUTF8StringEncoding];
    id object = data ? [NSJSONSerialization JSONObjectWithData:data
                                                       options:0
                                                         error:NULL] : nil;
    if ([object isKindOfClass:NSDictionary.class]) {
        NSDictionary *request = object;
        NSString *cmd = [request[@"cmd"] isKindOfClass:NSString.class] ?
            request[@"cmd"] : nil;
        if (cmd.length) {
            id args = request[@"args"];
            if (!args) {
                NSMutableDictionary *rest = [request mutableCopy];
                [rest removeObjectForKey:@"cmd"];
                [rest removeObjectForKey:@"args"];
                args = rest.count ? rest : nil;
            }
            result = KREH5GGCall(cmd, args) ?: NSNull.null;
        } else {
            KRELogWrite(@"[h5gg] invalid prompt command payload");
        }
    } else if (object) {
        KRELogWrite(@"[h5gg] invalid prompt command payload (not a JSON object)");
    }
    NSError *jsonError = nil;
    NSData *output = [NSJSONSerialization dataWithJSONObject:result
                                                     options:NSJSONWritingFragmentsAllowed
                                                       error:&jsonError];
    if (!output) return @"null";
    return [[NSString alloc] initWithData:output
                                 encoding:NSUTF8StringEncoding] ?: @"null";
}
