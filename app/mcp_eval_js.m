// mcp_eval_js.m
//
// eval_js: evaluates JavaScript inside this app with JavaScriptCore and a
// synchronous bridge to the vendored Cyanide primitives:
//   - krw.*  : Cyanide Terminus kernel R/W (krw_kreadbuf / krw_kwritebuf)
//   - app.*  : local Objective-C runtime / dlopen / objc_msgSend
//   - sb.*   : SpringBoard process through Cyanide's Duo general session
//              (remote_objc r_* helpers; requires an active Duo session from
//              duo_init_hold)
//
// Every bridge call runs synchronously. A JS context is created per eval_js
// call and released afterwards; no state survives between calls (except state
// in SpringBoard / the kernel). All bridge calls are logged as `[mcp][js]`
// lines to Documents/krw-engine.log (fsync per line), capped so a large loop
// cannot flood the log.
//
// Safety:
//   - all read/write/malloc sizes are bounded (see kKREJSEvalMax* below)
//   - sb.* requires an active Duo session and fails with a clear error after
//     Stop / Cleanup or when the one-session-per-process Duo worker is used up
//   - local Objective-C calls are wrapped in @try/@catch (NSException is
//     converted to a JS exception; native crashes cannot be caught)
//   - pure JS loops are interrupted by JSContextGroupSetExecutionTimeLimit
//     (resolved via dlsym so the build does not depend on a private header)
//     and native loops check KREMCPEvalRemainingMs().

#import "mcp_eval_js.h"

#import "cyanide_minimal.h"

#import "../vendor/cyanide/Cyanide/kexploit/kernel_session.h"
#import "../vendor/cyanide/Cyanide/kexploit/ksafe.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_backend.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_duo_selftest.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/duo_milestone.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw.h"
#import "../vendor/cyanide/Cyanide/TaskRop/RemoteCall.h"
#import "../vendor/cyanide/Cyanide/tweaks/remote_objc.h"

#import <JavaScriptCore/JavaScriptCore.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <errno.h>
#import <math.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <stdarg.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>
#import <unistd.h>

static const size_t kKREJSEvalMaxCodeBytes = 256 * 1024;
static const NSUInteger kKREJSEvalMaxReadBytes = 65536;
static const NSUInteger kKREJSEvalMaxWriteBytes = 65536;
static const NSUInteger kKREJSEvalMaxKrwWriteBytes = 4096;
static const uint64_t kKREJSEvalMaxMallocBytes = 16ULL * 1024 * 1024;
static const NSUInteger kKREJSEvalMaxClasses = 20000;
static const NSUInteger kKREJSEvalMaxConsoleLines = 500;
static const NSUInteger kKREJSEvalMaxAuditLines = 400;
static const NSUInteger kKREJSEvalMaxSleepMs = 5000;

static NSRecursiveLock *gKREJSEvalLock = nil;
static int64_t gKREJSEvalDeadlineNs = 0;
static BOOL gKREJSEvalTimedOut = NO;
static NSMutableArray<NSString *> *gKREJSEvalConsoleLines = nil;
static NSMutableArray<id> *gKREJSEvalRetainedObjects = nil;
static NSUInteger gKREJSEvalAuditLogCount = 0;
static NSUInteger gKREJSEvalConsoleLogCount = 0;

typedef bool (*KREJSShouldTerminateCallback)(JSContextRef ctx, void *context);
typedef void (*KREJSContextGroupSetExecutionTimeLimitFn)(
    JSContextGroupRef group, double limit,
    KREJSShouldTerminateCallback callback, void *context);

#pragma mark - Small helpers

static uint64_t KREJSEvalNowNs(void) {
    return (uint64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static NSRecursiveLock *KREJSEvalLock(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gKREJSEvalLock = [[NSRecursiveLock alloc] init];
        gKREJSEvalLock.name = @"krw.mcp.eval_js";
    });
    return gKREJSEvalLock;
}

int64_t KREMCPEvalRemainingMs(void) {
    if (gKREJSEvalDeadlineNs == 0) return 1000000;
    int64_t now = (int64_t)KREJSEvalNowNs();
    int64_t remainingNs = gKREJSEvalDeadlineNs - now;
    return remainingNs / 1000000LL;
}

static void KREJSEvalLog(NSString *message) {
    if (!message.length) return;
    KRECyanideMinimalLogLine([@"[mcp][js] " stringByAppendingString:message]);
}

static void KREJSEvalLogFormat(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void KREJSEvalLogFormat(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    if (line.length) {
        KRECyanideMinimalLogLine([@"[mcp][js] " stringByAppendingString:line]);
    }
}

static void KREJSEvalAuditLog(NSString *message, BOOL force) {
    if (!message.length) return;
    if (!force && gKREJSEvalAuditLogCount >= kKREJSEvalMaxAuditLines) {
        if (gKREJSEvalAuditLogCount == kKREJSEvalMaxAuditLines) {
            gKREJSEvalAuditLogCount++;
            KREJSEvalLogFormat(@"audit log capped at %lu lines; further bridge logs suppressed for this eval",
                               (unsigned long)kKREJSEvalMaxAuditLines);
        }
        return;
    }
    if (gKREJSEvalAuditLogCount < kKREJSEvalMaxAuditLines) {
        gKREJSEvalAuditLogCount++;
    }
    KREJSEvalLog(message);
}

static NSString *KREJSEvalOneLine(NSString *text, NSUInteger maxLength) {
    if (!text.length) return @"";
    NSString *line = [text stringByReplacingOccurrencesOfString:@"\r"
                                                     withString:@"\\r"];
    line = [line stringByReplacingOccurrencesOfString:@"\n"
                                           withString:@"\\n"];
    line = [line stringByReplacingOccurrencesOfString:@"\t"
                                           withString:@"\\t"];
    if (line.length > maxLength) {
        line = [[line substringToIndex:maxLength] stringByAppendingString:@"..."];
    }
    return line;
}

static NSString *KREJSEvalHexString(const uint8_t *bytes, NSUInteger length) {
    static const char digits[] = "0123456789abcdef";
    if (!bytes || length == 0) return @"";
    NSUInteger outLength = length * 2;
    char *out = malloc(outLength + 1);
    if (!out) return @"";
    for (NSUInteger i = 0; i < length; i++) {
        out[2 * i] = digits[(bytes[i] >> 4) & 0xf];
        out[2 * i + 1] = digits[bytes[i] & 0xf];
    }
    out[outLength] = '\0';
    NSString *result = [[NSString alloc] initWithBytes:out
                                                length:outLength
                                              encoding:NSASCIIStringEncoding];
    free(out);
    return result ?: @"";
}

static NSData *KREJSEvalParseHexData(NSString *hex, NSUInteger maxBytes,
                                     NSString **errorOut) {
    if (![hex isKindOfClass:NSString.class]) {
        if (errorOut) *errorOut = @"hex data must be a string";
        return nil;
    }
    NSMutableString *clean = [hex mutableCopy];
    [clean replaceOccurrencesOfString:@" " withString:@"" options:0
                                range:NSMakeRange(0, clean.length)];
    [clean replaceOccurrencesOfString:@"\n" withString:@"" options:0
                                range:NSMakeRange(0, clean.length)];
    [clean replaceOccurrencesOfString:@"\r" withString:@"" options:0
                                range:NSMakeRange(0, clean.length)];
    [clean replaceOccurrencesOfString:@"\t" withString:@"" options:0
                                range:NSMakeRange(0, clean.length)];
    if ([clean hasPrefix:@"0x"] || [clean hasPrefix:@"0X"]) {
        clean = [[clean substringFromIndex:2] mutableCopy];
    }
    if (clean.length == 0 || (clean.length % 2) != 0) {
        if (errorOut) *errorOut = @"hex data must have an even number of digits";
        return nil;
    }
    NSUInteger byteCount = clean.length / 2;
    if (maxBytes > 0 && byteCount > maxBytes) {
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:
                @"data too large (%lu bytes; max %lu)",
                (unsigned long)byteCount, (unsigned long)maxBytes];
        }
        return nil;
    }
    const char *c = clean.UTF8String;
    if (!c) {
        if (errorOut) *errorOut = @"hex data encoding failed";
        return nil;
    }
    NSMutableData *data = [NSMutableData dataWithCapacity:byteCount];
    for (NSUInteger i = 0; i < clean.length; i += 2) {
        char pair[3] = {c[i], c[i + 1], 0};
        char *end = NULL;
        unsigned long value = strtoul(pair, &end, 16);
        if (end == pair || (end && *end != '\0')) {
            if (errorOut) *errorOut = @"hex data contains a non-hex character";
            return nil;
        }
        uint8_t byte = (uint8_t)value;
        [data appendBytes:&byte length:1];
    }
    return [data copy];
}

static BOOL KREJSEvalParseUInt64String(NSString *raw, uint64_t *out) {
    if (out) *out = 0;
    if (![raw isKindOfClass:NSString.class]) return NO;
    NSString *trimmed = [raw stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return YES;
    const char *text = trimmed.UTF8String;
    if (!text) return NO;
    int base = 10;
    if (trimmed.length > 2 &&
        ([trimmed hasPrefix:@"0x"] || [trimmed hasPrefix:@"0X"])) {
        base = 16;
        text += 2;
    } else if ([trimmed rangeOfCharacterFromSet:
            [[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location
            != NSNotFound) {
        base = 16;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long value = strtoull(text, &end, base);
    if (end == text || (end && *end != '\0') || errno == ERANGE) return NO;
    if (out) *out = (uint64_t)value;
    return YES;
}

static BOOL KREJSEvalJSONUInt64(id value, uint64_t *out) {
    if (out) *out = 0;
    if (!value || value == NSNull.null) return YES;
    if ([value isKindOfClass:NSNumber.class]) {
        if (out) *out = [value unsignedLongLongValue];
        return YES;
    }
    if ([value isKindOfClass:NSString.class]) {
        return KREJSEvalParseUInt64String(value, out);
    }
    return NO;
}

#pragma mark - JavaScriptCore helpers

static JSValueRef KREJSStringValue(JSContextRef ctx, NSString *string) {
    const char *utf8 = string.UTF8String ?: "";
    JSStringRef js = JSStringCreateWithUTF8CString(utf8);
    JSValueRef value = JSValueMakeString(ctx, js);
    JSStringRelease(js);
    return value;
}

static JSValueRef KREJSError(JSContextRef ctx, JSValueRef *exception,
                             NSString *message) {
    if (exception) {
        JSValueRef messageValue = KREJSStringValue(ctx, message ?: @"error");
        JSObjectRef errorObject = JSObjectMakeError(ctx, 1, &messageValue, NULL);
        *exception = errorObject ? (JSValueRef)errorObject : messageValue;
    }
    return JSValueMakeUndefined(ctx);
}

static JSValueRef KREJSErrorFormat(JSContextRef ctx, JSValueRef *exception,
                                   NSString *format, ...)
    NS_FORMAT_FUNCTION(3, 4);
static JSValueRef KREJSErrorFormat(JSContextRef ctx, JSValueRef *exception,
                                   NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    return KREJSError(ctx, exception, message);
}

static NSString *KREJSToString(JSContextRef ctx, JSValueRef value) {
    if (!value) return @"";
    JSValueRef localException = NULL;
    JSStringRef js = JSValueToStringCopy(ctx, value, &localException);
    if (!js) return @"";
    size_t maxSize = JSStringGetMaximumUTF8CStringSize(js);
    char *buffer = malloc(maxSize ? maxSize : 1);
    if (!buffer) {
        JSStringRelease(js);
        return @"";
    }
    JSStringGetUTF8CString(js, buffer, maxSize);
    JSStringRelease(js);
    NSString *result = [NSString stringWithUTF8String:buffer] ?: @"";
    free(buffer);
    return result;
}

static NSString * _Nullable KREJSArgString(JSContextRef ctx, JSValueRef value) {
    if (!value || JSValueIsUndefined(ctx, value) || JSValueIsNull(ctx, value)) {
        return nil;
    }
    return KREJSToString(ctx, value);
}

static BOOL KREJSArgUInt64(JSContextRef ctx, JSValueRef value, uint64_t *out) {
    if (out) *out = 0;
    if (!value || JSValueIsUndefined(ctx, value) || JSValueIsNull(ctx, value)) {
        return YES;
    }
    if (JSValueIsBoolean(ctx, value)) {
        if (out) *out = JSValueToBoolean(ctx, value) ? 1 : 0;
        return YES;
    }
    if (JSValueIsNumber(ctx, value)) {
        double d = JSValueToNumber(ctx, value, NULL);
        if (!isfinite(d) || d < 0) return NO;
        if (out) *out = (uint64_t)d;
        return YES;
    }
    NSString *text = KREJSToString(ctx, value);
    if (!text.length) {
        if (out) *out = 0;
        return YES;
    }
    return KREJSEvalParseUInt64String(text, out);
}

static double KREJSArgDouble(JSContextRef ctx, JSValueRef value,
                             double fallback) {
    if (!value || JSValueIsUndefined(ctx, value) || JSValueIsNull(ctx, value)) {
        return fallback;
    }
    if (JSValueIsNumber(ctx, value)) {
        double d = JSValueToNumber(ctx, value, NULL);
        return isfinite(d) ? d : fallback;
    }
    if (JSValueIsBoolean(ctx, value)) {
        return JSValueToBoolean(ctx, value) ? 1.0 : 0.0;
    }
    if (JSValueIsString(ctx, value)) {
        NSString *text = KREJSToString(ctx, value);
        NSScanner *scanner = [NSScanner scannerWithString:text ?: @""];
        double d = 0;
        if ([scanner scanDouble:&d] && scanner.isAtEnd && isfinite(d)) {
            return d;
        }
    }
    return fallback;
}

static BOOL KREJSArgBool(JSContextRef ctx, JSValueRef value, BOOL fallback) {
    if (!value || JSValueIsUndefined(ctx, value) || JSValueIsNull(ctx, value)) {
        return fallback;
    }
    return JSValueToBoolean(ctx, value) ? YES : NO;
}

static void KREJSSetProperty(JSContextRef ctx, JSObjectRef object,
                             const char *key, JSValueRef value) {
    JSStringRef keyJS = JSStringCreateWithUTF8CString(key);
    JSObjectSetProperty(ctx, object, keyJS, value,
                        kJSPropertyAttributeNone, NULL);
    JSStringRelease(keyJS);
}

static JSObjectRef KREJSNewObject(JSContextRef ctx) {
    return JSObjectMake(ctx, NULL, NULL);
}

static void KREJSInstallFunction(JSContextRef ctx, JSObjectRef global,
                                 const char *name,
                                 JSObjectCallAsFunctionCallback callback) {
    JSStringRef nameJS = JSStringCreateWithUTF8CString(name);
    JSObjectRef function = JSObjectMakeFunctionWithCallback(ctx, nameJS,
                                                            callback);
    JSStringRef keyJS = JSStringCreateWithUTF8CString(name);
    JSObjectSetProperty(ctx, global, keyJS, function,
                        kJSPropertyAttributeNone, NULL);
    JSStringRelease(keyJS);
    JSStringRelease(nameJS);
}

static id KREJSParseJSON(NSString *text) {
    if (!text.length) return nil;
    NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return nil;
    return [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
}

#pragma mark - Remote helpers

static BOOL KREMCPRemoteReadCString(uint64_t address, char *out,
                                    size_t maxLength) {
    if (!address || !out || maxLength < 2) return NO;
    memset(out, 0, maxLength);
    size_t offset = 0;
    while (offset + 1 < maxLength) {
        size_t step = maxLength - 1 - offset;
        if (step > 64) step = 64;
        if (!remote_read(address + offset, out + offset, (uint64_t)step)) {
            return offset > 0 && out[0] != '\0';
        }
        if (memchr(out + offset, '\0', step)) return out[0] != '\0';
        offset += step;
    }
    out[maxLength - 1] = '\0';
    return out[0] != '\0';
}

// Retains an autoreleased SpringBoard object immediately without the
// r_msg2 settle sleep (50 ms) in between: selectors resolved with r_sel and
// dispatched with r_msg, matching remote_objc's own r_retain_checked pattern.
static uint64_t KREMCPRemoteRetainNow(uint64_t object) {
    if (!r_is_objc_ptr(object)) return 0;
    uint64_t retainSel = r_sel("retain");
    if (!retainSel) return 0;
    uint64_t retained = r_msg(object, retainSel, 0, 0, 0, 0);
    if (!r_last_call_ok() || !r_is_objc_ptr(retained)) return 0;
    return retained;
}

// Returns a human-readable reason when `path` is a platform-only daemon
// framework/executable that must never be dlopen'd into this app process.
// Loading SpringBoard.framework/SpringBoard (or similar daemons) can run
// platform code with the wrong process context and crash the app; if the
// kernel R/W carrier is live at that moment the device panics/reboots.
static NSString * _Nullable KREMCPDangerousDlopenReason(NSString *path) {
    if (!path.length) return @"empty path";
    NSString *lower = path.lowercaseString;
    NSArray<NSString *> *patterns = @[
        @"/springboard.framework/", @"/springboard.app/",
        @"/backboard.framework/", @"/frontboard.framework/",
        @"/usbmo.framework/",
    ];
    for (NSString *pattern in patterns) {
        if ([lower rangeOfString:pattern].location != NSNotFound) {
            return [NSString stringWithFormat:
                @"platform-only daemon framework/executable (%@) must not be loaded in this process; loading it can run SpringBoard/daemon code and crash the app while the kernel R/W carrier is active (kernel panic / device reboot risk)",
                pattern];
        }
    }
    NSString *last = lower.lastPathComponent;
    if ([last isEqualToString:@"springboard"] ||
        [last isEqualToString:@"backboard"] ||
        [last isEqualToString:@"frontboard"] ||
        [last isEqualToString:@"backboardd"] ||
        [last isEqualToString:@"frontboardd"]) {
        return [NSString stringWithFormat:
            @"platform daemon executable '%@' must not be dlopen'd into this process (an app crash while the KRW carrier is active can panic the kernel)",
            path];
    }
    return nil;
}

// Short NUL-terminated remote string reader optimized for the Duo transport
// (RCDuoGeneralReadTarget transfers 8 or 16 bytes per RemoteCall): reads 16
// bytes first (enough for most class names), then 32 bytes at a time.
static BOOL KREMCPRemoteReadShortCString(uint64_t address, char *out,
                                         size_t maxLength) {
    if (!address || !out || maxLength < 2) return NO;
    memset(out, 0, maxLength);
    size_t offset = 0;
    while (offset + 1 < maxLength) {
        size_t chunk = maxLength - 1 - offset;
        if (offset == 0) {
            if (chunk > 16) chunk = 16;
        } else if (chunk > 32) {
            chunk = 32;
        }
        if (!remote_read(address + offset, out + offset, (uint64_t)chunk)) {
            return offset > 0 && out[0] != '\0';
        }
        if (memchr(out + offset, '\0', chunk)) return out[0] != '\0';
        offset += chunk;
    }
    out[maxLength - 1] = '\0';
    return out[0] != '\0';
}

// Reads a remote C string by asking SpringBoard for strlen() first and then
// fetching exactly that many bytes (fewer 16-byte read dispatches than
// chunked probing for long paths).
static BOOL KREMCPRemoteReadCStringViaStrlen(uint64_t address, char *out,
                                             size_t maxLength) {
    if (!address || !out || maxLength < 2) return NO;
    uint64_t length = r_dlsym_call(R_TIMEOUT, "strlen", address,
                                   0, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok()) return NO;
    if (length >= (uint64_t)maxLength) length = (uint64_t)maxLength - 1;
    memset(out, 0, maxLength);
    if (length > 0 &&
        !remote_read(address, out, length)) {
        return NO;
    }
    out[length] = '\0';
    return out[0] != '\0';
}

// Loaded-image list in SpringBoard (cached per remote pid/generation). Each
// image costs _dyld_get_image_name + strlen + (path length / 16) reads, so
// the result is cached across eval_js calls of the same Duo session.
static NSArray<NSString *> * _Nullable KREMCPRemoteImagePaths(
    BOOL * _Nullable cachedOut, NSString ** _Nullable errorOut) {
    if (cachedOut) *cachedOut = NO;
    if (errorOut) *errorOut = nil;
    if (!(terminus_backend_is_active() && g_kernel_base != 0 &&
          remote_call_duo_session_active() &&
          TerminusDuoGeneralSessionActive() &&
          krw_duo_general_session_active())) {
        if (errorOut) *errorOut = @"Duo session is not active";
        return nil;
    }
    int pid = remote_call_current_pid();
    uint64_t generation = remote_call_current_process_generation();
    static NSArray<NSString *> *sCache = nil;
    static int sCachePID = 0;
    static uint64_t sCacheGeneration = 0;
    if (sCache && pid == sCachePID && generation == sCacheGeneration) {
        if (cachedOut) *cachedOut = YES;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.images cache hit count=%lu", (unsigned long)sCache.count], NO);
        return sCache;
    }
    uint64_t startNs = KREJSEvalNowNs();
    uint64_t count = r_dlsym_call(R_TIMEOUT, "_dyld_image_count",
                                  0, 0, 0, 0, 0, 0, 0, 0);
    if (!r_last_call_ok() || count == 0 || count > 4096) {
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:
                @"_dyld_image_count failed count=%llu call_ok=%d",
                (unsigned long long)count, r_last_call_ok() ? 1 : 0];
        }
        return nil;
    }
    NSMutableArray<NSString *> *paths =
        [NSMutableArray arrayWithCapacity:(NSUInteger)count];
    NSUInteger failures = 0;
    BOOL timedOut = NO;
    for (uint64_t i = 0; i < count; i++) {
        if ((i & 7) == 0 && KREMCPEvalRemainingMs() <= 0) {
            timedOut = YES;
            break;
        }
        uint64_t namePointer = r_dlsym_call(R_TIMEOUT, "_dyld_get_image_name",
                                            i, 0, 0, 0, 0, 0, 0, 0);
        if (!namePointer || !r_last_call_ok()) {
            failures++;
            continue;
        }
        char buffer[512] = {0};
        if (!KREMCPRemoteReadCStringViaStrlen(namePointer, buffer,
                                              sizeof(buffer))) {
            failures++;
            continue;
        }
        NSString *path = [NSString stringWithUTF8String:buffer];
        if (path.length) [paths addObject:path];
    }
    double elapsedMs = (double)(KREJSEvalNowNs() - startNs) / 1e6;
    if (timedOut) {
        gKREJSEvalTimedOut = YES;
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:
                @"sb.images timed out after %lu/%llu images (%.0f ms); raise timeout_ms",
                (unsigned long)paths.count, (unsigned long long)count,
                elapsedMs];
        }
        return nil;
    }
    NSArray<NSString *> *result = [paths copy];
    sCache = result;
    sCachePID = pid;
    sCacheGeneration = generation;
    NSMutableArray<NSString *> *interesting = [NSMutableArray array];
    for (NSString *path in result) {
        if ([path containsString:@"SpringBoard"] ||
            [path containsString:@"Accessibility"] ||
            [path containsString:@"FrontBoard"] ||
            [path containsString:@"BackBoard"] ||
            [path containsString:@"UIKit"] ||
            [path containsString:@"WebKit"]) {
            [interesting addObject:path.lastPathComponent ?: path];
        }
    }
    NSString *listText = [result componentsJoinedByString:@" | "];
    KREJSEvalLogFormat(
        @"sb.images enumerated=%lu failures=%lu elapsed_ms=%.1f interesting=[%@]",
        (unsigned long)result.count, (unsigned long)failures, elapsedMs,
        KREJSEvalOneLine([interesting componentsJoinedByString:@", "], 1200));
    // Log the full path list in chunks (each line stays under the 4 KiB log
    // buffer) so a crash log / shared log contains every loaded image.
    const NSUInteger chunkSize = 3000;
    NSUInteger chunks = listText.length
        ? (listText.length + chunkSize - 1) / chunkSize : 0;
    for (NSUInteger chunk = 0; chunk < chunks; chunk++) {
        NSRange range = NSMakeRange(chunk * chunkSize,
            MIN(chunkSize, listText.length - chunk * chunkSize));
        KREJSEvalLogFormat(@"sb.images list[%lu/%lu]: %@",
                           (unsigned long)(chunk + 1),
                           (unsigned long)chunks,
                           [listText substringWithRange:range]);
    }
    return result;
}

static BOOL KREJSRequireKrw(JSContextRef ctx, JSValueRef *exception) {
    if (terminus_backend_is_active() && g_kernel_base != 0) return YES;
    KREJSEvalLog(@"krw.* refused: kernel session is not ready/stopped");
    KREJSError(ctx, exception,
        @"krw is not ready: kernel session is stopped or not started (call run_exploit first; after stop_exploit run run_exploit again)");
    return NO;
}

static BOOL KREJSRequireDuo(JSContextRef ctx, JSValueRef *exception) {
    if (!terminus_backend_is_active() || g_kernel_base == 0) {
        KREJSEvalLog(@"sb.* refused: kernel session is not ready/stopped");
        KREJSError(ctx, exception,
            @"sb.* unavailable: kernel session is stopped or not started (call run_exploit first)");
        return NO;
    }
    if (remote_call_duo_session_active() &&
        TerminusDuoGeneralSessionActive() &&
        krw_duo_general_session_active()) {
        return YES;
    }
    if (TerminusDuoCleanupRequiresReboot()) {
        NSString *message = TerminusDuoCleanupReopenSuffices()
            ? @"sb.* unavailable: a previous Duo session ended; force-quit and reopen the app before the next Duo session"
            : @"sb.* unavailable: a previous Duo session requires a device reboot before retrying";
        KREJSEvalLog(message);
        KREJSError(ctx, exception, message);
        return NO;
    }
    if (TerminusDuoSessionUsedUp() || terminus_backend_needs_reopen()) {
        NSString *message =
            @"sb.* unavailable: no active Duo session and this app process already used its one Duo session (usedUp=1). Force-quit and reopen the app, run run_exploit, then duo_init_hold";
        KREJSEvalLog(message);
        KREJSError(ctx, exception, message);
        return NO;
    }
    KREJSEvalLog(@"sb.* refused: no active Duo session");
    KREJSError(ctx, exception,
        @"sb.* unavailable: no active Duo session (call duo_init_hold first; the session must be held with pump ON)");
    return NO;
}

// Creates a retained NSValue holding a CGRect in SpringBoard using
// +[NSValue valueWithBytes:objCType:] (RemoteCall cannot pass a struct by
// value, so the 16 bytes live in remote malloc'd memory; same workaround as
// cyanide_bridge.m). Caller owns the +1 reference (release with sb.release).
static uint64_t KREMCPCreateRemoteNSValueRect(double x, double y, double w,
                                              double h, NSString **errorOut) {
    if (errorOut) *errorOut = nil;
    uint64_t buffer = r_dlsym_call(R_TIMEOUT, "malloc", 16,
                                   0, 0, 0, 0, 0, 0, 0);
    if (!buffer || !r_last_call_ok()) {
        if (errorOut) *errorOut = @"malloc(16) failed in SpringBoard";
        return 0;
    }
    double rect[4] = {x, y, w, h};
    if (!remote_write(buffer, rect, sizeof(rect))) {
        (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
        if (errorOut) *errorOut = @"remote_write of CGRect failed";
        return 0;
    }
    uint64_t typeString = r_nsstr_retained(
        "{CGRect={CGPoint=dd}{CGSize=dd}}");
    if (!typeString) {
        (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
        if (errorOut) *errorOut = @"remote NSString creation failed";
        return 0;
    }
    uint64_t typePtr = r_msg2(typeString, "UTF8String", 0, 0, 0, 0);
    BOOL typeOK = r_last_call_ok() && typePtr != 0;
    uint64_t value = 0;
    if (typeOK) {
        uint64_t nsValueClass = r_class("NSValue");
        if (nsValueClass) {
            uint64_t valueSel = r_sel("valueWithBytes:objCType:");
            if (valueSel) {
                value = r_msg(nsValueClass, valueSel, buffer, typePtr, 0, 0);
            }
        }
    }
    BOOL made = value != 0 && r_last_call_ok();
    uint64_t retained = 0;
    if (made) {
        retained = KREMCPRemoteRetainNow(value);
        if (!retained) made = NO;
    }
    (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
    (void)r_msg2(typeString, "release", 0, 0, 0, 0);
    if (!made) {
        if (errorOut) {
            *errorOut = typeOK
                ? @"+[NSValue valueWithBytes:objCType:] failed"
                : @"remote NSString UTF8String failed";
        }
        return 0;
    }
    return retained;
}

#pragma mark - Native bridge callbacks (log / sleep)

static JSValueRef KREJSLogCallback(JSContextRef ctx, JSObjectRef function,
                                   JSObjectRef thisObject, size_t argumentCount,
                                   const JSValueRef arguments[],
                                   JSValueRef *exception) {
    (void)function;
    (void)thisObject;
    @try {
        NSString *level = argumentCount > 0 ? KREJSToString(ctx, arguments[0])
                                            : @"log";
        NSString *message = argumentCount > 1 ? KREJSToString(ctx, arguments[1])
                                              : @"";
        if (message.length > 4000) {
            message = [[message substringToIndex:4000]
                stringByAppendingString:@"...(truncated)"];
        }
        NSString *line = [level isEqualToString:@"log"] ? message :
            [NSString stringWithFormat:@"[%@] %@", level, message];
        if (gKREJSEvalConsoleLines) {
            if (gKREJSEvalConsoleLines.count < kKREJSEvalMaxConsoleLines) {
                [gKREJSEvalConsoleLines addObject:line];
            } else if (gKREJSEvalConsoleLines.count ==
                       kKREJSEvalMaxConsoleLines) {
                [gKREJSEvalConsoleLines addObject:
                    @"...(console output truncated at 500 lines)"];
            }
        }
        if (gKREJSEvalConsoleLogCount < 200) {
            gKREJSEvalConsoleLogCount++;
            KREJSEvalLogFormat(@"console.%@ %@", level,
                               KREJSEvalOneLine(message, 600));
        } else if (gKREJSEvalConsoleLogCount == 200) {
            gKREJSEvalConsoleLogCount++;
            KREJSEvalLog(@"console output capped at 200 lines for this eval");
        }
        return JSValueMakeUndefined(ctx);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"log exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSleepCallback(JSContextRef ctx, JSObjectRef function,
                                     JSObjectRef thisObject,
                                     size_t argumentCount,
                                     const JSValueRef arguments[],
                                     JSValueRef *exception) {
    (void)function;
    (void)thisObject;
    @try {
        double ms = KREJSArgDouble(ctx, argumentCount > 0 ? arguments[0] : NULL,
                                   -1);
        if (ms < 0 || !isfinite(ms)) {
            return KREJSError(ctx, exception,
                              @"sleep_ms: ms must be a non-negative number");
        }
        if (ms > (double)kKREJSEvalMaxSleepMs) {
            ms = (double)kKREJSEvalMaxSleepMs;
        }
        int64_t remaining = KREMCPEvalRemainingMs();
        if (remaining <= 0) {
            gKREJSEvalTimedOut = YES;
            return KREJSError(ctx, exception,
                              @"eval_js timeout exceeded before sleep_ms");
        }
        if (ms > (double)remaining) {
            return KREJSErrorFormat(ctx, exception,
                @"sleep_ms(%.0f) would exceed remaining eval timeout (%lld ms); raise timeout_ms",
                ms, (long long)remaining);
        }
        KREJSEvalAuditLog([NSString stringWithFormat:@"sleep_ms %.0f", ms], NO);
        usleep((useconds_t)(ms * 1000.0));
        if (KREMCPEvalRemainingMs() <= 0) {
            gKREJSEvalTimedOut = YES;
            return KREJSError(ctx, exception,
                              @"eval_js timeout exceeded during sleep_ms");
        }
        return JSValueMakeNumber(ctx, ms);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sleep_ms exception: %@",
                                ex.reason ?: ex.name);
    }
}

#pragma mark - krw.* callbacks

static JSValueRef KREJSKrwReadyCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject; (void)argumentCount;
    (void)arguments; (void)exception;
    return JSValueMakeBoolean(ctx,
        (terminus_backend_is_active() && g_kernel_base != 0) ? true : false);
}

static JSValueRef KREJSKrwBaseCallback(JSContextRef ctx, JSObjectRef function,
                                       JSObjectRef thisObject,
                                       size_t argumentCount,
                                       const JSValueRef arguments[],
                                       JSValueRef *exception) {
    (void)function; (void)thisObject; (void)argumentCount;
    (void)arguments; (void)exception;
    uint64_t base = 0;
    if (krw_is_ready()) base = krw_info().kernelBase;
    return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                  (unsigned long long)base]);
}

static JSValueRef KREJSKrwSlideCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject; (void)argumentCount;
    (void)arguments; (void)exception;
    uint64_t slide = 0;
    if (krw_is_ready()) slide = krw_info().kernelSlide;
    return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                  (unsigned long long)slide]);
}

static JSValueRef KREJSKrwLastErrorCallback(JSContextRef ctx,
                                            JSObjectRef function,
                                            JSObjectRef thisObject,
                                            size_t argumentCount,
                                            const JSValueRef arguments[],
                                            JSValueRef *exception) {
    (void)function; (void)thisObject; (void)argumentCount;
    (void)arguments; (void)exception;
    return KREJSStringValue(ctx, krw_last_error() ?: @"");
}

static JSValueRef KREJSKrwReadCallback(JSContextRef ctx, JSObjectRef function,
                                       JSObjectRef thisObject,
                                       size_t argumentCount,
                                       const JSValueRef arguments[],
                                       JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireKrw(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t address = 0, length = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &address) ||
            !KREJSArgUInt64(ctx, argumentCount > 1 ? arguments[1] : NULL,
                            &length)) {
            return KREJSError(ctx, exception, @"krw.read: invalid addr/len");
        }
        if (address == 0 || length == 0 ||
            length > kKREJSEvalMaxReadBytes) {
            return KREJSErrorFormat(ctx, exception,
                @"krw.read: addr must be non-zero and len 1..%lu (got 0x%llx/%llu)",
                (unsigned long)kKREJSEvalMaxReadBytes,
                (unsigned long long)address, (unsigned long long)length);
        }
        uint8_t *buffer = calloc(1, (size_t)length);
        if (!buffer) return KREJSError(ctx, exception, @"krw.read: out of memory");
        int rc = krw_kreadbuf(address, buffer, (size_t)length);
        NSString *hex = rc == 0 ? KREJSEvalHexString(buffer, (NSUInteger)length)
                                : @"";
        free(buffer);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"krw.read addr=0x%llx len=%llu rc=%d",
            (unsigned long long)address, (unsigned long long)length, rc], NO);
        if (rc != 0) {
            return KREJSErrorFormat(ctx, exception,
                @"krw.read(0x%llx, %llu) failed rc=%d (%@)",
                (unsigned long long)address, (unsigned long long)length, rc,
                krw_last_error() ?: @"");
        }
        return KREJSStringValue(ctx, hex);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"krw.read exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSKrwReadIntCallback(JSContextRef ctx,
                                          JSObjectRef function,
                                          JSObjectRef thisObject,
                                          size_t argumentCount,
                                          const JSValueRef arguments[],
                                          JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireKrw(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t address = 0, size = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &address) ||
            !KREJSArgUInt64(ctx, argumentCount > 1 ? arguments[1] : NULL,
                            &size)) {
            return KREJSError(ctx, exception, @"krw.readN: invalid arguments");
        }
        if (address == 0 || !(size == 1 || size == 2 || size == 4 || size == 8)) {
            return KREJSError(ctx, exception,
                              @"krw.readN: addr must be non-zero and size 1/2/4/8");
        }
        uint8_t buffer[8] = {0};
        int rc = krw_kreadbuf(address, buffer, (size_t)size);
        uint64_t value = 0;
        for (uint64_t i = 0; i < size; i++) value |= ((uint64_t)buffer[i]) << (8 * i);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"krw.read%llu addr=0x%llx -> 0x%llx rc=%d",
            (unsigned long long)(size * 8), (unsigned long long)address,
            (unsigned long long)value, rc], NO);
        if (rc != 0) {
            return KREJSErrorFormat(ctx, exception,
                @"krw.read%llu(0x%llx) failed rc=%d (%@)",
                (unsigned long long)(size * 8), (unsigned long long)address,
                rc, krw_last_error() ?: @"");
        }
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)value]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"krw.readN exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSKrwWriteCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireKrw(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t address = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &address) || address == 0) {
            return KREJSError(ctx, exception,
                              @"krw.write: addr must be a non-zero address");
        }
        NSString *hex = argumentCount > 1 ? KREJSToString(ctx, arguments[1]) : @"";
        NSString *errorText = nil;
        NSData *data = KREJSEvalParseHexData(hex, kKREJSEvalMaxKrwWriteBytes,
                                             &errorText);
        if (!data || data.length == 0) {
            return KREJSErrorFormat(ctx, exception, @"krw.write: %@",
                                    errorText ?: @"empty data");
        }
        int rc = krw_kwritebuf(address, data.bytes, data.length);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"krw.write addr=0x%llx len=%lu rc=%d data=%@",
            (unsigned long long)address, (unsigned long)data.length, rc,
            KREJSEvalOneLine(hex, 96)], YES);
        if (rc != 0) {
            return KREJSErrorFormat(ctx, exception,
                @"krw.write(0x%llx, %lu bytes) failed rc=%d (%@)",
                (unsigned long long)address, (unsigned long)data.length, rc,
                krw_last_error() ?: @"");
        }
        return JSValueMakeBoolean(ctx, true);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"krw.write exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSKrwWriteIntCallback(JSContextRef ctx,
                                           JSObjectRef function,
                                           JSObjectRef thisObject,
                                           size_t argumentCount,
                                           const JSValueRef arguments[],
                                           JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireKrw(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t address = 0, value = 0, size = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &address) ||
            !KREJSArgUInt64(ctx, argumentCount > 1 ? arguments[1] : NULL,
                            &value) ||
            !KREJSArgUInt64(ctx, argumentCount > 2 ? arguments[2] : NULL,
                            &size)) {
            return KREJSError(ctx, exception, @"krw.writeN: invalid arguments");
        }
        if (address == 0 ||
            !(size == 1 || size == 2 || size == 4 || size == 8)) {
            return KREJSError(ctx, exception,
                              @"krw.writeN: addr must be non-zero and size 1/2/4/8");
        }
        uint8_t buffer[8] = {0};
        for (uint64_t i = 0; i < size; i++) {
            buffer[i] = (uint8_t)((value >> (8 * i)) & 0xff);
        }
        int rc = krw_kwritebuf(address, buffer, (size_t)size);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"krw.write%llu addr=0x%llx val=0x%llx rc=%d",
            (unsigned long long)(size * 8), (unsigned long long)address,
            (unsigned long long)value, rc], YES);
        if (rc != 0) {
            return KREJSErrorFormat(ctx, exception,
                @"krw.write%llu(0x%llx, 0x%llx) failed rc=%d (%@)",
                (unsigned long long)(size * 8), (unsigned long long)address,
                (unsigned long long)value, rc, krw_last_error() ?: @"");
        }
        return JSValueMakeBoolean(ctx, true);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"krw.writeN exception: %@",
                                ex.reason ?: ex.name);
    }
}

#pragma mark - app.* callbacks (this process)

static JSValueRef KREJSAppClassCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        NSString *name = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        Class cls = name.length ? objc_getClass(name.UTF8String) : Nil;
        uint64_t pointer = (uint64_t)(uintptr_t)(__bridge void *)cls;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.class(%@) -> 0x%llx", name,
            (unsigned long long)pointer], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)pointer]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"app.class exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSAppClassListCallback(JSContextRef ctx,
                                            JSObjectRef function,
                                            JSObjectRef thisObject,
                                            size_t argumentCount,
                                            const JSValueRef arguments[],
                                            JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        NSString *filter = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        NSString *filterLower = filter.length ? filter.lowercaseString : nil;
        JSObjectRef array = JSObjectMakeArray(ctx, 0, NULL, NULL);
        int count = objc_getClassList(NULL, 0);
        if (count <= 0) return array;
        int capacity = count > (int)kKREJSEvalMaxClasses
            ? (int)kKREJSEvalMaxClasses : count;
        void *rawClasses = calloc((size_t)capacity, sizeof(Class));
        if (!rawClasses) {
            return KREJSError(ctx, exception,
                              @"app.classList: allocation failed");
        }
        Class __unsafe_unretained *classes =
            (Class __unsafe_unretained *)rawClasses;
        int actual = objc_getClassList(classes, capacity);
        unsigned matched = 0;
        for (int i = 0; i < actual && i < capacity; i++) {
            const char *nameC = class_getName(classes[i]);
            if (!nameC) continue;
            NSString *name = [NSString stringWithUTF8String:nameC];
            if (!name) continue;
            if (filterLower &&
                [name.lowercaseString rangeOfString:filterLower].location ==
                    NSNotFound) {
                continue;
            }
            JSObjectSetPropertyAtIndex(ctx, array, matched++,
                                       KREJSStringValue(ctx, name), NULL);
        }
        free(rawClasses);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.classList total=%d returned=%d matched=%u filter=%@",
            count, actual, matched, filter], NO);
        return array;
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"app.classList exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSAppSelCallback(JSContextRef ctx, JSObjectRef function,
                                      JSObjectRef thisObject,
                                      size_t argumentCount,
                                      const JSValueRef arguments[],
                                      JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        NSString *name = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        SEL sel = name.length ? sel_registerName(name.UTF8String) : NULL;
        uint64_t pointer = (uint64_t)(uintptr_t)(void *)sel;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.sel(%@) -> 0x%llx", name,
            (unsigned long long)pointer], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)pointer]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"app.sel exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSAppNSStrCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        NSString *text = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        NSString *string = [[NSString alloc] initWithUTF8String:
            text.UTF8String ?: ""];
        if (!string) {
            return KREJSError(ctx, exception,
                              @"app.nsstr: NSString creation failed");
        }
        if (gKREJSEvalRetainedObjects) {
            [gKREJSEvalRetainedObjects addObject:string];
        }
        uint64_t pointer = (uint64_t)(uintptr_t)(__bridge void *)string;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.nsstr(\"%@\") -> 0x%llx",
            KREJSEvalOneLine(text, 80), (unsigned long long)pointer], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)pointer]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"app.nsstr exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSAppRespondsCallback(JSContextRef ctx,
                                           JSObjectRef function,
                                           JSObjectRef thisObject,
                                           size_t argumentCount,
                                           const JSValueRef arguments[],
                                           JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        uint64_t objectPointer = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &objectPointer) ||
            objectPointer < 0x100000000ULL) {
            return KREJSError(ctx, exception,
                              @"app.responds: invalid object pointer");
        }
        NSString *selName = argumentCount > 1 ? KREJSToString(ctx, arguments[1]) : @"";
        if (!selName.length) {
            return KREJSError(ctx, exception, @"app.responds: empty selector");
        }
        id object = (__bridge id)(void *)(uintptr_t)objectPointer;
        SEL sel = sel_registerName(selName.UTF8String);
        BOOL responds = NO;
        @try {
            responds = [object respondsToSelector:sel] ? YES : NO;
        } @catch (NSException *ex) {
            return KREJSErrorFormat(ctx, exception,
                @"app.responds exception: %@", ex.reason ?: ex.name);
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.responds(0x%llx, %@) -> %d",
            (unsigned long long)objectPointer, selName, responds ? 1 : 0], NO);
        return JSValueMakeBoolean(ctx, responds);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"app.responds exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSAppDlopenCallback(JSContextRef ctx,
                                         JSObjectRef function,
                                         JSObjectRef thisObject,
                                         size_t argumentCount,
                                         const JSValueRef arguments[],
                                         JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        NSString *path = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        int flags = (int)KREJSArgDouble(ctx,
            argumentCount > 1 ? arguments[1] : NULL, 2);
        if (flags == 0) flags = RTLD_NOW;
        if (!path.length) {
            return KREJSError(ctx, exception, @"app.dlopen: empty path");
        }
        KREJSEvalLogFormat(@"app.dlopen BEGIN path=%@ flags=0x%x",
                           KREJSEvalOneLine(path, 300), flags);
        NSString *danger = KREMCPDangerousDlopenReason(path);
        if (danger) {
            KREJSEvalLogFormat(@"app.dlopen BLOCKED path=%@ reason=%@",
                               KREJSEvalOneLine(path, 300), danger);
            return KREJSErrorFormat(ctx, exception,
                @"app.dlopen blocked for safety: %@", danger);
        }
        dlerror();
        void *handle = dlopen(path.fileSystemRepresentation, flags);
        const char *errorC = dlerror();
        NSString *errorText = errorC ? ([NSString stringWithUTF8String:errorC] ?: @"dlerror(non-UTF8)") : @"";
        JSObjectRef result = KREJSNewObject(ctx);
        KREJSSetProperty(ctx, result, "ok",
                         JSValueMakeBoolean(ctx, handle != NULL));
        KREJSSetProperty(ctx, result, "handle",
                         KREJSStringValue(ctx, [NSString stringWithFormat:
                             @"0x%llx", (unsigned long long)(uintptr_t)handle]));
        KREJSSetProperty(ctx, result, "error", KREJSStringValue(ctx, errorText));
        KREJSEvalLogFormat(
            @"app.dlopen result path=%@ handle=0x%llx ok=%d error=%@",
            KREJSEvalOneLine(path, 300),
            (unsigned long long)(uintptr_t)handle, handle != NULL ? 1 : 0,
            KREJSEvalOneLine(errorText, 500));
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.dlopen(%@, 0x%x) -> handle=0x%llx error=%@",
            path, flags, (unsigned long long)(uintptr_t)handle,
            errorText.length ? errorText : @"none"], NO);
        return result;
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"app.dlopen exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSAppDlsymCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        NSString *name = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        if (!name.length) {
            return KREJSError(ctx, exception, @"app.dlsym: empty name");
        }
        dlerror();
        void *symbol = dlsym(RTLD_DEFAULT, name.UTF8String);
        const char *errorC = dlerror();
        NSString *errorText = errorC ? ([NSString stringWithUTF8String:errorC] ?: @"dlerror(non-UTF8)") : @"";
        JSObjectRef result = KREJSNewObject(ctx);
        KREJSSetProperty(ctx, result, "ok",
                         JSValueMakeBoolean(ctx, symbol != NULL));
        KREJSSetProperty(ctx, result, "addr",
                         KREJSStringValue(ctx, [NSString stringWithFormat:
                             @"0x%llx", (unsigned long long)(uintptr_t)symbol]));
        KREJSSetProperty(ctx, result, "error", KREJSStringValue(ctx, errorText));
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.dlsym(%@) -> 0x%llx error=%@", name,
            (unsigned long long)(uintptr_t)symbol,
            errorText.length ? errorText : @"none"], NO);
        return result;
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"app.dlsym exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSAppMsgCallback(JSContextRef ctx, JSObjectRef function,
                                      JSObjectRef thisObject,
                                      size_t argumentCount,
                                      const JSValueRef arguments[],
                                      JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        uint64_t objectPointer = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &objectPointer) ||
            objectPointer < 0x100000000ULL) {
            return KREJSError(ctx, exception,
                              @"app.msg: invalid object pointer");
        }
        NSString *selText = argumentCount > 1 ? KREJSToString(ctx, arguments[1]) : @"";
        if (!selText.length) {
            return KREJSError(ctx, exception, @"app.msg: empty selector");
        }
        SEL sel = NULL;
        NSString *selDisplay = selText;
        @try {
            if ([selText hasPrefix:@"0x"] || [selText hasPrefix:@"0X"]) {
                uint64_t selPointer = 0;
                if (!KREJSEvalParseUInt64String(selText, &selPointer) ||
                    selPointer == 0) {
                    return KREJSError(ctx, exception,
                                      @"app.msg: invalid selector pointer");
                }
                sel = (SEL)(uintptr_t)selPointer;
            } else {
                sel = sel_registerName(selText.UTF8String);
            }
        } @catch (NSException *ex) {
            return KREJSErrorFormat(ctx, exception,
                @"app.msg selector exception: %@", ex.reason ?: ex.name);
        }
        if (!sel) {
            return KREJSError(ctx, exception,
                              @"app.msg: selector registration failed");
        }
        uint64_t a1 = 0, a2 = 0, a3 = 0, a4 = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 2 ? arguments[2] : NULL, &a1) ||
            !KREJSArgUInt64(ctx, argumentCount > 3 ? arguments[3] : NULL, &a2) ||
            !KREJSArgUInt64(ctx, argumentCount > 4 ? arguments[4] : NULL, &a3) ||
            !KREJSArgUInt64(ctx, argumentCount > 5 ? arguments[5] : NULL, &a4)) {
            return KREJSError(ctx, exception,
                              @"app.msg: argument must be an integer/hex string");
        }
        id object = (__bridge id)(void *)(uintptr_t)objectPointer;
        uint64_t result = 0;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.msg CALL obj=0x%llx sel=%@ a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx",
            (unsigned long long)objectPointer, selDisplay,
            (unsigned long long)a1, (unsigned long long)a2,
            (unsigned long long)a3, (unsigned long long)a4], NO);
        @try {
            result = ((uint64_t (*)(id, SEL, uint64_t, uint64_t,
                                    uint64_t, uint64_t))objc_msgSend)(
                object, sel, a1, a2, a3, a4);
        } @catch (NSException *ex) {
            KREJSEvalAuditLog([NSString stringWithFormat:
                @"app.msg(0x%llx, %@) NSException: %@",
                (unsigned long long)objectPointer, selDisplay,
                ex.reason ?: ex.name], YES);
            return KREJSErrorFormat(ctx, exception,
                @"app.msg(0x%llx, %@) raised NSException: %@",
                (unsigned long long)objectPointer, selDisplay,
                ex.reason ?: ex.name);
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"app.msg(0x%llx, %@, 0x%llx, 0x%llx, 0x%llx, 0x%llx) -> 0x%llx",
            (unsigned long long)objectPointer, selDisplay,
            (unsigned long long)a1, (unsigned long long)a2,
            (unsigned long long)a3, (unsigned long long)a4,
            (unsigned long long)result], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)result]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"app.msg exception: %@",
                                ex.reason ?: ex.name);
    }
}

#pragma mark - sb.* callbacks (SpringBoard via Duo session)

static JSValueRef KREJSSBClassCallback(JSContextRef ctx, JSObjectRef function,
                                       JSObjectRef thisObject,
                                       size_t argumentCount,
                                       const JSValueRef arguments[],
                                       JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        NSString *name = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        if (!name.length) {
            return KREJSError(ctx, exception, @"sb.class: empty name");
        }
        uint64_t cls = r_class(name.UTF8String);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.class(%@) -> 0x%llx", name, (unsigned long long)cls], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)cls]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.class exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBSelCallback(JSContextRef ctx, JSObjectRef function,
                                     JSObjectRef thisObject,
                                     size_t argumentCount,
                                     const JSValueRef arguments[],
                                     JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        NSString *name = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        if (!name.length) {
            return KREJSError(ctx, exception, @"sb.sel: empty name");
        }
        uint64_t sel = r_sel(name.UTF8String);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.sel(%@) -> 0x%llx", name, (unsigned long long)sel], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)sel]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.sel exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBRespondsCallback(JSContextRef ctx,
                                          JSObjectRef function,
                                          JSObjectRef thisObject,
                                          size_t argumentCount,
                                          const JSValueRef arguments[],
                                          JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t objectPointer = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &objectPointer) ||
            !r_is_objc_ptr(objectPointer)) {
            KREJSEvalAuditLog([NSString stringWithFormat:
                @"sb.responds(0x%llx, ...) -> false (invalid pointer)",
                (unsigned long long)objectPointer], NO);
            return JSValueMakeBoolean(ctx, false);
        }
        NSString *selName = argumentCount > 1 ? KREJSToString(ctx, arguments[1]) : @"";
        if (!selName.length) {
            return KREJSError(ctx, exception, @"sb.responds: empty selector");
        }
        bool responds = r_responds(objectPointer, selName.UTF8String);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.responds(0x%llx, %@) -> %d",
            (unsigned long long)objectPointer, selName, responds ? 1 : 0], NO);
        return JSValueMakeBoolean(ctx, responds ? true : false);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.responds exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBNSStrCallback(JSContextRef ctx, JSObjectRef function,
                                       JSObjectRef thisObject,
                                       size_t argumentCount,
                                       const JSValueRef arguments[],
                                       JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        NSString *text = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        uint64_t pointer = r_nsstr_retained(text.UTF8String ?: "");
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.nsstr(\"%@\") -> 0x%llx",
            KREJSEvalOneLine(text, 80), (unsigned long long)pointer], NO);
        if (!r_is_objc_ptr(pointer)) {
            return KREJSError(ctx, exception,
                              @"sb.nsstr: remote NSString creation failed");
        }
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)pointer]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.nsstr exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBMessageCallback(JSContextRef ctx, JSObjectRef function,
                                         JSObjectRef thisObject,
                                         size_t argumentCount,
                                         const JSValueRef arguments[],
                                         JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t mode = 0, objectPointer = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL, &mode) ||
            !KREJSArgUInt64(ctx, argumentCount > 1 ? arguments[1] : NULL,
                            &objectPointer)) {
            return KREJSError(ctx, exception, @"sb.msg: invalid arguments");
        }
        NSString *selText = argumentCount > 2 ? KREJSToString(ctx, arguments[2]) : @"";
        if (!selText.length) {
            return KREJSError(ctx, exception, @"sb.msg: empty selector");
        }
        uint64_t a0 = 0, a1 = 0, a2 = 0, a3 = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 3 ? arguments[3] : NULL, &a0) ||
            !KREJSArgUInt64(ctx, argumentCount > 4 ? arguments[4] : NULL, &a1) ||
            !KREJSArgUInt64(ctx, argumentCount > 5 ? arguments[5] : NULL, &a2) ||
            !KREJSArgUInt64(ctx, argumentCount > 6 ? arguments[6] : NULL, &a3)) {
            return KREJSError(ctx, exception,
                              @"sb.msg: arguments must be integers/hex strings");
        }
        BOOL selIsPointer = [selText hasPrefix:@"0x"] || [selText hasPrefix:@"0X"];
        uint64_t selPointer = 0;
        if (selIsPointer &&
            (!KREJSEvalParseUInt64String(selText, &selPointer) ||
             selPointer == 0)) {
            return KREJSError(ctx, exception,
                              @"sb.msg: invalid selector pointer");
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.%@ CALL obj=0x%llx sel=%@ a0=0x%llx a1=0x%llx a2=0x%llx a3=0x%llx",
            mode == 1 ? @"msgMain" : @"msg",
            (unsigned long long)objectPointer, selText,
            (unsigned long long)a0, (unsigned long long)a1,
            (unsigned long long)a2, (unsigned long long)a3], NO);
        uint64_t result = 0;
        BOOL callOK = NO;
        if (mode == 1) {
            if (selIsPointer) {
                result = r_msg_main(objectPointer, selPointer, a0, a1, a2, a3);
                callOK = r_last_main_ok() ? YES : NO;
            } else {
                result = r_msg2_main(objectPointer, selText.UTF8String,
                                     a0, a1, a2, a3);
                callOK = r_last_main_ok() ? YES : NO;
            }
        } else {
            if (selIsPointer) {
                result = r_msg(objectPointer, selPointer, a0, a1, a2, a3);
                callOK = r_last_call_ok() ? YES : NO;
            } else {
                result = r_msg2(objectPointer, selText.UTF8String,
                                a0, a1, a2, a3);
                callOK = r_last_call_ok() ? YES : NO;
            }
        }
        if (!callOK) {
            KREJSEvalAuditLog([NSString stringWithFormat:
                @"sb.%@(0x%llx, %@) FAILED call_ok=0",
                mode == 1 ? @"msgMain" : @"msg",
                (unsigned long long)objectPointer, selText], YES);
            return KREJSErrorFormat(ctx, exception,
                @"sb.%@(0x%llx, %@) failed: remote call did not complete",
                mode == 1 ? @"msgMain" : @"msg",
                (unsigned long long)objectPointer, selText);
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.%@(0x%llx, %@, 0x%llx, 0x%llx, 0x%llx, 0x%llx) -> 0x%llx",
            mode == 1 ? @"msgMain" : @"msg",
            (unsigned long long)objectPointer, selText,
            (unsigned long long)a0, (unsigned long long)a1,
            (unsigned long long)a2, (unsigned long long)a3,
            (unsigned long long)result], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)result]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.msg exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBCallNameCallback(JSContextRef ctx,
                                          JSObjectRef function,
                                          JSObjectRef thisObject,
                                          size_t argumentCount,
                                          const JSValueRef arguments[],
                                          JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        NSString *name = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        if (!name.length) {
            return KREJSError(ctx, exception, @"sb.callName: empty name");
        }
        NSString *argsJSON = argumentCount > 1 ? KREJSToString(ctx, arguments[1]) : @"[]";
        id parsed = KREJSParseJSON(argsJSON);
        NSArray *array = [parsed isKindOfClass:NSArray.class] ? parsed : @[];
        uint64_t a[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        NSUInteger count = MIN(array.count, (NSUInteger)8);
        for (NSUInteger i = 0; i < count; i++) {
            if (!KREJSEvalJSONUInt64(array[i], &a[i])) {
                return KREJSErrorFormat(ctx, exception,
                    @"sb.callName: argument %lu is not an integer/hex string",
                    (unsigned long)i);
            }
        }
        int timeout = (int)KREJSArgDouble(ctx,
            argumentCount > 2 ? arguments[2] : NULL, R_TIMEOUT);
        if (timeout <= 0) timeout = R_TIMEOUT;
        if (timeout > 60) timeout = 60;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.callName CALL %@(0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx) timeout=%d",
            name, (unsigned long long)a[0], (unsigned long long)a[1],
            (unsigned long long)a[2], (unsigned long long)a[3],
            (unsigned long long)a[4], (unsigned long long)a[5],
            (unsigned long long)a[6], (unsigned long long)a[7], timeout], NO);
        uint64_t result = r_dlsym_call(timeout, name.UTF8String,
                                       a[0], a[1], a[2], a[3],
                                       a[4], a[5], a[6], a[7]);
        BOOL callOK = r_last_call_ok() ? YES : NO;
        if (!callOK) {
            KREJSEvalAuditLog([NSString stringWithFormat:
                @"sb.callName(%@) FAILED call_ok=0", name], YES);
            return KREJSErrorFormat(ctx, exception,
                @"sb.callName(%@) failed: remote call did not complete (symbol may not resolve in SpringBoard)",
                name);
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.callName(%@, [0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx], timeout=%d) -> 0x%llx",
            name, (unsigned long long)a[0], (unsigned long long)a[1],
            (unsigned long long)a[2], (unsigned long long)a[3],
            (unsigned long long)a[4], (unsigned long long)a[5],
            (unsigned long long)a[6], (unsigned long long)a[7],
            timeout, (unsigned long long)result], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)result]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.callName exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBDlopenCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        NSString *path = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        if (!path.length) {
            return KREJSError(ctx, exception, @"sb.dlopen: empty path");
        }
        int flags = (int)KREJSArgDouble(ctx,
            argumentCount > 1 ? arguments[1] : NULL, RTLD_NOW);
        if (flags == 0) flags = RTLD_NOW;
        KREJSEvalLogFormat(@"sb.dlopen BEGIN path=%@ flags=0x%x",
                           KREJSEvalOneLine(path, 300), flags);
        NSString *danger = KREMCPDangerousDlopenReason(path);
        if (danger) {
            KREJSEvalLogFormat(@"sb.dlopen BLOCKED path=%@ reason=%@",
                               KREJSEvalOneLine(path, 300), danger);
            return KREJSErrorFormat(ctx, exception,
                @"sb.dlopen blocked for safety: %@", danger);
        }
        uint64_t remotePath = r_alloc_str(path.UTF8String ?: "");
        if (!remotePath) {
            return KREJSError(ctx, exception,
                              @"sb.dlopen: remote malloc for path failed");
        }
        (void)r_dlsym_call(R_TIMEOUT, "dlerror", 0, 0, 0, 0, 0, 0, 0, 0);
        uint64_t handle = r_dlsym_call(10, "dlopen", remotePath,
                                       (uint64_t)flags, 0, 0, 0, 0, 0, 0);
        BOOL callOK = r_last_call_ok() ? YES : NO;
        r_free(remotePath);
        NSString *dlerrorText = @"";
        if (!handle) {
            uint64_t errorPointer = r_dlsym_call(R_TIMEOUT, "dlerror",
                                                 0, 0, 0, 0, 0, 0, 0, 0);
            if (r_last_call_ok() && errorPointer) {
                char buffer[1024] = {0};
                if (KREMCPRemoteReadCString(errorPointer, buffer,
                                            sizeof(buffer))) {
                    dlerrorText = [NSString stringWithUTF8String:buffer] ?: @"";
                }
            }
            if (!dlerrorText.length) {
                dlerrorText = callOK
                    ? @"dlopen returned NULL (no dlerror text)"
                    : @"dlopen remote call did not complete";
            }
        }
        JSObjectRef result = KREJSNewObject(ctx);
        KREJSSetProperty(ctx, result, "ok",
                         JSValueMakeBoolean(ctx, handle != 0));
        KREJSSetProperty(ctx, result, "handle",
                         KREJSStringValue(ctx, [NSString stringWithFormat:
                             @"0x%llx", (unsigned long long)handle]));
        KREJSSetProperty(ctx, result, "call_ok",
                         JSValueMakeBoolean(ctx, callOK ? true : false));
        KREJSSetProperty(ctx, result, "dlerror",
                         KREJSStringValue(ctx, dlerrorText));
        KREJSEvalLogFormat(
            @"sb.dlopen result path=%@ handle=0x%llx call_ok=%d dlerror=%@",
            KREJSEvalOneLine(path, 300), (unsigned long long)handle,
            callOK ? 1 : 0, KREJSEvalOneLine(dlerrorText, 500));
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.dlopen(%@, 0x%x) -> handle=0x%llx call_ok=%d dlerror=%@",
            path, flags, (unsigned long long)handle, callOK ? 1 : 0,
            KREJSEvalOneLine(dlerrorText, 300)], NO);
        return result;
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.dlopen exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBMallocCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t size = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &size) || size == 0 ||
            size > kKREJSEvalMaxMallocBytes) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.malloc: size must be 1..%llu",
                (unsigned long long)kKREJSEvalMaxMallocBytes);
        }
        uint64_t pointer = r_dlsym_call(R_TIMEOUT, "malloc", size,
                                        0, 0, 0, 0, 0, 0, 0);
        BOOL callOK = r_last_call_ok() ? YES : NO;
        if (!callOK || pointer == 0) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.malloc(%llu) failed call_ok=%d pointer=0x%llx",
                (unsigned long long)size, callOK ? 1 : 0,
                (unsigned long long)pointer);
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.malloc(%llu) -> 0x%llx", (unsigned long long)size,
            (unsigned long long)pointer], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)pointer]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.malloc exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBFreeCallback(JSContextRef ctx, JSObjectRef function,
                                      JSObjectRef thisObject,
                                      size_t argumentCount,
                                      const JSValueRef arguments[],
                                      JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t pointer = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &pointer)) {
            return KREJSError(ctx, exception, @"sb.free: invalid pointer");
        }
        if (pointer == 0) return JSValueMakeBoolean(ctx, true);
        (void)r_dlsym_call(R_TIMEOUT, "free", pointer, 0, 0, 0, 0, 0, 0, 0);
        BOOL callOK = r_last_call_ok() ? YES : NO;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.free(0x%llx) call_ok=%d",
            (unsigned long long)pointer, callOK ? 1 : 0], NO);
        if (!callOK) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.free(0x%llx) failed: remote call did not complete",
                (unsigned long long)pointer);
        }
        return JSValueMakeBoolean(ctx, true);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.free exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBWriteCallback(JSContextRef ctx, JSObjectRef function,
                                       JSObjectRef thisObject,
                                       size_t argumentCount,
                                       const JSValueRef arguments[],
                                       JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t address = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &address) || address == 0) {
            return KREJSError(ctx, exception,
                              @"sb.write: addr must be a non-zero address");
        }
        NSString *hex = argumentCount > 1 ? KREJSToString(ctx, arguments[1]) : @"";
        NSString *errorText = nil;
        NSData *data = KREJSEvalParseHexData(hex, kKREJSEvalMaxWriteBytes,
                                             &errorText);
        if (!data || data.length == 0) {
            return KREJSErrorFormat(ctx, exception, @"sb.write: %@",
                                    errorText ?: @"empty data");
        }
        BOOL written = remote_write(address, data.bytes,
                                    (uint64_t)data.length) ? YES : NO;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.write addr=0x%llx len=%lu ok=%d data=%@",
            (unsigned long long)address, (unsigned long)data.length,
            written ? 1 : 0, KREJSEvalOneLine(hex, 96)], YES);
        if (!written) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.write(0x%llx, %lu bytes) failed",
                (unsigned long long)address, (unsigned long)data.length);
        }
        return JSValueMakeBoolean(ctx, true);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.write exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBReadCallback(JSContextRef ctx, JSObjectRef function,
                                      JSObjectRef thisObject,
                                      size_t argumentCount,
                                      const JSValueRef arguments[],
                                      JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t address = 0, length = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &address) ||
            !KREJSArgUInt64(ctx, argumentCount > 1 ? arguments[1] : NULL,
                            &length) ||
            address == 0 || length == 0 || length > kKREJSEvalMaxReadBytes) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.read: addr must be non-zero and len 1..%lu",
                (unsigned long)kKREJSEvalMaxReadBytes);
        }
        NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)length];
        if (!data) {
            return KREJSError(ctx, exception, @"sb.read: out of memory");
        }
        BOOL ok = remote_read(address, data.mutableBytes, length) ? YES : NO;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.read addr=0x%llx len=%llu ok=%d",
            (unsigned long long)address, (unsigned long long)length,
            ok ? 1 : 0], NO);
        if (!ok) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.read(0x%llx, %llu) failed",
                (unsigned long long)address, (unsigned long long)length);
        }
        return KREJSStringValue(ctx, KREJSEvalHexString(data.bytes,
                                                        (NSUInteger)length));
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.read exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBReadIntCallback(JSContextRef ctx,
                                         JSObjectRef function,
                                         JSObjectRef thisObject,
                                         size_t argumentCount,
                                         const JSValueRef arguments[],
                                         JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t address = 0, size = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &address) ||
            !KREJSArgUInt64(ctx, argumentCount > 1 ? arguments[1] : NULL,
                            &size) ||
            address == 0 || !(size == 1 || size == 2 || size == 4 || size == 8)) {
            return KREJSError(ctx, exception,
                @"sb.readN: addr must be non-zero and size 1/2/4/8");
        }
        uint8_t buffer[8] = {0};
        if (!remote_read(address, buffer, size)) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.readN(0x%llx, %llu) failed",
                (unsigned long long)address, (unsigned long long)size);
        }
        uint64_t value = 0;
        for (uint64_t i = 0; i < size; i++) {
            value |= ((uint64_t)buffer[i]) << (8 * i);
        }
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)value]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.readN exception: %@",
                                ex.reason ?: ex.name);
    }
}

// Fast class discovery: probes an explicit candidate list via a single
// remote scratch buffer + objc_getClass (no settle, no class_getName, no
// per-class string read). This is what sb.findClasses() uses by default.
static JSValueRef KREJSSBProbeClassesCallback(JSContextRef ctx,
                                              JSObjectRef function,
                                              JSObjectRef thisObject,
                                              size_t argumentCount,
                                              const JSValueRef arguments[],
                                              JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        NSString *namesJSON = argumentCount > 0
            ? KREJSToString(ctx, arguments[0]) : @"[]";
        id parsed = KREJSParseJSON(namesJSON);
        NSArray *names = [parsed isKindOfClass:NSArray.class] ? parsed : @[];
        NSUInteger limit = MIN(names.count, (NSUInteger)2000);
        JSObjectRef array = JSObjectMakeArray(ctx, 0, NULL, NULL);
        if (limit == 0) {
            KREJSEvalLog(@"sb.probeClasses candidates=0");
            return array;
        }
        uint64_t startNs = KREJSEvalNowNs();
        uint64_t buffer = r_dlsym_call(R_TIMEOUT, "malloc", 256,
                                       0, 0, 0, 0, 0, 0, 0);
        if (!buffer || !r_last_call_ok()) {
            return KREJSError(ctx, exception,
                @"sb.probeClasses: remote malloc(256) failed");
        }
        NSUInteger probed = 0, found = 0, failures = 0;
        NSUInteger consecutiveFailures = 0;
        BOOL timedOut = NO;
        for (NSUInteger i = 0; i < limit; i++) {
            if ((i & 7) == 0 && KREMCPEvalRemainingMs() <= 0) {
                timedOut = YES;
                break;
            }
            id entry = names[i];
            if (![entry isKindOfClass:NSString.class]) {
                failures++;
                continue;
            }
            NSString *name = (NSString *)entry;
            if (name.length == 0 || name.length > 200) {
                failures++;
                continue;
            }
            const char *nameC = name.UTF8String;
            if (!nameC) {
                failures++;
                continue;
            }
            size_t length = strlen(nameC);
            if (length == 0 || length > 250) {
                failures++;
                continue;
            }
            if (!remote_write(buffer, nameC, (uint64_t)(length + 1))) {
                failures++;
                consecutiveFailures++;
                if (consecutiveFailures >= 8) break;
                continue;
            }
            uint64_t cls = r_dlsym_call(R_TIMEOUT, "objc_getClass", buffer,
                                        0, 0, 0, 0, 0, 0, 0);
            probed++;
            if (!r_last_call_ok()) {
                failures++;
                consecutiveFailures++;
                if (consecutiveFailures >= 8) break;
                continue;
            }
            consecutiveFailures = 0;
            if (cls != 0) {
                JSObjectRef object = KREJSNewObject(ctx);
                KREJSSetProperty(ctx, object, "name",
                                 KREJSStringValue(ctx, name));
                KREJSSetProperty(ctx, object, "cls",
                                 KREJSStringValue(ctx,
                                     [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)cls]));
                JSObjectSetPropertyAtIndex(ctx, array, (unsigned)found,
                                           object, NULL);
                found++;
                if (found <= 60) {
                    KREJSEvalAuditLog([NSString stringWithFormat:
                        @"sb.probeClasses MATCH %@ cls=0x%llx",
                        name, (unsigned long long)cls], NO);
                }
            }
        }
        (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
        double elapsedMs = (double)(KREJSEvalNowNs() - startNs) / 1e6;
        KREJSEvalLog([NSString stringWithFormat:
            @"sb.probeClasses candidates=%lu probed=%lu found=%lu failures=%lu elapsed_ms=%.1f timed_out=%d",
            (unsigned long)limit, (unsigned long)probed,
            (unsigned long)found, (unsigned long)failures, elapsedMs,
            timedOut ? 1 : 0]);
        if (timedOut) {
            gKREJSEvalTimedOut = YES;
            return KREJSErrorFormat(ctx, exception,
                @"sb.probeClasses timed out after probing %lu/%lu candidates (%.0f ms); raise timeout_ms or narrow the candidate list",
                (unsigned long)probed, (unsigned long)limit, elapsedMs);
        }
        return array;
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception,
            @"sb.probeClasses exception: %@", ex.reason ?: ex.name);
    }
}

// Loaded image list (cached) for SpringBoard; used to find dylibs to probe.
static JSValueRef KREJSSBImagesCallback(JSContextRef ctx,
                                        JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject; (void)argumentCount; (void)arguments;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        BOOL cached = NO;
        NSString *errorText = nil;
        NSArray<NSString *> *paths = KREMCPRemoteImagePaths(&cached,
                                                           &errorText);
        if (!paths) {
            return KREJSErrorFormat(ctx, exception, @"sb.images failed: %@",
                                    errorText ?: @"unknown error");
        }
        JSObjectRef array = JSObjectMakeArray(ctx, 0, NULL, NULL);
        for (NSUInteger i = 0; i < paths.count; i++) {
            JSObjectSetPropertyAtIndex(ctx, array, (unsigned)i,
                                       KREJSStringValue(ctx, paths[i]), NULL);
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.images cached=%d count=%lu", cached ? 1 : 0,
            (unsigned long)paths.count], NO);
        return array;
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.images exception: %@",
                                ex.reason ?: ex.name);
    }
}

// Exhaustive legacy enumeration via SpringBoard objc_getClassList +
// class_getName. Kept opt-in because every class costs one RemoteCall plus
// 16-byte read dispatches for its name (Duo transport reads 16 bytes per
// round trip); use sb.findClasses (fast probe) unless you really need all
// names. Respects timeout_ms, max (default 3000, cap 20000) and limit.
static JSValueRef KREJSSBFullClassListCallback(JSContextRef ctx,
                                               JSObjectRef function,
                                               JSObjectRef thisObject,
                                               size_t argumentCount,
                                               const JSValueRef arguments[],
                                               JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        NSString *filter = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"";
        NSString *filterLower = filter.length ? filter.lowercaseString : nil;
        uint64_t maxRequested = 0, limitRequested = 0;
        if (argumentCount > 1 &&
            !KREJSArgUInt64(ctx, arguments[1], &maxRequested)) {
            return KREJSError(ctx, exception,
                              @"sb.fullClassList: max must be a number");
        }
        if (argumentCount > 2 &&
            !KREJSArgUInt64(ctx, arguments[2], &limitRequested)) {
            return KREJSError(ctx, exception,
                              @"sb.fullClassList: limit must be a number");
        }
        NSUInteger maxClasses = 3000;
        if (maxRequested > 0) {
            maxClasses = (NSUInteger)MIN(maxRequested,
                                         (uint64_t)kKREJSEvalMaxClasses);
        }
        NSUInteger matchLimit = limitRequested > 0
            ? (NSUInteger)MIN(limitRequested, (uint64_t)2000) : 0;
        uint64_t total = r_dlsym_call(R_TIMEOUT, "objc_getClassList",
                                      0, 0, 0, 0, 0, 0, 0, 0);
        if (!r_last_call_ok()) {
            return KREJSError(ctx, exception,
                @"sb.fullClassList: objc_getClassList(NULL, 0) failed: remote call did not complete");
        }
        JSObjectRef array = JSObjectMakeArray(ctx, 0, NULL, NULL);
        if (total == 0) {
            KREJSEvalLog(@"sb.fullClassList: SpringBoard returned 0 classes");
            return array;
        }
        NSUInteger count = (NSUInteger)MIN(total, (uint64_t)maxClasses);
        uint64_t byteSize = (uint64_t)count * sizeof(uint64_t);
        uint64_t buffer = r_dlsym_call(R_TIMEOUT, "malloc", byteSize,
                                       0, 0, 0, 0, 0, 0, 0);
        if (!buffer || !r_last_call_ok()) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.fullClassList: remote malloc(%llu) failed",
                (unsigned long long)byteSize);
        }
        uint64_t filled = r_dlsym_call(R_TIMEOUT, "objc_getClassList",
                                       buffer, (uint64_t)count,
                                       0, 0, 0, 0, 0, 0);
        BOOL filledOK = r_last_call_ok() ? YES : NO;
        if (!filledOK) {
            (void)r_dlsym_call(R_TIMEOUT, "free", buffer,
                               0, 0, 0, 0, 0, 0, 0);
            return KREJSError(ctx, exception,
                @"sb.fullClassList: objc_getClassList(buffer, count) failed: remote call did not complete");
        }
        NSUInteger actual = (NSUInteger)MIN(filled, (uint64_t)count);
        NSUInteger matched = 0;
        NSUInteger scanned = 0;
        NSUInteger failures = 0;
        BOOL timedOut = NO;
        uint64_t startNs = KREJSEvalNowNs();
        for (NSUInteger base = 0; base < actual; base += 256) {
            if (KREMCPEvalRemainingMs() <= 0) {
                timedOut = YES;
                break;
            }
            NSUInteger batch = MIN((NSUInteger)256, actual - base);
            uint64_t pointers[256];
            memset(pointers, 0, sizeof(pointers));
            BOOL batchOK = remote_read(buffer + (uint64_t)base * 8,
                                       pointers,
                                       (uint64_t)batch * 8) ? YES : NO;
            for (NSUInteger i = 0; i < batch; i++) {
                if ((i & 15) == 0 && KREMCPEvalRemainingMs() <= 0) {
                    timedOut = YES;
                    break;
                }
                if (matchLimit > 0 && matched >= matchLimit) break;
                uint64_t cls = pointers[i];
                if (!batchOK) {
                    if (!remote_read(buffer + (uint64_t)(base + i) * 8,
                                     &cls, sizeof(cls))) {
                        failures++;
                        continue;
                    }
                }
                if (!cls) continue;
                uint64_t namePointer = r_dlsym_call(R_TIMEOUT, "class_getName",
                                                    cls, 0, 0, 0, 0, 0, 0, 0);
                if (!namePointer || !r_last_call_ok()) {
                    failures++;
                    continue;
                }
                char nameBuffer[201] = {0};
                if (!KREMCPRemoteReadShortCString(namePointer, nameBuffer,
                                                  sizeof(nameBuffer))) {
                    failures++;
                    continue;
                }
                scanned++;
                NSString *name = [NSString stringWithUTF8String:nameBuffer];
                if (!name) continue;
                if (filterLower &&
                    [name.lowercaseString rangeOfString:filterLower].location ==
                        NSNotFound) {
                    continue;
                }
                JSObjectSetPropertyAtIndex(ctx, array, (unsigned)matched++,
                                           KREJSStringValue(ctx, name), NULL);
            }
            if (timedOut || (matchLimit > 0 && matched >= matchLimit)) break;
        }
        (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
        double elapsedMs = (double)(KREJSEvalNowNs() - startNs) / 1e6;
        KREJSEvalLog([NSString stringWithFormat:
            @"sb.fullClassList total=%llu scanned=%lu matched=%lu failures=%lu filter=%@ max=%lu limit=%lu elapsed_ms=%.1f timed_out=%d",
            (unsigned long long)total, (unsigned long)scanned,
            (unsigned long)matched, (unsigned long)failures,
            filter.length ? filter : @"(none)", (unsigned long)maxClasses,
            (unsigned long)matchLimit, elapsedMs, timedOut ? 1 : 0]);
        if (timedOut) {
            gKREJSEvalTimedOut = YES;
            return KREJSErrorFormat(ctx, exception,
                @"sb.fullClassList timed out after scanning %lu/%lu classes (%.0f ms); use fast sb.findClasses(filter) (candidate probe) or raise timeout_ms / lower max",
                (unsigned long)scanned, (unsigned long)actual, elapsedMs);
        }
        return array;
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception,
            @"sb.fullClassList exception: %@", ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBNSValueRectCallback(JSContextRef ctx,
                                             JSObjectRef function,
                                             JSObjectRef thisObject,
                                             size_t argumentCount,
                                             const JSValueRef arguments[],
                                             JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        double x = KREJSArgDouble(ctx, argumentCount > 0 ? arguments[0] : NULL, 0);
        double y = KREJSArgDouble(ctx, argumentCount > 1 ? arguments[1] : NULL, 0);
        double w = KREJSArgDouble(ctx, argumentCount > 2 ? arguments[2] : NULL, 0);
        double h = KREJSArgDouble(ctx, argumentCount > 3 ? arguments[3] : NULL, 0);
        NSString *errorText = nil;
        uint64_t value = KREMCPCreateRemoteNSValueRect(x, y, w, h, &errorText);
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.nsvalueRect(%.1f, %.1f, %.1f, %.1f) -> 0x%llx%@",
            x, y, w, h, (unsigned long long)value,
            value ? @"" : ([NSString stringWithFormat:@" error=%@",
                errorText ?: @"?"])], NO);
        if (!value) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.nsvalueRect failed: %@", errorText ?: @"unknown error");
        }
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)value]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.nsvalueRect exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBMakeWindowCallback(JSContextRef ctx,
                                            JSObjectRef function,
                                            JSObjectRef thisObject,
                                            size_t argumentCount,
                                            const JSValueRef arguments[],
                                            JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        NSString *optsJSON = argumentCount > 0 ? KREJSToString(ctx, arguments[0]) : @"{}";
        id parsed = KREJSParseJSON(optsJSON.length ? optsJSON : @"{}");
        NSDictionary *opts = [parsed isKindOfClass:NSDictionary.class] ? parsed : @{};
        NSString *className = [opts[@"className"] isKindOfClass:NSString.class]
            ? opts[@"className"] : @"UIWindow";
        if (!className.length) className = @"UIWindow";
        double x = [opts[@"x"] isKindOfClass:NSNumber.class] ? [opts[@"x"] doubleValue] : 0.0;
        double y = [opts[@"y"] isKindOfClass:NSNumber.class] ? [opts[@"y"] doubleValue] : 0.0;
        double w = [opts[@"w"] isKindOfClass:NSNumber.class] ? [opts[@"w"] doubleValue] : 0.0;
        double h = [opts[@"h"] isKindOfClass:NSNumber.class] ? [opts[@"h"] doubleValue] : 0.0;
        long long level = [opts[@"level"] isKindOfClass:NSNumber.class]
            ? [opts[@"level"] longLongValue] : 0;
        BOOL show = YES;
        if (opts[@"show"] != nil && opts[@"show"] != NSNull.null) {
            show = [opts[@"show"] boolValue] ? YES : NO;
        }
        uint64_t scene = 0;
        if (opts[@"scene"] != nil && opts[@"scene"] != NSNull.null) {
            if (!KREJSEvalJSONUInt64(opts[@"scene"], &scene)) {
                return KREJSError(ctx, exception,
                                  @"sb.makeWindow: invalid scene pointer");
            }
        } else {
            scene = r_main_window_scene();
        }
        uint64_t cls = r_class(className.UTF8String);
        if (!cls && [className isEqualToString:@"AXUIPassiveWindow"]) {
            cls = r_class("UIWindow");
            if (cls) className = @"UIWindow";
        }
        if (!cls) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.makeWindow: class %@ not found in SpringBoard",
                className);
        }
        uint64_t window = 0;
        if (scene) {
            uint64_t alloc = r_msg2_main(cls, "alloc", 0, 0, 0, 0);
            if (alloc) {
                window = r_msg2_main(alloc, "initWithWindowScene:",
                                     scene, 0, 0, 0);
                BOOL mainOK = r_last_main_ok() ? YES : NO;
                if (!r_is_objc_ptr(window) || !mainOK) window = 0;
            }
        }
        if (!window) {
            uint64_t alloc = r_msg2_main(cls, "alloc", 0, 0, 0, 0);
            if (alloc) {
                window = r_msg2_main(alloc, "init", 0, 0, 0, 0);
                if (!r_is_objc_ptr(window)) window = 0;
            }
        }
        if (!window) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.makeWindow: alloc/init of %@ failed", className);
        }
        NSString *rectError = nil;
        uint64_t rectValue = KREMCPCreateRemoteNSValueRect(x, y, w, h,
                                                           &rectError);
        if (rectValue) {
            uint64_t frameKey = r_nsstr_retained("frame");
            if (frameKey) {
                (void)r_msg2_main(window, "setValue:forKey:",
                                  rectValue, frameKey, 0, 0);
                BOOL kvcOK = r_last_main_ok() ? YES : NO;
                KREJSEvalAuditLog([NSString stringWithFormat:
                    @"sb.makeWindow setValue:forKey:frame kvc_ok=%d",
                    kvcOK ? 1 : 0], NO);
                (void)r_msg2(frameKey, "release", 0, 0, 0, 0);
            }
            (void)r_msg2_main(rectValue, "release", 0, 0, 0, 0);
        } else {
            KREJSEvalAuditLog([NSString stringWithFormat:
                @"sb.makeWindow frame NSValue failed: %@",
                rectError ?: @"?"], YES);
        }
        if (level != 0) {
            uint64_t numberClass = r_class("NSNumber");
            uint64_t numberAlloc = numberClass
                ? r_msg2(numberClass, "alloc", 0, 0, 0, 0) : 0;
            uint64_t number = numberAlloc
                ? r_msg2(numberAlloc, "initWithLongLong:",
                         (uint64_t)level, 0, 0, 0) : 0;
            uint64_t levelKey = r_nsstr_retained("windowLevel");
            if (number && levelKey) {
                (void)r_msg2_main(window, "setValue:forKey:",
                                  number, levelKey, 0, 0);
                BOOL kvcOK = r_last_main_ok() ? YES : NO;
                KREJSEvalAuditLog([NSString stringWithFormat:
                    @"sb.makeWindow setValue:forKey:windowLevel(%lld) kvc_ok=%d",
                    level, kvcOK ? 1 : 0], NO);
            }
            if (number) (void)r_msg(number, r_sel("release"), 0, 0, 0, 0);
            if (levelKey) (void)r_msg2(levelKey, "release", 0, 0, 0, 0);
        }
        NSString *background = [opts[@"backgroundColor"] isKindOfClass:NSString.class]
            ? opts[@"backgroundColor"] : nil;
        if (background.length) {
            uint64_t ciString = r_nsstr_retained(background.UTF8String ?: "");
            if (ciString) {
                uint64_t ciColor = r_msg2(r_class("CIColor"),
                                          "colorWithString:",
                                          ciString, 0, 0, 0);
                uint64_t retainedCIColor =
                    ciColor ? KREMCPRemoteRetainNow(ciColor) : 0;
                ciColor = retainedCIColor;
                if (ciColor) {
                    uint64_t uiColor = r_msg2(r_class("UIColor"),
                                               "colorWithCIColor:",
                                               ciColor, 0, 0, 0);
                    uint64_t retainedUIColor =
                        uiColor ? KREMCPRemoteRetainNow(uiColor) : 0;
                    uiColor = retainedUIColor;
                    if (uiColor) {
                        (void)r_msg2_main(window, "setBackgroundColor:",
                                          uiColor, 0, 0, 0);
                    }
                    if (uiColor) {
                        (void)r_msg(uiColor, r_sel("release"), 0, 0, 0, 0);
                    }
                }
                if (ciColor) {
                    (void)r_msg(ciColor, r_sel("release"), 0, 0, 0, 0);
                }
                (void)r_msg2(ciString, "release", 0, 0, 0, 0);
            }
        }
        BOOL shown = NO;
        if (show) {
            (void)r_msg2_main(window, "setHidden:", 0, 0, 0, 0);
            BOOL hiddenOK = r_last_main_ok() ? YES : NO;
            (void)r_msg2_main(window, "makeKeyAndVisible", 0, 0, 0, 0);
            BOOL showOK = r_last_main_ok() ? YES : NO;
            shown = hiddenOK && showOK;
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.makeWindow class=%@ win=0x%llx scene=0x%llx frame=(%.1f,%.1f,%.1f,%.1f) level=%lld shown=%d",
            className, (unsigned long long)window, (unsigned long long)scene,
            x, y, w, h, level, shown ? 1 : 0], NO);
        JSObjectRef result = KREJSNewObject(ctx);
        KREJSSetProperty(ctx, result, "window",
                         KREJSStringValue(ctx, [NSString stringWithFormat:
                             @"0x%llx", (unsigned long long)window]));
        KREJSSetProperty(ctx, result, "className",
                         KREJSStringValue(ctx, className));
        KREJSSetProperty(ctx, result, "scene",
                         KREJSStringValue(ctx, [NSString stringWithFormat:
                             @"0x%llx", (unsigned long long)scene]));
        KREJSSetProperty(ctx, result, "x", JSValueMakeNumber(ctx, x));
        KREJSSetProperty(ctx, result, "y", JSValueMakeNumber(ctx, y));
        KREJSSetProperty(ctx, result, "w", JSValueMakeNumber(ctx, w));
        KREJSSetProperty(ctx, result, "h", JSValueMakeNumber(ctx, h));
        KREJSSetProperty(ctx, result, "level", JSValueMakeNumber(ctx, (double)level));
        KREJSSetProperty(ctx, result, "shown",
                         JSValueMakeBoolean(ctx, shown ? true : false));
        return result;
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.makeWindow exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBReleaseCallback(JSContextRef ctx, JSObjectRef function,
                                         JSObjectRef thisObject,
                                         size_t argumentCount,
                                         const JSValueRef arguments[],
                                         JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t objectPointer = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &objectPointer)) {
            return KREJSError(ctx, exception, @"sb.release: invalid pointer");
        }
        if (objectPointer == 0) return JSValueMakeBoolean(ctx, true);
        (void)r_msg2_main(objectPointer, "release", 0, 0, 0, 0);
        BOOL callOK = r_last_main_ok() ? YES : NO;
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.release(0x%llx) call_ok=%d",
            (unsigned long long)objectPointer, callOK ? 1 : 0], NO);
        if (!callOK) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.release(0x%llx) failed: remote call did not complete",
                (unsigned long long)objectPointer);
        }
        return JSValueMakeBoolean(ctx, true);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.release exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBRetainCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject;
    @try {
        if (!KREJSRequireDuo(ctx, exception)) return JSValueMakeUndefined(ctx);
        uint64_t objectPointer = 0;
        if (!KREJSArgUInt64(ctx, argumentCount > 0 ? arguments[0] : NULL,
                            &objectPointer) ||
            !r_is_objc_ptr(objectPointer)) {
            return KREJSError(ctx, exception,
                              @"sb.retain: invalid object pointer");
        }
        uint64_t result = KREMCPRemoteRetainNow(objectPointer);
        if (!r_is_objc_ptr(result)) {
            return KREJSErrorFormat(ctx, exception,
                @"sb.retain(0x%llx) failed: remote call did not complete",
                (unsigned long long)objectPointer);
        }
        KREJSEvalAuditLog([NSString stringWithFormat:
            @"sb.retain(0x%llx) -> 0x%llx",
            (unsigned long long)objectPointer,
            (unsigned long long)result], NO);
        return KREJSStringValue(ctx, [NSString stringWithFormat:@"0x%llx",
                                      (unsigned long long)result]);
    } @catch (NSException *ex) {
        return KREJSErrorFormat(ctx, exception, @"sb.retain exception: %@",
                                ex.reason ?: ex.name);
    }
}

static JSValueRef KREJSSBLastOkCallback(JSContextRef ctx, JSObjectRef function,
                                        JSObjectRef thisObject,
                                        size_t argumentCount,
                                        const JSValueRef arguments[],
                                        JSValueRef *exception) {
    (void)function; (void)thisObject; (void)argumentCount;
    (void)arguments; (void)exception;
    return JSValueMakeBoolean(ctx, r_last_call_ok() ? true : false);
}

static JSValueRef KREJSSBLastMainOkCallback(JSContextRef ctx,
                                            JSObjectRef function,
                                            JSObjectRef thisObject,
                                            size_t argumentCount,
                                            const JSValueRef arguments[],
                                            JSValueRef *exception) {
    (void)function; (void)thisObject; (void)argumentCount;
    (void)arguments; (void)exception;
    return JSValueMakeBoolean(ctx, r_last_main_ok() ? true : false);
}

static JSValueRef KREJSSBSessionActiveCallback(JSContextRef ctx,
                                               JSObjectRef function,
                                               JSObjectRef thisObject,
                                               size_t argumentCount,
                                               const JSValueRef arguments[],
                                               JSValueRef *exception) {
    (void)function; (void)thisObject; (void)argumentCount;
    (void)arguments; (void)exception;
    BOOL active = terminus_backend_is_active() && g_kernel_base != 0 &&
                  remote_call_duo_session_active() &&
                  TerminusDuoGeneralSessionActive() &&
                  krw_duo_general_session_active();
    return JSValueMakeBoolean(ctx, active ? true : false);
}

#pragma mark - Context setup / evaluation

static NSString *KREJSPreludeSource(void) {
    static NSString *source = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *path = [[NSBundle mainBundle] pathForResource:@"mcp_eval_prelude"
                                                         ofType:@"js"];
        if (!path.length) {
            KREJSEvalLog(@"prelude resource mcp_eval_prelude.js is missing from the app bundle");
            return;
        }
        NSError *error = nil;
        source = [NSString stringWithContentsOfFile:path
                                          encoding:NSUTF8StringEncoding
                                             error:&error];
        if (!source) {
            KREJSEvalLogFormat(@"failed to read prelude %@: %@", path,
                               error.localizedDescription ?: @"?");
        }
    });
    return source;
}

static void KREJSInstallBridge(JSContextRef ctx, JSObjectRef global) {
    KREJSInstallFunction(ctx, global, "__kre_log", KREJSLogCallback);
    KREJSInstallFunction(ctx, global, "__kre_sleep", KREJSSleepCallback);

    KREJSInstallFunction(ctx, global, "__krw_ready", KREJSKrwReadyCallback);
    KREJSInstallFunction(ctx, global, "__krw_base", KREJSKrwBaseCallback);
    KREJSInstallFunction(ctx, global, "__krw_slide", KREJSKrwSlideCallback);
    KREJSInstallFunction(ctx, global, "__krw_last_error",
                         KREJSKrwLastErrorCallback);
    KREJSInstallFunction(ctx, global, "__krw_read", KREJSKrwReadCallback);
    KREJSInstallFunction(ctx, global, "__krw_readInt", KREJSKrwReadIntCallback);
    KREJSInstallFunction(ctx, global, "__krw_write", KREJSKrwWriteCallback);
    KREJSInstallFunction(ctx, global, "__krw_writeInt",
                         KREJSKrwWriteIntCallback);

    KREJSInstallFunction(ctx, global, "__app_class", KREJSAppClassCallback);
    KREJSInstallFunction(ctx, global, "__app_classList",
                         KREJSAppClassListCallback);
    KREJSInstallFunction(ctx, global, "__app_sel", KREJSAppSelCallback);
    KREJSInstallFunction(ctx, global, "__app_nsstr", KREJSAppNSStrCallback);
    KREJSInstallFunction(ctx, global, "__app_responds",
                         KREJSAppRespondsCallback);
    KREJSInstallFunction(ctx, global, "__app_dlopen", KREJSAppDlopenCallback);
    KREJSInstallFunction(ctx, global, "__app_dlsym", KREJSAppDlsymCallback);
    KREJSInstallFunction(ctx, global, "__app_msg", KREJSAppMsgCallback);

    KREJSInstallFunction(ctx, global, "__sb_class", KREJSSBClassCallback);
    KREJSInstallFunction(ctx, global, "__sb_sel", KREJSSBSelCallback);
    KREJSInstallFunction(ctx, global, "__sb_responds",
                         KREJSSBRespondsCallback);
    KREJSInstallFunction(ctx, global, "__sb_nsstr", KREJSSBNSStrCallback);
    KREJSInstallFunction(ctx, global, "__sb_msg", KREJSSBMessageCallback);
    KREJSInstallFunction(ctx, global, "__sb_callName",
                         KREJSSBCallNameCallback);
    KREJSInstallFunction(ctx, global, "__sb_dlopen", KREJSSBDlopenCallback);
    KREJSInstallFunction(ctx, global, "__sb_malloc", KREJSSBMallocCallback);
    KREJSInstallFunction(ctx, global, "__sb_free", KREJSSBFreeCallback);
    KREJSInstallFunction(ctx, global, "__sb_write", KREJSSBWriteCallback);
    KREJSInstallFunction(ctx, global, "__sb_read", KREJSSBReadCallback);
    KREJSInstallFunction(ctx, global, "__sb_readInt", KREJSSBReadIntCallback);
    KREJSInstallFunction(ctx, global, "__sb_probeClasses",
                         KREJSSBProbeClassesCallback);
    KREJSInstallFunction(ctx, global, "__sb_images",
                         KREJSSBImagesCallback);
    KREJSInstallFunction(ctx, global, "__sb_fullClassList",
                         KREJSSBFullClassListCallback);
    KREJSInstallFunction(ctx, global, "__sb_nsvalueRect",
                         KREJSSBNSValueRectCallback);
    KREJSInstallFunction(ctx, global, "__sb_makeWindow",
                         KREJSSBMakeWindowCallback);
    KREJSInstallFunction(ctx, global, "__sb_release", KREJSSBReleaseCallback);
    KREJSInstallFunction(ctx, global, "__sb_retain", KREJSSBRetainCallback);
    KREJSInstallFunction(ctx, global, "__sb_lastOk", KREJSSBLastOkCallback);
    KREJSInstallFunction(ctx, global, "__sb_lastMainOk",
                         KREJSSBLastMainOkCallback);
    KREJSInstallFunction(ctx, global, "__sb_sessionActive",
                         KREJSSBSessionActiveCallback);
}

static bool KREJSTimeLimitCallback(JSContextRef ctx, void *context) {
    (void)ctx;
    (void)context;
    gKREJSEvalTimedOut = YES;
    return true;
}

static JSValueRef KREJSEvaluateSource(JSContextRef ctx, NSString *source,
                                      JSStringRef url, JSValueRef *exceptionOut) {
    JSStringRef script = JSStringCreateWithUTF8CString(source.UTF8String ?: "");
    if (!script) return NULL;
    JSValueRef result = JSEvaluateScript(ctx, script, NULL, url, 1,
                                         exceptionOut);
    JSStringRelease(script);
    return result;
}

static NSString *KREJSExceptionText(JSContextRef ctx, JSValueRef exception) {
    if (!exception) return @"";
    if (JSValueIsObject(ctx, exception) && !JSValueIsNull(ctx, exception)) {
        JSObjectRef object = (JSObjectRef)exception;
        JSValueRef stackException = NULL;
        JSStringRef stackKey = JSStringCreateWithUTF8CString("stack");
        JSValueRef stack = JSObjectGetProperty(ctx, object, stackKey,
                                               &stackException);
        JSStringRelease(stackKey);
        if (stack && JSValueIsString(ctx, stack)) {
            NSString *stackText = KREJSToString(ctx, stack);
            if (stackText.length) return stackText;
        }
    }
    return KREJSToString(ctx, exception);
}

NSDictionary<NSString *, id> *KREMCPEvalJavaScript(NSString *code,
                                                   NSInteger timeoutMs,
                                                   BOOL *isErrorOut) {
    if (isErrorOut) *isErrorOut = YES;
    if (![code isKindOfClass:NSString.class]) code = @"";
    if (timeoutMs <= 0) timeoutMs = 15000;
    if (timeoutMs < 100) timeoutMs = 100;
    if (timeoutMs > 120000) timeoutMs = 120000;

    NSMutableDictionary *payload = [NSMutableDictionary dictionary];
    payload[@"ok"] = @NO;
    payload[@"result"] = NSNull.null;
    payload[@"result_type"] = @"undefined";
    payload[@"result_json"] = NSNull.null;
    payload[@"logs"] = @[];
    payload[@"console"] = @"";
    payload[@"error"] = @"";
    payload[@"timed_out"] = @NO;
    payload[@"timeout_ms"] = @(timeoutMs);
    payload[@"elapsed_ms"] = @0.0;

    if (code.length > kKREJSEvalMaxCodeBytes) {
        NSString *message = [NSString stringWithFormat:
            @"eval_js: code too large (%lu bytes; max %lu)",
            (unsigned long)code.length, (unsigned long)kKREJSEvalMaxCodeBytes];
        payload[@"error"] = message;
        KREJSEvalLogFormat(@"eval_js refused: %@", message);
        return [payload copy];
    }

    NSRecursiveLock *lock = KREJSEvalLock();
    [lock lock];
    uint64_t startNs = KREJSEvalNowNs();
    BOOL ok = NO;
    NSString *errorMessage = @"";
    NSString *resultText = @"";
    NSString *resultType = @"undefined";
    id resultJSON = NSNull.null;
    BOOL timedOut = NO;
    BOOL timeoutFlag = NO;
    NSMutableArray<NSString *> *consoleLines = [NSMutableArray array];

    @try {
        gKREJSEvalTimedOut = NO;
        gKREJSEvalDeadlineNs = (int64_t)startNs +
            (int64_t)timeoutMs * 1000000LL;
        gKREJSEvalConsoleLines = [NSMutableArray array];
        gKREJSEvalRetainedObjects = [NSMutableArray array];
        gKREJSEvalAuditLogCount = 0;
        gKREJSEvalConsoleLogCount = 0;
        KREJSEvalLogFormat(
            @"eval_js begin timeout_ms=%ld code=\"%@\"",
            (long)timeoutMs, KREJSEvalOneLine(code, 3000));

        NSString *prelude = KREJSPreludeSource();
        if (!prelude.length) {
            errorMessage = @"eval_js prelude resource (mcp_eval_prelude.js) is missing";
        } else {
            JSContextGroupRef group = NULL;
            JSGlobalContextRef ctx = JSGlobalContextCreate(NULL);
            if (!ctx) {
                errorMessage = @"eval_js: JSGlobalContextCreate failed";
            } else {
                group = JSContextGetGroup(ctx);
                KREJSContextGroupSetExecutionTimeLimitFn setLimit =
                    (KREJSContextGroupSetExecutionTimeLimitFn)dlsym(
                        RTLD_DEFAULT, "JSContextGroupSetExecutionTimeLimit");
                if (setLimit && group) {
                    setLimit(group, (double)timeoutMs / 1000.0,
                             KREJSTimeLimitCallback, NULL);
                } else {
                    KREJSEvalLog(@"JSContextGroupSetExecutionTimeLimit unavailable; relying on bridge deadline checks only");
                }
                JSObjectRef global = JSContextGetGlobalObject(ctx);
                KREJSInstallBridge(ctx, global);
                JSStringRef url = JSStringCreateWithUTF8CString("eval_js.js");
                JSValueRef exception = NULL;
                JSValueRef preludeValue = KREJSEvaluateSource(ctx, prelude, url,
                                                              &exception);
                if (!preludeValue || exception) {
                    NSString *detail = KREJSExceptionText(ctx, exception);
                    errorMessage = [NSString stringWithFormat:
                        @"eval_js prelude failed: %@", detail ?: @"?"];
                } else {
                    exception = NULL;
                    JSValueRef resultValue = KREJSEvaluateSource(ctx, code, url,
                                                                 &exception);
                    JSValueRef describeException = NULL;
                    if (!exception && (gKREJSEvalTimedOut ||
                                       KREMCPEvalRemainingMs() <= 0)) {
                        timedOut = YES;
                        errorMessage = [NSString stringWithFormat:
                            @"eval_js timed out after %ld ms (JS execution terminated)",
                            (long)timeoutMs];
                    } else if (exception) {
                        NSString *detail = KREJSExceptionText(ctx, exception);
                        if (gKREJSEvalTimedOut ||
                            KREMCPEvalRemainingMs() <= 0) {
                            timedOut = YES;
                            errorMessage = [NSString stringWithFormat:
                                @"eval_js timed out after %ld ms (JS execution terminated)%@",
                                (long)timeoutMs,
                                detail.length
                                    ? [@" — " stringByAppendingString:
                                        KREJSEvalOneLine(detail, 300)]
                                    : @""];
                        } else {
                            errorMessage = detail.length ? detail
                                                         : @"JavaScript exception";
                        }
                    } else {
                        JSStringRef describeKey = JSStringCreateWithUTF8CString("__kreDescribe");
                        JSValueRef describe = JSObjectGetProperty(ctx, global,
                                                                  describeKey,
                                                                  &describeException);
                        JSStringRelease(describeKey);
                        if (describe && JSValueIsObject(ctx, describe) &&
                            JSObjectIsFunction(ctx, (JSObjectRef)describe)) {
                            JSValueRef argument = resultValue ? resultValue
                                                              : JSValueMakeUndefined(ctx);
                            JSValueRef described = JSObjectCallAsFunction(
                                ctx, (JSObjectRef)describe, NULL, 1,
                                &argument, &describeException);
                            if (described && !describeException) {
                                NSString *describedText = KREJSToString(ctx, described);
                                id parsed = KREJSParseJSON(describedText);
                                if ([parsed isKindOfClass:NSDictionary.class]) {
                                    NSDictionary *info = parsed;
                                    if ([info[@"type"] isKindOfClass:NSString.class]) {
                                        resultType = info[@"type"];
                                    }
                                    if ([info[@"text"] isKindOfClass:NSString.class]) {
                                        resultText = info[@"text"];
                                    } else {
                                        resultText = KREJSToString(ctx, resultValue);
                                    }
                                    if ([info[@"json"] boolValue] &&
                                        resultText.length) {
                                        id parsedResult = KREJSParseJSON(resultText);
                                        if (parsedResult) resultJSON = parsedResult;
                                    }
                                } else {
                                    resultText = KREJSToString(ctx, resultValue);
                                }
                            } else {
                                resultText = KREJSToString(ctx, resultValue);
                            }
                        } else {
                            resultText = KREJSToString(ctx, resultValue);
                        }
                        ok = YES;
                    }
                    if (!ok && KREMCPEvalRemainingMs() <= 0) {
                        timedOut = YES;
                    }
                }
                JSStringRelease(url);
                if (setLimit && group) {
                    setLimit(group, 0, NULL, NULL);
                }
                JSGlobalContextRelease(ctx);
            }
        }
    } @catch (NSException *ex) {
        ok = NO;
        errorMessage = [NSString stringWithFormat:@"eval_js ObjC exception: %@",
                        ex.reason ?: ex.name];
        KREJSEvalLogFormat(@"eval_js ObjC exception: %@", errorMessage);
    } @finally {
        if (gKREJSEvalConsoleLines) {
            [consoleLines addObjectsFromArray:gKREJSEvalConsoleLines];
        }
        timeoutFlag = gKREJSEvalTimedOut;
        gKREJSEvalDeadlineNs = 0;
        gKREJSEvalConsoleLines = nil;
        gKREJSEvalRetainedObjects = nil;
        [lock unlock];
    }

    double elapsedMs = (double)(KREJSEvalNowNs() - startNs) / 1e6;
    if (timeoutFlag) timedOut = YES;
    if (timedOut && ok) ok = NO;
    if (timedOut && !errorMessage.length) {
        errorMessage = [NSString stringWithFormat:
            @"eval_js timed out after %ld ms", (long)timeoutMs];
    }
    payload[@"ok"] = @(ok);
    payload[@"result"] = ok ? (resultText ?: @"") : NSNull.null;
    payload[@"result_type"] = resultType ?: @"undefined";
    payload[@"result_json"] = ok ? resultJSON : NSNull.null;
    payload[@"logs"] = [consoleLines copy];
    payload[@"console"] = [consoleLines componentsJoinedByString:@"\n"];
    payload[@"error"] = ok ? @"" : (errorMessage ?: @"eval_js failed");
    payload[@"timed_out"] = @(timedOut);
    payload[@"timeout_ms"] = @(timeoutMs);
    payload[@"elapsed_ms"] = @(elapsedMs);

    NSString *logLine = [NSString stringWithFormat:
        @"eval_js done ok=%d timed_out=%d elapsed_ms=%.1f remote_duo=%d last_remote_ok=%d code=\"%@\" result_type=%@ result=\"%@\" error=\"%@\"",
        ok ? 1 : 0, timedOut ? 1 : 0, elapsedMs,
        remote_call_duo_session_active() ? 1 : 0,
        (r_last_call_ok() || r_last_main_ok()) ? 1 : 0,
        KREJSEvalOneLine(code, 240), resultType ?: @"?",
        ok ? KREJSEvalOneLine(resultText, 300) : @"",
        ok ? @"" : KREJSEvalOneLine(errorMessage, 300)];
    KREJSEvalLog(logLine);
    if (timedOut) {
        KREJSEvalLogFormat(
            @"eval_js timeout note: no RemoteCall cancellation/pthread_cancel used; every sb.* call is synchronous and completed before returning; remote_duo=%d duo_active=%d kernel_active=%d",
            remote_call_duo_session_active() ? 1 : 0,
            TerminusDuoGeneralSessionActive() ? 1 : 0,
            (terminus_backend_is_active() && g_kernel_base != 0) ? 1 : 0);
    }
    if (isErrorOut) *isErrorOut = ok ? NO : YES;
    return [payload copy];
}
