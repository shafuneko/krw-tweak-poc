#import "cyanide_bridge.h"

#import "demo_target.h"
#import "engine_log.h"
#import "inject_engine.h"
#import "krw.h"

#import "../vendor/cyanide/Cyanide/TaskRop/RemoteCall.h"
#import "../vendor/cyanide/Cyanide/tweaks/remote_objc.h"

#import <mach/mach.h>
#import <pthread.h>
#import <stdarg.h>
#import <string.h>
#import <unistd.h>

extern void offsets_init(void);
extern void KREInjectAppendExternal(NSString *line);

static BOOL gCyanideConnected = NO;
static NSRecursiveLock *gCyanideStateLock = nil;
static dispatch_source_t gCyanideOverlayTimer = nil;
static BOOL gCyanideOverlayActive = NO;
static int gCyanideOverlayTicks = 0;
static int gCyanideOverlaySpringBoardPID = 0;
static uint64_t gCyanideOverlayWindow = 0;
static uint64_t gCyanideOverlayTopLabel = 0;
static uint64_t gCyanideOverlayMidLabel = 0;
static uint64_t gCyanideOverlayBottomLabel = 0;
static uint64_t gCyanideOverlayExitWindow = 0;
static uint64_t gCyanideOverlayExitButton = 0;
static uint64_t gCyanideOverlayClass = 0;
static NSString *gCyanideOverlayClassName = @"";
static NSString *gCyanideOverlaySummary = @"";
static uint64_t gCyanideLastInitFailure = 0;
static NSString *gCyanideLastInitFailureText = @"";

static NSRecursiveLock *CYLock(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gCyanideStateLock = [[NSRecursiveLock alloc] init];
        gCyanideStateLock.name = @"cyanide.bridge";
    });
    return gCyanideStateLock;
}

static void CYEmit(KRELogBlock log, NSString *format, ...)
    NS_FORMAT_FUNCTION(2, 3);
static void CYEmit(KRELogBlock log, NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    if (!line.length) return;
    KRELogFormat(@"[cyanide] %@", line);
    KREInjectAppendExternal([NSString stringWithFormat:@"[cyanide] %@", line]);
    if (log) log([@"[cyanide] " stringByAppendingString:line]);
}

static NSString *CYHex(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
}

static BOOL CYIsNil(uint64_t value) {
    return value == 0;
}

static uint64_t CYString(NSString *string) {
    return r_nsstr_retained(string.UTF8String ?: "");
}

static void CYRelease(uint64_t object) {
    if (object) (void)r_msg2(object, "release", 0, 0, 0, 0);
}

static uint64_t CYUIColor(NSString *ciColor) {
    uint64_t cs = CYString(ciColor);
    uint64_t color = r_msg2(r_class("UIColor"), "whiteColor", 0, 0, 0, 0);
    if (cs) {
        uint64_t ci = r_msg2(r_class("CIColor"), "colorWithString:", cs, 0, 0, 0);
        if (ci) {
            uint64_t converted = r_msg2(r_class("UIColor"),
                "colorWithCIColor:", ci, 0, 0, 0);
            if (converted) color = converted;
        }
        CYRelease(cs);
    }
    return color;
}

// ---------------------------------------------------------------------------
// Session lifecycle
// ---------------------------------------------------------------------------

BOOL KRECyanideIsConnected(void) {
    return gCyanideConnected;
}

BOOL KRECyanideEnsureRemoteCall(KRELogBlock log, NSString **error) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (gCyanideConnected) {
            int pid = remote_call_current_pid();
            if (pid > 1 && remote_call_has_local_state()) {
                return YES;
            }
            CYEmit(log, @"session state invalid (pid=%d local_state=%d); reinitializing",
                   pid, remote_call_has_local_state());
            gCyanideConnected = NO;
        }
        if (!krw_is_ready()) {
            if (error) *error = @"KRW is not initialized; run the exploit first";
            CYEmit(log, @"remote call init refused: %@", error ? *error : @"KRW not ready");
            return NO;
        }
        if (RCDemoCurrentLayout() == NULL) {
            if (error) *error = @"Demo layout is not resolved; run Exploit first";
            CYEmit(log, @"remote call init refused: layout missing");
            return NO;
        }
        offsets_init();
        CYEmit(log,
            @"init_remote_call(\"SpringBoard\", useMigFilterBypass=false) begin — Cyanide beta-7 TaskRop path");
        int rc = init_remote_call("SpringBoard", false);
        RemoteCallInitFailure failure = remote_call_last_init_failure();
        const char *failureDescription = remote_call_init_failure_description(failure);
        gCyanideLastInitFailure = (uint64_t)failure;
        gCyanideLastInitFailureText = failureDescription ?
            [NSString stringWithUTF8String:failureDescription] : @"";
        if (rc != 0) {
            NSString *message = [NSString stringWithFormat:
                @"init_remote_call(\"SpringBoard\") failed: rc=%d failure=%llu (%@) pid=%u",
                rc, (unsigned long long)failure,
                gCyanideLastInitFailureText, remote_call_last_init_failure_pid()];
            CYEmit(log, @"%@", message);
            if (error) *error = message;
            return NO;
        }
        gCyanideConnected = YES;
        gCyanideOverlaySpringBoardPID = remote_call_current_pid();
        CYEmit(log,
            @"RemoteCall init OK (TaskRop): target pid=%d generation=%llu usage=vphone:%d",
            gCyanideOverlaySpringBoardPID,
            remote_call_current_process_generation(),
            remote_call_uses_vphone_bridge());
        return YES;
    } @finally {
        [lock unlock];
    }
}

void KRECyanideDisconnect(KRELogBlock log) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (gCyanideOverlayActive) {
            KRECyanideOverlayStop(log);
        }
        if (gCyanideConnected) {
            CYEmit(log, @"destroy_remote_call() begin (pid=%d)",
                   remote_call_current_pid());
            int rc = destroy_remote_call();
            CYEmit(log, @"destroy_remote_call() rc=%d", rc);
            gCyanideConnected = NO;
        }
    } @finally {
        [lock unlock];
    }
}

void KRECyanideShutdown(void) {
    KRECyanideDisconnect(nil);
}

NSDictionary<NSString *, id> *KRECyanideStatus(void) {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    result[@"connected"] = @(gCyanideConnected);
    result[@"backend"] = @"cyanide-beta7-taskrop";
    result[@"target_pid"] = @(gCyanideConnected ? remote_call_current_pid() : -1);
    result[@"last_call_ok"] = @(r_last_call_ok());
    result[@"total_calls"] = @(remote_call_total_calls());
    result[@"init_failure"] = @(gCyanideLastInitFailure);
    result[@"init_failure_text"] = gCyanideLastInitFailureText ?: @"";
    result[@"overlay_active"] = @(gCyanideOverlayActive);
    result[@"overlay_class"] = gCyanideOverlayClassName ?: @"";
    result[@"overlay_window"] = gCyanideOverlayWindow ? CYHex(gCyanideOverlayWindow) : @"";
    result[@"overlay_exit_window"] = gCyanideOverlayExitWindow ? CYHex(gCyanideOverlayExitWindow) : @"";
    result[@"overlay_ticks"] = @(gCyanideOverlayTicks);
    result[@"overlay_summary"] = gCyanideOverlaySummary ?: @"";
    return result;
}

NSString *KRECyanideStatusText(void) {
    if (!gCyanideConnected) {
        if (gCyanideLastInitFailureText.length) {
            return [NSString stringWithFormat:@"not connected (%@)",
                    gCyanideLastInitFailureText];
        }
        return @"not connected";
    }
    return [NSString stringWithFormat:
        @"pid=%d generation=%llu last_call_ok=%d total_calls=%llu",
        remote_call_current_pid(),
        remote_call_current_process_generation(),
        r_last_call_ok(), remote_call_total_calls()];
}

// ---------------------------------------------------------------------------
// Generic bridge
// ---------------------------------------------------------------------------

uint64_t KRECyanideCallNameTimeout(NSString *name,
                                   NSArray<NSNumber *> *args,
                                   int timeoutSeconds,
                                   BOOL *callOK,
                                   NSString **error) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (callOK) *callOK = NO;
        if (!gCyanideConnected) {
            if (error) *error = @"Cyanide RemoteCall is not connected";
            return 0;
        }
        if (!name.length) {
            if (error) *error = @"function name is empty";
            return 0;
        }
        uint64_t a[8] = {0};
        if (args) {
            for (NSUInteger i = 0; i < args.count && i < 8; ++i) {
                NSNumber *number = args[i];
                if ([number isKindOfClass:NSNumber.class]) {
                    a[i] = number.unsignedLongLongValue;
                }
            }
        }
        int timeout = timeoutSeconds > 0 ? timeoutSeconds : R_TIMEOUT;
        CYEmit(nil, @"call %@(0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx) timeout=%d",
               name, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], timeout);
        uint64_t result = r_dlsym_call(timeout, name.UTF8String,
                                       a[0], a[1], a[2], a[3],
                                       a[4], a[5], a[6], a[7]);
        BOOL ok = r_last_call_ok();
        if (callOK) *callOK = ok;
        CYEmit(nil, @"call %@ -> 0x%016llx call_ok=%d", name, result, ok);
        if (!ok && error) *error = [NSString stringWithFormat:
            @"remote call %@ did not complete", name];
        return result;
    } @finally {
        [lock unlock];
    }
}

static BOOL CYRequireConnected(NSString **error) {
    if (!gCyanideConnected) {
        if (error) *error = @"Cyanide RemoteCall is not connected";
        return NO;
    }
    return YES;
}

NSData *KRECyanideReadMemory(uint64_t address, size_t length, NSString **error) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!CYRequireConnected(error)) return nil;
        if (!address || length == 0 || length > (4u << 20)) {
            if (error) *error = @"invalid remote read range";
            return nil;
        }
        NSMutableData *data = [NSMutableData dataWithLength:length];
        if (!remote_read(address, data.mutableBytes, (uint64_t)length)) {
            if (error) *error = @"remote_read failed";
            return nil;
        }
        return [data copy];
    } @finally {
        [lock unlock];
    }
}

BOOL KRECyanideWriteMemory(uint64_t address, NSData *data, NSString **error) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!CYRequireConnected(error)) return NO;
        if (!address || !data.length || data.length > (4u << 20)) {
            if (error) *error = @"invalid remote write range";
            return NO;
        }
        if (!remote_write(address, data.bytes, (uint64_t)data.length)) {
            if (error) *error = @"remote_write failed";
            return NO;
        }
        return YES;
    } @finally {
        [lock unlock];
    }
}

NSString *KRECyanideReadCString(uint64_t address, size_t maxLength,
                                NSString **error) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!CYRequireConnected(error)) return nil;
        if (!address) {
            if (error) *error = @"NULL remote string";
            return nil;
        }
        size_t capacity = maxLength ? maxLength : 1024;
        if (capacity > (1u << 20)) capacity = 1u << 20;
        char *buffer = calloc(1, capacity + 1);
        if (!buffer) {
            if (error) *error = @"allocation failed";
            return nil;
        }
        BOOL ok = remote_read_string(address, buffer, capacity);
        if (!ok) {
            // Fallback: chunked remote_read until a NUL byte.
            size_t got = 0;
            while (got < capacity) {
                size_t chunk = capacity - got;
                if (chunk > 128) chunk = 128;
                if (!remote_read(address + got, buffer + got, chunk)) break;
                void *nul = memchr(buffer + got, 0, chunk);
                if (nul) {
                    ok = YES;
                    break;
                }
                got += chunk;
            }
            buffer[capacity] = 0;
        }
        NSString *string = ok ? [NSString stringWithUTF8String:buffer] : nil;
        free(buffer);
        if (!string && error) *error = @"remote string read failed";
        return string ?: @"";
    } @finally {
        [lock unlock];
    }
}

uint64_t KRECyanideClass(NSString *name) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected || !name.length) return 0;
        return r_class(name.UTF8String);
    } @finally {
        [lock unlock];
    }
}

uint64_t KRECyanideSelector(NSString *name) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected || !name.length) return 0;
        return r_sel(name.UTF8String);
    } @finally {
        [lock unlock];
    }
}

uint64_t KRECyanideNSString(NSString *string, BOOL retained) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected || !string.length) return 0;
        if (retained) return r_nsstr_retained(string.UTF8String);
        return r_cfstr(string.UTF8String);
    } @finally {
        [lock unlock];
    }
}

BOOL KRECyanideResponds(uint64_t object, NSString *selector) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected || !object || !selector.length) return NO;
        return r_responds(object, selector.UTF8String);
    } @finally {
        [lock unlock];
    }
}

uint64_t KRECyanideMsgSend(uint64_t object, NSString *selector,
                           uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected || !object || !selector.length) return 0;
        return r_msg2(object, selector.UTF8String, a0, a1, a2, a3);
    } @finally {
        [lock unlock];
    }
}

uint64_t KRECyanideMsgSendMain(uint64_t object, NSString *selector,
                               uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected || !object || !selector.length) return 0;
        return r_msg2_main(object, selector.UTF8String, a0, a1, a2, a3);
    } @finally {
        [lock unlock];
    }
}

uint64_t KRECyanideMsgSendSel(uint64_t object, uint64_t selector,
                              uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected || !object || !selector) return 0;
        return r_msg(object, selector, a0, a1, a2, a3);
    } @finally {
        [lock unlock];
    }
}

// ---------------------------------------------------------------------------
// Inject Tweak helper
// ---------------------------------------------------------------------------

BOOL KRECyanideDlopenPath(NSString *path, KRELogBlock log,
                          BOOL verifyReadback,
                          NSMutableDictionary<NSString *, id> *record,
                          NSString **error) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected) {
            if (error) *error = @"Cyanide RemoteCall is not connected";
            return NO;
        }
        const char *cpath = path.UTF8String;
        if (!cpath) {
            record[@"dlerror"] = @"path encoding failed";
            return NO;
        }
        size_t length = strlen(cpath) + 1;
        CYEmit(log, @"dlopen attempt path=%@ length=%zu (Cyanide TaskRop)", path, length);

        // Clear stale dlerror state.
        uint64_t stale = r_dlsym_call(R_TIMEOUT, "dlerror", 0, 0, 0, 0, 0, 0, 0, 0);
        CYEmit(log, @"dlerror(clear) -> %@ call_ok=%d", CYHex(stale), r_last_call_ok());

        uint64_t remoteString = r_dlsym_call(R_TIMEOUT, "malloc", length,
                                             0, 0, 0, 0, 0, 0, 0);
        BOOL mallocOK = r_last_call_ok();
        CYEmit(log, @"malloc(%zu) -> %@ call_ok=%d", length,
               CYHex(remoteString), mallocOK);
        if (!mallocOK || !remoteString) {
            NSString *message = [NSString stringWithFormat:
                @"malloc failed (call_ok=%d return=%@)", mallocOK,
                CYHex(remoteString)];
            record[@"dlerror"] = message;
            if (error) *error = message;
            return NO;
        }

        if (!remote_write(remoteString, cpath, length)) {
            NSString *message = @"remote path write failed";
            record[@"dlerror"] = message;
            if (error) *error = message;
            CYEmit(log, @"%@", message);
            (void)r_dlsym_call(R_TIMEOUT, "free", remoteString, 0, 0, 0, 0, 0, 0, 0);
            return NO;
        }
        if (verifyReadback && length <= 1024) {
            char verify[1024] = {0};
            if (remote_read(remoteString, verify, length)) {
                BOOL matches = memcmp(verify, cpath, length) == 0;
                CYEmit(log, @"path write readback=%@ (%s)",
                       matches ? @"OK" : @"MISMATCH", verify);
                if (!matches) {
                    record[@"dlerror"] = @"remote path readback mismatch";
                    if (error) *error = @"remote path readback mismatch";
                    (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                                       0, 0, 0, 0, 0, 0, 0);
                    return NO;
                }
            } else {
                CYEmit(log, @"path write readback failed (remote_read)");
            }
        }

        uint64_t handle = r_dlsym_call(10, "dlopen", remoteString,
                                       2 /* RTLD_NOW */, 0, 0, 0, 0, 0, 0);
        BOOL callOK = r_last_call_ok();
        record[@"dlopen_ret"] = CYHex(handle);
        record[@"call_ok"] = @(callOK);
        CYEmit(log, @"dlopen(path, RTLD_NOW) call_ok=%d return=%@",
               callOK, CYHex(handle));
        if (callOK && handle != 0) {
            record[@"success"] = @YES;
            record[@"handle"] = CYHex(handle);
            CYEmit(log, @"dlopen SUCCESS handle=%@ path=%@ (Krwtweak constructor should have run)",
                   CYHex(handle), path);
            (void)r_dlsym_call(R_TIMEOUT, "free", remoteString, 0, 0, 0, 0, 0, 0, 0);
            return YES;
        }

        NSString *dlerrorText = @"";
        if (!callOK) {
            dlerrorText = @"dlopen remote call did not complete";
        } else {
            uint64_t errorPointer = r_dlsym_call(R_TIMEOUT, "dlerror",
                                                 0, 0, 0, 0, 0, 0, 0, 0);
            BOOL dlerrorOK = r_last_call_ok();
            if (dlerrorOK && errorPointer) {
                char buffer[1024] = {0};
                BOOL readOK = remote_read_string(errorPointer, buffer,
                                                 sizeof(buffer) - 1);
                size_t got = readOK ? strlen(buffer) : 0;
                if (!readOK) {
                    int currentPid = remote_call_current_pid();
                    size_t chunk = 0;
                    while (chunk + 1 < sizeof(buffer)) {
                        size_t step = sizeof(buffer) - 1 - chunk;
                        if (step > 64) step = 64;
                        if (!remote_read(errorPointer + chunk,
                                         buffer + chunk, step)) break;
                        buffer[chunk + step] = 0;
                        if (strlen(buffer) < chunk + step) break;
                        chunk += step;
                    }
                    got = strlen(buffer);
                    CYEmit(log, @"dlerror remote_read_string failed (pid=%d); fallback len=%zu",
                           currentPid, got);
                }
                dlerrorText = [NSString stringWithUTF8String:buffer] ?:
                    @"(non-UTF8 dlerror)";
                CYEmit(log, @"dlerror ptr=%@ len=%zu -> %@",
                       CYHex(errorPointer), got, dlerrorText);
            } else {
                dlerrorText = [NSString stringWithFormat:
                    @"(dlerror returned NULL; callOK=%@ ptr=%@)", @(dlerrorOK),
                    CYHex(errorPointer)];
                CYEmit(log, @"%@", dlerrorText);
            }
        }
        record[@"dlerror"] = dlerrorText;
        record[@"success"] = @NO;
        if (error) *error = dlerrorText;
        CYEmit(log, @"dlopen FAILED path=%@ dlerror=%@", path, dlerrorText);
        (void)r_dlsym_call(R_TIMEOUT, "free", remoteString, 0, 0, 0, 0, 0, 0, 0);
        return NO;
    } @finally {
        [lock unlock];
    }
}

// ---------------------------------------------------------------------------
// Native QuickLoader overlay-poc.js v11 equivalent
// ---------------------------------------------------------------------------

static uint64_t CYMakeLabel(uint64_t window, NSString *text, NSString *bgCI,
                            KRELogBlock log) {
    uint64_t cls = r_class("UILabel");
    uint64_t allocated = r_msg2_main(cls, "alloc", 0, 0, 0, 0);
    uint64_t label = r_msg2_main(allocated, "init", 0, 0, 0, 0);
    if (CYIsNil(label)) {
        CYEmit(log, @"makeLabel(%@): UILabel init failed", text);
        return 0;
    }
    uint64_t t = CYString(text);
    (void)r_msg2_main(label, "setText:", t, 0, 0, 0);
    CYRelease(t);
    uint64_t white = r_msg2(r_class("UIColor"), "whiteColor", 0, 0, 0, 0);
    (void)r_msg2_main(label, "setTextColor:", white, 0, 0, 0);
    uint64_t style = CYString(@"UIFontTextStyleBody");
    uint64_t font = r_msg2(r_class("UIFont"), "preferredFontForTextStyle:",
                           style, 0, 0, 0);
    CYRelease(style);
    (void)r_msg2_main(label, "setFont:", font, 0, 0, 0);
    if (bgCI.length) {
        (void)r_msg2_main(label, "setBackgroundColor:", CYUIColor(bgCI), 0, 0, 0);
    }
    (void)r_msg2_main(label, "setTextAlignment:", 1, 0, 0, 0);
    (void)r_msg2_main(label, "setTranslatesAutoresizingMaskIntoConstraints:",
                      0, 0, 0, 0);
    (void)r_msg2_main(window, "addSubview:", label, 0, 0, 0);
    return label;
}

static void CYPin(uint64_t window, uint64_t view,
                  NSString *hFormat, NSString *vFormat) {
    uint64_t keyV = CYString(@"v");
    uint64_t views = r_msg2(r_class("NSDictionary"),
                            "dictionaryWithObject:forKey:", view, keyV, 0, 0);
    CYRelease(keyV);
    uint64_t cls = r_class("NSLayoutConstraint");
    if (hFormat.length) {
        uint64_t fmt = CYString(hFormat);
        uint64_t constraints = r_msg2(cls,
            "constraintsWithVisualFormat:options:metrics:views:",
            fmt, 0, 0, views);
        CYRelease(fmt);
        if (constraints)
            (void)r_msg2_main(window, "addConstraints:", constraints, 0, 0, 0);
    }
    if (vFormat.length) {
        uint64_t fmt = CYString(vFormat);
        uint64_t constraints = r_msg2(cls,
            "constraintsWithVisualFormat:options:metrics:views:",
            fmt, 0, 0, views);
        CYRelease(fmt);
        if (constraints)
            (void)r_msg2_main(window, "addConstraints:", constraints, 0, 0, 0);
    }
}

static int CYClickThrough(uint64_t window, KRELogBlock log) {
    (void)r_msg2_main(window, "setUserInteractionEnabled:", 0, 0, 0, 0);
    (void)r_msg2_main(window, "setMultipleTouchEnabled:", 0, 0, 0, 0);
    (void)r_msg2_main(window, "setExclusiveTouch:", 0, 0, 0, 0);
    NSArray<NSString *> *selectors = @[
        @"_setWindowIgnoresHitTest:", @"setWindowIgnoresHitTest:",
        @"_setIgnoresHitTesting:", @"setIgnoresHitTesting:",
        @"setIgnoresHitTest:",
    ];
    int applied = 0;
    for (NSString *selector in selectors) {
        if (r_responds(window, selector.UTF8String)) {
            (void)r_msg2_main(window, selector.UTF8String, 1, 0, 0, 0);
            CYEmit(log, @"click-through selector applied: %@", selector);
            applied++;
        }
    }
    if (applied == 0) CYEmit(log, @"WARN no ignoresHitTest selector responded");
    return applied;
}

static void CYOverlayTick(void) {
    if (!gCyanideOverlayActive) return;
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideOverlayActive) return;
        int pid = remote_call_current_pid();
        if (pid != gCyanideOverlaySpringBoardPID) {
            CYEmit(nil, @"[HUD] SpringBoard pid changed (%d -> %d); stopping timer",
                   gCyanideOverlaySpringBoardPID, pid);
            gCyanideOverlayActive = NO;
            if (gCyanideOverlayTimer) {
                dispatch_source_cancel(gCyanideOverlayTimer);
                gCyanideOverlayTimer = nil;
            }
            return;
        }
        if (!r_responds(gCyanideOverlayWindow, "isHidden")) {
            CYEmit(nil, @"[HUD] window gone; stopping timer");
            gCyanideOverlayActive = NO;
            if (gCyanideOverlayTimer) {
                dispatch_source_cancel(gCyanideOverlayTimer);
                gCyanideOverlayTimer = nil;
            }
            return;
        }
        gCyanideOverlayTicks++;
        NSString *text = [NSString stringWithFormat:@"KERNEL R/W OK  t=%d",
                                                    gCyanideOverlayTicks];
        uint64_t string = CYString(text);
        if (gCyanideOverlayTopLabel && string) {
            (void)r_msg2_main(gCyanideOverlayTopLabel, "setText:", string, 0, 0, 0);
        }
        CYRelease(string);
        if (!r_last_main_ok()) {
            CYEmit(nil, @"[HUD] setText main call failed; stopping timer");
            gCyanideOverlayActive = NO;
            if (gCyanideOverlayTimer) {
                dispatch_source_cancel(gCyanideOverlayTimer);
                gCyanideOverlayTimer = nil;
            }
            return;
        }
        if (gCyanideOverlayTicks <= 3 || (gCyanideOverlayTicks % 10) == 0) {
            CYEmit(nil, @"[HUD] tick=%d win=%@", gCyanideOverlayTicks,
                   CYHex(gCyanideOverlayWindow));
        }
    } @finally {
        [lock unlock];
    }
}

BOOL KRECyanideOverlayIsActive(void) {
    return gCyanideOverlayActive;
}

NSDictionary<NSString *, id> *KRECyanideOverlayTest(KRELogBlock log,
                                                    NSString **error) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (!gCyanideConnected) {
            NSString *initError = nil;
            if (!KRECyanideEnsureRemoteCall(log, &initError)) {
                if (error) *error = initError ?: @"RemoteCall init failed";
                return nil;
            }
        }
        if (gCyanideOverlayActive) {
            CYEmit(log, @"[HUD] stopping previous overlay before new attempt");
            KRECyanideOverlayStop(log);
        }
        gCyanideOverlaySpringBoardPID = remote_call_current_pid();
        CYEmit(log, @"[HUD] v11 native overlay start (Cyanide TaskRop pid=%d)",
               gCyanideOverlaySpringBoardPID);

        // Mirror overlay-poc.js v11 call-for-call using remote_objc.
        uint64_t app = r_msg2(r_class("UIApplication"), "sharedApplication",
                              0, 0, 0, 0);
        CYEmit(log, @"[HUD] app=%@", CYHex(app));
        if (CYIsNil(app)) {
            NSString *message = @"no UIApplication sharedApplication";
            if (error) *error = message;
            CYEmit(log, @"[HUD] FAIL %@", message);
            return nil;
        }

        uint64_t scene = 0;
        uint64_t windows = r_msg2(app, "windows", 0, 0, 0, 0);
        CYEmit(log, @"[HUD] windows=%@", CYHex(windows));
        if (!CYIsNil(windows)) {
            uint64_t w0 = r_msg2(windows, "firstObject", 0, 0, 0, 0);
            if (!CYIsNil(w0)) scene = r_msg2(w0, "windowScene", 0, 0, 0, 0);
        }
        if (CYIsNil(scene)) {
            uint64_t scenes = r_msg2(app, "connectedScenes", 0, 0, 0, 0);
            if (!CYIsNil(scenes)) {
                uint64_t any = r_msg2(scenes, "anyObject", 0, 0, 0, 0);
                if (!CYIsNil(any)) scene = r_msg2(any, "windowScene", 0, 0, 0, 0);
            }
        }
        CYEmit(log, @"[HUD] scene=%@", CYHex(scene));
        if (CYIsNil(scene)) {
            NSString *message = @"no UIWindowScene";
            if (error) *error = message;
            CYEmit(log, @"[HUD] FAIL %@", message);
            return nil;
        }

        NSArray<NSString *> *candidates = @[
            @"AXUIPassiveWindow", @"SBHUDWindow", @"UIStatusBarWindow",
            @"_UISystemGestureWindow", @"UISoftwareDimmingWindow",
        ];
        uint64_t overlayCls = 0;
        NSString *overlayClsName = @"";
        for (NSString *candidate in candidates) {
            uint64_t cc = r_class(candidate.UTF8String);
            if (CYIsNil(cc)) {
                CYEmit(log, @"[HUD] class %@ = absent", candidate);
                continue;
            }
            uint64_t allocated = r_msg2_main(cc, "alloc", 0, 0, 0, 0);
            uint64_t probe = r_msg2_main(allocated, "initWithWindowScene:",
                                         scene, 0, 0, 0);
            if (CYIsNil(probe)) {
                CYEmit(log, @"[HUD] class %@ = present, init failed", candidate);
                continue;
            }
            uint64_t ignores = 0;
            if (r_responds(probe, "_ignoresHitTest")) {
                ignores = r_msg2(probe, "_ignoresHitTest", 0, 0, 0, 0);
            }
            CYEmit(log, @"[HUD] class %@ present ign=%@", candidate,
                   CYHex(ignores));
            if (ignores == 1 && !overlayCls) {
                overlayCls = cc;
                overlayClsName = [candidate copy];
                // Probe window is kept allocated on purpose (same leak as the
                // JS PoC, which never releases its probe objects). Keeping it
                // alive also guarantees the class stays initialized.
                break;
            }
            (void)r_msg2_main(probe, "release", 0, 0, 0, 0);
        }
        if (CYIsNil(overlayCls)) {
            uint64_t sbhud = r_class("SBHUDWindow");
            if (sbhud) {
                overlayCls = sbhud;
                overlayClsName = @"SBHUDWindow(fallback)";
            } else {
                overlayCls = r_class("UIWindow");
                overlayClsName = @"UIWindow(fallback)";
            }
        }
        CYEmit(log, @"[HUD] overlay window class=%@ %@",
               overlayClsName, CYHex(overlayCls));
        gCyanideOverlayClass = overlayCls;
        gCyanideOverlayClassName = overlayClsName ?: @"";

        uint64_t allocatedWin = r_msg2_main(overlayCls, "alloc", 0, 0, 0, 0);
        uint64_t win = r_msg2_main(allocatedWin, "initWithWindowScene:",
                                   scene, 0, 0, 0);
        CYEmit(log, @"[HUD] win=%@", CYHex(win));
        if (CYIsNil(win)) {
            NSString *message = @"UIWindow init failed";
            if (error) *error = message;
            CYEmit(log, @"[HUD] FAIL %@", message);
            return nil;
        }

        uint64_t levelNum = r_msg2(r_class("NSNumber"), "numberWithInt:",
                                   1000000, 0, 0, 0);
        uint64_t keyLevel = CYString(@"windowLevel");
        (void)r_msg2_main(win, "setValue:forKey:", levelNum, keyLevel, 0, 0);
        CYRelease(keyLevel);
        (void)r_msg2_main(win, "setBackgroundColor:",
                          CYUIColor(@"1.0 0.0 0.0 0.25"), 0, 0, 0);
        (void)r_msg2_main(win, "setUserInteractionEnabled:", 0, 0, 0, 0);

        uint64_t top = CYMakeLabel(win, @"KERNEL R/W OK", @"0.0 0.0 0.0 0.6", log);
        CYPin(win, top, @"H:|-20-[v]", @"V:|-60-[v]");
        uint64_t bottom = CYMakeLabel(win,
            @"TOP-LEFT EXIT BUTTON -> RESPRING", @"0.0 0.8 0.6 0.55", log);
        CYPin(win, bottom, @"H:|-[v]-|", @"V:[v]-40-|");
        uint64_t mid = CYMakeLabel(win, @"MID", @"0.2 0.2 1.0 0.55", log);
        CYPin(win, mid, @"H:|-24-[v]-24-|", @"V:|-420-[v]");

        // v7/v11 corner interactive window (0, 80, 80, 80) with EXIT button.
        uint64_t rectData = 0;
        uint64_t rectPtr = 0;
        uint64_t rectVal = 0;
        {
            uint64_t b64 = CYString(@"AAAAAAAAAAAAAAAAAABUQAAAAAAAAFRAAAAAAAAAVEA=");
            uint64_t dataCls = r_class("NSData");
            uint64_t dataAlloc = r_msg2(dataCls, "alloc", 0, 0, 0, 0);
            rectData = r_msg2(dataAlloc, "initWithBase64EncodedString:options:",
                              b64, 0, 0, 0);
            CYRelease(b64);
            rectPtr = r_msg2(rectData, "bytes", 0, 0, 0, 0);
            uint64_t typeStr = CYString(@"{CGRect={CGPoint=dd}{CGSize=dd}}");
            uint64_t typePtr = r_msg2(typeStr, "UTF8String", 0, 0, 0, 0);
            rectVal = r_msg2(r_class("NSValue"), "valueWithBytes:objCType:",
                             rectPtr, typePtr, 0, 0);
            CYRelease(typeStr);
            CYEmit(log, @"[HUD] rectData=%@ rectPtr=%@ rectVal=%@",
                   CYHex(rectData), CYHex(rectPtr), CYHex(rectVal));
        }
        uint64_t exitWin = 0;
        if (rectPtr) {
            uint64_t uiWindowCls = r_class("UIWindow");
            uint64_t exitAlloc = r_msg2_main(uiWindowCls, "alloc", 0, 0, 0, 0);
            exitWin = r_msg2_main(exitAlloc, "initWithWindowScene:",
                                  scene, 0, 0, 0);
            CYEmit(log, @"[HUD] exitWin=%@", CYHex(exitWin));
            if (exitWin) {
                if (rectVal) {
                    uint64_t frameKey = CYString(@"frame");
                    (void)r_msg2_main(exitWin, "setValue:forKey:", rectVal,
                                      frameKey, 0, 0);
                    CYRelease(frameKey);
                    CYEmit(log, @"[HUD] exitWin frame set via KVC");
                } else {
                    CYEmit(log, @"[HUD] FAIL NSValue for CGRect");
                }
                uint64_t exLevel = r_msg2(r_class("NSNumber"), "numberWithInt:",
                                          1000001, 0, 0, 0);
                uint64_t exKey = CYString(@"windowLevel");
                (void)r_msg2_main(exitWin, "setValue:forKey:", exLevel, exKey, 0, 0);
                CYRelease(exKey);
                (void)r_msg2_main(exitWin, "setBackgroundColor:",
                                  CYUIColor(@"0.0 0.8 0.6 0.85"), 0, 0, 0);
                uint64_t exBtn = r_msg2_main(r_class("UIButton"), "buttonWithType:",
                                             0, 0, 0, 0);
                CYEmit(log, @"[HUD] exit btn=%@", CYHex(exBtn));
                if (exBtn) {
                    (void)r_msg2_main(exBtn, "setBackgroundColor:",
                                      CYUIColor(@"0.0 0.6 0.4 0.9"), 0, 0, 0);
                    uint64_t title = CYString(@"EXIT");
                    (void)r_msg2_main(exBtn, "setTitle:forState:", title, 0, 0, 0);
                    CYRelease(title);
                    uint64_t white = r_msg2(r_class("UIColor"), "whiteColor",
                                            0, 0, 0, 0);
                    (void)r_msg2_main(exBtn, "setTitleColor:forState:",
                                      white, 0, 0, 0);
                    (void)r_msg2_main(exBtn,
                        "setTranslatesAutoresizingMaskIntoConstraints:", 0, 0, 0, 0);
                    (void)r_msg2_main(exitWin, "addSubview:", exBtn, 0, 0, 0);
                    uint64_t keyE = CYString(@"e");
                    uint64_t eViews = r_msg2(r_class("NSDictionary"),
                        "dictionaryWithObject:forKey:", exBtn, keyE, 0, 0);
                    CYRelease(keyE);
                    uint64_t constraintCls = r_class("NSLayoutConstraint");
                    uint64_t hFmt = CYString(@"H:|[e]|");
                    uint64_t he = r_msg2(constraintCls,
                        "constraintsWithVisualFormat:options:metrics:views:",
                        hFmt, 0, 0, eViews);
                    CYRelease(hFmt);
                    uint64_t vFmt = CYString(@"V:|[e]|");
                    uint64_t ve = r_msg2(constraintCls,
                        "constraintsWithVisualFormat:options:metrics:views:",
                        vFmt, 0, 0, eViews);
                    CYRelease(vFmt);
                    if (he) (void)r_msg2_main(exitWin, "addConstraints:", he, 0, 0, 0);
                    if (ve) (void)r_msg2_main(exitWin, "addConstraints:", ve, 0, 0, 0);
                    NSString *selName = nil;
                    if (r_responds(app, "terminateWithSuccess")) {
                        selName = @"terminateWithSuccess";
                    } else if (r_responds(app, "_terminateWithSuccess")) {
                        selName = @"_terminateWithSuccess";
                    }
                    if (selName.length) {
                        uint64_t selPtr = r_sel(selName.UTF8String);
                        (void)r_msg2_main(exBtn,
                            "addTarget:action:forControlEvents:",
                            app, selPtr, 64 /* touchUpInside */, 0);
                        CYEmit(log, @"[HUD] tap-to-exit wired: %@ sel=%@",
                               selName, CYHex(selPtr));
                    } else {
                        CYEmit(log, @"[HUD] FAIL no terminate selector on UIApplication");
                    }
                    gCyanideOverlayExitButton = exBtn;
                } else {
                    CYEmit(log, @"[HUD] FAIL UIButton alloc");
                }
                (void)r_msg2_main(exitWin, "setHidden:", 0, 0, 0, 0);
                CYEmit(log, @"[HUD] exitWin shown hidden=%@",
                       CYHex(r_msg2_main(exitWin, "isHidden", 0, 0, 0, 0)));
                gCyanideOverlayExitWindow = exitWin;
            } else {
                CYEmit(log, @"[HUD] FAIL exit window");
            }
        } else {
            CYEmit(log, @"[HUD] FAIL exit window (no rectPtr)");
        }

        // Do NOT makeKeyAndVisible (v3 note): keeps SpringBoard's scene key and
        // lets touches outside the corner EXIT window fall through.
        (void)r_msg2_main(win, "setHidden:", 0, 0, 0, 0);
        CYClickThrough(win, log);
        if (r_responds(win, "_ignoresHitTest")) {
            CYEmit(log, @"[HUD] ignoresHitTest=%@",
                   CYHex(r_msg2(win, "_ignoresHitTest", 0, 0, 0, 0)));
        } else {
            CYEmit(log, @"[HUD] WARN no _ignoresHitTest method");
        }
        CYEmit(log, @"[HUD] shown win=%@ hidden=%@ uie=%@ key=%@",
               CYHex(win),
               CYHex(r_msg2_main(win, "isHidden", 0, 0, 0, 0)),
               CYHex(r_msg2_main(win, "isUserInteractionEnabled", 0, 0, 0, 0)),
               CYHex(r_msg2_main(win, "isKeyWindow", 0, 0, 0, 0)));

        gCyanideOverlayWindow = win;
        gCyanideOverlayTopLabel = top;
        gCyanideOverlayMidLabel = mid;
        gCyanideOverlayBottomLabel = bottom;
        gCyanideOverlayTicks = 0;
        gCyanideOverlayActive = YES;
        gCyanideOverlaySummary = [NSString stringWithFormat:
            @"%@ win=%@ exitWin=%@ exitBtn=%@ scene=%@",
            overlayClsName, CYHex(win), CYHex(gCyanideOverlayExitWindow),
            CYHex(gCyanideOverlayExitButton), CYHex(scene)];

        if (gCyanideOverlayTimer) {
            dispatch_source_cancel(gCyanideOverlayTimer);
            gCyanideOverlayTimer = nil;
        }
        dispatch_queue_t timerQueue = dispatch_queue_create(
            "cyanide.overlay.timer", DISPATCH_QUEUE_SERIAL);
        gCyanideOverlayTimer = dispatch_source_create(
            DISPATCH_SOURCE_TYPE_TIMER, 0, 0, timerQueue);
        dispatch_source_set_timer(gCyanideOverlayTimer,
            dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
            1 * NSEC_PER_SEC, 50 * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(gCyanideOverlayTimer, ^{
            CYOverlayTick();
        });
        dispatch_resume(gCyanideOverlayTimer);

        return @{
            @"success": @YES,
            @"backend": @"cyanide-beta7-taskrop",
            @"springboard_pid": @(gCyanideOverlaySpringBoardPID),
            @"overlay_class": overlayClsName ?: @"",
            @"window": CYHex(win),
            @"exit_window": CYHex(gCyanideOverlayExitWindow),
            @"exit_button": CYHex(gCyanideOverlayExitButton),
            @"top_label": CYHex(top),
            @"mid_label": CYHex(mid),
            @"bottom_label": CYHex(bottom),
            @"scene": CYHex(scene),
            @"summary": gCyanideOverlaySummary ?: @"",
        };
    } @finally {
        [lock unlock];
    }
}

void KRECyanideOverlayStop(KRELogBlock log) {
    NSRecursiveLock *lock = CYLock();
    [lock lock];
    @try {
        if (gCyanideOverlayTimer) {
            dispatch_source_cancel(gCyanideOverlayTimer);
            gCyanideOverlayTimer = nil;
        }
        BOOL wasActive = gCyanideOverlayActive;
        gCyanideOverlayActive = NO;
        if (gCyanideConnected && gCyanideOverlayWindow &&
            remote_call_current_pid() == gCyanideOverlaySpringBoardPID) {
            (void)r_msg2_main(gCyanideOverlayWindow, "setHidden:", 1, 0, 0, 0);
            if (gCyanideOverlayExitWindow) {
                (void)r_msg2_main(gCyanideOverlayExitWindow, "setHidden:", 1,
                                  0, 0, 0);
            }
            CYEmit(log, @"[HUD] overlay hidden (wasActive=%d win=%@)",
                   wasActive, CYHex(gCyanideOverlayWindow));
        }
        gCyanideOverlayWindow = 0;
        gCyanideOverlayTopLabel = 0;
        gCyanideOverlayMidLabel = 0;
        gCyanideOverlayBottomLabel = 0;
        gCyanideOverlayExitWindow = 0;
        gCyanideOverlayExitButton = 0;
        gCyanideOverlayTicks = 0;
    } @finally {
        [lock unlock];
    }
}

NSDictionary<NSString *, id> *KRECyanideOverlayStatus(void) {
    return @{
        @"active": @(gCyanideOverlayActive),
        @"className": gCyanideOverlayClassName ?: @"",
        @"window": gCyanideOverlayWindow ? CYHex(gCyanideOverlayWindow) : @"",
        @"exitWindow": gCyanideOverlayExitWindow ? CYHex(gCyanideOverlayExitWindow) : @"",
        @"topLabel": gCyanideOverlayTopLabel ? CYHex(gCyanideOverlayTopLabel) : @"",
        @"ticks": @(gCyanideOverlayTicks),
        @"springboard_pid": @(gCyanideOverlaySpringBoardPID),
        @"summary": gCyanideOverlaySummary ?: @"",
    };
}
