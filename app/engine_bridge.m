#import "engine_bridge.h"

#import "demo_target.h"
#import "engine_log.h"
#import "engine_mem.h"
#import "engine_process.h"
#import "hud_engine.h"
#import "hosted_overlay.h"
#import "krw.h"
#import "krw_private.h"
#import "krw_runtime_diag.h"
#import "remotecall/duo_milestone.h"
#import "remotecall/duo_worker_io.h"

#import <mach-o/loader.h>
#import <unistd.h>

static NSString *gKREExploitSummary = @"KRW is not initialized.";
static pid_t gKREAttachedPID = 0;
static NSString *gKREAttachedName = @"";
NSNotificationName const KREAttachDidChangeNotification =
    @"KREAttachDidChangeNotification";
static NSObject *KREBridgeLock(void) {
    static NSObject *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        lock = [NSObject new];
    });
    return lock;
}

NSString *KREEngineVersion(void) {
    return @"1.0.0-poc";
}

static void KRECrashExceptionHandler(NSException *exception) {
    NSString *message = [NSString stringWithFormat:
        @"uncaught NSException %@: %@",
        exception.name ?: @"?", exception.reason ?: @"(no reason)"];
    KREHostedEmergencyTeardown(message);
}

void KREInstallCrashExceptionHandler(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSSetUncaughtExceptionHandler(KRECrashExceptionHandler);
    });
}

void KRESetAttachedProcess(pid_t pid, NSString *name) {
    @synchronized(KREBridgeLock()) {
        gKREAttachedPID = pid > 0 ? pid : 0;
        gKREAttachedName = pid > 0 ? ([name copy] ?: @"") : @"";
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter]
            postNotificationName:KREAttachDidChangeNotification
                          object:nil];
    });
    KRELogFormat(@"[attach] pid=%d name=%@", pid, name ?: @"");
}

pid_t KREAttachedPID(void) {
    @synchronized(KREBridgeLock()) {
        return gKREAttachedPID;
    }
}

NSString *KREAttachedName(void) {
    @synchronized(KREBridgeLock()) {
        return gKREAttachedName ?: @"";
    }
}

static void KRESetExploitSummary(NSString *summary) {
    @synchronized(KREBridgeLock()) {
        gKREExploitSummary = [summary copy] ?: @"";
    }
}

NSString *KREKernelSlideText(void) {
    KRWInfo info = krw_info();
    return info.kernelSlide ? [NSString stringWithFormat:@"0x%llx",
        info.kernelSlide] : @"-";
}

NSString *KREKernelBaseText(void) {
    KRWInfo info = krw_info();
    return info.kernelBase ? [NSString stringWithFormat:@"0x%llx",
        info.kernelBase] : @"-";
}

NSString *KRECarrierText(void) {
    if (!krw_is_ready()) return @"-";
    if (krw_uses_socket_carrier()) return @"socket";
    return @"kernel R/W";
}

NSString *KREExploitSummary(void) {
    @synchronized(KREBridgeLock()) {
        return gKREExploitSummary;
    }
}

BOOL KREExploitReady(void) {
    return krw_is_ready() &&
        RCDemoCurrentTarget() != RCDemoTargetUnsupported &&
        RCDemoCurrentLayout() != NULL;
}

BOOL KRERunExploit(KRELogBlock log) {
    if (!log) log = ^(NSString *line) {};
    NSString *device = KREDeviceSummary();
    KRELogWrite([NSString stringWithFormat:@"=== KRW Engine %@ ===", device]);
    {
        NSDictionary<NSString *, id> *runtimeDiagnostics =
            KRERuntimeDiagnostics();
        for (NSString *line in KRERuntimeDiagnosticsLines(
                 runtimeDiagnostics)) {
            KRELogWrite(line);
            log(line);
        }
        NSString *pacFailure =
            KRERuntimePacFailureMessage(runtimeDiagnostics);
        if (pacFailure.length) {
            KRELogWrite([NSString stringWithFormat:@"[runtime] %@", pacFailure]);
            log(pacFailure);
        }
    }
    if (krw_is_ready()) {
        log(@"KRW is already active; reusing the current session.");
        return KREExploitReady();
    }

    log(@"Starting KASLR recovery + kernel exploit (network may be required on first run)...");
    int status = krw_init(^(NSString *line) {
        log(line ?: @"");
    });
    if (status != KRWStatusOK) {
        NSString *message = krw_last_error();
        log([NSString stringWithFormat:@"krw_init failed (status=%d): %@",
            status, message.length ? message : @"unknown error"]);
        int cleanup = krw_deinit();
        if (cleanup != KRWStatusOK) {
            log([NSString stringWithFormat:@"cleanup after failed init failed: %@",
                krw_last_error()]);
        }
        KRESetExploitSummary(@"KRW init failed. Reboot before retrying if this persists.");
        return NO;
    }

    KRWInfo info = krw_info();
    BOOL socketCarrier = krw_uses_socket_carrier();
    log([NSString stringWithFormat:
        @"KRW ready: slide=0x%016llx base=0x%016llx carrier=%@",
        info.kernelSlide, info.kernelBase,
        socketCarrier ? @"socket" : @"model"]);

    uint32_t magic = 0;
    if (krw_kreadbuf(info.kernelBase, &magic, sizeof(magic)) != KRWStatusOK ||
        magic != MH_MAGIC_64) {
        log([NSString stringWithFormat:
            @"kernel Mach-O header check failed: magic=0x%x error=%@",
            magic, krw_last_error()]);
        int cleanup = krw_deinit();
        if (cleanup != KRWStatusOK) {
            log([NSString stringWithFormat:@"cleanup failed: %@", krw_last_error()]);
        }
        KRESetExploitSummary(@"Kernel header verification failed.");
        return NO;
    }

    NSString *layoutError = nil;
    if (!RCDemoResolveTarget(&layoutError)) {
        log([NSString stringWithFormat:@"layout resolution failed: %@",
            layoutError ?: @"unknown error"]);
        int cleanup = krw_deinit();
        if (cleanup != KRWStatusOK) {
            log([NSString stringWithFormat:@"cleanup failed: %@", krw_last_error()]);
        }
        KRESetExploitSummary(@"Layout resolution failed; kernel state restored.");
        return NO;
    }

    RCDemoTarget target = RCDemoCurrentTarget();
    const RCDemoLayout *layout = RCDemoCurrentLayout();
    NSString *targetName = target == RCDemoTargetDuo ? @"duo" : @"legacy";
    log([NSString stringWithFormat:
        @"layout resolved: target=%@ kernel_va_bits=%u proc_names=%u remote_lock=0x%llx",
        targetName, layout->kernel_va_bits, layout->proc_name_count,
        layout->tro_lock_return]);

    KRESetWriteAccess(NO);
    NSString *pmError = nil;
    BOOL pmPassed = KREPMSelfTest(&pmError);
    if (pmPassed) {
        log(@"pm self-test PASS (own process read via page tables + aperture; writes skipped in read-only mode)");
    } else {
        log([NSString stringWithFormat:@"pm self-test FAIL: %@",
            pmError ?: @"unknown error"]);
    }

    KRESetExploitSummary([NSString stringWithFormat:
        @"KRW ready | slide=0x%llx base=0x%llx | layout=%@ va=%u | carrier=%@ | read-only | pm=%@",
        info.kernelSlide, info.kernelBase, targetName, layout->kernel_va_bits,
        socketCarrier ? @"socket" : @"model", pmPassed ? @"PASS" : @"FAIL"]);
    log(@"Exploit flow complete. Memory writes stay disabled until explicitly enabled.");
    return YES;
}

BOOL KREStopExploit(KRELogBlock log) {
    if (!log) log = ^(NSString *line) {};
    // Restore any borrowed OSEntitlements pointer while KRW is still alive,
    // and hide/stop the hosted overlay window.
    @try {
        KREHostedOverlayShutdown();
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"hosted cleanup exception: %@: %@",
            exception.name, exception.reason ?: @"(no reason)"]);
    }
    @try {
        KREHudResetForStop();
    } @catch (NSException *exception) {
        log([NSString stringWithFormat:@"HUD cleanup exception: %@: %@",
            exception.name, exception.reason ?: @"(no reason)"]);
    }
    KRESetWriteAccess(NO);
    if (!krw_is_ready()) {
        // A failed initialization can still leave cleanup pending inside KRW.
        int cleanup = krw_deinit();
        if (cleanup != KRWStatusOK) {
            log([NSString stringWithFormat:@"KRW cleanup failed: %@", krw_last_error()]);
            return NO;
        }
        KRESetExploitSummary(@"KRW is not initialized.");
        log(@"KRW is not active; nothing to stop.");
        return YES;
    }
    log(@"Stopping KRW and restoring kernel state...");
    int status = krw_deinit();
    if (status != KRWStatusOK) {
        NSString *message = [NSString stringWithFormat:@"KRW cleanup failed: %@",
            krw_last_error()];
        log(message);
        KRESetExploitSummary(message);
        return NO;
    }
    KRESetExploitSummary(@"KRW stopped. SpringBoard overlay windows, if any, remain.");
    log(@"KRW stopped. Any SpringBoard overlay window remains visible.");
    return YES;
}

NSArray<NSDictionary<NSString *, id> *> *
KREListProcesses(NSString **error) {
    if (!KREExploitReady()) {
        if (error) *error = @"KRW is not ready; run the exploit first";
        return nil;
    }
    NSArray<NSDictionary<NSString *, id> *> *list =
        KRESnapshotProcesses(error);
    if (list) {
        KRELogFormat(@"[process] listed %lu processes via %@",
            (unsigned long)list.count, KREProcessSnapshotSource());
    } else if (error && *error) {
        KRELogFormat(@"[process] list failed: %@", *error);
    }
    return list;
}

BOOL KREReadMemory(pid_t pid, uint64_t address, size_t length, NSData **output,
                   NSString **error) {
    if (!KREExploitReady()) {
        if (error) *error = @"KRW is not ready; run the exploit first";
        return NO;
    }
    return KREPMRead(pid, address, length, output, error);
}

BOOL KREWriteMemory(pid_t pid, uint64_t address, NSData *data,
                    NSString **error) {
    if (!KREExploitReady()) {
        if (error) *error = @"KRW is not ready; run the exploit first";
        return NO;
    }
    BOOL ok = KREPMWrite(pid, address, data, error);
    if (!ok) {
        KRELogFormat(@"[write] pid=%d addr=0x%llx len=%lu refused/failed: %@",
            pid, address, (unsigned long)data.length,
            (error && *error) ? *error : @"unknown error");
    }
    return ok;
}

NSArray<NSDictionary<NSString *, id> *> *
KREListRegions(pid_t pid, NSString **error) {
    if (!KREExploitReady()) {
        if (error) *error = @"KRW is not ready; run the exploit first";
        return nil;
    }
    NSArray<NSDictionary<NSString *, id> *> *regions =
        KRERegions(pid, error);
    if (regions) {
        KRELogFormat(@"[regions] pid=%d listed %lu vm_map regions",
            pid, (unsigned long)regions.count);
    } else if (error && *error) {
        KRELogFormat(@"[regions] pid=%d failed: %@", pid, *error);
    }
    return regions;
}

static BOOL KREOverlayPreconditions(NSString **error) {
    if (krw_duo_worker_io_quarantined()) {
        if (error) {
            *error = @"a previous RemoteCall retained unsafe kernel state; reboot is required";
        }
        return NO;
    }
    if (!krw_is_ready()) {
        if (error) *error = @"KRW is not initialized; run the exploit first";
        return NO;
    }
    if (RCDemoCurrentTarget() != RCDemoTargetDuo ||
        RCDemoCurrentLayout() == NULL) {
        if (error) {
            *error = @"overlay requires the 42-bit Duo target layout";
        }
        return NO;
    }
    if (!krw_uses_socket_carrier()) {
        if (error) {
            *error = @"overlay requires the active socket carrier";
        }
        return NO;
    }
    return YES;
}

NSRecursiveLock *KREDuoWorkerLock(void) {
    static NSRecursiveLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        lock = [NSRecursiveLock new];
        lock.name = @"KRWEngine.duo-worker";
    });
    return lock;
}

BOOL KRESetOverlayEnabled(BOOL enable, void (^progress)(NSInteger),
                          KRELogBlock log, NSString **error) {
    NSRecursiveLock *workerLock = KREDuoWorkerLock();
    [workerLock lock];
    @try {
    if (!log) log = ^(NSString *line) {};
    if (error) *error = nil;
    NSString *reason = nil;
    if (!KREOverlayPreconditions(&reason)) {
        if (error) *error = reason;
        log([NSString stringWithFormat:@"overlay %@ refused: %@",
            enable ? @"ON" : @"OFF", reason ?: @"unknown"]);
        return NO;
    }

    RCDuoWorkerIOPrepareLocalToken();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        RCDuoWorkerIOServer();
    });

    RCDuoWorkerIO io = {.fd = -1};
    NSError *ioError = nil;
    if (!RCDuoWorkerIOConnect(&io, NULL, &ioError)) {
        NSString *message = [NSString stringWithFormat:
            @"worker connect failed: %@",
            ioError.localizedDescription ?: @"unknown error"];
        if (error) *error = message;
        log([NSString stringWithFormat:@"overlay %@ failed: %@",
            enable ? @"ON" : @"OFF", message]);
        return NO;
    }
    if (!krw_duo_attach_worker_io(&io, &ioError)) {
        NSString *message = [NSString stringWithFormat:
            @"worker attach failed: %@",
            ioError.localizedDescription ?: @"unknown error"];
        if (error) *error = message;
        if (!krw_duo_worker_io_quarantined()) {
            RCDuoWorkerIOQuiesce(&io, NULL);
            RCDuoWorkerIOClose(&io);
        }
        log([NSString stringWithFormat:@"overlay %@ failed: %@",
            enable ? @"ON" : @"OFF", message]);
        return NO;
    }

    log([NSString stringWithFormat:@"RemoteCall overlay %@ starting (SpringBoard AXUIPassiveWindow)...",
        enable ? @"ON" : @"OFF"]);
    BOOL passed = krw_duo_overlay_control(enable, progress, ^(NSString *line) {
        log(line ?: @"");
    }, &ioError);

    krw_duo_detach_worker_io();
    if (io.fd >= 0 && !krw_duo_worker_io_quarantined()) {
        RCDuoWorkerIOQuiesce(&io, NULL);
        RCDuoWorkerIOClose(&io);
    }
    if (krw_duo_worker_io_quarantined()) {
        NSString *quarantineMessage =
            @"RemoteCall retained unsafe kernel state; keep the app open and reboot";
        if (error) *error = quarantineMessage;
        log([NSString stringWithFormat:@"overlay %@ failed: %@",
            enable ? @"ON" : @"OFF", quarantineMessage]);
        return NO;
    }
    if (!passed) {
        NSString *message = ioError.localizedDescription ?: @"unknown error";
        if (error) *error = message;
        log([NSString stringWithFormat:@"overlay %@ failed: %@",
            enable ? @"ON" : @"OFF", message]);
        return NO;
    }
    NSString *iconError = nil;
    if (!KREHudShowLauncherIcon(enable, &iconError)) {
        log([NSString stringWithFormat:@"overlay %@: launcher icon %@ failed: %@",
            enable ? @"ON" : @"OFF", enable ? @"show" : @"hide",
            iconError ?: @"unknown error"]);
    } else {
        log([NSString stringWithFormat:@"overlay %@: launcher icon %@ (KRWEngineIcon 48x48)",
            enable ? @"ON" : @"OFF", enable ? @"shown" : @"hidden"]);
    }
    log([NSString stringWithFormat:@"overlay %@ complete", enable ? @"ON" : @"OFF"]);
    return YES;
    } @finally {
        [workerLock unlock];
    }
}

BOOL KREHudApply(NSArray<NSDictionary<NSString *, id> *> *primitives,
                 NSInteger action, double screenWidth, double screenHeight,
                 NSString *baseURL,
                 double iconX, double iconY, double menuX, double menuY,
                 double menuWidth, double menuHeight,
                 NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *workerLock = KREDuoWorkerLock();
    [workerLock lock];
    @try {
        NSString *reason = nil;
        if (!KREOverlayPreconditions(&reason)) {
            if (error) *error = reason;
            return NO;
        }
        RCDuoWorkerIOPrepareLocalToken();
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            RCDuoWorkerIOServer();
        });
        RCDuoWorkerIO io = {.fd = -1};
        NSError *ioError = nil;
        if (!RCDuoWorkerIOConnect(&io, NULL, &ioError)) {
            if (error) {
                *error = [NSString stringWithFormat:@"worker connect failed: %@",
                    ioError.localizedDescription ?: @"unknown error"];
            }
            return NO;
        }
        if (!krw_duo_attach_worker_io(&io, &ioError)) {
            if (error) {
                *error = [NSString stringWithFormat:@"worker attach failed: %@",
                    ioError.localizedDescription ?: @"unknown error"];
            }
            if (!krw_duo_worker_io_quarantined()) {
                RCDuoWorkerIOQuiesce(&io, NULL);
                RCDuoWorkerIOClose(&io);
            }
            return NO;
        }
        BOOL passed = krw_duo_hud_apply(primitives, action,
            screenWidth, screenHeight, baseURL,
            iconX, iconY, menuX, menuY, menuWidth, menuHeight,
            ^(NSString *line) {
                if ([line containsString:@"FAIL"] ||
                    [line containsString:@"ERROR"] ||
                    [line containsString:@"HUD "]) {
                    KRELogFormat(@"[hud] %@", line);
                }
            }, &ioError);
        krw_duo_detach_worker_io();
        if (io.fd >= 0 && !krw_duo_worker_io_quarantined()) {
            RCDuoWorkerIOQuiesce(&io, NULL);
            RCDuoWorkerIOClose(&io);
        }
        if (krw_duo_worker_io_quarantined()) {
            NSString *quarantineMessage =
                @"RemoteCall retained unsafe kernel state; keep the app open and reboot";
            if (error) *error = quarantineMessage;
            KRELogFormat(@"[hud] %@", quarantineMessage);
            return NO;
        }
        if (!passed) {
            NSString *message = ioError.localizedDescription ?: @"unknown error";
            if (error) *error = message;
            return NO;
        }
        return YES;
    } @finally {
        [workerLock unlock];
    }
}

NSString *KREHexDump(NSData *data, uint64_t baseAddress) {
    if (!data) return @"";
    NSMutableString *output = [NSMutableString string];
    const uint8_t *bytes = data.bytes;
    for (NSUInteger offset = 0; offset < data.length; offset += 16) {
        NSUInteger count = MIN((NSUInteger)16, data.length - offset);
        [output appendFormat:@"%016llx  ", baseAddress + offset];
        for (NSUInteger i = 0; i < 16; ++i) {
            if (i < count) {
                [output appendFormat:@"%02x ", bytes[offset + i]];
            } else {
                [output appendString:@"   "];
            }
            if (i == 7) [output appendString:@" "];
        }
        [output appendString:@" |"];
        for (NSUInteger i = 0; i < count; ++i) {
            uint8_t c = bytes[offset + i];
            [output appendFormat:@"%c",
                (c >= 0x20 && c <= 0x7e) ? (char)c : '.'];
        }
        [output appendString:@"|\n"];
    }
    return output;
}

BOOL KREParseHexUInt64(NSString *text, uint64_t *value) {
    if (!text || !value) return NO;
    NSString *trimmed = [[text stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([trimmed hasPrefix:@"0x"]) trimmed = [trimmed substringFromIndex:2];
    if (trimmed.length == 0 || trimmed.length > 16) return NO;
    uint64_t result = 0;
    for (NSUInteger i = 0; i < trimmed.length; ++i) {
        unichar c = [trimmed characterAtIndex:i];
        unsigned nibble = 0;
        if (c >= '0' && c <= '9') nibble = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') nibble = (unsigned)(c - 'a' + 10);
        else return NO;
        result = (result << 4) | nibble;
    }
    *value = result;
    return YES;
}

static BOOL KREHexNibble(unichar c, unsigned *nibble) {
    if (c >= '0' && c <= '9') {
        *nibble = (unsigned)(c - '0');
        return YES;
    }
    if (c >= 'a' && c <= 'f') {
        *nibble = (unsigned)(c - 'a' + 10);
        return YES;
    }
    if (c >= 'A' && c <= 'F') {
        *nibble = (unsigned)(c - 'A' + 10);
        return YES;
    }
    return NO;
}

NSData *KREParseHexBytes(NSString *text) {
    if (!text) return nil;
    NSString *stripped = [text stringByReplacingOccurrencesOfString:@"0x"
                                                         withString:@""];
    stripped = [stripped stringByReplacingOccurrencesOfString:@"0X"
                                                   withString:@""];
    NSCharacterSet *separators = [NSCharacterSet
        characterSetWithCharactersInString:@" \t\r\n,"];
    NSArray<NSString *> *tokens =
        [stripped componentsSeparatedByCharactersInSet:separators];
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *token in tokens) {
        if (token.length) [parts addObject:token];
    }
    if (parts.count == 0) return nil;

    NSMutableData *data = [NSMutableData data];
    if (parts.count == 1 && parts[0].length > 2) {
        NSString *token = parts[0];
        if ((token.length % 2) != 0) return nil;
        for (NSUInteger i = 0; i < token.length; i += 2) {
            unsigned high = 0, low = 0;
            if (!KREHexNibble([token characterAtIndex:i], &high) ||
                !KREHexNibble([token characterAtIndex:i + 1], &low)) {
                return nil;
            }
            uint8_t byte = (uint8_t)((high << 4) | low);
            [data appendBytes:&byte length:1];
        }
        return data.length ? data : nil;
    }
    for (NSString *token in parts) {
        if (token.length != 2) return nil;
        unsigned high = 0, low = 0;
        if (!KREHexNibble([token characterAtIndex:0], &high) ||
            !KREHexNibble([token characterAtIndex:1], &low)) {
            return nil;
        }
        uint8_t byte = (uint8_t)((high << 4) | low);
        [data appendBytes:&byte length:1];
    }
    return data.length ? data : nil;
}
