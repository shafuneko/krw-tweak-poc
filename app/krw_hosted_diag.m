// krw_hosted_diag.m
//
// App-process diagnostics for the Hosted Window Test investigation:
//   - own entitlements (SecTask + csops XML)
//   - CAContext displayable-context probe
//   - Test B: direct SBSAccessibilityWindowHostingController call from this app
//     (no Duo session / no SpringBoard call) with NSInvocation, @try/@catch and
//     client-side ivar inspection before/after the server has time to reject
//     the connection.

#import "krw_hosted_diag.h"
#import "cyanide_minimal.h"
#import "krw_hosting_scan.h"

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <errno.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
enum {
    KRWCSOpsStatus = 0,
    KRWCSOpsEntitlementsBlob = 7,
};

typedef struct __SecTask *KRWSecTaskRef;
typedef KRWSecTaskRef (*KRWSecTaskCreateFromSelfFn)(CFAllocatorRef);
typedef CFTypeRef (*KRWSecTaskCopyEntitlementFn)(KRWSecTaskRef, CFStringRef, CFErrorRef *);

static NSString *KRWHexPtr(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
}

static BOOL KRWLoadSecTask(KRWSecTaskCreateFromSelfFn *createOut,
                           KRWSecTaskCopyEntitlementFn *copyOut) {
    static dispatch_once_t once;
    static BOOL loaded = NO;
    static KRWSecTaskCreateFromSelfFn createFn = NULL;
    static KRWSecTaskCopyEntitlementFn copyFn = NULL;
    dispatch_once(&once, ^{
        void *handle = dlopen("/System/Library/Frameworks/Security.framework/Security",
                              RTLD_NOW);
        createFn = (KRWSecTaskCreateFromSelfFn)dlsym(RTLD_DEFAULT,
            "SecTaskCreateFromSelf");
        copyFn = (KRWSecTaskCopyEntitlementFn)dlsym(RTLD_DEFAULT,
            "SecTaskCopyValueForEntitlement");
        if ((!createFn || !copyFn) && handle) {
            if (!createFn) createFn = (KRWSecTaskCreateFromSelfFn)dlsym(handle,
                "SecTaskCreateFromSelf");
            if (!copyFn) copyFn = (KRWSecTaskCopyEntitlementFn)dlsym(handle,
                "SecTaskCopyValueForEntitlement");
        }
        loaded = (createFn && copyFn);
    });
    if (createOut) *createOut = createFn;
    if (copyOut) *copyOut = copyFn;
    return loaded;
}

static NSString *KRWSecEntitlementValue(KRWSecTaskRef task,
                                        KRWSecTaskCopyEntitlementFn copyFn,
                                        NSString *key) {
    if (!task || !copyFn || !key) return @"n/a";
    CFErrorRef error = NULL;
    CFTypeRef raw = copyFn(task, (__bridge CFStringRef)key, &error);
    if (error) {
        CFRelease(error);
        if (!raw) return @"error";
    }
    if (!raw) return @"missing";
    id value = CFBridgingRelease(raw);
    if ([value isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)value boolValue] ? @"true" : @"false";
    }
    if ([value isKindOfClass:[NSString class]]) return value;
    return [value description] ?: @"?";
}

static NSString *KRWCSOpsEntitlementsXML(pid_t pid, int *rcOut, int *errOut) {
    size_t capacity = 1 << 16;
    uint8_t *buffer = calloc(1, capacity);
    if (!buffer) return nil;
    errno = 0;
    int rc = csops(pid, KRWCSOpsEntitlementsBlob, buffer, capacity);
    int savedErrno = errno;
    if (rc != 0 && savedErrno == ERANGE) {
        uint32_t needed = ((uint32_t)buffer[4] << 24) |
                          ((uint32_t)buffer[5] << 16) |
                          ((uint32_t)buffer[6] << 8) | buffer[7];
        if (needed > 8 && needed < (8u << 20)) {
            uint8_t *retry = realloc(buffer, needed);
            if (retry) {
                buffer = retry;
                capacity = needed;
                errno = 0;
                rc = csops(pid, KRWCSOpsEntitlementsBlob, buffer, capacity);
                savedErrno = errno;
            }
        }
    }
    NSString *xml = nil;
    if (rc == 0) {
        uint32_t length = ((uint32_t)buffer[4] << 24) |
                          ((uint32_t)buffer[5] << 16) |
                          ((uint32_t)buffer[6] << 8) | buffer[7];
        if (length > 8 && length <= capacity) {
            xml = [[NSString alloc] initWithBytes:buffer + 8
                                           length:length - 8
                                         encoding:NSUTF8StringEncoding] ?: @"";
        }
    }
    free(buffer);
    if (rcOut) *rcOut = rc;
    if (errOut) *errOut = savedErrno;
    return xml;
}

NSString *KRWHostedEntitlementSummary(void) {
    NSArray<NSString *> *keys = @[
        @"com.apple.springboard.accessibility-window-hosting",
        @"com.apple.QuartzCore.displayable-context",
        @"com.apple.QuartzCore.secure-mode",
        @"com.apple.QuartzCore.global-capture",
        @"com.apple.QuartzCore.system-layers",
        @"com.apple.backboard.client",
        @"platform-application",
        @"com.apple.private.kernel.jetsam",
        @"com.apple.private.security.no-sandbox",
    ];
    NSArray<NSString *> *shortNames = @[
        @"hosting", @"displayable", @"secure_mode", @"global_capture",
        @"system_layers", @"backboard_client", @"platform_app", @"jetsam",
        @"no_sandbox",
    ];
    const NSUInteger keyCount = MIN(keys.count, shortNames.count);
    NSMutableString *summary = [NSMutableString string];

    int rc = 0, err = 0;
    NSString *xml = KRWCSOpsEntitlementsXML(getpid(), &rc, &err);
    BOOL xmlHosting = [xml containsString:keys[0]];
    BOOL xmlDisplayable = [xml containsString:keys[1]];
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] entitlements csops: pid=%d rc=%d errno=%d xml_len=%lu xml_hosting=%d xml_displayable=%d",
        getpid(), rc, err, (unsigned long)xml.length,
        xmlHosting ? 1 : 0, xmlDisplayable ? 1 : 0]);
    if (xml.length) {
        NSUInteger prefixLen = MIN((NSUInteger)400, xml.length);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] entitlements csops_xml_prefix=%@",
            [xml substringToIndex:prefixLen]]);
    }

    KRWSecTaskCreateFromSelfFn createFn = NULL;
    KRWSecTaskCopyEntitlementFn copyFn = NULL;
    BOOL secOK = KRWLoadSecTask(&createFn, &copyFn);
    KRWSecTaskRef task = secOK ? createFn(NULL) : NULL;
    for (NSUInteger i = 0; i < keyCount; i++) {
        NSString *value = task ? KRWSecEntitlementValue(task, copyFn, keys[i]) :
                                 @"sec_task_unavailable";
        if (summary.length) [summary appendString:@" "];
        [summary appendFormat:@"%@=%@", shortNames[i], value];
    }
    if (task) CFRelease(task);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] entitlements self: sec_task=%d %@",
        secOK ? 1 : 0, summary]);
    return [summary copy];
}

static long long KRWSendPrimitive(id obj, const char *selName) {
    if (!obj || !selName) return -1;
    SEL sel = NSSelectorFromString([NSString stringWithUTF8String:selName]);
    if (![obj respondsToSelector:sel]) return -1;
    @try {
        return ((long long (*)(id, SEL))objc_msgSend)(obj, sel);
    } @catch (NSException *exception) {
        return -2;
    }
}

static NSString *KRWObjSummary(id obj, NSUInteger maxLen) {
    if (!obj) return @"nil";
    NSString *desc = nil;
    @try {
        desc = [obj description];
    } @catch (NSException *exception) {
        return [NSString stringWithFormat:@"exception:%@", exception.name ?: @"?"];
    }
    if (!desc.length) return [NSString stringWithFormat:@"<%@>",
                              NSStringFromClass([obj class])];
    if (desc.length > maxLen) {
        desc = [[desc substringToIndex:maxLen] stringByAppendingString:@"…"];
    }
    return desc;
}

static long long KRWObjCount(id obj) {
    if (!obj) return -1;
    SEL sel = NSSelectorFromString(@"count");
    if (![obj respondsToSelector:sel]) return -1;
    @try {
        return (long long)((NSUInteger (*)(id, SEL))objc_msgSend)(obj, sel);
    } @catch (NSException *exception) {
        return -2;
    }
}

NSDictionary<NSString *, id> *KRWHostedCAContextDisplayableProbe(void) {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    void *quartz = dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore",
                          RTLD_NOW);
    const char *dlErr = dlerror();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] ca_probe dlopen(QuartzCore)=%p dlerror=%s",
        quartz, dlErr ?: "none"]);
    result[@"dlopen"] = @(quartz != NULL);

    Class contextClass = NSClassFromString(@"CAContext");
    if (!contextClass) contextClass = objc_getClass("CAContext");
    result[@"class_found"] = @(contextClass != Nil);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] ca_probe CAContext class=%p", contextClass]);
    if (!contextClass) return [result copy];

    CFStringRef *displayableSym = (CFStringRef *)dlsym(RTLD_DEFAULT,
                                                       "kCAContextDisplayable");
    CFStringRef *displayIdSym = (CFStringRef *)dlsym(RTLD_DEFAULT,
                                                     "kCAContextDisplayId");
    CFStringRef *ignoresSym = (CFStringRef *)dlsym(RTLD_DEFAULT,
                                                   "kCAContextIgnoresHitTest");
    CFStringRef *displayNameSym = (CFStringRef *)dlsym(RTLD_DEFAULT,
                                                       "kCAContextDisplayName");
    NSString *displayableKey = (displayableSym && *displayableSym) ?
        (__bridge NSString *)*displayableSym : nil;
    NSString *displayIdKey = (displayIdSym && *displayIdSym) ?
        (__bridge NSString *)*displayIdSym : nil;
    NSString *ignoresKey = (ignoresSym && *ignoresSym) ?
        (__bridge NSString *)*ignoresSym : nil;
    NSString *displayNameKey = (displayNameSym && *displayNameSym) ?
        (__bridge NSString *)*displayNameSym : nil;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] ca_probe keys displayable=%@ displayId=%@ ignoresHitTest=%@ displayName=%@",
        displayableKey ?: @"nil", displayIdKey ?: @"nil",
        ignoresKey ?: @"nil", displayNameKey ?: @"nil"]);

    NSMutableDictionary *options = [NSMutableDictionary dictionary];
    if (displayableKey) options[displayableKey] = @YES;
    if (ignoresKey) options[ignoresKey] = @YES;
    if (displayIdKey) options[displayIdKey] = @1;
    result[@"options"] = [options description];

    SEL remoteSel = NSSelectorFromString(@"remoteContextWithOptions:");
    id context = nil;
    if (![contextClass respondsToSelector:remoteSel]) {
        KRECyanideMinimalLogLine(@"[hosted] ca_probe remoteContextWithOptions: absent");
        result[@"exception"] = @"selector_absent";
        return [result copy];
    }
    @try {
        context = ((id (*)(id, SEL, id))objc_msgSend)(contextClass, remoteSel, options);
    } @catch (NSException *exception) {
        NSString *reason = [NSString stringWithFormat:@"%@: %@",
                            exception.name ?: @"?", exception.reason ?: @""];
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] ca_probe remoteContextWithOptions exception=%@", reason]);
        result[@"exception"] = reason;
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] ca_probe remoteContextWithOptions -> context=%p (%@)",
        context, context ? NSStringFromClass([context class]) : @"nil"]);
    result[@"created"] = @(context != nil);
    if (!context) return [result copy];

    long long valid = KRWSendPrimitive(context, "valid");
    long long contextId = KRWSendPrimitive(context, "contextId");
    long long displayId = KRWSendPrimitive(context, "displayId");
    long long commitId = KRWSendPrimitive(context, "commitId");
    result[@"valid"] = @(valid);
    result[@"context_id"] = @(contextId);
    result[@"display_id"] = @(displayId);
    result[@"commit_id"] = @(commitId);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] ca_probe result valid=%lld contextId=0x%08llx displayId=%lld commitId=%lld desc=%@",
        valid, (unsigned long long)(contextId & 0xffffffffLL), displayId, commitId,
        KRWObjSummary(context, 240)]);

    SEL invalidateSel = NSSelectorFromString(@"invalidate");
    if ([context respondsToSelector:invalidateSel]) {
        @try {
            ((void (*)(id, SEL))objc_msgSend)(context, invalidateSel);
            KRECyanideMinimalLogLine(@"[hosted] ca_probe invalidated probe context");
        } @catch (NSException *exception) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] ca_probe invalidate exception=%@", exception.name]);
        }
    }
    return [result copy];
}

static Ivar KRWFindInstanceIvar(Class cls, const char *exactName,
                                const char *substring) {
    if (!cls) return NULL;
    unsigned int count = 0;
    Ivar *ivars = class_copyIvarList(cls, &count);
    Ivar exact = NULL;
    Ivar partial = NULL;
    NSMutableString *names = [NSMutableString string];
    for (unsigned int i = 0; i < count; i++) {
        const char *name = ivar_getName(ivars[i]);
        if (!name) continue;
        if (names.length) [names appendString:@", "];
        [names appendFormat:@"%s", name];
        if (exactName && strcmp(name, exactName) == 0) exact = ivars[i];
        if (!partial && substring && strstr(name, substring)) partial = ivars[i];
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] selfcall ivars of %s (%u): [%@]",
        class_getName(cls), count, names]);
    if (ivars) free(ivars);
    return exact ?: partial;
}

static id KRWReadIvarObject(id obj, Ivar ivar) {
    if (!obj || !ivar) return nil;
    @try {
        return object_getIvar(obj, ivar);
    } @catch (NSException *exception) {
        return nil;
    }
}

static NSString *KRWEntitlementSingle(KRWSecTaskCopyEntitlementFn copyFn,
                                      NSString *key) {
    KRWSecTaskCreateFromSelfFn createFn = NULL;
    KRWSecTaskCopyEntitlementFn copy = NULL;
    if (!KRWLoadSecTask(&createFn, &copy)) return @"sec_task_unavailable";
    KRWSecTaskRef task = createFn(NULL);
    if (!task) return @"sec_task_nil";
    NSString *value = KRWSecEntitlementValue(task, copy, key);
    CFRelease(task);
    return value;
}

NSDictionary<NSString *, id> *KRWHostedSelfCallDiagnostics(unsigned int contextId) {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    result[@"context_id"] = @(contextId);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === Test B self-call diagnostics begin: app_pid=%d context_id=0x%08x ===",
        getpid(), contextId]);

    KRWSecTaskCopyEntitlementFn copyFn = NULL;
    KRWSecTaskCreateFromSelfFn createFn = NULL;
    BOOL secOK = KRWLoadSecTask(&createFn, &copyFn);
    (void)secOK;
    NSString *hostingEnt = KRWEntitlementSingle(copyFn,
        @"com.apple.springboard.accessibility-window-hosting");
    NSString *displayableEnt = KRWEntitlementSingle(copyFn,
        @"com.apple.QuartzCore.displayable-context");
    NSString *summary = KRWHostedEntitlementSummary();
    result[@"entitlement_summary"] = summary;
    result[@"hosting_entitlement"] = hostingEnt;
    result[@"displayable_entitlement"] = displayableEnt;

    NSDictionary<NSString *, id> *caProbe = KRWHostedCAContextDisplayableProbe();
    result[@"ca_probe"] = caProbe;

    NSString *classScan = KRWHostedScanAppHostingAPI();
    result[@"class_scan"] = classScan ?: @"";

    void *sbs = dlopen("/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices",
                       RTLD_NOW);
    const char *sbsErr = dlerror();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] selfcall dlopen(SpringBoardServices)=%p dlerror=%s",
        sbs, sbsErr ?: "none"]);
    result[@"dlopen_sbs"] = @(sbs != NULL);

    Class hostingClass = objc_getClass("SBSAccessibilityWindowHostingController");
    if (!hostingClass) {
        hostingClass = NSClassFromString(@"SBSAccessibilityWindowHostingController");
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] selfcall SBSAccessibilityWindowHostingController class=%p",
        hostingClass]);
    result[@"class_found"] = @(hostingClass != Nil);
    if (!hostingClass) return [result copy];

    SEL registerSel = NSSelectorFromString(@"registerWindowWithContextID:atLevel:");
    SEL unregisterSel = NSSelectorFromString(@"unregisterWindowWithContextID:");
    id controller = nil;
    @try {
        controller = [[hostingClass alloc] init];
    } @catch (NSException *exception) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] selfcall init exception=%@", exception.name]);
        result[@"init_exception"] = exception.name ?: @"?";
    }
    if (!controller) return [result copy];
    result[@"controller"] = KRWHexPtr((uint64_t)(uintptr_t)(__bridge void *)controller);
    BOOL respondsRegister = [controller respondsToSelector:registerSel] ? YES : NO;
    BOOL respondsUnregister = [controller respondsToSelector:unregisterSel] ? YES : NO;
    result[@"responds_register"] = @(respondsRegister);
    result[@"responds_unregister"] = @(respondsUnregister);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] selfcall controller=%p responds_register=%d responds_unregister=%d",
        controller, respondsRegister ? 1 : 0, respondsUnregister ? 1 : 0]);
    if (!respondsRegister) return [result copy];

    NSMethodSignature *signature = [controller methodSignatureForSelector:registerSel];
    NSString *sigSource = @"methodSignatureForSelector";
    if (!signature) {
        signature = [NSMethodSignature signatureWithObjCTypes:"v@:Id"];
        sigSource = @"signatureWithObjCTypes:v@:Id";
    }
    result[@"sig_source"] = sigSource;
    if (signature) {
        NSMutableString *types = [NSMutableString string];
        for (NSUInteger i = 0; i < MIN((NSUInteger)4, signature.numberOfArguments); i++) {
            const char *type = [signature getArgumentTypeAtIndex:i];
            if (types.length) [types appendString:@","];
            [types appendFormat:@"%s", type ?: "?"];
        }
        NSString *retType = [NSString stringWithUTF8String:signature.methodReturnType ?: "?"] ?: @"?";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] selfcall signature source=%@ return=%@ args=[%@] nargs=%lu",
            sigSource, retType, types, (unsigned long)signature.numberOfArguments]);
        result[@"signature_args"] = types;
    } else {
        KRECyanideMinimalLogLine(@"[hosted] selfcall no NSMethodSignature");
        result[@"signature_args"] = @"none";
        return [result copy];
    }

    Class controllerClass = object_getClass(controller);
    Ivar connectionIvar = KRWFindInstanceIvar(controllerClass, "_connection", "connection");
    Ivar dictIvar = KRWFindInstanceIvar(controllerClass,
        "_registeredWindowContextIDsToLevel", "registered");
    id connectionBefore = KRWReadIvarObject(controller, connectionIvar);
    id dictBefore = KRWReadIvarObject(controller, dictIvar);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] selfcall before invoke: _connection=%p (%@) _registeredWindowContextIDsToLevel=%p count=%lld desc=%@",
        connectionBefore, KRWObjSummary(connectionBefore, 160),
        dictBefore, KRWObjCount(dictBefore),
        dictBefore ? KRWObjSummary(dictBefore, 300) : @"nil"]);
    result[@"client_dict_before_count"] = @(KRWObjCount(dictBefore));

    BOOL invoked = NO;
    NSString *exceptionText = @"";
    @try {
        NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
        invocation.target = controller;
        invocation.selector = registerSel;
        unsigned int argumentContextId = contextId;
        double argumentLevel = 10000010.0;
        [invocation setArgument:&argumentContextId atIndex:2];
        [invocation setArgument:&argumentLevel atIndex:3];
        [invocation invoke];
        invoked = YES;
    } @catch (NSException *exception) {
        exceptionText = [NSString stringWithFormat:@"%@: %@",
                         exception.name ?: @"?", exception.reason ?: @""];
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] selfcall registerWindowWithContextID:atLevel: invoked=%d exception=%@",
        invoked ? 1 : 0, exceptionText.length ? exceptionText : @"none"]);
    result[@"invoked"] = @(invoked);
    result[@"exception"] = exceptionText;

    id connectionAfterInvoke = KRWReadIvarObject(controller, connectionIvar);
    id dictAfterInvoke = KRWReadIvarObject(controller, dictIvar);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] selfcall after invoke: _connection=%p (%@) dict=%p count=%lld desc=%@",
        connectionAfterInvoke, KRWObjSummary(connectionAfterInvoke, 160),
        dictAfterInvoke, KRWObjCount(dictAfterInvoke),
        dictAfterInvoke ? KRWObjSummary(dictAfterInvoke, 300) : @"nil"]);
    result[@"connection_after_invoke"] =
        KRWHexPtr((uint64_t)(uintptr_t)(__bridge void *)connectionAfterInvoke);
    result[@"client_dict_after_invoke_count"] = @(KRWObjCount(dictAfterInvoke));
    result[@"client_dict_after_invoke_desc"] =
        dictAfterInvoke ? KRWObjSummary(dictAfterInvoke, 300) : @"nil";

    usleep(1200000);
    id connectionAfterWait = KRWReadIvarObject(controller, connectionIvar);
    id dictAfterWait = KRWReadIvarObject(controller, dictIvar);
    BOOL connectionCleared = (connectionAfterInvoke != nil &&
                              connectionAfterWait == nil);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] selfcall after 1.2s: _connection=%p (%@) cleared=%d dict=%p count=%lld desc=%@",
        connectionAfterWait, KRWObjSummary(connectionAfterWait, 160),
        connectionCleared ? 1 : 0,
        dictAfterWait, KRWObjCount(dictAfterWait),
        dictAfterWait ? KRWObjSummary(dictAfterWait, 300) : @"nil"]);
    result[@"connection_after_wait"] =
        KRWHexPtr((uint64_t)(uintptr_t)(__bridge void *)connectionAfterWait);
    result[@"connection_cleared"] = @(connectionCleared);
    result[@"client_dict_after_wait_count"] = @(KRWObjCount(dictAfterWait));
    result[@"client_dict_after_wait_desc"] =
        dictAfterWait ? KRWObjSummary(dictAfterWait, 300) : @"nil";

    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === Test B self-call diagnostics end: invoked=%d exception=%@ connection_cleared=%d hosting_ent=%@ displayable_ent=%@ ===",
        invoked ? 1 : 0, exceptionText.length ? exceptionText : @"none",
        connectionCleared ? 1 : 0, hostingEnt, displayableEnt]);
    return [result copy];
}
