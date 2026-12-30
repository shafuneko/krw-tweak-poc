// krw_hosting_scan.m
//
// iOS 26 removed SBSAccessibilityWindowHostingController from
// SpringBoardServices (and SBAccessibilityWindowHostingControllerServer from
// SpringBoard). This file enumerates the Objective-C classes/methods that ARE
// present on iOS 27 (SpringBoard process via remote_objc; app process via the
// local runtime) so the replacement hosting API can be identified from a
// single device log.

#import "krw_hosting_scan.h"
#import "cyanide_minimal.h"

#import "../vendor/cyanide/Cyanide/tweaks/remote_objc.h"
#import "../vendor/cyanide/Cyanide/TaskRop/RemoteCall.h"

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <ctype.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <stdarg.h>
#import <stdlib.h>
#import <string.h>

static const char *const kKRWScanKeywords[] = {
    "hosting", "accessibilitywindow", "accessibility_window",
    "axuihost", "hudwindow", "windowhost", "passivewindow",
    "remoteoverlay", "overlaywindow", "displaycontext", "cacontext",
    "scenehost", "contextid", "hostwindow", "windowcontext",
    "hostwindowcontroller",
};

static BOOL KRWScanNameMatches(NSString *name) {
    if (!name.length) return NO;
    const char *lower = name.lowercaseString.UTF8String;
    if (!lower) return NO;
    for (size_t i = 0;
         i < sizeof(kKRWScanKeywords) / sizeof(kKRWScanKeywords[0]); i++) {
        if (strstr(lower, kKRWScanKeywords[i])) return YES;
    }
    return NO;
}

static void KRWScanLog(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void KRWScanLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    if (!line.length) return;
    KRECyanideMinimalLogLine([@"[apiscan] " stringByAppendingString:line]);
}

// ---------------------------------------------------------------------------
// SpringBoard-side remote enumeration
// ---------------------------------------------------------------------------

static BOOL KRWScanRemoteReadCString(uint64_t addr, char *out, size_t maxLen) {
    if (!addr || !out || maxLen == 0) return NO;
    memset(out, 0, maxLen);
    size_t off = 0;
    while (off + 1 < maxLen) {
        size_t step = maxLen - 1 - off;
        if (step > 64) step = 64;
        if (!remote_read(addr + off, out + off, step)) {
            return off > 0 && out[0] != '\0';
        }
        if (memchr(out + off, '\0', step)) return out[0] != '\0';
        off += step;
    }
    out[maxLen - 1] = '\0';
    return out[0] != '\0';
}

static BOOL KRWScanRemoteClassResponds(uint64_t cls, const char *selName) {
    if (!cls || !selName) return NO;
    uint64_t selBuf = r_alloc_str(selName);
    if (!selBuf) return NO;
    uint64_t ret = r_dlsym_call(R_TIMEOUT, "class_respondsToSelector",
                                cls, selBuf, 0, 0, 0, 0, 0, 0);
    BOOL callOK = r_last_call_ok() ? YES : NO;
    r_free(selBuf);
    return callOK && ret != 0;
}

static BOOL KRWScanRemoteStrstr(uint64_t ptr, uint64_t needlePtr) {
    if (!ptr || !needlePtr) return NO;
    uint64_t ret = r_dlsym_call(R_TIMEOUT, "strstr", ptr, needlePtr,
                                0, 0, 0, 0, 0, 0);
    return (r_last_call_ok() ? YES : NO) && ret != 0;
}

static NSArray<NSString *> *KRWScanInterestingImages(void) {
    NSMutableArray<NSString *> *result = [NSMutableArray array];
    uint64_t count = r_dlsym_call(R_TIMEOUT, "_dyld_image_count",
                                  0, 0, 0, 0, 0, 0, 0, 0);
    if (!(r_last_call_ok() ? YES : NO) || count == 0 || count > 4096) {
        KRWScanLog(@"_dyld_image_count failed count=%llu call_ok=%d",
                   (unsigned long long)count, r_last_call_ok() ? 1 : 0);
        return result;
    }
    KRWScanLog(@"loaded dyld images=%llu", (unsigned long long)count);
    for (uint64_t i = 0; i < count; i++) {
        uint64_t namePtr = r_dlsym_call(R_TIMEOUT, "_dyld_get_image_name",
                                        i, 0, 0, 0, 0, 0, 0, 0);
        if (!namePtr || !(r_last_call_ok() ? YES : NO)) continue;
        char pathBuf[512] = {0};
        if (!KRWScanRemoteReadCString(namePtr, pathBuf, sizeof(pathBuf))) {
            continue;
        }
        NSString *path = [NSString stringWithUTF8String:pathBuf];
        if (!path.length) continue;
        if ([path containsString:@"SpringBoard"] ||
            [path containsString:@"Accessibility"] ||
            [path containsString:@"FrontBoard"] ||
            [path containsString:@"BackBoard"] ||
            [path containsString:@"Assistive"] ||
            [path containsString:@"axassets"] ||
            [path containsString:@"HUD"] ||
            [path containsString:@"WebKit"]) {
            [result addObject:path];
        }
    }
    KRWScanLog(@"interesting images (%lu): %@", (unsigned long)result.count,
               [result componentsJoinedByString:@", "]);
    return result;
}

static void KRWScanDumpMethodsOfClass(uint64_t cls, NSString *className,
                                      NSMutableArray<NSString *> *summary) {
    uint64_t countPtr = r_dlsym_call(R_TIMEOUT, "calloc", 1, 8,
                                     0, 0, 0, 0, 0, 0);
    if (!countPtr) return;
    uint32_t zero = 0;
    remote_write(countPtr, &zero, sizeof(zero));
    uint64_t methods = r_dlsym_call(R_TIMEOUT, "class_copyMethodList",
                                    cls, countPtr, 0, 0, 0, 0, 0, 0);
    BOOL methodsOK = (methods != 0) && (r_last_call_ok() ? YES : NO);
    uint32_t mcount = 0;
    remote_read(countPtr, &mcount, sizeof(mcount));
    if (methodsOK && mcount > 0) {
        if (mcount > 200) mcount = 200;
        for (uint32_t i = 0; i < mcount; i++) {
            uint64_t method = 0;
            if (!remote_read(methods + (uint64_t)i * 8, &method, 8) ||
                !method) {
                continue;
            }
            uint64_t sel = r_dlsym_call(R_TIMEOUT, "method_getName", method,
                                        0, 0, 0, 0, 0, 0, 0);
            if (!sel || !(r_last_call_ok() ? YES : NO)) continue;
            uint64_t selNamePtr = r_dlsym_call(R_TIMEOUT, "sel_getName", sel,
                                               0, 0, 0, 0, 0, 0, 0);
            if (!selNamePtr || !(r_last_call_ok() ? YES : NO)) continue;
            char selBuf[256] = {0};
            if (!KRWScanRemoteReadCString(selNamePtr, selBuf, sizeof(selBuf))) {
                continue;
            }
            NSString *selName = [NSString stringWithUTF8String:selBuf] ?: @"";
            if (KRWScanNameMatches(selName)) {
                KRWScanLog(@"  method %@ %s", className, selBuf);
                [summary addObject:[NSString stringWithFormat:@"%@ %@",
                                    className, selName]];
            }
        }
    }
    if (methods) {
        (void)r_dlsym_call(R_TIMEOUT, "free", methods, 0, 0, 0, 0, 0, 0, 0);
    }
    (void)r_dlsym_call(R_TIMEOUT, "free", countPtr, 0, 0, 0, 0, 0, 0, 0);
}

NSString *KRWCyanideScanSpringBoardHostingAPI(NSString *tag) {
    static BOOL sScanned = NO;
    if (!remote_call_duo_session_active() &&
        !remote_call_has_local_state()) {
        KRWScanLog(@"tag=%@ refused: no active Duo session", tag);
        return @"no active Duo session";
    }
    if (sScanned) {
        KRWScanLog(@"tag=%@ already scanned this process", tag);
        return @"already scanned";
    }
    sScanned = YES;
    NSMutableArray<NSString *> *summary = [NSMutableArray array];
    KRWScanLog(@"=== SpringBoard hosting API scan begin tag=%@ ===",
               tag ?: @"?");

    // 1) Hardcoded candidate names (old and guessed replacements).
    static const char *const candidateNames[] = {
        "SBSAccessibilityWindowHostingController",
        "SBSAccessibilityWindowHostingSpecification",
        "SBAccessibilityWindowHostingControllerServer",
        "SBAccessibilityWindowHostingController",
        "SBAccessibilityWindowHostingSpecification",
        "SBAccessibilityWindowHostingServer",
        "AXUIHostingController",
        "AXUIPassiveWindow",
        "AXUIWindow",
        "AXUIDisplayManager",
        "AXUIServiceManager",
        "AXUIServiceEntitlementChecker",
        "SBHUDController",
        "SBHUDHostViewController",
        "SBSceneHostingDisplayController",
        "FBSceneManager",
        "FBSScene",
        "FBSSceneDefinition",
        "FBSSceneContext",
        "FBScene",
        "FBSAccessibilityWindowHostingSceneSpecification",
        "SBAccessibilityWindowHostingSceneSpecification",
        "UIWindow",
    };
    NSMutableString *candidates = [NSMutableString string];
    for (size_t i = 0; i < sizeof(candidateNames) / sizeof(candidateNames[0]); i++) {
        uint64_t cls = r_class(candidateNames[i]);
        if (candidates.length) [candidates appendString:@" "];
        [candidates appendFormat:@"%s=0x%llx", candidateNames[i],
                                 (unsigned long long)cls];
    }
    KRWScanLog(@"candidate classes: %@", candidates);

    // 2) Enumerate loaded images of interest.
    NSArray<NSString *> *images = KRWScanInterestingImages();
    NSMutableArray<NSDictionary *> *matches = [NSMutableArray array];
    NSUInteger totalNames = 0;
    NSUInteger totalMatches = 0;
    NSUInteger nameReadFailures = 0;
    NSUInteger scannedImages = 0;
    BOOL useStrstrFallback = NO;
    // Remote needles for the strstr fallback (only allocated when needed).
    uint64_t needlePtrs[4] = {0, 0, 0, 0};
    const char *needleStrings[4] = {"Hosting", "AccessibilityWindow",
                                    "AXUIHost", "HUDWindow"};

    for (NSString *image in images) {
        if (scannedImages >= 24) break;
        if (image.length > 400) continue;
        const char *imageC = image.fileSystemRepresentation;
        uint64_t openPath = r_alloc_str(imageC);
        uint64_t handle = 0;
        if (openPath) {
            handle = r_dlsym_call(10, "dlopen", openPath, 0x101,
                                  0, 0, 0, 0, 0, 0);
            (void)r_dlsym_call(R_TIMEOUT, "dlerror", 0, 0, 0, 0, 0, 0, 0, 0);
            r_free(openPath);
        }
        uint64_t countPtr = r_dlsym_call(R_TIMEOUT, "calloc", 1, 8,
                                         0, 0, 0, 0, 0, 0);
        if (!countPtr) break;
        uint32_t zero = 0;
        remote_write(countPtr, &zero, sizeof(zero));
        uint64_t pathBuf = r_alloc_str(imageC);
        uint64_t array = 0;
        BOOL copyOK = NO;
        if (pathBuf) {
            array = r_dlsym_call(R_TIMEOUT, "objc_copyClassNamesForImage",
                                 pathBuf, countPtr, 0, 0, 0, 0, 0, 0);
            copyOK = r_last_call_ok() ? YES : NO;
            r_free(pathBuf);
        }
        uint32_t classCount = 0;
        remote_read(countPtr, &classCount, sizeof(classCount));
        if (!array || !copyOK || classCount == 0) {
            KRWScanLog(@"image %@: class enumeration failed array=0x%llx call_ok=%d count=%u dlopen_handle=0x%llx",
                       image, (unsigned long long)array, copyOK ? 1 : 0,
                       classCount, (unsigned long long)handle);
            if (array) {
                (void)r_dlsym_call(R_TIMEOUT, "free", array, 0, 0, 0, 0, 0, 0, 0);
            }
            (void)r_dlsym_call(R_TIMEOUT, "free", countPtr, 0, 0, 0, 0, 0, 0, 0);
            continue;
        }
        scannedImages++;
        uint32_t scanCount = classCount > 6000 ? 6000 : classCount;
        KRWScanLog(@"image %@: classes=%u (scanning %u) dlopen_handle=0x%llx",
                   image, classCount, scanCount, (unsigned long long)handle);
        for (uint32_t base = 0; base < scanCount; base += 256) {
            uint32_t batch = scanCount - base;
            if (batch > 256) batch = 256;
            uint64_t ptrs[256];
            memset(ptrs, 0, sizeof(ptrs));
            BOOL batchOK = remote_read(array + (uint64_t)base * 8, ptrs,
                                       (uint64_t)batch * 8);
            for (uint32_t bi = 0; bi < batch; bi++) {
                uint64_t namePtr = 0;
                if (batchOK) {
                    namePtr = ptrs[bi];
                } else if (!remote_read(array + (uint64_t)(base + bi) * 8,
                                        &namePtr, 8)) {
                    continue;
                }
                if (!namePtr) continue;
                totalNames++;
                char nameBuf[200] = {0};
                BOOL matched = NO;
                BOOL gotName = NO;
                if (!useStrstrFallback) {
                    gotName = KRWScanRemoteReadCString(namePtr, nameBuf,
                                                       sizeof(nameBuf));
                    if (!gotName) {
                        nameReadFailures++;
                        if (nameReadFailures >= 12) {
                            useStrstrFallback = YES;
                            KRWScanLog(@"class name direct read failed %lu times; switching to remote strstr filter",
                                       (unsigned long)nameReadFailures);
                            for (int k = 0; k < 4; k++) {
                                needlePtrs[k] = r_alloc_str(needleStrings[k]);
                            }
                        }
                    }
                }
                if (!gotName && useStrstrFallback) {
                    for (int k = 0; k < 4; k++) {
                        if (needlePtrs[k] &&
                            KRWScanRemoteStrstr(namePtr, needlePtrs[k])) {
                            matched = YES;
                            break;
                        }
                    }
                    if (matched) {
                        gotName = KRWScanRemoteReadCString(namePtr, nameBuf,
                                                           sizeof(nameBuf));
                    }
                }
                if (gotName && !matched) {
                    NSString *name = [NSString stringWithUTF8String:nameBuf];
                    if (KRWScanNameMatches(name)) matched = YES;
                }
                if (!matched) continue;
                totalMatches++;
                NSString *name = (gotName && nameBuf[0]) ?
                    [NSString stringWithUTF8String:nameBuf] :
                    [NSString stringWithFormat:@"<unreadable@0x%llx>",
                     (unsigned long long)namePtr];
                NSString *lower = name.lowercaseString;
                BOOL interesting = ([lower containsString:@"accessibilitywindow"] ||
                    [lower containsString:@"axuihost"] ||
                    [lower containsString:@"hudwindow"] ||
                    [lower containsString:@"windowhost"] ||
                    [lower containsString:@"passivewindow"] ||
                    [lower containsString:@"overlaywindow"] ||
                    [lower containsString:@"scenehost"] ||
                    [lower containsString:@"displaycontext"] ||
                    [lower containsString:@"cacontext"] ||
                    [lower containsString:@"contextid"] ||
                    ([lower containsString:@"hosting"] &&
                     [lower containsString:@"window"]));
                if (!interesting) continue;
                uint64_t cls = 0;
                if (gotName && nameBuf[0]) {
                    cls = r_class(nameBuf);
                }
                KRWScanLog(@"MATCH image=%@ class=%@ name_ptr=0x%llx cls=0x%llx",
                           image.lastPathComponent, name,
                           (unsigned long long)namePtr,
                           (unsigned long long)cls);
                [summary addObject:name];
                if (matches.count < 80) {
                    [matches addObject:@{@"name": name,
                                         @"cls": @(cls),
                                         @"image": image.lastPathComponent}];
                }
            }
        }
        (void)r_dlsym_call(R_TIMEOUT, "free", array, 0, 0, 0, 0, 0, 0, 0);
        (void)r_dlsym_call(R_TIMEOUT, "free", countPtr, 0, 0, 0, 0, 0, 0, 0);
    }
    for (int k = 0; k < 4; k++) {
        if (needlePtrs[k]) r_free(needlePtrs[k]);
    }

    // 3) Probe candidate selectors on matches and dump matching methods.
    static const char *const selectors[] = {
        "registerWindowWithContextID:atLevel:",
        "unregisterWindowWithContextID:",
        "_beginHostingWindowWithContextID:atLevel:",
        "_endHostingWindowWithContextID:",
        "registerWindowWithContextID:",
        "unregisterWindowWithContextID:",
        "beginHostingWindowWithContextID:atLevel:",
        "windowHostingController",
        "setWindowHostingController:",
        "attachSceneContext:",
        "initWithCAContextID:level:",
        "createSceneWithDefinition:initialParameters:",
        "hostWindow:",
        "addContentView:",
    };
    NSUInteger probed = 0;
    for (NSDictionary *match in matches) {
        if (probed >= 30) break;
        uint64_t cls = [match[@"cls"] unsignedLongLongValue];
        if (!cls) continue;
        probed++;
        NSString *name = match[@"name"];
        NSMutableString *responds = [NSMutableString string];
        for (size_t i = 0; i < sizeof(selectors) / sizeof(selectors[0]); i++) {
            if (KRWScanRemoteClassResponds(cls, selectors[i])) {
                [responds appendFormat:@" %s", selectors[i]];
            }
        }
        KRWScanLog(@"class %@ responds:[%@]", name,
                   responds.length ? responds : @" none");
        KRWScanDumpMethodsOfClass(cls, name, summary);
    }

    KRWScanLog(@"=== SpringBoard hosting API scan end tag=%@ images=%lu names=%lu matches=%lu read_failures=%lu strstr=%d summary=[%@] ===",
               tag ?: @"?", (unsigned long)scannedImages,
               (unsigned long)totalNames, (unsigned long)totalMatches,
               (unsigned long)nameReadFailures, useStrstrFallback ? 1 : 0,
               [summary componentsJoinedByString:@", "]);
    if (summary.count) {
        return [summary componentsJoinedByString:@", "];
    }
    return [NSString stringWithFormat:@"no hosting-like classes (images=%lu names=%lu)",
            (unsigned long)scannedImages, (unsigned long)totalNames];
}

// ---------------------------------------------------------------------------
// App-process local enumeration
// ---------------------------------------------------------------------------

static NSUInteger KRWScanAppClassesInImage(const char *imagePath,
                                           NSString *label,
                                           NSMutableArray<NSString *> *summary) {
    NSUInteger matches = 0;
    if (!imagePath) return 0;
    unsigned int count = 0;
    const char **names = objc_copyClassNamesForImage(imagePath, &count);
    if (!names) {
        KRWScanLog(@"app image %@: objc_copyClassNamesForImage nil", label);
        return 0;
    }
    KRWScanLog(@"app image %@: classes=%u", label, count);
    for (unsigned int i = 0; i < count; i++) {
        const char *nameC = names[i];
        if (!nameC) continue;
        NSString *name = [NSString stringWithUTF8String:nameC];
        if (!KRWScanNameMatches(name)) continue;
        NSString *lower = name.lowercaseString;
        BOOL interesting = ([lower containsString:@"accessibilitywindow"] ||
            [lower containsString:@"axuihost"] ||
            [lower containsString:@"hudwindow"] ||
            [lower containsString:@"windowhost"] ||
            [lower containsString:@"passivewindow"] ||
            [lower containsString:@"overlaywindow"] ||
            [lower containsString:@"scenehost"] ||
            [lower containsString:@"displaycontext"] ||
            [lower containsString:@"cacontext"] ||
            [lower containsString:@"contextid"] ||
            ([lower containsString:@"hosting"] &&
             [lower containsString:@"window"]));
        if (!interesting) continue;
        matches++;
        Class cls = NSClassFromString(name);
        NSMutableString *responds = [NSMutableString string];
        if (cls) {
            static const char *const sels[] = {
                "registerWindowWithContextID:atLevel:",
                "unregisterWindowWithContextID:",
                "_beginHostingWindowWithContextID:atLevel:",
                "_endHostingWindowWithContextID:",
                "windowHostingController",
                "attachSceneContext:",
                "initWithCAContextID:level:",
            };
            for (size_t s = 0; s < sizeof(sels) / sizeof(sels[0]); s++) {
                SEL sel = NSSelectorFromString(
                    [NSString stringWithUTF8String:sels[s]]);
                if ([cls instancesRespondToSelector:sel]) {
                    [responds appendFormat:@" %s", sels[s]];
                }
            }
        }
        KRWScanLog(@"app MATCH %@ class=%@ cls=%p responds:[%@]", label, name,
                   cls, responds.length ? responds : @" none");
        [summary addObject:[label stringByAppendingFormat:@":%@", name]];
    }
    free(names);
    return matches;
}

NSString *KRWHostedScanAppHostingAPI(void) {
    NSMutableArray<NSString *> *summary = [NSMutableArray array];
    KRWScanLog(@"=== App hosting API scan begin pid=%d ===", getpid());
    // Load candidate private frameworks (may expose new hosting classes).
    static const char *const frameworks[] = {
        "/System/Library/PrivateFrameworks/AccessibilityUIService.framework/AccessibilityUIService",
        "/System/Library/PrivateFrameworks/AccessibilityUtilities.framework/AccessibilityUtilities",
        "/System/Library/PrivateFrameworks/AccessibilityUIUtilities.framework/AccessibilityUIUtilities",
        "/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices",
        "/System/Library/PrivateFrameworks/SpringBoardUIServices.framework/SpringBoardUIServices",
        "/System/Library/PrivateFrameworks/BackBoardServices.framework/BackBoardServices",
        "/System/Library/PrivateFrameworks/FrontBoardServices.framework/FrontBoardServices",
    };
    for (size_t i = 0; i < sizeof(frameworks) / sizeof(frameworks[0]); i++) {
        void *handle = dlopen(frameworks[i], RTLD_LAZY | RTLD_GLOBAL);
        const char *err = dlerror();
        KRWScanLog(@"app dlopen %s -> handle=%p err=%s",
                   frameworks[i], handle, err ?: "none");
        (void)KRWScanAppClassesInImage(frameworks[i],
                                       [NSString stringWithUTF8String:
                                           [[NSString stringWithUTF8String:frameworks[i]]
                                               lastPathComponent]],
                                       summary);
    }
    // Loaded images in this app.
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t i = 0; i < imageCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *path = [NSString stringWithUTF8String:name];
        if (!path.length) continue;
        if (!([path containsString:@"Accessibility"] ||
              [path containsString:@"SpringBoard"] ||
              [path containsString:@"FrontBoard"] ||
              [path containsString:@"BackBoard"] ||
              [path containsString:@"UIKitCore"] ||
              [path containsString:@"SwiftUI"] ||
              [path containsString:@"WebKit"])) {
            continue;
        }
        KRWScanAppClassesInImage(name, path.lastPathComponent, summary);
    }
    KRWScanLog(@"=== App hosting API scan end matches=%lu summary=[%@] ===",
               (unsigned long)summary.count,
               [summary componentsJoinedByString:@", "]);
    if (summary.count) return [summary componentsJoinedByString:@", "];
    return @"no hosting-like classes in app";
}
