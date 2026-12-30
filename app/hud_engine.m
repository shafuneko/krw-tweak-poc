#import "hud_engine.h"

#import "engine_bridge.h"
#import "engine_log.h"
#import "hud_stage.h"
#import "mcp_server.h"
#import "web_shell.h"

#import <UIKit/UIKit.h>
#import <math.h>
#import <stdatomic.h>

@interface KREHudNativeLoop : NSObject
@property (nonatomic, copy) NSString *loopId;
@property (nonatomic, assign) double intervalMs;
@property (nonatomic, assign) BOOL isJS;
@property (nonatomic, assign) BOOL isTest;
@property (nonatomic, strong) dispatch_source_t timer;
@property (nonatomic, assign) BOOL cancelled;
@property (nonatomic, assign) BOOL busy;
@property (nonatomic, assign) double screenWidth;
@property (nonatomic, assign) double screenHeight;
@property (nonatomic, assign) unsigned long long tick;
@property (nonatomic, assign) unsigned long long completed;
@end

@implementation KREHudNativeLoop
@end

static NSRecursiveLock *gHudEngineLock = nil;
static KREHudStage gHudStage;
static _Atomic BOOL gHudReadyAtomic = NO;
static _Atomic BOOL gHudEnabledAtomic = NO;
static _Atomic BOOL gHudIconVisibleAtomic = NO;
static _Atomic BOOL gHudMenuVisibleAtomic = NO;
static NSString *gHudLastError = nil;
static NSString *gHudWindowClass = @"AXUIPassiveWindow";
static NSInteger gHudWindowLevel = 1000000;
static NSTimeInterval gHudLastCommitAt = 0;
static unsigned gHudLastCommittedPrimitives = 0;
static unsigned long long gHudCommitCount = 0;
static NSMutableDictionary<NSString *, KREHudNativeLoop *> *gHudLoops = nil;
static dispatch_queue_t gHudLoopQueue = nil;
static atomic_uint_fast32_t gHudTestLoopCounter = 0;

static NSRecursiveLock *KREHudLock(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gHudEngineLock = [NSRecursiveLock new];
        gHudEngineLock.name = @"KRWEngine.hud";
        gHudLoops = [NSMutableDictionary dictionary];
        gHudLoopQueue = dispatch_queue_create("com.shafuneko.krwengine.hudloops",
                                              DISPATCH_QUEUE_SERIAL);
        krehud_stage_reset(&gHudStage);
    });
    return gHudEngineLock;
}

static BOOL KREHudFail(NSString **error, NSString *message) {
    if (error) *error = message;
    return NO;
}

static double KREHudClampInterval(double ms, double fallback) {
    if (!isfinite(ms) || ms <= 0) ms = fallback;
    if (ms < 8) ms = 8;
    if (ms > 10000) ms = 10000;
    return ms;
}

static void KREHudLayoutForScreen(double screenWidth, double screenHeight,
                                  double *iconXOut, double *iconYOut,
                                  double *menuXOut, double *menuYOut,
                                  double *menuWOut, double *menuHOut) {
    if (screenWidth <= 100.0) screenWidth = 390.0;
    if (screenHeight <= 100.0) screenHeight = 844.0;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSString *iconPosition = [defaults stringForKey:@"KRWOverlayIconPosition"]
        ?: @"right-center";
    NSString *menuSize = [defaults stringForKey:@"KRWOverlayMenuSize"]
        ?: @"370x420";
    NSString *menuPosition = [defaults stringForKey:@"KRWOverlayMenuPosition"]
        ?: @"center";
    double iconX, iconY;
    if ([iconPosition isEqualToString:@"left-center"]) {
        iconX = 10.0;
        iconY = (screenHeight - 56.0) / 2.0;
    } else if ([iconPosition isEqualToString:@"right-top"]) {
        iconX = screenWidth - 66.0;
        iconY = 120.0;
    } else if ([iconPosition isEqualToString:@"left-top"]) {
        iconX = 10.0;
        iconY = 120.0;
    } else {
        iconX = screenWidth - 66.0;
        iconY = (screenHeight - 56.0) / 2.0;
    }
    if (iconY < 40.0) iconY = 40.0;
    if (iconY + 56.0 > screenHeight - 8.0) {
        iconY = MAX(40.0, screenHeight - 64.0);
    }
    double menuWidth = 370.0, menuHeight = 420.0;
    NSArray<NSString *> *parts = [menuSize componentsSeparatedByString:@"x"];
    if (parts.count == 2) {
        double parsedW = [parts[0] doubleValue];
        double parsedH = [parts[1] doubleValue];
        if (parsedW >= 260.0 && parsedW <= 600.0 &&
            parsedH >= 260.0 && parsedH <= 750.0) {
            menuWidth = parsedW;
            menuHeight = parsedH;
        }
    }
    if (menuWidth > screenWidth - 16.0) menuWidth = screenWidth - 16.0;
    if (menuHeight > screenHeight - 24.0) menuHeight = screenHeight - 24.0;
    double menuX, menuY;
    if ([menuPosition isEqualToString:@"top"]) {
        menuX = (screenWidth - menuWidth) / 2.0;
        menuY = 90.0;
    } else if ([menuPosition isEqualToString:@"bottom"]) {
        menuX = (screenWidth - menuWidth) / 2.0;
        menuY = MAX(20.0, screenHeight - menuHeight - 40.0);
    } else if ([menuPosition isEqualToString:@"top-left"]) {
        menuX = 10.0;
        menuY = 80.0;
    } else if ([menuPosition isEqualToString:@"top-right"]) {
        menuX = MAX(10.0, screenWidth - menuWidth - 10.0);
        menuY = 80.0;
    } else {
        menuX = (screenWidth - menuWidth) / 2.0;
        menuY = (screenHeight - menuHeight) / 2.0;
    }
    if (menuX < 0.0) menuX = 0.0;
    if (menuY < 0.0) menuY = 0.0;
    if (menuX + menuWidth > screenWidth) menuX = screenWidth - menuWidth;
    if (menuY + menuHeight > screenHeight) menuY = screenHeight - menuHeight;
    if (iconXOut) *iconXOut = iconX;
    if (iconYOut) *iconYOut = iconY;
    if (menuXOut) *menuXOut = menuX;
    if (menuYOut) *menuYOut = menuY;
    if (menuWOut) *menuWOut = menuWidth;
    if (menuHOut) *menuHOut = menuHeight;
}

static BOOL KREHudEnsureOverlayServer(NSString **baseURLOut, NSString **error) {
    KREMCPServer *server = [KREMCPServer sharedServer];
    if (!server.running) {
        NSString *startError = nil;
        if (![server startOnPort:8765 error:&startError]) {
            NSString *message = [NSString stringWithFormat:
                @"overlay HTTP server start failed: %@",
                startError ?: @"unknown error"];
            if (error) *error = message;
            KRELogFormat(@"[hud] %@", message);
            return NO;
        }
        KRELogFormat(@"[hud] overlay HTTP server auto-started on %@ (loopback only for /ui and /h5gg)",
            [server loopbackBaseURL]);
    }
    if (baseURLOut) *baseURLOut = [server loopbackBaseURL];
    return YES;
}

static void KREHudScreenSize(double *widthOut, double *heightOut) {
    __block double width = 390.0, height = 844.0;
    void (^read)(void) = ^{
        CGSize size = UIScreen.mainScreen.bounds.size;
        if (size.width > 0 && size.height > 0) {
            width = size.width;
            height = size.height;
        }
    };
    if ([NSThread isMainThread]) {
        read();
    } else {
        dispatch_sync(dispatch_get_main_queue(), read);
    }
    if (widthOut) *widthOut = width;
    if (heightOut) *heightOut = height;
}

BOOL KREHudReady(void) {
    return atomic_load_explicit(&gHudReadyAtomic, memory_order_acquire);
}

BOOL KREHudEnabled(void) {
    return atomic_load_explicit(&gHudEnabledAtomic, memory_order_acquire);
}

static void KREHudSetState(BOOL enabled, BOOL ready) {
    atomic_store_explicit(&gHudEnabledAtomic, enabled ? YES : NO,
                          memory_order_release);
    atomic_store_explicit(&gHudReadyAtomic, ready ? YES : NO,
                          memory_order_release);
}

BOOL KREHudEnable(BOOL enabled, NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        if (enabled && KREHudReady() && KREHudEnabled()) return YES;
        if (!enabled && !KREHudEnabled() && !KREHudReady()) return YES;
        if (!enabled) {
            KREHudStopAllLoops();
        }
        double screenWidth = 0, screenHeight = 0;
        KREHudScreenSize(&screenWidth, &screenHeight);
        NSString *baseURL = nil;
        if (enabled && !KREHudEnsureOverlayServer(&baseURL, error)) {
            KREHudSetState(NO, NO);
            return NO;
        }
        double iconX = 0, iconY = 0, menuX = 0, menuY = 0, menuW = 0, menuH = 0;
        KREHudLayoutForScreen(screenWidth, screenHeight, &iconX, &iconY,
                              &menuX, &menuY, &menuW, &menuH);
        NSString *reason = nil;
        BOOL ok = KREHudApply(nil, enabled ? 1 : 2, screenWidth, screenHeight,
                              baseURL, iconX, iconY, menuX, menuY, menuW,
                              menuH, &reason);
        if (!ok) {
            KREHudSetState(NO, NO);
            gHudLastError = reason ?: (enabled ? @"HUD enable failed"
                                               : @"HUD disable failed");
            KRELogFormat(@"[hud] %@ failed: %@",
                enabled ? @"enable" : @"disable", gHudLastError);
            if (error) *error = gHudLastError;
            return NO;
        }
        if (enabled) {
            KREHudSetState(YES, YES);
            atomic_store_explicit(&gHudIconVisibleAtomic, YES,
                                  memory_order_release);
            atomic_store_explicit(&gHudMenuVisibleAtomic, NO,
                                  memory_order_release);
            gHudLastError = nil;
            KRELogFormat(@"[hud] enabled (HUD=AXUIPassiveWindow level=1000000 screen=%.0fx%.0f icon=KRWEngineIcon menu=KRWEngineMenu hidden base=%@)",
                screenWidth, screenHeight, baseURL ?: @"");
        } else {
            KREHudSetState(NO, NO);
            atomic_store_explicit(&gHudMenuVisibleAtomic, NO,
                                  memory_order_release);
            gHudLastError = nil;
            KRELogWrite(@"[hud] disabled (HUD+EXIT+menu hidden; launcher icon stays)");
        }
        return YES;
    } @finally {
        [lock unlock];
    }
}

void KREHudClearStaging(void) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        krehud_stage_reset(&gHudStage);
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudStageBox(double x, double y, double w, double h, NSString *color,
                    double thickness, BOOL hasThickness) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        return krehud_stage_box(&gHudStage, x, y, w, h,
                                color.UTF8String, thickness,
                                hasThickness ? 1 : 0) != 0;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudStageText(double x, double y, NSString *text, NSString *color,
                     double size, BOOL hasSize) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        return krehud_stage_text(&gHudStage, x, y, text.UTF8String,
                                 color.UTF8String, size,
                                 hasSize ? 1 : 0) != 0;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudStageLine(double x1, double y1, double x2, double y2,
                     NSString *color, double thickness, BOOL hasThickness) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        return krehud_stage_line(&gHudStage, x1, y1, x2, y2,
                                 color.UTF8String, thickness,
                                 hasThickness ? 1 : 0) != 0;
    } @finally {
        [lock unlock];
    }
}

static NSArray<NSDictionary<NSString *, id> *> *
KREHudBuildFrameLocked(void) {
    NSMutableArray<NSDictionary<NSString *, id> *> *primitives =
        [NSMutableArray arrayWithCapacity:gHudStage.accepted];
    for (unsigned i = 0; i < gHudStage.box_count; ++i) {
        const KREHudBox *box = &gHudStage.boxes[i];
        [primitives addObject:@{
            @"kind": @"box",
            @"x": @(box->x), @"y": @(box->y),
            @"w": @(box->w), @"h": @(box->h),
            @"rgba": @(box->rgba), @"thickness": @(box->thickness),
        }];
    }
    for (unsigned i = 0; i < gHudStage.text_count; ++i) {
        const KREHudText *text = &gHudStage.texts[i];
        NSString *string = [[NSString alloc] initWithBytes:text->text
                                                   length:text->text_length
                                                 encoding:NSUTF8StringEncoding];
        if (!string.length) continue;
        [primitives addObject:@{
            @"kind": @"text",
            @"x": @(text->x), @"y": @(text->y),
            @"text": string,
            @"rgba": @(text->rgba), @"size": @(text->size),
        }];
    }
    for (unsigned i = 0; i < gHudStage.line_count; ++i) {
        const KREHudLine *line = &gHudStage.lines[i];
        [primitives addObject:@{
            @"kind": @"line",
            @"x1": @(line->x1), @"y1": @(line->y1),
            @"x2": @(line->x2), @"y2": @(line->y2),
            @"rgba": @(line->rgba), @"thickness": @(line->thickness),
        }];
    }
    return primitives;
}

BOOL KREHudCommit(NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        if (!KREHudReady() || !KREHudEnabled()) {
            gHudLastError = @"HUD is not ready (call h5gg.hud.enable(true) first)";
            return KREHudFail(error, gHudLastError);
        }
        NSArray<NSDictionary<NSString *, id> *> *primitives =
            KREHudBuildFrameLocked();
        double screenWidth = 0, screenHeight = 0;
        KREHudScreenSize(&screenWidth, &screenHeight);
        double iconX = 0, iconY = 0, menuX = 0, menuY = 0, menuW = 0, menuH = 0;
        KREHudLayoutForScreen(screenWidth, screenHeight, &iconX, &iconY,
                              &menuX, &menuY, &menuW, &menuH);
        NSString *reason = nil;
        if (!KREHudApply(primitives, 0, screenWidth, screenHeight, nil,
                         iconX, iconY, menuX, menuY, menuW, menuH,
                         &reason)) {
            gHudLastError = reason ?: @"HUD commit failed";
            KREHudSetState(NO, NO);
            KRELogFormat(@"[hud] commit failed: %@", gHudLastError);
            return KREHudFail(error, gHudLastError);
        }
        gHudLastCommitAt = [[NSDate date] timeIntervalSince1970];
        gHudLastCommittedPrimitives = (unsigned)primitives.count;
        gHudCommitCount++;
        gHudLastError = nil;
        return YES;
    } @finally {
        [lock unlock];
    }
}

static NSArray<NSString *> *KREHudLoopIDsLocked(BOOL jsLoops) {
    NSMutableArray<NSString *> *ids = [NSMutableArray array];
    for (NSString *key in gHudLoops) {
        KREHudNativeLoop *loop = gHudLoops[key];
        if (loop.isJS == jsLoops) [ids addObject:key];
    }
    return ids;
}

NSDictionary<NSString *, id> *KREHudStatus(void) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        return @{
            @"ready": @(KREHudReady()),
            @"enabled": @(KREHudEnabled()),
            @"windowClass": gHudWindowClass ?: @"AXUIPassiveWindow",
            @"windowLevel": @(gHudWindowLevel),
            @"ignoresHitTest": @YES,
            @"staged": @{
                @"boxes": @(gHudStage.box_count),
                @"texts": @(gHudStage.text_count),
                @"lines": @(gHudStage.line_count),
                @"accepted": @(gHudStage.accepted),
                @"dropped": @(gHudStage.dropped),
            },
            @"lastCommittedPrimitives": @(gHudLastCommittedPrimitives),
            @"commitCount": @(gHudCommitCount),
            @"lastCommitAt": @(gHudLastCommitAt),
            @"lastError": gHudLastError ?: @"",
            @"loops": @{
                @"js": KREHudLoopIDsLocked(YES),
                @"native": KREHudLoopIDsLocked(NO),
            },
            @"menuVisible": @(KREHudMenuVisible()),
            @"launcherIcon": @{
                @"visible": @(atomic_load_explicit(
                    &gHudIconVisibleAtomic, memory_order_acquire)),
                @"windowClass": @"UIWindow",
                @"level": @1000002,
                @"size": @"56x56",
            },
            @"menuWindow": @{
                @"visible": @(KREHudMenuVisible()),
                @"windowClass": @"UIWindow",
                @"level": @1000001,
                @"webView": @"WKWebView/UIWebView",
                @"url": @"/ui/index.html",
            },
        };
    } @finally {
        [lock unlock];
    }
}

#pragma mark - Native loops

static NSString *KREHudSanitizedLoopID(NSString *raw) {
    if (![raw isKindOfClass:NSString.class]) return nil;
    NSMutableString *clean = [NSMutableString string];
    NSCharacterSet *allowed = [NSCharacterSet
        characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"];
    for (NSUInteger i = 0; i < raw.length && clean.length < 64; ++i) {
        unichar c = [raw characterAtIndex:i];
        if ([allowed characterIsMember:c]) [clean appendFormat:@"%C", c];
    }
    return clean.length ? [clean copy] : nil;
}

static void KREHudJSLoopFire(KREHudNativeLoop *loop) {
    @synchronized(loop) {
        if (loop.cancelled || loop.busy) return;
        loop.busy = YES;
    }
    NSString *loopId = loop.loopId;
    dispatch_async(dispatch_get_main_queue(), ^{
        KREWebViewController *web = KREGetWebViewController();
        if (!web) {
            @synchronized(loop) { loop.busy = NO; }
            return;
        }
        NSString *code = [NSString stringWithFormat:
            @"(function(){try{var f=(window.__krwHudLoopFns||{})['%@'];if(typeof f==='function')f();}catch(e){try{console.log('hud loop error',e);}catch(_){}}})()",
            loopId];
        [web evaluateJavaScript:code completion:^(id result, NSError *error) {
            unsigned long long completed = 0;
            @synchronized(loop) {
                loop.busy = NO;
                completed = ++loop.completed;
            }
            if (error) {
                KRELogFormat(@"[hud] JS loop %@ error: %@", loopId,
                    error.localizedDescription ?: @"unknown");
                return;
            }
            if (completed == 1 || completed % 150 == 0) {
                UIApplicationState state =
                    UIApplication.sharedApplication.applicationState;
                KRELogFormat(@"[hud] JS loop %@ tick=%llu bg=%d result=%@",
                    loopId, completed,
                    state == UIApplicationStateBackground ? 1 : 0,
                    result ? [result description] : @"nil");
            }
        }];
    });
}

static void KREHudTestLoopFire(KREHudNativeLoop *loop) {
    @synchronized(loop) {
        if (loop.cancelled || loop.busy) return;
        loop.busy = YES;
    }
    double width = loop.screenWidth > 0 ? loop.screenWidth : 390.0;
    double height = loop.screenHeight > 0 ? loop.screenHeight : 844.0;
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        loop.tick++;
        double cx = width / 2.0;
        double cy = height / 2.0;
        double travel = width > 90.0 ? width - 90.0 : 100.0;
        double boxX = 20.0 + fmod((double)(loop.tick * 14), travel);
        double boxY = height * 0.25;
        KREHudClearStaging();
        KREHudStageLine(cx - 12, cy, cx - 4, cy, @"#FFFFFFAA", 1.5, YES);
        KREHudStageLine(cx + 4, cy, cx + 12, cy, @"#FFFFFFAA", 1.5, YES);
        KREHudStageLine(cx, cy - 12, cx, cy - 4, @"#FFFFFFAA", 1.5, YES);
        KREHudStageLine(cx, cy + 4, cx, cy + 12, @"#FFFFFFAA", 1.5, YES);
        KREHudStageBox(boxX, boxY, 56, 96, @"#FF3B30", 1.5, YES);
        KREHudStageBox(boxX, boxY - 8, 56 * (0.35 + 0.65 *
            fmod((double)loop.tick / 24.0, 1.0)), 4, @"#30D158", 1.5, YES);
        KREHudStageText(boxX, boxY - 26, @"KRW HUD TEST", @"#FFFFFF", 12, YES);
        if (loop.tick % 2 == 0) {
            KREHudStageLine(20, height - 30, width - 20, height - 60,
                            @"#FFD60A", 2.0, YES);
        }
        NSString *reason = nil;
        if (!KREHudCommit(&reason)) {
            KRELogFormat(@"[hud] test loop %@ commit failed: %@",
                loop.loopId, reason ?: @"unknown");
        }
    } @finally {
        [lock unlock];
    }
    @synchronized(loop) { loop.busy = NO; }
}

static BOOL KREHudStartLoopInternal(NSString *loopId, double ms, BOOL isJS,
                                    double width, double height,
                                    NSString **error) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        NSString *cleanID = KREHudSanitizedLoopID(loopId);
        if (!cleanID) {
            return KREHudFail(error, @"invalid loop id");
        }
        if (gHudLoops[cleanID]) {
            if (error) *error = nil;
            return YES;
        }
        double interval = KREHudClampInterval(ms, isJS ? 33.0 : 500.0);
        KREHudNativeLoop *loop = [KREHudNativeLoop new];
        loop.loopId = cleanID;
        loop.intervalMs = interval;
        loop.isJS = isJS;
        loop.isTest = !isJS;
        loop.screenWidth = width;
        loop.screenHeight = height;
        dispatch_source_t timer = dispatch_source_create(
            DISPATCH_SOURCE_TYPE_TIMER, 0, 0, gHudLoopQueue);
        uint64_t intervalNs = (uint64_t)(interval * (double)NSEC_PER_MSEC);
        dispatch_source_set_timer(timer,
                                  dispatch_time(DISPATCH_TIME_NOW, intervalNs),
                                  intervalNs, (uint64_t)NSEC_PER_MSEC);
        loop.timer = timer;
        __weak KREHudNativeLoop *weakLoop = loop;
        if (isJS) {
            dispatch_source_set_event_handler(timer, ^{
                KREHudNativeLoop *strongLoop = weakLoop;
                if (strongLoop) KREHudJSLoopFire(strongLoop);
            });
        } else {
            dispatch_source_set_event_handler(timer, ^{
                KREHudNativeLoop *strongLoop = weakLoop;
                if (strongLoop) KREHudTestLoopFire(strongLoop);
            });
        }
        gHudLoops[cleanID] = loop;
        dispatch_resume(timer);
        KRELogFormat(@"[hud] %@ loop %@ started (ms=%.0f)",
            isJS ? @"JS" : @"test", cleanID, interval);
        if (error) *error = nil;
        return YES;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudStartJSLoop(NSString *loopId, double ms, NSString **error) {
    if (error) *error = nil;
    NSString *cleanID = KREHudSanitizedLoopID(loopId);
    if (!cleanID) return KREHudFail(error, @"invalid loop id");
    return KREHudStartLoopInternal(cleanID, ms, YES, 0, 0, error);
}

BOOL KREHudStartTestLoop(double ms, NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        if (!KREHudReady() || !KREHudEnabled()) {
            return KREHudFail(error,
                @"HUD is not enabled (call hud_enable true first)");
        }
        __block double width = 390.0;
        __block double height = 844.0;
        if ([NSThread isMainThread]) {
            CGSize size = UIScreen.mainScreen.bounds.size;
            if (size.width > 0 && size.height > 0) {
                width = size.width;
                height = size.height;
            }
        } else {
            dispatch_sync(dispatch_get_main_queue(), ^{
                CGSize size = UIScreen.mainScreen.bounds.size;
                if (size.width > 0 && size.height > 0) {
                    width = size.width;
                    height = size.height;
                }
            });
        }
        unsigned long long index =
            atomic_fetch_add_explicit(&gHudTestLoopCounter, 1,
                                      memory_order_relaxed) + 1;
        NSString *loopId = [NSString stringWithFormat:@"hudloop-%llu", index];
        return KREHudStartLoopInternal(loopId, ms, NO, width, height, error);
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudShowLauncherIcon(BOOL visible, NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        double screenWidth = 0, screenHeight = 0;
        KREHudScreenSize(&screenWidth, &screenHeight);
        NSString *baseURL = nil;
        if (visible && !KREHudEnsureOverlayServer(&baseURL, error)) {
            return NO;
        }
        double iconX = 0, iconY = 0, menuX = 0, menuY = 0, menuW = 0, menuH = 0;
        KREHudLayoutForScreen(screenWidth, screenHeight, &iconX, &iconY,
                              &menuX, &menuY, &menuW, &menuH);
        NSString *reason = nil;
        if (!KREHudApply(nil, visible ? 3 : 4, screenWidth, screenHeight,
                         baseURL, iconX, iconY, menuX, menuY, menuW, menuH,
                         &reason)) {
            gHudLastError = reason ?: @"launcher icon update failed";
            KRELogFormat(@"[hud] launcher icon %@ failed: %@",
                visible ? @"show" : @"hide", gHudLastError);
            if (error) *error = gHudLastError;
            return NO;
        }
        atomic_store_explicit(&gHudIconVisibleAtomic, visible ? YES : NO,
                              memory_order_release);
        if (!visible) {
            atomic_store_explicit(&gHudMenuVisibleAtomic, NO,
                                  memory_order_release);
        }
        KRELogFormat(@"[hud] launcher icon %@ (KRWEngineIcon level=1000002 size=56x56 screen=%.0fx%.0f base=%@)",
            visible ? @"shown" : @"hidden", screenWidth, screenHeight,
            baseURL ?: @"");
        return YES;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudMenuVisible(void) {
    return atomic_load_explicit(&gHudMenuVisibleAtomic, memory_order_acquire);
}

BOOL KREHudSetMenuVisible(BOOL visible, NSString **error) {
    if (error) *error = nil;
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        if (KREHudMenuVisible() == visible) return YES;
        double screenWidth = 0, screenHeight = 0;
        KREHudScreenSize(&screenWidth, &screenHeight);
        double iconX = 0, iconY = 0, menuX = 0, menuY = 0, menuW = 0, menuH = 0;
        KREHudLayoutForScreen(screenWidth, screenHeight, &iconX, &iconY,
                              &menuX, &menuY, &menuW, &menuH);
        NSString *reason = nil;
        if (!KREHudApply(nil, 5, screenWidth, screenHeight, nil,
                         iconX, iconY, menuX, menuY, menuW, menuH,
                         &reason)) {
            gHudLastError = reason ?: @"menu toggle failed";
            KRELogFormat(@"[hud] menu %@ failed: %@",
                visible ? @"open" : @"close", gHudLastError);
            if (error) *error = gHudLastError;
            return NO;
        }
        atomic_store_explicit(&gHudMenuVisibleAtomic, visible ? YES : NO,
                              memory_order_release);
        KRELogFormat(@"[hud] menu %@ (KRWEngineMenu level=1000001)",
            visible ? @"opened" : @"closed");
        return YES;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudToggleMenu(NSString **error) {
    return KREHudSetMenuVisible(!KREHudMenuVisible(), error);
}

static BOOL KREHudApplySimpleAction(NSInteger action, BOOL requireServer,
                                   NSString **error) {
    if (error) *error = nil;
    double screenWidth = 0, screenHeight = 0;
    KREHudScreenSize(&screenWidth, &screenHeight);
    NSString *baseURL = nil;
    if (requireServer && !KREHudEnsureOverlayServer(&baseURL, error)) {
        return NO;
    }
    double iconX = 0, iconY = 0, menuX = 0, menuY = 0, menuW = 0, menuH = 0;
    KREHudLayoutForScreen(screenWidth, screenHeight, &iconX, &iconY,
                          &menuX, &menuY, &menuW, &menuH);
    NSString *reason = nil;
    if (!KREHudApply(nil, action, screenWidth, screenHeight, baseURL,
                     iconX, iconY, menuX, menuY, menuW, menuH, &reason)) {
        gHudLastError = reason ?: @"overlay action failed";
        KRELogFormat(@"[hud] overlay action %ld failed: %@", (long)action,
                     gHudLastError);
        if (error) *error = gHudLastError;
        return NO;
    }
    return YES;
}

BOOL KREHudShowConfirmMenu(NSString **error) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        if (!KREHudApplySimpleAction(6, YES, error)) return NO;
        KRELogWrite(@"[hud] long-press confirm menu shown (Respring / End overlay / Cancel)");
        return YES;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudHideConfirmMenu(NSString **error) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        if (!KREHudApplySimpleAction(7, NO, error)) return NO;
        KRELogWrite(@"[hud] long-press confirm menu hidden");
        return YES;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudRespring(NSString **error) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        if (!KREHudApplySimpleAction(8, NO, error)) return NO;
        KRELogWrite(@"[hud] respring requested via overlay confirm menu");
        return YES;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudOverlayExit(NSString **error) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        KREHudStopAllLoops();
        if (!KREHudApplySimpleAction(9, NO, error)) return NO;
        KREHudSetState(NO, NO);
        atomic_store_explicit(&gHudIconVisibleAtomic, NO,
                              memory_order_release);
        atomic_store_explicit(&gHudMenuVisibleAtomic, NO,
                              memory_order_release);
        KRELogWrite(@"[hud] overlay ended (HUD/EXIT/icon/menu/confirm hidden; KRW remains active until Stop in app)");
        return YES;
    } @finally {
        [lock unlock];
    }
}

BOOL KREHudConfirmAction(NSString *action, NSString **error) {
    if (error) *error = nil;
    NSString *normalized = [action isKindOfClass:NSString.class] ?
        action.lowercaseString : @"";
    if ([normalized isEqualToString:@"respring"]) {
        return KREHudRespring(error);
    }
    if ([normalized isEqualToString:@"exit"] ||
        [normalized isEqualToString:@"overlay-exit"] ||
        [normalized isEqualToString:@"end"]) {
        return KREHudOverlayExit(error);
    }
    if ([normalized isEqualToString:@"cancel"] ||
        normalized.length == 0) {
        return KREHudHideConfirmMenu(error);
    }
    if (error) *error = [NSString stringWithFormat:
        @"unknown confirm action: %@", action ?: @""];
    return NO;
}

BOOL KREHudStopLoop(NSString *loopId) {
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        NSArray<NSString *> *keys = nil;
        if (loopId.length) {
            NSString *cleanID = KREHudSanitizedLoopID(loopId);
            keys = (cleanID && gHudLoops[cleanID]) ? @[cleanID] : @[];
        } else {
            keys = gHudLoops.allKeys;
        }
        for (NSString *key in keys) {
            KREHudNativeLoop *loop = gHudLoops[key];
            @synchronized(loop) {
                loop.cancelled = YES;
            }
            if (loop.timer) dispatch_source_cancel(loop.timer);
            [gHudLoops removeObjectForKey:key];
        }
        if (keys.count) {
            KRELogFormat(@"[hud] stopped %lu loop(s)", (unsigned long)keys.count);
        }
        return keys.count > 0;
    } @finally {
        [lock unlock];
    }
}

void KREHudStopAllLoops(void) {
    (void)KREHudStopLoop(nil);
}

void KREHudResetForStop(void) {
    KREHudStopAllLoops();
    NSRecursiveLock *lock = KREHudLock();
    [lock lock];
    @try {
        KREHudSetState(NO, NO);
        atomic_store_explicit(&gHudMenuVisibleAtomic, NO,
                              memory_order_release);
        krehud_stage_reset(&gHudStage);
        gHudLastError = @"KRW stopped";
    } @finally {
        [lock unlock];
    }
}
