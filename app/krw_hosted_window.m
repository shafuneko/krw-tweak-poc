// krw_hosted_window.m
//
// Local side of the Hosted Window Test: a UIWindow subclass rendered by this
// app process whose CAContext id (_contextId) is registered with SpringBoard's
// SBSAccessibilityWindowHostingController (see cyanide_minimal_bridge.m).
//
// Reference: TrollSpeed sources/HUDMainWindow.mm and
// sources/HUDMainApplicationDelegate.mm:
//   + (BOOL)_isSystemWindow { return YES; }
//   - (BOOL)_isWindowServerHostingManaged { return NO; }
//   - (BOOL)_ignoresHitTest { return ...; }
//   unsigned int _contextId = [window _contextId];
//   double windowLevel = 10000010.0;
//
// We deliberately do not override _isSecure / _shouldCreateContextAsSecure
// (TrollSpeed returns YES for both and carries com.apple.QuartzCore.secure-mode;
// this app has no such entitlement, so a normal non-secure context is safer).
// _ignoresHitTest returns YES so the overlay never steals touches from the
// app's own UI (Stop button etc.).

#import "krw_hosted_window.h"
#import "cyanide_minimal.h"

#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <dispatch/dispatch.h>
#import <string.h>

@interface KRWHostedTestWindow : UIWindow
@end

@implementation KRWHostedTestWindow

// Same private overrides as TrollSpeed's HUDMainWindow (passthrough mode for
// _ignoresHitTest). _isWindowServerHostingManaged = NO is what makes UIKit
// give the window its own CAContext/_contextId that can be hosted elsewhere
// instead of being composited as part of this app's WindowServer scene.
+ (BOOL)_isSystemWindow { return YES; }
- (BOOL)_isWindowServerHostingManaged { return NO; }
- (BOOL)_ignoresHitTest { return YES; }

@end

static KRWHostedTestWindow *gHostedWindow = nil;
static UIWindow *gPreviousKeyWindow = nil;
static UIViewController *gRootController = nil;
static UILabel *gTickLabel = nil;
static UILabel *gStatusLabel = nil;
static NSTimer *gTickTimer = nil;
static unsigned int gContextId = 0;
static unsigned long gTickCount = 0;
static BOOL gVisible = NO;

static long KRWHostedAppState(void) {
    return (long)[UIApplication sharedApplication].applicationState;
}

static NSString *KRWHostedAppStateName(long state) {
    switch (state) {
        case UIApplicationStateActive: return @"active";
        case UIApplicationStateInactive: return @"inactive";
        case UIApplicationStateBackground: return @"background";
    }
    return @"unknown";
}

static double KRWHostedBackgroundTimeRemaining(void) {
    return (double)[UIApplication sharedApplication].backgroundTimeRemaining;
}

static unsigned int KRWHostedReadContextId(UIWindow *window) {
    if (!window) return 0;
    SEL ctxSel = NSSelectorFromString(@"_contextId");
    if (![window respondsToSelector:ctxSel]) return 0;
    IMP imp = [window methodForSelector:ctxSel];
    if (!imp) return 0;
    unsigned int (*fn)(id, SEL) = (unsigned int (*)(id, SEL))imp;
    return fn(window, ctxSel);
}

unsigned int KRWHostedWindowShow(void) {
    if (![NSThread isMainThread]) {
        KRECyanideMinimalLogLine(@"[hosted] local show REFUSED: not on main thread");
        return 0;
    }

    if (gTickTimer) {
        [gTickTimer invalidate];
        gTickTimer = nil;
    }
    if (gHostedWindow) {
        gHostedWindow.hidden = YES;
        gHostedWindow = nil;
    }
    gPreviousKeyWindow = nil;
    gRootController = nil;
    gTickLabel = nil;
    gStatusLabel = nil;
    gContextId = 0;
    gTickCount = 0;
    gVisible = NO;

    UIApplication *app = [UIApplication sharedApplication];
    NSSet<UIScene *> *scenes = app.connectedScenes;
    UIWindowScene *scene = nil;
    NSMutableString *sceneDesc = [NSMutableString string];
    for (UIScene *s in scenes) {
        if (sceneDesc.length) [sceneDesc appendString:@", "];
        [sceneDesc appendFormat:@"%@(%ld)", NSStringFromClass(s.class),
                               (long)s.activationState];
        if ([s isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)s;
            if (!scene || ws.activationState == UISceneActivationStateForegroundActive) {
                scene = ws;
            }
        }
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] local step1 main_thread=1 app_state=%ld(%@) connected_scenes=%lu [%@]",
        KRWHostedAppState(), KRWHostedAppStateName(KRWHostedAppState()),
        (unsigned long)scenes.count, sceneDesc]);
    if (!scene) {
        KRECyanideMinimalLogLine(@"[hosted] local FAILED: no UIWindowScene in connectedScenes");
        return 0;
    }

    UIWindow *previousKey = nil;
    for (UIWindow *w in scene.windows) {
        if (w.isKeyWindow) {
            previousKey = w;
            break;
        }
    }
    gPreviousKeyWindow = previousKey;

    CGRect bounds = [scene.coordinateSpace bounds];
    if (CGRectIsEmpty(bounds)) {
        bounds = [UIScreen mainScreen].bounds;
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] local step2 scene=%@ activation=%ld bounds=@(%.0f,%.0f %.0fx%.0f) previous_key_window=%@",
        NSStringFromClass(scene.class), (long)scene.activationState,
        bounds.origin.x, bounds.origin.y, bounds.size.width, bounds.size.height,
        previousKey ? NSStringFromClass(previousKey.class) : @"nil"]);

    KRWHostedTestWindow *window = [[KRWHostedTestWindow alloc] initWithWindowScene:scene];
    window.frame = bounds;
    window.windowLevel = 10000010.0;
    window.backgroundColor = [UIColor clearColor];
    window.opaque = NO;

    UIViewController *root = [[UIViewController alloc] init];
    root.view.backgroundColor = [UIColor clearColor];
    root.view.userInteractionEnabled = NO;
    window.rootViewController = root;
    gRootController = root;

    const CGFloat panelSize = 140.0;
    CGRect panelFrame = CGRectMake(12.0, 96.0, panelSize, panelSize);
    UIView *panel = [[UIView alloc] initWithFrame:panelFrame];
    panel.backgroundColor = [UIColor colorWithRed:0.28 green:0.95 blue:0.36 alpha:1.0];
    panel.layer.cornerRadius = 14.0;
    panel.clipsToBounds = YES;
    panel.userInteractionEnabled = NO;
    [root.view addSubview:panel];

    gTickLabel = [[UILabel alloc] initWithFrame:CGRectMake(6.0, 16.0, panelSize - 12.0, 52.0)];
    gTickLabel.backgroundColor = [UIColor clearColor];
    gTickLabel.textColor = [UIColor blackColor];
    gTickLabel.font = [UIFont monospacedDigitSystemFontOfSize:17.0
                                                   weight:UIFontWeightBold];
    gTickLabel.textAlignment = NSTextAlignmentCenter;
    gTickLabel.numberOfLines = 1;
    gTickLabel.adjustsFontSizeToFitWidth = YES;
    gTickLabel.minimumScaleFactor = 0.6;
    gTickLabel.text = @"KRW HOSTED #0";
    [panel addSubview:gTickLabel];

    gStatusLabel = [[UILabel alloc] initWithFrame:CGRectMake(6.0, 70.0, panelSize - 12.0, 60.0)];
    gStatusLabel.backgroundColor = [UIColor clearColor];
    gStatusLabel.textColor = [UIColor colorWithWhite:0.08 alpha:1.0];
    gStatusLabel.font = [UIFont monospacedSystemFontOfSize:10.0
                                                  weight:UIFontWeightMedium];
    gStatusLabel.textAlignment = NSTextAlignmentCenter;
    gStatusLabel.numberOfLines = 4;
    gStatusLabel.text = @"ctx pending\nSpringBoard: —";
    [panel addSubview:gStatusLabel];

    gHostedWindow = window;
    [window setHidden:NO];
    [window makeKeyAndVisible];

    SEL ctxSel = NSSelectorFromString(@"_contextId");
    BOOL respondsCtx = [window respondsToSelector:ctxSel] ? YES : NO;
    unsigned int ctx = KRWHostedReadContextId(window);
    if (ctx == 0) {
        // Second read after the window has been ordered in; harmless if still 0.
        ctx = KRWHostedReadContextId(window);
    }
    gContextId = ctx;

    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] local step3 window=%@ frame=@(%.0f,%.0f %.0fx%.0f) window_level=%.1f hidden=%d key=%d responds_contextId=%d _contextId=0x%08x panel=@(%.0f,%.0f %.0fx%.0f) panel_color=bright_green",
        NSStringFromClass(window.class),
        window.frame.origin.x, window.frame.origin.y,
        window.frame.size.width, window.frame.size.height,
        window.windowLevel, window.hidden ? 1 : 0, window.isKeyWindow ? 1 : 0,
        respondsCtx, ctx,
        panelFrame.origin.x, panelFrame.origin.y,
        panelFrame.size.width, panelFrame.size.height]);

    if (ctx == 0) {
        KRECyanideMinimalLogLine(@"[hosted] local WARNING: _contextId returned 0 (class window still shown; scheduling a 0.25 s retry log)");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(250 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            if (!gHostedWindow) return;
            unsigned int retry = KRWHostedReadContextId(gHostedWindow);
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] local step3b retry _contextId=0x%08x", retry]);
            if (retry && gContextId == 0) {
                gContextId = retry;
                if (gStatusLabel && gContextId) {
                    gStatusLabel.text = [NSString stringWithFormat:
                        @"ctx 0x%08x\nregister skipped (initial 0)", retry];
                }
            }
        });
    }

    gStatusLabel.text = [NSString stringWithFormat:
        @"ctx 0x%08x\nSpringBoard: registering…", ctx];

    gTickTimer = [NSTimer timerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *timer) {
        (void)timer;
        if (!gHostedWindow) return;
        gTickCount++;
        gTickLabel.text = [NSString stringWithFormat:@"KRW HOSTED #%lu",
                           gTickCount];
        long appState = KRWHostedAppState();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] tick #%lu app_state=%ld(%@) window_hidden=%d ctx=0x%08x bg_time_remaining=%.1f",
            gTickCount, appState, KRWHostedAppStateName(appState),
            gHostedWindow.hidden ? 1 : 0, gContextId,
            KRWHostedBackgroundTimeRemaining()]);
    }];
    [[NSRunLoop mainRunLoop] addTimer:gTickTimer forMode:NSRunLoopCommonModes];
    gVisible = YES;

    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] local step4 timer=on interval=1.0s(common_modes) tick_label=\"KRW HOSTED #0\" visible=1 ctx=0x%08x app_state=%ld(%@)",
        gContextId, KRWHostedAppState(), KRWHostedAppStateName(KRWHostedAppState())]);

    return gContextId;
}

void KRWHostedWindowHide(void) {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{
            KRWHostedWindowHide();
        });
        return;
    }
    if (!gHostedWindow) {
        gVisible = NO;
        KRECyanideMinimalLogLine(@"[hosted] local hide: no window exists (nothing to hide)");
        return;
    }
    if (gTickTimer) {
        [gTickTimer invalidate];
        gTickTimer = nil;
    }
    gVisible = NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] local hide: ctx=0x%08x tick_count=%lu was_hidden=%d app_state=%ld(%@)",
        gContextId, gTickCount, gHostedWindow.hidden ? 1 : 0,
        KRWHostedAppState(), KRWHostedAppStateName(KRWHostedAppState())]);
    gHostedWindow.hidden = YES;
    if (gStatusLabel) {
        gStatusLabel.text = [NSString stringWithFormat:
            @"ctx 0x%08x\nstopped locally (hidden=YES)", gContextId];
    }
    if (gPreviousKeyWindow && !gPreviousKeyWindow.isHidden) {
        [gPreviousKeyWindow makeKeyWindow];
        KRECyanideMinimalLogLine(@"[hosted] local hide: previous key window restored");
    } else {
        KRECyanideMinimalLogLine(@"[hosted] local hide: previous key window unavailable (skip restore)");
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] local hide done: hidden=%d timer=off tick_count=%lu ctx=0x%08x app_state=%ld(%@) (window object kept alive; CAContext not destroyed)",
        gHostedWindow.hidden ? 1 : 0, gTickCount, gContextId,
        KRWHostedAppState(), KRWHostedAppStateName(KRWHostedAppState())]);
}

void KRWHostedWindowSetStatus(NSString *status) {
    if (!status.length) return;
    NSString *copy = [status copy];
    void (^apply)(void) = ^{
        if (!gHostedWindow || !gStatusLabel) return;
        gStatusLabel.text = [copy stringByAppendingString:[NSString stringWithFormat:
            @"\nticks %lu", gTickCount]];
    };
    if ([NSThread isMainThread]) {
        apply();
    } else {
        dispatch_async(dispatch_get_main_queue(), apply);
    }
}

BOOL KRWHostedWindowIsVisible(void) {
    return gVisible ? YES : NO;
}

unsigned int KRWHostedWindowContextId(void) {
    return gContextId;
}

unsigned long KRWHostedWindowTickCount(void) {
    return gTickCount;
}

NSString *KRWHostedWindowSummary(void) {
    if (!gHostedWindow) return @"no local window";
    return [NSString stringWithFormat:
        @"visible=%d hidden=%d ctx=0x%08x ticks=%lu level=%.1f app_state=%ld(%@)",
        gVisible ? 1 : 0, gHostedWindow.hidden ? 1 : 0, gContextId,
        gTickCount, gHostedWindow.windowLevel,
        KRWHostedAppState(), KRWHostedAppStateName(KRWHostedAppState())];
}
