// cyanide_minimal_bridge.m
//
// Minimal M1/M1.5 test harness for the fully vendored Cyanide beta-7 stack:
//   1. kernel_session_start()  — Cyanide's own Terminus offsets / krw_init /
//      target_profile / kaslr / kutils / ksafe path (krw-engine is NOT linked).
//   2. ONE-SHOT RemoteCall tests. Every test follows Cyanide's own non-live
//      pattern: open the SpringBoard session, enable Cyanide's live main-loop
//      pump (remote_call_set_live_main_loop_pump(true, 25)) so SpringBoard
//      stays responsive while parked, run at most one operation, turn the
//      pump off and STOP the session immediately. The session is never left
//      held after the result.
//      On iPhone18,3 / 24B156 the session is Cyanide's Duo general session
//      (TerminusDuoGeneralSessionStartWithLogger); the TaskRop
//      init_remote_call("SpringBoard", false) path is the non-Duo fallback.
//
// Why the pump and one-shot: the Duo general session parks SpringBoard's main
// thread. The vendored Duo code has a hold budget (12 s) / release break (3 s)
// / hard limit (45 s); without the live main-loop pump the 2026-12-30 21:15
// device run became extremely heavy/frozen (the owner turned the screen off
// with the power button -> TARGET_GONE held_s=75.3). Cyanide's SettingsViewController
// enables remote_call_set_live_main_loop_pump(true, 25) while a local Duo
// session is open so SpringBoard's main run loop runs in 25 ms slices between
// remote calls. This harness enables the same pump right after init, disables
// it before stop, and still stops the session immediately after the test like
// Cyanide's non-live run and its Duo r_* self-test (start -> calls -> stop).
//
// Duo worker is one connection per app process (TerminusDuoSessionUsedUp()):
// after a session is started and stopped, the same app process cannot start a
// second one. Each one-shot test therefore consumes the single session of the
// app launch; the UI tells the owner to force-quit and reopen for the next step.
//
// All Cyanide printf/log_user output is routed by LogTextView.h's printf macro
// into log_write(), which writes + fsyncs both Documents logs immediately.

#import "cyanide_minimal.h"
#import "krw_entitlement.h"
#import "krw_hosting_scan.h"
#import "krw_hosted_window.h"
#import "krw_hud_http_server.h"

#import "../vendor/cyanide/Cyanide/kexploit/kernel_session.h"
#import "../vendor/cyanide/Cyanide/kexploit/krw.h"
#import "../vendor/cyanide/Cyanide/kexploit/ksafe.h"
#import "../vendor/cyanide/Cyanide/kexploit/kutils.h"
#import "../vendor/cyanide/Cyanide/kexploit/offsets.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_backend.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_duo_selftest.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_sbx.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/duo_milestone.h"
#import "../vendor/cyanide/Cyanide/TaskRop/RemoteCall.h"
#import "../vendor/cyanide/Cyanide/tweaks/remote_objc.h"

#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <errno.h>
#import <signal.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <time.h>
#import <unistd.h>

typedef NS_ENUM(NSInteger, KRECyanideOneShotStep) {
    KRECyanideOneShotStepInitStop = 0,
    KRECyanideOneShotStepGetpid,
    KRECyanideOneShotStepMemory,
    KRECyanideOneShotStepAppWindows,
    KRECyanideOneShotStepViewSetTag,
    KRECyanideOneShotStepProcessInfo,
    KRECyanideOneShotStepHoldPump,
    KRECyanideOneShotStepBatch2c2f,
    KRECyanideOneShotStepInjectTweak,
    KRECyanideOneShotStepHostedWindow,
    KRECyanideOneShotStepSpringBoardWindow,
    KRECyanideOneShotStepSpringBoardWebView,
    KRECyanideOneShotStepSpringBoardWebViewNoHold,
    KRECyanideOneShotStepSpringBoardHUDCleanup,
    KRECyanideOneShotStepSpringBoardH5GGOverlay,
    KRECyanideOneShotStepSpringBoardInteractiveMenu,
};

// SpringBoard-side state kept for the Hosted Window Test (keep-session mode):
// the SBSAccessibilityWindowHostingController instance and context id, so the
// Stop button can call unregisterWindowWithContextID: while the Duo session is
// still open. Only touched from the single work-queue session thread.
static uint64_t gKRWHostedCtrl = 0;
static unsigned int gKRWHostedContextId = 0;
static unsigned int gKRWHostedContextId2 = 0;
static int gKRWHostedCtrlPID = 0;
// Fallback backend when the SpringBoardServices client class is unavailable
// or its registration is not confirmed by the server: call SpringBoard's
// SBAccessibilityWindowHostingControllerServer directly
// (_beginHostingWindowWithContextID:atLevel: on main thread).
static uint64_t gKRWHostedServerObj = 0;
static BOOL gKRWHostedUseDirectServer = NO;

// SpringBoard-owned test windows created by Test A (kept alive in SpringBoard
// until Stop/cleanup hides and releases them on SpringBoard's main thread).
static uint64_t gKRWSBTestWindow1 = 0;
static uint64_t gKRWSBTestWindow2 = 0;
static uint64_t gKRWSBWebViewWindow = 0;
static uint64_t gKRWSBWebView = 0;
// Rotation support: the SpringBoard window gets a plain UIViewController as
// rootViewController (so UIKit rotates it with the windowScene), the WKWebView
// + its scrollView are pinned to window.bounds with flexible autoresizing, and
// the WebContent page reports innerWidth/innerHeight via /resize beacons.
static uint64_t gKRWSBWebViewRootVC = 0;
static BOOL gKRWSBWebViewRootVCSet = NO;
static long gKRWSBSceneOrientation = -1;
static long gKRWSBControllerMask = -1;
static NSString *gKRWSBWindowBoundsText = @"";
static NSString *gKRWSBWebViewFrameText = @"";
static BOOL gKRWSBWebViewShown = NO;
static BOOL gKRWSBWebViewLightHTML = NO;
static BOOL gKRWSBWebViewNoHold = NO;
static double gKRWSBWebViewAutoHideSeconds = 0.0;
// H5GG overlay mode (loadRequest from the app loopback HTTP server). When
// gKRWSBWebViewOverlayPath is non-nil, KRECyanideRunSpringBoardWebViewOp loads
// http://127.0.0.1:<port><gKRWSBWebViewOverlayPath> with loadRequest: instead
// of loadHTMLString:. Test C/C2 keep gKRWSBWebViewOverlayPath == nil.
static NSString *gKRWSBWebViewOverlayPath = nil;
static NSString *gKRWSBOverlayPath = nil;
static NSString *gKRWSBOverlayPage = nil;
static NSString *gKRWSBOverlayURL = nil;
static BOOL gKRWSBOverlayHoldSession = NO;
static BOOL gKRWSBOverlayLoadRequestOK = NO;
// Interactive floating icon + interactive menu window mode (page="menu"):
// one Duo session creates (a) passive full-screen transparent HUD window,
// (b) small interactive AXUIActiveWindow icon (UIButton target=menuWindow,
// action=makeKeyAndVisible probe-selected), and (c) initially hidden
// interactive AXUIActiveWindow menu with a userInteractionEnabled WKWebView
// and a native X close UIButton (target=menuWindow, action=setHidden:).
static uint64_t gKRWSBIconWindow = 0;
static uint64_t gKRWSBIconRootVC = 0;
static uint64_t gKRWSBIconButton = 0;
static uint64_t gKRWSBMenuWindow = 0;
static uint64_t gKRWSBMenuRootVC = 0;
static uint64_t gKRWSBMenuWebView = 0;
static uint64_t gKRWSBMenuCloseButton = 0;
static uint64_t gKRWSBInteractiveHudWindow = 0;
static uint64_t gKRWSBInteractiveHudWebView = 0;
static NSString *gKRWSBInteractiveMenuPath = nil;
static NSString *gKRWSBInteractiveHudPath = nil;
static NSString *gKRWSBInteractiveTarget = @"Game";
static NSString *gKRWSBInteractiveShowSelector = @"";
static NSString *gKRWSBInteractiveMenuURL = @"";
static NSString *gKRWSBInteractiveHudURL = @"";
static BOOL gKRWSBInteractiveHoldSession = NO;
static BOOL gKRWSBInteractiveIconShown = NO;
static BOOL gKRWSBInteractiveMenuHiddenInitial = YES;
static BOOL gKRWSBInteractiveProbeMakeKeyAndVisible = NO;
static BOOL gKRWSBInteractiveProbeOrderFront = NO;
static BOOL gKRWSBInteractiveProbeOrderFrontArg = NO;
static BOOL gKRWSBInteractiveProbeSetHidden = NO;
static BOOL gKRWSBInteractiveMenuLoadOK = NO;
static BOOL gKRWSBInteractiveIconWindowShown = NO;
static BOOL gKRWSBIconImageLoaded = NO;
static unsigned int gKRWSBHUDCleanupHiddenCount = 0;

// Test A result cache copied into the one-shot result dictionary.
static BOOL gKRWSBReg1OK = NO, gKRWSBReg2OK = NO;
static BOOL gKRWSBWin1Shown = NO, gKRWSBWin2Shown = NO;
static unsigned int gKRWSBContext1 = 0, gKRWSBContext2 = 0;
static long gKRWSBInfo1ClientCount = -1, gKRWSBInfo2ClientCount = -1;
static BOOL gKRWSBInfo1ClientHas = NO, gKRWSBInfo2ClientHas = NO;
static BOOL gKRWSBInfo1ServerHas = NO, gKRWSBInfo2ServerHas = NO;
static long gKRWSBInfo1SceneCount = -1, gKRWSBInfo2SceneCount = -1;
static BOOL gKRWSBInfo1SceneActive = NO, gKRWSBInfo2SceneActive = NO;
static BOOL gKRWSBInfo1SceneValid = NO, gKRWSBInfo2SceneValid = NO;
static uint64_t gKRWSBInfo1ScenePtr = 0, gKRWSBInfo2ScenePtr = 0;
// True after a clean Stop / Cleanup Exploit (safe_to_close_app) until the next
// successful kernel_session_start. Reported as kernel_stopped so the UI can
// show "STOPPED — safe to close" when Stop was issued from MCP.
static BOOL gKRECyanideStoppedCleanly = NO;

static NSString *KRECyanideHex(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
}

// Reads a CGRect-returning selector on SpringBoard's main thread (e.g.
// -bounds / -frame) through remote_objc's NSInvocation struct-return helper.
static BOOL KRECyanideRemoteRectMain(uint64_t obj, const char *selName,
                                     CGRect *out) {
    if (!out || !r_is_objc_ptr(obj) || !selName) return NO;
    CGRect rect;
    memset(&rect, 0, sizeof(rect));
    if (!r_msg2_main_struct_ret(obj, selName, &rect, sizeof(rect),
                                NULL, 0, NULL, 0, NULL, 0, NULL, 0)) {
        return NO;
    }
    *out = rect;
    return YES;
}

static NSString *KRECyanideRectText(CGRect rect) {
    return [NSString stringWithFormat:@"(%.0f,%.0f %.0fx%.0f)",
        rect.origin.x, rect.origin.y, rect.size.width, rect.size.height];
}

// --- Interactive floating icon + menu window helpers (one Duo session) -----
// These build native SpringBoard objects (AXUIActiveWindow / UIButton /
// WKWebView) whose target/action callbacks run inside SpringBoard after the
// Duo session has stopped, so the icon can open the menu and the X button can
// hide it without any RemoteCall.
static uint64_t KRECyanideRemoteColorFromCIString(NSString *ciColor);

static uint64_t KRECyanideRemoteRetainNow(uint64_t object) {
    if (!r_is_objc_ptr(object)) return 0;
    uint64_t retainSel = r_sel("retain");
    if (!retainSel) return 0;
    uint64_t retained = r_msg(object, retainSel, 0, 0, 0, 0);
    if (!r_last_call_ok() || !r_is_objc_ptr(retained)) return 0;
    return retained;
}

static BOOL KRECyanideProbeRespondsMain(uint64_t object, const char *selName) {
    if (!r_is_objc_ptr(object) || !selName) return NO;
    uint64_t sel = r_sel(selName);
    if (!sel) return NO;
    uint64_t result = r_msg2_main(object, "respondsToSelector:", sel,
                                  0, 0, 0, 0);
    if (!(r_last_main_ok() ? YES : NO)) return NO;
    return (result & 0xff) != 0 ? YES : NO;
}

// Creates a retained NSValue holding a CGRect in SpringBoard via
// +[NSValue valueWithBytes:objCType:] (the 16 struct bytes live in remote
// malloc'd memory). Caller releases it with r_release().
static uint64_t KRECyanideRemoteNSValueRect(CGRect rect) {
    uint64_t buffer = r_dlsym_call(R_TIMEOUT, "malloc", 16,
                                   0, 0, 0, 0, 0, 0, 0);
    if (!buffer || !r_last_call_ok()) return 0;
    double values[4] = {rect.origin.x, rect.origin.y,
                        rect.size.width, rect.size.height};
    if (!remote_write(buffer, values, sizeof(values))) {
        (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    uint64_t typeString = r_nsstr_retained(
        "{CGRect={CGPoint=dd}{CGSize=dd}}");
    if (!typeString) {
        (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    uint64_t typePtr = r_msg2(typeString, "UTF8String", 0, 0, 0, 0);
    uint64_t value = 0;
    if (r_last_call_ok() && typePtr != 0) {
        uint64_t nsValueClass = r_class("NSValue");
        uint64_t valueSel = r_sel("valueWithBytes:objCType:");
        if (nsValueClass && valueSel) {
            value = r_msg(nsValueClass, valueSel, buffer, typePtr, 0, 0);
        }
    }
    uint64_t retained = (value && r_last_call_ok()) ?
        KRECyanideRemoteRetainNow(value) : 0;
    (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
    r_release(typeString);
    return retained;
}

static BOOL KRECyanideSetFrameKVC(uint64_t object, CGRect frame) {
    if (!r_is_objc_ptr(object)) return NO;
    uint64_t rectValue = KRECyanideRemoteNSValueRect(frame);
    if (!rectValue) return NO;
    uint64_t frameKey = r_nsstr_retained("frame");
    BOOL ok = NO;
    if (frameKey) {
        (void)r_msg2_main(object, "setValue:forKey:", rectValue, frameKey,
                          0, 0);
        ok = r_last_main_ok() ? YES : NO;
        r_release(frameKey);
    }
    r_release(rectValue);
    return ok;
}

static BOOL KRECyanideSetWindowLevelKVC(uint64_t window, long long level) {
    if (!r_is_objc_ptr(window)) return NO;
    uint64_t numberClass = r_class("NSNumber");
    if (!numberClass) return NO;
    uint64_t alloc = r_msg2(numberClass, "alloc", 0, 0, 0, 0);
    uint64_t number = alloc ? r_msg2(alloc, "initWithLongLong:",
                                     (uint64_t)level, 0, 0, 0) : 0;
    if (!number) return NO;
    uint64_t key = r_nsstr_retained("windowLevel");
    BOOL ok = NO;
    if (key) {
        (void)r_msg2_main(window, "setValue:forKey:", number, key, 0, 0);
        ok = r_last_main_ok() ? YES : NO;
        r_release(key);
    }
    r_release(number);
    return ok;
}

static uint64_t KRECyanideCreateActiveWindow(uint64_t cls, uint64_t scene,
                                             CGRect frame, long long level,
                                             NSString *ciColor) {
    if (!r_is_objc_ptr(cls) || !r_is_objc_ptr(scene)) return 0;
    uint64_t alloc = r_msg2_main(cls, "alloc", 0, 0, 0, 0);
    if (!r_is_objc_ptr(alloc) || !(r_last_main_ok() ? YES : NO)) return 0;
    uint64_t window = r_msg2_main(alloc, "initWithWindowScene:", scene,
                                  0, 0, 0);
    if (!(r_last_main_ok() ? YES : NO)) window = 0;
    if (!r_is_objc_ptr(window)) return 0;
    BOOL frameOK = KRECyanideSetFrameKVC(window, frame);
    BOOL levelOK = level != 0 ?
        KRECyanideSetWindowLevelKVC(window, level) : YES;
    uint64_t clear = r_msg2(r_class("UIColor"), "clearColor", 0, 0, 0, 0);
    BOOL bgOK = NO;
    if (ciColor.length) {
        uint64_t bg = KRECyanideRemoteColorFromCIString(ciColor);
        if (bg) {
            (void)r_msg2_main(window, "setBackgroundColor:", bg, 0, 0, 0);
            bgOK = r_last_main_ok() ? YES : NO;
        }
    } else if (clear) {
        (void)r_msg2_main(window, "setBackgroundColor:", clear, 0, 0, 0);
        bgOK = r_last_main_ok() ? YES : NO;
    }
    (void)r_msg2_main(window, "setOpaque:", 0, 0, 0, 0);
    BOOL opaqueOK = r_last_main_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] active window created win=0x%llx class=0x%llx frame=%@ level=%lld frame_kvc_ok=%d level_kvc_ok=%d bg_ok=%d opaque_ok=%d",
        (unsigned long long)window, (unsigned long long)cls,
        KRECyanideRectText(frame), level, frameOK ? 1 : 0,
        levelOK ? 1 : 0, bgOK ? 1 : 0, opaqueOK ? 1 : 0]);
    return window;
}

static BOOL KRECyanideInstallRootVC(uint64_t window, BOOL allowInteraction,
                                    uint64_t *vcOut, uint64_t *superviewOut) {
    if (vcOut) *vcOut = 0;
    if (superviewOut) *superviewOut = window;
    if (!r_is_objc_ptr(window)) return NO;
    uint64_t vcCls = r_class("UIViewController");
    if (!r_is_objc_ptr(vcCls)) return NO;
    uint64_t alloc = r_msg2_main(vcCls, "alloc", 0, 0, 0, 0);
    if (!r_is_objc_ptr(alloc) || !(r_last_main_ok() ? YES : NO)) return NO;
    uint64_t vc = r_msg2_main(alloc, "init", 0, 0, 0, 0);
    if (!(r_last_main_ok() ? YES : NO)) vc = 0;
    if (!r_is_objc_ptr(vc)) return NO;
    uint64_t clear = r_msg2(r_class("UIColor"), "clearColor", 0, 0, 0, 0);
    uint64_t view = r_msg2_main(vc, "view", 0, 0, 0, 0);
    if (r_is_objc_ptr(view)) {
        if (clear) {
            (void)r_msg2_main(view, "setBackgroundColor:", clear, 0, 0, 0);
        }
        (void)r_msg2_main(view, "setOpaque:", 0, 0, 0, 0);
        if (!allowInteraction) {
            (void)r_msg2_main(view, "setUserInteractionEnabled:", 0, 0, 0, 0);
        }
        (void)r_msg2_main(view, "setAutoresizingMask:", 18, 0, 0, 0);
    }
    (void)r_msg2_main(window, "setRootViewController:", vc, 0, 0, 0);
    BOOL setOK = r_last_main_ok() ? YES : NO;
    if (!setOK) {
        (void)r_msg2_main(vc, "release", 0, 0, 0, 0);
        return NO;
    }
    if (vcOut) *vcOut = vc;
    if (superviewOut && r_is_objc_ptr(view)) *superviewOut = view;
    return YES;
}

static uint64_t KRECyanideCreateButton(CGRect frame, NSString *title,
                                       NSString *bgCI, double radius,
                                       double borderWidth, NSString *borderCI) {
    uint64_t cls = r_class("UIButton");
    if (!r_is_objc_ptr(cls)) return 0;
    uint64_t alloc = r_msg2_main(cls, "alloc", 0, 0, 0, 0);
    if (!r_is_objc_ptr(alloc) || !(r_last_main_ok() ? YES : NO)) return 0;
    uint64_t button = r_msg2_main_raw(alloc, "initWithFrame:",
                                      &frame, sizeof(frame),
                                      NULL, 0, NULL, 0, NULL, 0);
    if (!(r_last_main_ok() ? YES : NO)) button = 0;
    if (!r_is_objc_ptr(button)) return 0;
    if (title.length) {
        uint64_t titleStr = r_nsstr_retained(title.UTF8String ?: "");
        if (titleStr) {
            (void)r_msg2_main(button, "setTitle:forState:", titleStr, 0, 0, 0);
            r_release(titleStr);
        }
        uint64_t white = r_msg2(r_class("UIColor"), "whiteColor", 0, 0, 0, 0);
        if (white) {
            (void)r_msg2_main(button, "setTitleColor:forState:", white,
                              0, 0, 0);
        }
    }
    if (bgCI.length) {
        uint64_t bg = KRECyanideRemoteColorFromCIString(bgCI);
        if (bg) {
            (void)r_msg2_main(button, "setBackgroundColor:", bg, 0, 0, 0);
        }
    }
    uint64_t layer = r_msg2_main(button, "layer", 0, 0, 0, 0);
    if (r_is_objc_ptr(layer)) {
        if (radius > 0.0) {
            double value = radius;
            (void)r_msg2_main_raw(layer, "setCornerRadius:", &value,
                                  sizeof(value), NULL, 0, NULL, 0, NULL, 0);
        }
        if (borderWidth > 0.0) {
            double value = borderWidth;
            (void)r_msg2_main_raw(layer, "setBorderWidth:", &value,
                                  sizeof(value), NULL, 0, NULL, 0, NULL, 0);
        }
        if (borderCI.length) {
            uint64_t border = KRECyanideRemoteColorFromCIString(borderCI);
            uint64_t cg = border ? r_msg2(border, "CGColor", 0, 0, 0, 0) : 0;
            if (cg) {
                (void)r_msg2_main(layer, "setBorderColor:", cg, 0, 0, 0);
            }
        }
        (void)r_msg2_main(layer, "setMasksToBounds:", 1, 0, 0, 0);
    }
    return button;
}

// Loads the bundled H5GG icon (icon_50.png, 50x50 derived from upstream
// icon.png; falls back to icon.png) into SpringBoard without depending on
// SpringBoard's filesystem/network access: read the PNG in this app process,
// copy the bytes into remote malloc'd memory via remote_write (only ~5 KB),
// build NSData dataWithBytes:length: + UIImage imageWithData:, and return a
// retained UIImage (0 on failure).
static uint64_t KRECyanideLoadRemoteIconImage(unsigned short port) {
    (void)port;
    NSString *path = [[NSBundle mainBundle] pathForResource:@"icon_50"
                                                     ofType:@"png"];
    if (!path.length) {
        path = [[NSBundle mainBundle] pathForResource:@"icon" ofType:@"png"];
    }
    if (!path.length) return 0;
    NSData *iconData = [NSData dataWithContentsOfFile:path];
    if (!iconData.length || iconData.length > 1024 * 1024) return 0;
    uint64_t buffer = r_dlsym_call(R_TIMEOUT, "malloc",
                                   (uint64_t)iconData.length,
                                   0, 0, 0, 0, 0, 0, 0);
    if (!buffer || !r_last_call_ok()) return 0;
    if (!remote_write(buffer, iconData.bytes, iconData.length)) {
        (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    uint64_t data = r_msg2(r_class("NSData"), "dataWithBytes:length:",
                           buffer, (uint64_t)iconData.length, 0, 0);
    (void)r_dlsym_call(R_TIMEOUT, "free", buffer, 0, 0, 0, 0, 0, 0, 0);
    if (!r_is_objc_ptr(data)) return 0;
    uint64_t retainedData = KRECyanideRemoteRetainNow(data);
    if (!retainedData) return 0;
    uint64_t image = r_msg2(r_class("UIImage"), "imageWithData:",
                            retainedData, 0, 0, 0);
    uint64_t retainedImage = r_is_objc_ptr(image) ?
        KRECyanideRemoteRetainNow(image) : 0;
    r_release(retainedData);
    return retainedImage;
}

// Cheap readiness probe (no kernel round-trip): backend active + KRW
// primitive flagged ready. kernel_session_ready() additionally performs a
// validation kernel read, so it must not be polled from the UI timer or
// called per eval_js bridge call.
static BOOL KRECyanideKernelReadyCheap(void) {
    // g_kernel_base is written after a successful start and cleared by
    // kernel_session_shutdown; reading it takes no lock (unlike krw_is_ready,
    // whose lock is held for the whole kernel_session_start/shutdown).
    return (terminus_backend_is_active() && g_kernel_base != 0) ? YES : NO;
}

static uint64_t KRECyanideNowNs(void) {
    return (uint64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static NSString *KRECyanideSysctlString(const char *name) {
    char buffer[256] = {0};
    size_t size = sizeof(buffer) - 1;
    if (!name || sysctlbyname(name, buffer, &size, NULL, 0) != 0) return @"?";
    return [NSString stringWithUTF8String:buffer] ?: @"?";
}

static void KRECyanideLogOffsets(void) {
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[offsets] t1sz_boot=%llu smr_base=%llu | thread_t_tro=0x%x thread_ro_proc=0x%x thread_ro_task=0x%x options=0x%x machine_flags=0x%x kstackptr=0x%x cpu_data=0x%x rop_pid=0x%x jop_pid=0x%x mutex=0x%x ctid=0x%x ast=0x%x exc_reason=0x%x exc_type=0x%x exc_code=0x%x task_threads=0x%x task_itk_space=0x%x task_exc_guard=0x%x task_map=0x%x proc_pid=0x%x proc_ro=0x%x proc_ro_task=0x%x proc_ro_ucred=0x%x proc_name=0x%x arm_kernel_saved_state_sp=0x%x ipc_space_table=0x%x ipc_entry_object=0x%x sizeof_ipc_entry=0x%x ipc_port_kobject=0x%x",
        (unsigned long long)t1sz_boot, (unsigned long long)smr_base,
        off_thread_t_tro, off_thread_ro_tro_proc, off_thread_ro_tro_task,
        off_thread_options, off_thread_machine_flags,
        off_thread_machine_kstackptr, off_thread_machine_cpu_data,
        off_thread_machine_rop_pid, off_thread_machine_jop_pid,
        off_thread_mutex_lck_mtx_data, off_thread_ctid, off_thread_ast,
        off_thread_mach_exc_info_os_reason,
        off_thread_mach_exc_info_exception_type,
        off_thread_mach_exc_info_code, off_task_threads_next,
        off_task_itk_space, off_task_task_exc_guard, off_task_map,
        off_proc_p_pid, off_proc_p_proc_ro, off_proc_ro_pr_task,
        off_proc_ro_p_ucred, off_proc_p_name, off_arm_kernel_saved_state_sp,
        off_ipc_space_is_table, off_ipc_entry_ie_object, sizeof_ipc_entry,
        off_ipc_port_ip_kobject]);
}

// Records the state that RemoteCall init depends on: kernel base/slide, the
// MTE decision made by Cyanide (gKernelUsesMTE / device_has_mte), target
// profile, ksafe availability, target process and the full offset table.
// Read-only: this only reads globals and logs them, it never rewrites tags.
static void KRECyanideLogInitState(NSString *phase) {
    BOOL ready = kernel_session_ready() ? YES : NO;
    uint64_t base = 0, slide = 0;
    if (ready) {
        KRWInfo info = krw_info();
        base = info.kernelBase;
        slide = info.kernelSlide;
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] %@: target=SpringBoard useMigFilterBypass=false kernel_ready=%d kernel_base=%@ kernel_slide=%@ gKernelUsesMTE=%d device_has_mte=%d profile=%@ ksafe=%d remote_call_pid=%d local_state=%d t1sz_boot=%llu smr_base=%llu",
        phase,
        ready ? 1 : 0,
        KRECyanideHex(base), KRECyanideHex(slide),
        gKernelUsesMTE ? 1 : 0, device_has_mte() ? 1 : 0,
        @(terminus_backend_profile_name() ?: "?"),
        ksafe_available() ? 1 : 0,
        remote_call_current_pid(),
        remote_call_has_local_state() ? 1 : 0,
        (unsigned long long)t1sz_boot, (unsigned long long)smr_base]);
    KRECyanideLogOffsets();
}

// Lifecycle state of the Duo/RemoteCall session. Logged before start, after
// start, after stop and from the +30 s / +60 s post-stop checks so the device
// log shows that the session was released and is not held.
static void KRECyanideLogSessionState(NSString *phase) {
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] %@: duo_active=%d duo_mgr_active=%d remote_call_duo=%d local_state=%d remote_call_pid=%d used_up=%d cleanup_requires_reboot=%d reopen_suffices=%d loss=%d",
        phase,
        TerminusDuoGeneralSessionActive() ? 1 : 0,
        krw_duo_general_session_active() ? 1 : 0,
        remote_call_duo_session_active() ? 1 : 0,
        remote_call_has_local_state() ? 1 : 0,
        remote_call_current_pid(),
        TerminusDuoSessionUsedUp() ? 1 : 0,
        TerminusDuoCleanupRequiresReboot() ? 1 : 0,
        TerminusDuoCleanupReopenSuffices() ? 1 : 0,
        (int)krw_duo_general_session_loss()]);
}

static BOOL KRECyanideProcessAlive(pid_t pid) {
    if (pid <= 1) return NO;
    errno = 0;
    int result = kill(pid, 0);
    if (result == 0) return YES;
    // EPERM means the process exists but belongs to another sandbox/uid.
    return errno == EPERM;
}

static NSString *KRECyanideStepName(KRECyanideOneShotStep step) {
    switch (step) {
        case KRECyanideOneShotStepInitStop: return @"init-stop";
        case KRECyanideOneShotStepGetpid: return @"getpid";
        case KRECyanideOneShotStepMemory: return @"malloc-write-read-free";
        case KRECyanideOneShotStepAppWindows: return @"sharedApplication-windows";
        case KRECyanideOneShotStepViewSetTag: return @"UIView-setTag";
        case KRECyanideOneShotStepProcessInfo: return @"NSProcessInfo-processIdentifier";
        case KRECyanideOneShotStepHoldPump: return @"hold-20s-live-pump";
        case KRECyanideOneShotStepBatch2c2f: return @"batch-2c-2f";
        case KRECyanideOneShotStepInjectTweak: return @"inject-tweak-all-variants";
        case KRECyanideOneShotStepHostedWindow: return @"hosted-window-register";
        case KRECyanideOneShotStepSpringBoardWindow: return @"springboard-window-test-A";
        case KRECyanideOneShotStepSpringBoardWebView: return @"springboard-webview-test-C";
        case KRECyanideOneShotStepSpringBoardWebViewNoHold: return @"springboard-webview-test-C2-no-hold";
        case KRECyanideOneShotStepSpringBoardHUDCleanup: return @"springboard-hud-cleanup";
        case KRECyanideOneShotStepSpringBoardH5GGOverlay: return @"springboard-h5gg-overlay";
        case KRECyanideOneShotStepSpringBoardInteractiveMenu: return @"springboard-interactive-menu";
    }
    return @"unknown";
}

// Cyanide defines this in its SettingsViewController (launchd persistent-helper
// install path). The minimal M1 build never installs a helper; terminus_backend.m
// only references it from terminus_backend_transition_to_helper(), which is not
// used by kernel_session_start()/Duo session start.
bool terminus_backend_install_helper_with_handoff(bool handoff) {
    (void)handoff;
    KRECyanideMinimalLogLine(@"[compat] terminus_backend_install_helper_with_handoff: not supported in minimal M1 build");
    return false;
}

NSDictionary<NSString *, id> *KRECyanideMinimalKernelStart(void) {
    NSString *machine = KRECyanideSysctlString("hw.machine");
    NSString *version = KRECyanideSysctlString("kern.osproductversion");
    NSString *build = KRECyanideSysctlString("kern.osversion");
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] === kernel_session_start begin: %@ / iOS %@ (%@) ===",
        machine, version, build]);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] terminus_backend_target_supported=%d profile=%@ (before offsets_init)",
        terminus_backend_target_supported() ? 1 : 0,
        @(terminus_backend_profile_name() ?: "?")]);

    int rc = kernel_session_start();
    BOOL ready = kernel_session_ready() ? YES : NO;
    BOOL active = terminus_backend_is_active() ? YES : NO;
    uint64_t base = 0, slide = 0;
    if (ready) {
        KRWInfo info = krw_info();
        base = info.kernelBase;
        slide = info.kernelSlide;
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] kernel_session_start rc=%d kernel_ready=%d backend_active=%d ksafe=%d profile=%@",
        rc, ready ? 1 : 0, active ? 1 : 0,
        ksafe_available() ? 1 : 0,
        @(terminus_backend_profile_name() ?: "?")]);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] kernel_base=%@ kernel_slide=%@ (carrier details in [KRW] lines above)",
        KRECyanideHex(base), KRECyanideHex(slide)]);
    KRECyanideLogOffsets();
    if (ready) {
        NSString *layoutError = nil;
        BOOL layoutOK = TerminusDynamicLayoutSelfTest(&layoutError);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M0] TerminusDynamicLayoutSelfTest=%d error=%@ (read-only; no handler/dispatch)",
            layoutOK ? 1 : 0, layoutError ?: @"none"]);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] === kernel_session_start end: rc=%d ready=%d ===",
        rc, ready ? 1 : 0]);
    if (rc == 0 && ready) gKRECyanideStoppedCleanly = NO;

    return @{
        @"rc": @(rc),
        @"ok": @(rc == 0 && ready),
        @"kernel_ready": @(ready),
        @"backend_active": @(active),
        @"kernel_base": KRECyanideHex(base),
        @"kernel_slide": KRECyanideHex(slide),
        @"profile": @(terminus_backend_profile_name() ?: "?"),
        @"machine": machine,
        @"version": version,
        @"build": build,
    };
}

#pragma mark - RemoteCall session start / stop (Cyanide paths)

// Opens the SpringBoard RemoteCall session exactly as Cyanide beta-7 does on
// this target: Duo general session when supported, else TaskRop
// init_remote_call("SpringBoard", false). No remote operation is performed
// here beyond what Cyanide's own start routine does internally.
static BOOL KRECyanideStartRemoteSession(BOOL *usedDuoOut,
                                         NSString **pathOut,
                                         NSString **errorOut) {
    if (!kernel_session_ready()) {
        KRECyanideMinimalLogLine(@"[M1] refused: kernel_session_ready()=0; run Step 1 (kernel_session_start) first");
        if (errorOut) *errorOut = @"kernel_session_ready() is false";
        return NO;
    }
    BOOL duoSupported = TerminusDuoRemoteCallSupported() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] kernel_ready=1 ksafe=%d profile=%@ target_supported=%d | TerminusDuoRemoteCallSupported=%d springboard_session_supported=%d krw_duo_supported=%d usedUp=%d",
        ksafe_available() ? 1 : 0,
        @(terminus_backend_profile_name() ?: "?"),
        terminus_backend_target_supported() ? 1 : 0,
        duoSupported ? 1 : 0,
        terminus_backend_springboard_session_supported() ? 1 : 0,
        krw_duo_remotecall_milestone_is_supported() ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0]);
    KRECyanideLogInitState(@"pre-init state");
    KRECyanideLogSessionState(@"pre-init session state");

    if (duoSupported) {
        if (usedDuoOut) *usedDuoOut = YES;
        if (pathOut) *pathOut = @"terminus-duo-general-session";
        KRECyanideMinimalLogLine(@"[M1] path=terminus-duo-general-session (Cyanide beta-7 actual 42-bit Duo path; TaskRop init_remote_call is the non-Duo fallback and is NOT called)");
        NSString *duoError = nil;
        BOOL started = TerminusDuoGeneralSessionStartWithLogger(
            ^(NSString *line) {
                if (line.length) {
                    KRECyanideMinimalLogLine([@"[duo] "
                        stringByAppendingString:line]);
                }
            }, &duoError);
        BOOL duoActive = krw_duo_general_session_active() ? YES : NO;
        BOOL rcSessionActive = remote_call_duo_session_active() ? YES : NO;
        BOOL localState = remote_call_has_local_state() ? YES : NO;
        pid_t duoPID = krw_duo_general_session_pid();
        uint64_t duoGeneration = krw_duo_general_session_generation();
        int rcPID = remote_call_current_pid();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] TerminusDuoGeneralSessionStart=%d error=%@ duoSessionActive=%d remoteCallDuoActive=%d localState=%d duoPID=%d generation=%llu remote_call_pid=%d",
            started ? 1 : 0, duoError ?: @"none", duoActive ? 1 : 0,
            rcSessionActive ? 1 : 0, localState ? 1 : 0, duoPID,
            (unsigned long long)duoGeneration, rcPID]);
        if (started) {
            // Cyanide's local Duo session lets SpringBoard's main run loop run
            // between remote calls while a session is open
            // (SettingsViewController settings_terminus_live_pump_refresh uses
            // remote_call_set_live_main_loop_pump(needed, 25)). Enable it right
            // after init so the target stays responsive for the short hold and
            // the device does not freeze while the thread is parked.
            remote_call_set_live_main_loop_pump(true, 25);
            KRECyanideMinimalLogLine(@"[M1] live_main_loop_pump=on slice_ms=25 (remote_call_set_live_main_loop_pump(true,25) right after init; Cyanide live-pump behavior)");
        }
        if (!started) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M1] Duo session start FAILED (no session was opened): usedUp=%d cleanup_requires_reboot=%d",
                TerminusDuoSessionUsedUp() ? 1 : 0,
                TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
            if (errorOut) *errorOut = duoError.length ? duoError :
                @"TerminusDuoGeneralSessionStart failed";
        }
        return started;
    }

    // Non-Duo fallback: TaskRop init_remote_call, matching Cyanide's
    // SettingsViewController attempt settings (3 target threads, 5s then 12s).
    if (usedDuoOut) *usedDuoOut = NO;
    if (pathOut) *pathOut = @"taskrop-init_remote_call";
    KRECyanideMinimalLogLine(@"[M1] path=taskrop init_remote_call(\"SpringBoard\", false) fallback (Duo not supported on this target)");
    remote_call_set_next_init_target_threads("SpringBoard", 3);
    int rc = -1;
    int timeoutMS = 5000;
    for (int attempt = 1; attempt <= 2; ++attempt) {
        timeoutMS = (attempt == 1) ? 5000 : 12000;
        rc = init_remote_call_with_first_exception_timeout("SpringBoard", false,
                                                           timeoutMS);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] init_remote_call attempt %d/2 timeout_ms=%d rc=%d",
            attempt, timeoutMS, rc]);
        if (rc == 0) break;
        if (attempt < 2) usleep(500000);
    }
    RemoteCallInitFailure failure = remote_call_last_init_failure();
    const char *failureDesc = remote_call_init_failure_description(failure);
    NSString *failureText = failureDesc ?
        [NSString stringWithUTF8String:failureDesc] : @"";
    BOOL hasState = remote_call_has_local_state() ? YES : NO;
    int remotePID = remote_call_current_pid();
    uint64_t generation = remote_call_current_process_generation();
    BOOL lastOK = remote_call_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] TaskRop init result rc=%d failure=%llu (%@) failure_pid=%u local_state=%d target_pid=%d generation=%llu last_call_ok=%d",
        rc, (unsigned long long)failure, failureText,
        remote_call_last_init_failure_pid(), hasState ? 1 : 0,
        remotePID, (unsigned long long)generation, lastOK ? 1 : 0]);
    if (rc != 0) {
        if (errorOut) *errorOut = failureText.length ? failureText :
            [NSString stringWithFormat:@"init_remote_call rc=%d", rc];
        return NO;
    }
    return YES;
}

// Stops the Duo general session immediately. TerminusDuoGeneralSessionStop()
// brings the session thread back to RCRunDuoRemoteCall cleanup, which restores
// SpringBoard's thread state / exception handler and machine flags. Returns YES
// when the session is fully inactive and no reboot latch was set.
static BOOL KRECyanideStopDuoSession(int *rcOut) {
    // Turn the live pump off before releasing the session (Cyanide refreshes it
    // to OFF whenever no live tweak needs it).
    remote_call_set_live_main_loop_pump(false, 25);
    KRECyanideMinimalLogLine(@"[M1] live_main_loop_pump=off requested slice_ms=25 before stop");
    KRECyanideMinimalLogLine(@"[M1] STOP begin: TerminusDuoGeneralSessionStop()");
    TerminusDuoGeneralSessionStop();
    BOOL inactive = !TerminusDuoGeneralSessionActive() &&
                    !krw_duo_general_session_active() &&
                    !remote_call_duo_session_active() &&
                    !remote_call_has_local_state();
    BOOL requiresReboot = TerminusDuoCleanupRequiresReboot() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] STOP done: duoActive=%d duoMgrActive=%d remoteCallDuo=%d localState=%d usedUp=%d requiresReboot=%d reopenSuffices=%d loss=%d",
        TerminusDuoGeneralSessionActive() ? 1 : 0,
        krw_duo_general_session_active() ? 1 : 0,
        remote_call_duo_session_active() ? 1 : 0,
        remote_call_has_local_state() ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0,
        requiresReboot ? 1 : 0,
        TerminusDuoCleanupReopenSuffices() ? 1 : 0,
        (int)krw_duo_general_session_loss()]);
    if (rcOut) *rcOut = (inactive && !requiresReboot) ? 0 : -1;
    return inactive && !requiresReboot;
}

static BOOL KRECyanideStopTaskRopSession(int *rcOut) {
    KRECyanideMinimalLogLine(@"[M1] STOP begin: destroy_remote_call()");
    int rc = destroy_remote_call();
    BOOL inactive = !remote_call_has_local_state();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] STOP done: destroy_remote_call rc=%d localState=%d remote_call_pid=%d",
        rc, remote_call_has_local_state() ? 1 : 0,
        remote_call_current_pid()]);
    if (rcOut) *rcOut = rc;
    return rc == 0 && inactive;
}

#pragma mark - One-shot operations (run inside the short-lived session)

static void KRECyanideRunGetpidOp(BOOL *okOut, NSString **detailOut) {
    pid_t expected = krw_duo_general_session_pid();
    if (expected <= 1) expected = remote_call_current_pid();
    uint64_t remotePid = do_remote_call_stable(5, "getpid",
                                               0, 0, 0, 0, 0, 0, 0, 0);
    BOOL callOK = remote_call_last_call_ok() ? YES : NO;
    BOOL match = callOK && remotePid != 0 && (pid_t)remotePid == expected;
    if (okOut) *okOut = match;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"getpid=%llu expected_pid=%d match=%d call_ok=%d",
        (unsigned long long)remotePid, (int)expected,
        match ? 1 : 0, callOK ? 1 : 0];
}

static void KRECyanideRunMemoryOp(BOOL *okOut, NSString **detailOut) {
    uint64_t buffer = do_remote_call_stable(5, "malloc",
                                            0x40, 0, 0, 0, 0, 0, 0, 0);
    BOOL mallocOK = (buffer != 0) && remote_call_last_call_ok();
    BOOL writeOK = NO, readOK = NO, match = NO, freeOK = NO;
    uint64_t freeRet = 0;
    if (buffer) {
        uint8_t pattern[0x40];
        uint8_t readback[0x40];
        memset(pattern, 0x5a, sizeof(pattern));
        memset(readback, 0xcc, sizeof(readback));
        writeOK = remote_write(buffer, pattern, sizeof(pattern)) ? YES : NO;
        readOK = remote_read(buffer, readback, sizeof(readback)) ? YES : NO;
        match = (readOK && memcmp(pattern, readback, sizeof(pattern)) == 0) ? YES : NO;
        freeRet = do_remote_call_stable(5, "free", buffer,
                                        0, 0, 0, 0, 0, 0, 0);
        freeOK = remote_call_last_call_ok() ? YES : NO;
    }
    BOOL ok = mallocOK && writeOK && readOK && match && freeOK;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"malloc=0x%llx malloc_ok=%d write_ok=%d read_ok=%d pattern_match=%d free_ok=%d free_ret=0x%llx",
        (unsigned long long)buffer, mallocOK ? 1 : 0,
        writeOK ? 1 : 0, readOK ? 1 : 0, match ? 1 : 0,
        freeOK ? 1 : 0, (unsigned long long)freeRet];
}

static void KRECyanideRunAppWindowsOp(BOOL *okOut, NSString **detailOut) {
    // Follow Cyanide's own tweak pattern: UIApplication queries on SpringBoard's
    // main thread (r_msg2_main), using the unmodified remote_objc bridge.
    uint64_t cls = r_class("UIApplication");
    BOOL clsOK = cls != 0;
    uint64_t app = cls ? r_msg2_main(cls, "sharedApplication", 0, 0, 0, 0) : 0;
    BOOL appOK = (app != 0) && r_last_main_ok();
    uint64_t windows = app ? r_msg2_main(app, "windows", 0, 0, 0, 0) : 0;
    BOOL windowsOK = (windows != 0) && r_last_main_ok();
    uint64_t count = 0;
    BOOL countOK = NO;
    if (windows) {
        // remote_objc notes -windows / -subviews must be read on main; keep the
        // follow-up queries on main as well.
        count = r_msg2_main(windows, "count", 0, 0, 0, 0);
        countOK = r_last_main_ok() ? YES : NO;
    }
    uint64_t nsArrayCls = windows ? r_class("NSArray") : 0;
    BOOL isArrayOK = NO;
    if (windows && nsArrayCls) {
        uint64_t v = r_msg2_main(windows, "isKindOfClass:", nsArrayCls,
                                 0, 0, 0);
        isArrayOK = r_last_main_ok() && ((v & 0xff) != 0);
    }
    uint64_t first = windows ? r_msg2_main(windows, "firstObject",
                                           0, 0, 0, 0) : 0;
    BOOL firstOK = (first != 0) && r_last_main_ok();
    uint64_t uiWindowCls = first ? r_class("UIWindow") : 0;
    BOOL firstIsWindow = NO;
    if (first && uiWindowCls) {
        uint64_t v = r_msg2_main(first, "isKindOfClass:", uiWindowCls,
                                 0, 0, 0);
        firstIsWindow = r_last_main_ok() && ((v & 0xff) != 0);
    }
    BOOL ok = clsOK && appOK && windowsOK && countOK && count > 0 && isArrayOK;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"UIApplication=0x%llx sharedApplication=0x%llx windows=0x%llx window_count=%llu isArray=%d firstObject=0x%llx firstIsUIWindow=%d ok=%d/%d/%d/%d/%d",
        (unsigned long long)cls, (unsigned long long)app,
        (unsigned long long)windows, (unsigned long long)count,
        isArrayOK ? 1 : 0, (unsigned long long)first,
        firstIsWindow ? 1 : 0,
        clsOK ? 1 : 0, appOK ? 1 : 0, windowsOK ? 1 : 0,
        countOK ? 1 : 0, isArrayOK ? 1 : 0];
}

static void KRECyanideRunViewSetTagOp(BOOL *okOut, NSString **detailOut) {
    uint64_t cls = r_class("UIView");
    uint64_t view = 0;
    BOOL allocOK = NO, initOK = NO, setOK = NO, tagOK = NO, releaseOK = NO;
    uint64_t tag = 0;
    if (cls) {
        uint64_t alloc = r_msg2_main(cls, "alloc", 0, 0, 0, 0);
        allocOK = (alloc != 0) && r_last_main_ok();
        if (alloc) {
            view = r_msg2_main(alloc, "init", 0, 0, 0, 0);
            initOK = (view != 0) && r_last_main_ok();
        }
    }
    if (view) {
        r_msg2_main(view, "setTag:", 1337, 0, 0, 0);
        setOK = r_last_main_ok() ? YES : NO;
        tag = r_msg2(view, "tag", 0, 0, 0, 0);
        tagOK = r_last_call_ok() && (tag & 0xffffffffULL) == 1337;
        // Release on SpringBoard's main thread (never deallocate a UIView on
        // the worker thread).
        r_msg2_main(view, "release", 0, 0, 0, 0);
        releaseOK = r_last_main_ok() ? YES : NO;
    }
    BOOL ok = (cls != 0) && allocOK && initOK && setOK && tagOK && releaseOK;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"UIView=0x%llx view=0x%llx alloc_ok=%d init_ok=%d setTag_ok=%d tag=%llu tag_ok=%d release_ok=%d",
        (unsigned long long)cls, (unsigned long long)view,
        allocOK ? 1 : 0, initOK ? 1 : 0, setOK ? 1 : 0,
        (unsigned long long)tag, tagOK ? 1 : 0, releaseOK ? 1 : 0];
}

static void KRECyanideRunProcessInfoOp(BOOL *okOut, NSString **detailOut) {
    pid_t expected = krw_duo_general_session_pid();
    if (expected <= 1) expected = remote_call_current_pid();
    uint64_t cls = r_class("NSProcessInfo");
    uint64_t info = cls ? r_msg2(cls, "processInfo", 0, 0, 0, 0) : 0;
    BOOL infoOK = (info != 0) && r_last_call_ok();
    uint64_t pid = info ? r_msg2(info, "processIdentifier", 0, 0, 0, 0) : 0;
    BOOL pidCallOK = r_last_call_ok() ? YES : NO;
    BOOL match = infoOK && pidCallOK && (pid & 0xffffffffULL) == (uint64_t)expected;
    BOOL ok = (cls != 0) && infoOK && pidCallOK && match;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"NSProcessInfo=0x%llx processInfo=0x%llx processIdentifier=%llu expected_pid=%d call_ok=%d match=%d",
        (unsigned long long)cls, (unsigned long long)info,
        (unsigned long long)pid, (int)expected,
        pidCallOK ? 1 : 0, match ? 1 : 0];
}

// Runs 2c-2f inside one session: getpid -> malloc/write/read/free ->
// UIApplication.sharedApplication/windows/isKindOfClass: ->
// UIView alloc/init/setTag:1337/tag/release -> NSProcessInfo processIdentifier.
// Every step is logged even when an earlier step fails; the caller always
// stops the session immediately afterwards.
static void KRECyanideRunBatch2c2fOp(BOOL *okOut, NSString **detailOut) {
    BOOL getpidOK = NO;
    NSString *getpidDetail = nil;
    KRECyanideRunGetpidOp(&getpidOK, &getpidDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=1/5 getpid ok=%d detail=%@",
        getpidOK ? 1 : 0, getpidDetail ?: @""]);

    BOOL memoryOK = NO;
    NSString *memoryDetail = nil;
    KRECyanideRunMemoryOp(&memoryOK, &memoryDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=2/5 malloc/write/read/free ok=%d detail=%@",
        memoryOK ? 1 : 0, memoryDetail ?: @""]);

    BOOL appOK = NO;
    NSString *appDetail = nil;
    KRECyanideRunAppWindowsOp(&appOK, &appDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=3/5 sharedApplication/windows/isKindOfClass ok=%d detail=%@",
        appOK ? 1 : 0, appDetail ?: @""]);

    BOOL viewOK = NO;
    NSString *viewDetail = nil;
    KRECyanideRunViewSetTagOp(&viewOK, &viewDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=4/5 UIView alloc/init/setTag:1337/tag/release ok=%d detail=%@",
        viewOK ? 1 : 0, viewDetail ?: @""]);

    BOOL infoOK = NO;
    NSString *infoDetail = nil;
    KRECyanideRunProcessInfoOp(&infoOK, &infoDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=5/5 NSProcessInfo processIdentifier ok=%d detail=%@",
        infoOK ? 1 : 0, infoDetail ?: @""]);

    BOOL ok = getpidOK && memoryOK && appOK && viewOK && infoOK;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"batch getpid=%d memory=%d app_windows=%d view_setTag=%d processInfo=%d (see batch step 1/5..5/5 logs for returns)",
        getpidOK ? 1 : 0, memoryOK ? 1 : 0, appOK ? 1 : 0,
        viewOK ? 1 : 0, infoOK ? 1 : 0];
}

// ---------------------------------------------------------------------------
// Hosted Window Test: register the app's UIWindow CAContext from SpringBoard
// ---------------------------------------------------------------------------

typedef struct {
    uint64_t ctrlCls;
    uint64_t ctrl;
    BOOL clsFound;
    BOOL registerOK;
    BOOL invokeOK;
    BOOL invokeMainOK;
    BOOL invokeMainSent;
    BOOL invokeFallbackTried;
    BOOL invokeFallbackOK;
    BOOL unregisterSupported;
    BOOL sigFromFallback;
    uint64_t numberOfArguments;
    uint64_t methodReturnLength;
    // post-invoke client/server verification
    uint64_t clientConnection;
    long clientDictCount;
    BOOL clientHasContext;
    uint64_t serverPtr;
    long serverActiveConnections;
    long serverConnectionMapCount;
    long serverSceneCount;
    BOOL serverHasContext;
    uint64_t scenePtr;
    BOOL sceneActive;
    BOOL sceneValid;
} KRECyanideHostedOpInfo;

static BOOL KRECyanideRemoteReadCString(uint64_t addr, char *out, size_t maxLen);

static NSString *KRECyanideRemoteDlerror(void) {
    uint64_t errPtr = r_dlsym_call(R_TIMEOUT, "dlerror", 0, 0, 0, 0, 0, 0, 0, 0);
    BOOL ok = r_last_call_ok() ? YES : NO;
    if (!ok || !errPtr) return @"none";
    char buf[512] = {0};
    if (!KRECyanideRemoteReadCString(errPtr, buf, sizeof(buf))) {
        return @"(unreadable)";
    }
    return [NSString stringWithUTF8String:buf] ?: @"(non-UTF8)";
}

static uint64_t KRECyanideLookupClassOnce(const char *clsName,
                                           const char *phase) {
    if (!clsName) return 0;
    uint64_t cls = r_class(clsName);
    BOOL ok = r_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] class lookup(%s) r_class(\"%s\")=0x%llx call_ok=%d",
        phase ?: "?", clsName, (unsigned long long)cls, ok ? 1 : 0]);
    if (cls) return cls;

    uint64_t nameBuf = r_alloc_str(clsName);
    if (nameBuf) {
        cls = r_dlsym_call(R_TIMEOUT, "objc_getClass", nameBuf,
                           0, 0, 0, 0, 0, 0, 0);
        ok = r_last_call_ok() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] class lookup(%s) r_dlsym_call(\"objc_getClass\", \"%s\")=0x%llx call_ok=%d",
            phase ?: "?", clsName, (unsigned long long)cls, ok ? 1 : 0]);
        r_free(nameBuf);
        if (cls) return cls;
    }

    uint64_t ns = r_nsstr_retained(clsName);
    if (ns) {
        cls = r_dlsym_call(R_TIMEOUT, "NSClassFromString", ns,
                           0, 0, 0, 0, 0, 0, 0);
        ok = r_last_call_ok() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] class lookup(%s) NSClassFromString(\"%s\")=0x%llx call_ok=%d",
            phase ?: "?", clsName, (unsigned long long)cls, ok ? 1 : 0]);
        r_release(ns);
        if (cls) return cls;
    }
    return 0;
}

static void KRECyanideProbeHostingClasses(const char *phase) {
    static const char *const candidates[] = {
        "SBSAccessibilityWindowHostingController",
        "SBSAccessibilityWindowHostingSpecification",
        "SBAccessibilityWindowHostingController",
        "SBAccessibilityWindowHostingControllerServer",
        "SBAccessibilityWindowHostingSpecification",
        "AXUIPassiveWindow",
        "SBHUDWindow",
        "UIWindow",
    };
    NSMutableString *line = [NSMutableString string];
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        uint64_t cls = r_class(candidates[i]);
        if (line.length) [line appendString:@" "];
        [line appendFormat:@"%s=0x%llx", candidates[i],
                           (unsigned long long)cls];
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] class probe(%s): %@", phase ?: "?", line]);
}

// Looks up a class in SpringBoard: r_class / r_dlsym_call(objc_getClass) /
// NSClassFromString; if ctrl-side SBSAccessibilityWindowHostingController is
// not loaded (observed in c979bac device log: r_class=0x0 call_ok=1), tries
// dlopen(SpringBoardServices) with RTLD_LAZY|RTLD_GLOBAL, RTLD_LAZY,
// RTLD_NOW|RTLD_GLOBAL and RTLD_NOW, logging handle and dlerror for each,
// then re-runs all class lookups and probes candidate class names.
static BOOL KRECyanideHostedLookupClass(const char *clsName, uint64_t *outCls) {
    if (!clsName) return NO;
    uint64_t cls = KRECyanideLookupClassOnce(clsName, "pre-dlopen");
    if (cls) {
        if (outCls) *outCls = cls;
        return YES;
    }
    KRECyanideProbeHostingClasses("pre-dlopen");

    const char *framework =
        "/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices";
    const int flagsList[] = {
        0x101, /* RTLD_LAZY | RTLD_GLOBAL */
        1,     /* RTLD_LAZY */
        0x102, /* RTLD_NOW | RTLD_GLOBAL */
        2,     /* RTLD_NOW */
    };
    uint64_t anyHandle = 0;
    uint64_t pathBuf = r_alloc_str(framework);
    if (pathBuf) {
        for (size_t i = 0;
             i < sizeof(flagsList) / sizeof(flagsList[0]); i++) {
            int flags = flagsList[i];
            uint64_t handle = r_dlsym_call(10, "dlopen", pathBuf,
                                           (uint64_t)(uint32_t)flags,
                                           0, 0, 0, 0, 0, 0);
            BOOL dlOK = r_last_call_ok() ? YES : NO;
            NSString *dlError = KRECyanideRemoteDlerror();
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] dlopen(%@, flags=0x%x) -> handle=0x%llx call_ok=%d dlerror=%@",
                @(framework), flags, (unsigned long long)handle,
                dlOK ? 1 : 0, dlError]);
            if (handle) {
                anyHandle = handle;
                break;
            }
        }
        r_free(pathBuf);
    } else {
        KRECyanideMinimalLogLine(@"[hosted] dlopen skipped: could not allocate path string in SpringBoard");
    }
    if (!anyHandle) {
        KRECyanideMinimalLogLine(@"[hosted] dlopen(SpringBoardServices) returned 0 for all flags; trying class lookup/direct server anyway");
    }

    cls = KRECyanideLookupClassOnce(clsName,
                                    anyHandle ? "post-dlopen" : "post-dlopen-failed");
    KRECyanideProbeHostingClasses(anyHandle ? "post-dlopen" : "post-dlopen-failed");
    if (cls) {
        if (outCls) *outCls = cls;
        return YES;
    }
    NSString *scanSummary = KRWCyanideScanSpringBoardHostingAPI(@"lookup-miss");
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] api-scan result: %@", scanSummary ?: @""]);
    return NO;
}

// Reads a remote C string (falls back to 64-byte remote_read chunks).
static BOOL KRECyanideRemoteReadCString(uint64_t addr, char *out, size_t maxLen) {
    if (!addr || !out || maxLen == 0) return NO;
    memset(out, 0, maxLen);
    if (remote_read_string(addr, out, maxLen - 1)) {
        out[maxLen - 1] = '\0';
        return out[0] != '\0';
    }
    size_t chunk = 0;
    while (chunk + 1 < maxLen) {
        size_t step = maxLen - 1 - chunk;
        if (step > 64) step = 64;
        if (!remote_read(addr + chunk, out + chunk, step)) break;
        out[chunk + step] = '\0';
        if (strlen(out) < chunk + step) break;
        chunk += step;
    }
    return out[0] != '\0';
}

// Compares a remote C string with a local expected string using the remote
// strcmp (avoids remote_read of dyld-shared-cache strings, which the older
// shmem mapping could not read; remote_objc's r_msg_main_raw does the same
// for methodReturnType).
static BOOL KRECyanideRemoteCStringEquals(uint64_t ptr, const char *expected) {
    if (!ptr || !expected) return NO;
    uint64_t expBuf = r_alloc_str(expected);
    if (!expBuf) return NO;
    uint64_t ret = r_dlsym_call(R_TIMEOUT, "strcmp", ptr, expBuf,
                                0, 0, 0, 0, 0, 0);
    BOOL ok = (r_last_call_ok() ? YES : NO);
    r_free(expBuf);
    return ok && ret == 0;
}

static NSString *KRECyanideRemoteTypeName(uint64_t ptr,
                                          const char *const *candidates,
                                          size_t count) {
    if (!ptr) return @"nil";
    for (size_t i = 0; i < count; i++) {
        if (KRECyanideRemoteCStringEquals(ptr, candidates[i])) {
            return [NSString stringWithUTF8String:candidates[i]];
        }
    }
    return @"?(unmatched)";
}

static NSString *KRECyanideRemoteObjectDescription(uint64_t obj, NSUInteger maxLen) {
    if (!r_is_objc_ptr(obj)) return @"nil";
    if (!r_responds(obj, "description")) return @"no-description";
    uint64_t desc = r_msg2(obj, "description", 0, 0, 0, 0);
    if (!r_is_objc_ptr(desc) || !(r_last_call_ok() ? YES : NO)) {
        return @"description-failed";
    }
    char buf[1024];
    if (!r_read_nsstring(desc, buf, sizeof(buf))) {
        return [NSString stringWithFormat:@"desc@0x%llx",
                (unsigned long long)desc];
    }
    NSString *s = [NSString stringWithUTF8String:buf] ?: @"(non-UTF8)";
    if (s.length > maxLen) {
        s = [[s substringToIndex:maxLen] stringByAppendingString:@"…"];
    }
    return s;
}

static long KRECyanideRemoteCount(uint64_t obj, BOOL *okOut) {
    if (okOut) *okOut = NO;
    if (!r_is_objc_ptr(obj) || !r_responds(obj, "count")) return -1;
    uint64_t c = r_msg2(obj, "count", 0, 0, 0, 0);
    BOOL ok = (r_last_call_ok() ? YES : NO);
    if (okOut) *okOut = ok;
    if (!ok) return -2;
    return (long)(c & 0xffffffffULL);
}

// Enumerates ivar names of a remote object/class via class_copyIvarList.
static NSArray<NSString *> *KRECyanideRemoteIvarNames(uint64_t objOrClass,
                                                       BOOL isClass,
                                                       BOOL *okOut) {
    if (okOut) *okOut = NO;
    if (!r_is_objc_ptr(objOrClass)) return nil;
    uint64_t cls = objOrClass;
    if (!isClass) {
        cls = r_dlsym_call(R_TIMEOUT, "object_getClass", objOrClass,
                           0, 0, 0, 0, 0, 0, 0);
        if (!(r_last_call_ok() ? YES : NO) || !r_is_objc_ptr(cls)) return nil;
    }
    uint64_t countPtr = r_dlsym_call(R_TIMEOUT, "calloc", 1, 8,
                                     0, 0, 0, 0, 0, 0);
    if (!countPtr || !(r_last_call_ok() ? YES : NO)) return nil;
    uint32_t zero = 0;
    remote_write(countPtr, &zero, sizeof(zero));
    uint64_t array = r_dlsym_call(R_TIMEOUT, "class_copyIvarList", cls,
                                  countPtr, 0, 0, 0, 0, 0, 0);
    BOOL arrayOK = (array != 0) && (r_last_call_ok() ? YES : NO);
    uint32_t count = 0;
    remote_read(countPtr, &count, sizeof(count));
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    if (arrayOK) {
        if (count > 128) count = 128;
        for (uint32_t i = 0; i < count; i++) {
            uint64_t ivar = 0;
            if (!remote_read(array + (uint64_t)i * 8, &ivar, sizeof(ivar)) || !ivar) {
                continue;
            }
            uint64_t namePtr = r_dlsym_call(R_TIMEOUT, "ivar_getName", ivar,
                                            0, 0, 0, 0, 0, 0, 0);
            if (!(r_last_call_ok() ? YES : NO) || !namePtr) continue;
            char buf[160];
            if (KRECyanideRemoteReadCString(namePtr, buf, sizeof(buf))) {
                NSString *name = [NSString stringWithUTF8String:buf];
                if (name.length) [names addObject:name];
            }
        }
    }
    if (array) {
        (void)r_dlsym_call(R_TIMEOUT, "free", array, 0, 0, 0, 0, 0, 0, 0);
    }
    (void)r_dlsym_call(R_TIMEOUT, "free", countPtr, 0, 0, 0, 0, 0, 0, 0);
    if (okOut) *okOut = arrayOK ? YES : NO;
    return [names copy];
}

// Reads an object ivar by exact name, falling back to the first ivar whose
// name contains `substring` when the exact name is absent (iOS 27 rename
// resilience), then falls back to the exact name directly if enumeration
// failed. Logs nothing; callers log the picked name / all names.
static uint64_t KRECyanideRemoteObjectIvar(uint64_t obj,
                                            const char *exactName,
                                            const char *substring,
                                            NSString **nameOut,
                                            NSString **allNamesOut) {
    if (nameOut) *nameOut = @"";
    if (allNamesOut) *allNamesOut = @"";
    if (!r_is_objc_ptr(obj)) return 0;
    BOOL namesOK = NO;
    NSArray<NSString *> *names = KRECyanideRemoteIvarNames(obj, NO, &namesOK);
    if (allNamesOut) {
        *allNamesOut = names.count ? [names componentsJoinedByString:@", "] : @"?";
    }
    NSString *pick = nil;
    if (namesOK) {
        if (exactName) {
            for (NSString *n in names) {
                if (strcmp(n.UTF8String, exactName) == 0) { pick = n; break; }
            }
        }
        if (!pick && substring) {
            for (NSString *n in names) {
                if (strstr(n.UTF8String, substring)) { pick = n; break; }
            }
        }
    }
    if (!pick && exactName) pick = [NSString stringWithUTF8String:exactName];
    if (nameOut) *nameOut = pick ?: @"";
    if (!pick) return 0;
    return r_ivar_value(obj, pick.UTF8String);
}

static void KRECyanideInspectHostingClient(uint64_t ctrl,
                                            unsigned int contextId,
                                            KRECyanideHostedOpInfo *info,
                                            NSMutableString *summary) {
    if (!r_is_objc_ptr(ctrl)) return;
    NSString *connName = nil;
    NSString *allNames = nil;
    uint64_t conn = KRECyanideRemoteObjectIvar(ctrl, "_connection", "connection",
                                               &connName, &allNames);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] verify client ctrl=0x%llx ivars=[%@] conn_ivar=%@ _connection=0x%llx conn_desc=%@",
        (unsigned long long)ctrl, allNames,
        connName.length ? connName : @"?",
        (unsigned long long)conn,
        conn ? KRECyanideRemoteObjectDescription(conn, 160) : @"nil"]);

    NSString *dictName = nil;
    NSString *ignoredNames = nil;
    uint64_t dict = KRECyanideRemoteObjectIvar(ctrl,
        "_registeredWindowContextIDsToLevel", "registered",
        &dictName, &ignoredNames);
    long count = -1;
    BOOL countOK = NO;
    BOOL hasCtx = NO;
    NSString *dictDesc = @"nil";
    if (r_is_objc_ptr(dict)) {
        count = KRECyanideRemoteCount(dict, &countOK);
        uint64_t nsNumCls = r_class("NSNumber");
        uint64_t key = nsNumCls ?
            r_msg2(nsNumCls, "numberWithUnsignedInt:", contextId, 0, 0, 0) : 0;
        BOOL keyOK = (key != 0) && (r_last_call_ok() ? YES : NO);
        if (keyOK) {
            uint64_t val = r_msg2(dict, "objectForKey:", key, 0, 0, 0);
            hasCtx = (val != 0) && (r_last_call_ok() ? YES : NO);
            if (val) {
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[hosted] verify client dict[0x%08x]=0x%llx desc=%@",
                    contextId, (unsigned long long)val,
                    KRECyanideRemoteObjectDescription(val, 120)]);
            }
        }
        dictDesc = KRECyanideRemoteObjectDescription(dict, 360);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] verify client dict_ivar=%@ dict=0x%llx count=%ld count_ok=%d has_ctx_0x%08x=%d desc=%@",
        dictName.length ? dictName : @"?", (unsigned long long)dict, count,
        countOK ? 1 : 0, contextId, hasCtx ? 1 : 0, dictDesc]);
    if (info) {
        info->clientConnection = conn;
        info->clientDictCount = count;
        info->clientHasContext = hasCtx;
    }
    if (summary) {
        [summary appendFormat:
            @"client_conn=0x%llx client_dict_count=%ld client_has_ctx=%d",
            (unsigned long long)conn, count, hasCtx ? 1 : 0];
    }
}

static void KRECyanideInspectSpringBoardServer(unsigned int contextId,
                                                KRECyanideHostedOpInfo *info,
                                                NSMutableString *summary) {
    uint64_t appCls = r_class("UIApplication");
    uint64_t app = r_is_objc_ptr(appCls) ?
        r_msg2_main(appCls, "sharedApplication", 0, 0, 0, 0) : 0;
    BOOL appMainOK = (r_last_main_ok() ? YES : NO);
    if (!r_is_objc_ptr(app) && r_is_objc_ptr(appCls)) {
        app = r_msg2(appCls, "sharedApplication", 0, 0, 0, 0);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] verify server lookup UIApplication=0x%llx app=0x%llx app_main_ok=%d",
        (unsigned long long)appCls, (unsigned long long)app,
        appMainOK ? 1 : 0]);
    if (!r_is_objc_ptr(app)) return;

    NSString *allNames = nil;
    NSString *serverName = nil;
    uint64_t server = KRECyanideRemoteObjectIvar(app,
        "_accessibilityWindowHostingController", "ccessibilityWindowHosting",
        &serverName, &allNames);
    if (!server) {
        server = KRECyanideRemoteObjectIvar(app,
            "_accessibilityWindowHostingController", "Hosting",
            &serverName, &allNames);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] verify server app=0x%llx ivars=[%@] server_ivar=%@ server=0x%llx",
        (unsigned long long)app, allNames,
        serverName.length ? serverName : @"?",
        (unsigned long long)server]);
    if (!r_is_objc_ptr(server)) {
        if (summary) [summary appendString:@" server=nil"];
        return;
    }

    NSString *serverClassName = @"?";
    {
        uint64_t cls = r_dlsym_call(R_TIMEOUT, "object_getClass", server,
                                    0, 0, 0, 0, 0, 0, 0);
        if ((r_last_call_ok() ? YES : NO) && cls) {
            uint64_t namePtr = r_dlsym_call(R_TIMEOUT, "class_getName", cls,
                                            0, 0, 0, 0, 0, 0, 0);
            char buf[160] = {0};
            if ((r_last_call_ok() ? YES : NO) && namePtr &&
                KRECyanideRemoteReadCString(namePtr, buf, sizeof(buf))) {
                serverClassName = [NSString stringWithUTF8String:buf] ?: @"?";
            }
        }
    }

    uint64_t active = KRECyanideRemoteObjectIvar(server, "_activeConnections",
                                                 "activeConnections", NULL, NULL);
    long activeCount = KRECyanideRemoteCount(active, NULL);
    uint64_t connMap = KRECyanideRemoteObjectIvar(server,
        "_connectionToHostedContextIDs", "connectionToHosted", NULL, NULL);
    long connMapCount = KRECyanideRemoteCount(connMap, NULL);
    uint64_t sceneMap = KRECyanideRemoteObjectIvar(server, "_contextIDToScene",
                                                   "contextIDToScene", NULL, NULL);
    long sceneCount = KRECyanideRemoteCount(sceneMap, NULL);
    BOOL hasCtx = NO;
    uint64_t scene = 0;
    NSString *sceneMapDesc = @"nil";
    if (r_is_objc_ptr(sceneMap)) {
        sceneMapDesc = KRECyanideRemoteObjectDescription(sceneMap, 320);
        uint64_t nsNumCls = r_class("NSNumber");
        uint64_t key = nsNumCls ?
            r_msg2(nsNumCls, "numberWithUnsignedInt:", contextId, 0, 0, 0) : 0;
        if (key && (r_last_call_ok() ? YES : NO)) {
            scene = r_msg2(sceneMap, "objectForKey:", key, 0, 0, 0);
            hasCtx = (scene != 0) && (r_last_call_ok() ? YES : NO);
        }
    }
    BOOL sceneActive = NO;
    BOOL sceneValid = NO;
    NSString *sceneDesc = @"nil";
    NSString *sceneId = @"";
    if (r_is_objc_ptr(scene)) {
        sceneDesc = KRECyanideRemoteObjectDescription(scene, 320);
        if (r_responds(scene, "isActive")) {
            sceneActive = ((r_msg2(scene, "isActive", 0, 0, 0, 0) & 0xff) != 0);
        }
        if (r_responds(scene, "isValid")) {
            sceneValid = ((r_msg2(scene, "isValid", 0, 0, 0, 0) & 0xff) != 0);
        }
        if (r_responds(scene, "identifier")) {
            uint64_t ident = r_msg2(scene, "identifier", 0, 0, 0, 0);
            if (r_is_objc_ptr(ident)) {
                char buf[160] = {0};
                if (r_read_nsstring(ident, buf, sizeof(buf))) {
                    sceneId = [NSString stringWithUTF8String:buf] ?: @"";
                }
            }
        }
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] verify server ptr=0x%llx class=%@ active_connections=%ld connection_map_count=%ld scene_map_count=%ld scene_map=%@ scene_has_ctx_0x%08x=%d scene=0x%llx scene_active=%d scene_valid=%d scene_id=%@ scene_desc=%@",
        (unsigned long long)server, serverClassName, activeCount, connMapCount,
        sceneCount, sceneMapDesc, contextId, hasCtx ? 1 : 0,
        (unsigned long long)scene, sceneActive ? 1 : 0, sceneValid ? 1 : 0,
        sceneId.length ? sceneId : @"-", sceneDesc]);
    if (info) {
        info->serverPtr = server;
        info->serverActiveConnections = activeCount;
        info->serverConnectionMapCount = connMapCount;
        info->serverSceneCount = sceneCount;
        info->serverHasContext = hasCtx;
        info->scenePtr = scene;
        info->sceneActive = sceneActive;
        info->sceneValid = sceneValid;
    }
    if (summary) {
        [summary appendFormat:
            @" server=0x%llx server_class=%@ srv_active=%ld srv_connmap=%ld srv_scenes=%ld srv_has_ctx=%d scene=0x%llx scene_active=%d scene_valid=%d",
            (unsigned long long)server, serverClassName, activeCount,
            connMapCount, sceneCount, hasCtx ? 1 : 0, (unsigned long long)scene,
            sceneActive ? 1 : 0, sceneValid ? 1 : 0];
    }
}

static uint64_t KRECyanideSpringBoardAppObject(void) {
    uint64_t appCls = r_class("UIApplication");
    uint64_t app = r_is_objc_ptr(appCls) ?
        r_msg2_main(appCls, "sharedApplication", 0, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(app) && r_is_objc_ptr(appCls)) {
        app = r_msg2(appCls, "sharedApplication", 0, 0, 0, 0);
    }
    return r_is_objc_ptr(app) ? app : 0;
}

static NSString *KRECyanideRemoteClassName(uint64_t obj) {
    if (!r_is_objc_ptr(obj)) return @"?";
    uint64_t cls = r_dlsym_call(R_TIMEOUT, "object_getClass", obj,
                                0, 0, 0, 0, 0, 0, 0);
    if (!(r_last_call_ok() ? YES : NO) || !r_is_objc_ptr(cls)) return @"?";
    uint64_t namePtr = r_dlsym_call(R_TIMEOUT, "class_getName", cls,
                                    0, 0, 0, 0, 0, 0, 0);
    char buf[160] = {0};
    if ((r_last_call_ok() ? YES : NO) && namePtr &&
        KRECyanideRemoteReadCString(namePtr, buf, sizeof(buf))) {
        return [NSString stringWithUTF8String:buf] ?: @"?";
    }
    return @"?";
}

// SpringBoard's hosting server lives in the SpringBoard process itself as an
// ivar on the SpringBoard UIApplication singleton. Returns 0 if not found.
static uint64_t KRECyanideSpringBoardServerObject(NSString **ivarNameOut,
                                                   NSString **allIvarsOut,
                                                   NSString **classNameOut) {
    if (ivarNameOut) *ivarNameOut = @"";
    if (allIvarsOut) *allIvarsOut = @"";
    if (classNameOut) *classNameOut = @"?";
    uint64_t app = KRECyanideSpringBoardAppObject();
    if (!r_is_objc_ptr(app)) return 0;
    NSString *name = nil;
    NSString *all = nil;
    uint64_t server = KRECyanideRemoteObjectIvar(app,
        "_accessibilityWindowHostingController", "ccessibilityWindowHosting",
        &name, &all);
    if (!server) {
        server = KRECyanideRemoteObjectIvar(app,
            "_accessibilityWindowHostingController", "Hosting", &name, &all);
    }
    if (ivarNameOut) *ivarNameOut = name ?: @"";
    if (allIvarsOut) *allIvarsOut = all ?: @"";
    if (r_is_objc_ptr(server) && classNameOut) {
        *classNameOut = KRECyanideRemoteClassName(server);
    }
    return r_is_objc_ptr(server) ? server : 0;
}

// Fallback registration when the SpringBoardServices client wrapper is not
// loadable (c979bac device log: r_class("SBSAccessibilityWindowHostingController")
// = 0x0) or the client-side call did not produce a server scene. Calls the
// existing server object's private method on SpringBoard's main thread:
//   -[SBAccessibilityWindowHostingControllerServer
//       _beginHostingWindowWithContextID:(unsigned int)ctx atLevel:(double)level]
// (same logic as the iOS 18.2 implementation: create FBScene + attach
// initWithCAContextID:level:). No BSServiceConnection / entitlement check is
// involved because we are already inside SpringBoard.
static BOOL KRECyanideDirectServerRegister(unsigned int contextId,
                                           double level,
                                           KRECyanideHostedOpInfo *info,
                                           NSString **detailOut) {
    NSString *ivarName = nil, *allIvars = nil, *className = nil;
    uint64_t server = KRECyanideSpringBoardServerObject(&ivarName, &allIvars,
                                                        &className);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] direct-server lookup server=0x%llx class=%@ ivar=%@ app_ivars=[%@]",
        (unsigned long long)server, className ?: @"?", ivarName, allIvars]);
    if (!r_is_objc_ptr(server)) {
        if (detailOut) *detailOut = @"direct-server unavailable (hosting server object nil)";
        return NO;
    }
    BOOL respondsBegin = r_responds(server,
        "_beginHostingWindowWithContextID:atLevel:") ? YES : NO;
    BOOL respondsEnd = r_responds(server,
        "_endHostingWindowWithContextID:") ? YES : NO;
    BOOL respondsRegister = r_responds(server,
        "registerWindowWithContextID:atLevel:") ? YES : NO;
    BOOL respondsUnregister = r_responds(server,
        "unregisterWindowWithContextID:") ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] direct-server responds _beginHostingWindowWithContextID:atLevel:=%d _endHostingWindowWithContextID:=%d register=%d unregister=%d",
        respondsBegin ? 1 : 0, respondsEnd ? 1 : 0,
        respondsRegister ? 1 : 0, respondsUnregister ? 1 : 0]);
    if (!respondsBegin) {
        if (detailOut) {
            *detailOut = [NSString stringWithFormat:
                @"server=0x%llx class=%@ does not respond to _beginHostingWindowWithContextID:atLevel:",
                (unsigned long long)server, className ?: @"?"];
        }
        return NO;
    }

    {
        NSMutableString *pre = [NSMutableString string];
        KRECyanideInspectSpringBoardServer(contextId, NULL, pre);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] direct-server pre-state ctx=0x%08x %@", contextId, pre]);
    }

    uint32_t ctxArg = contextId;
    double levelArg = level;
    (void)r_msg2_main_raw(server, "_beginHostingWindowWithContextID:atLevel:",
                          &ctxArg, sizeof(ctxArg),
                          &levelArg, sizeof(levelArg),
                          NULL, 0, NULL, 0);
    BOOL mainOK = r_last_main_ok() ? YES : NO;
    BOOL mainSent = r_last_main_sent() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] direct-server call _beginHostingWindowWithContextID:atLevel: ctx=0x%08x level=%.1f main_ok=%d main_sent=%d",
        contextId, level, mainOK ? 1 : 0, mainSent ? 1 : 0]);

    usleep(300000);
    NSMutableString *verify = [NSMutableString string];
    KRECyanideInspectSpringBoardServer(contextId, info, verify);
    if (info) {
        info->registerOK = mainOK ? YES : NO;
        info->invokeOK = mainOK ? YES : NO;
        info->invokeMainOK = mainOK ? YES : NO;
        info->invokeMainSent = mainSent ? YES : NO;
        info->serverPtr = server;
        info->unregisterSupported = respondsEnd ? YES : NO;
    }
    BOOL ok = mainOK ? YES : NO;
    if (ok) {
        gKRWHostedServerObj = server;
        gKRWHostedUseDirectServer = YES;
        gKRWHostedCtrlPID = remote_call_current_pid();
        gKRWHostedContextId = contextId;
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] direct-server result ok=%d ctx=0x%08x srv_has_ctx=%d scene=0x%llx scene_active=%d scene_valid=%d verify=%@",
        ok ? 1 : 0, contextId,
        info ? (info->serverHasContext ? 1 : 0) : -1,
        info ? (unsigned long long)info->scenePtr : 0ULL,
        info ? (info->sceneActive ? 1 : 0) : -1,
        info ? (info->sceneValid ? 1 : 0) : -1, verify]);
    if (detailOut) {
        *detailOut = [NSString stringWithFormat:
            @"direct_server=1 server=0x%llx class=%@ responds_begin=%d responds_end=%d main_ok=%d main_sent=%d srv_has_ctx=%d scene=0x%llx scene_active=%d scene_valid=%d",
            (unsigned long long)server, className ?: @"?",
            respondsBegin ? 1 : 0, respondsEnd ? 1 : 0,
            mainOK ? 1 : 0, mainSent ? 1 : 0,
            info ? (info->serverHasContext ? 1 : 0) : -1,
            info ? (unsigned long long)info->scenePtr : 0ULL,
            info ? (info->sceneActive ? 1 : 0) : -1,
            info ? (info->sceneValid ? 1 : 0) : -1];
    }
    return ok;
}

static BOOL KRECyanideDirectServerEnd(unsigned int contextId,
                                      const char *label) {
    if (!gKRWHostedUseDirectServer || !r_is_objc_ptr(gKRWHostedServerObj)) {
        return NO;
    }
    if (gKRWHostedCtrlPID > 1 &&
        remote_call_current_pid() != gKRWHostedCtrlPID) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] direct-server end(%s) skipped: stored pid=%d != current remote pid=%d",
            label ?: "?", gKRWHostedCtrlPID, remote_call_current_pid()]);
        return NO;
    }
    BOOL responds = r_responds(gKRWHostedServerObj,
        "_endHostingWindowWithContextID:") ? YES : NO;
    if (!responds) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] direct-server end(%s): server=0x%llx does not respond to _endHostingWindowWithContextID:",
            label ?: "?", (unsigned long long)gKRWHostedServerObj]);
        return NO;
    }
    uint32_t ctxArg = contextId;
    (void)r_msg2_main_raw(gKRWHostedServerObj,
                          "_endHostingWindowWithContextID:",
                          &ctxArg, sizeof(ctxArg),
                          NULL, 0, NULL, 0, NULL, 0);
    BOOL ok = r_last_main_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] direct-server end(%s) _endHostingWindowWithContextID(0x%08x) main_ok=%d",
        label ?: "?", contextId, ok ? 1 : 0]);
    return ok;
}

// Invokes registerWindowWithContextID:atLevel: on a SpringBoard-side
// SBSAccessibilityWindowHostingController for one contextId, then waits 300 ms
// (live pump lets SpringBoard's main queue run) and inspects both the
// client-side ivars and SpringBoard's hosting server state.
static BOOL KRECyanideRegisterContext(uint64_t ctrl,
                                      unsigned int contextId,
                                      double level,
                                      KRECyanideHostedOpInfo *info,
                                      NSString **detailOut) {
    const char *selName = "registerWindowWithContextID:atLevel:";
    uint64_t sel = 0, sig = 0, invCls = 0, inv = 0;
    uint64_t bufCtx = 0, bufLevel = 0;
    BOOL sigRetained = NO, invRetained = NO;
    BOOL selOK = NO, sigOK = NO, invOK = NO, buffersOK = NO;
    BOOL setTargetOK = NO, setSelectorOK = NO;
    BOOL setArgCtxOK = NO, setArgLevelOK = NO;
    BOOL invokeMainOK = NO, invokeMainSent = NO;
    BOOL invokeFallbackTried = NO, invokeFallbackOK = NO, invokeOK = NO;
    BOOL registersOK = NO;
    NSString *sigSource = @"none";
    NSString *invokeMode = @"none";
    NSString *returnTypeName = @"?";
    NSString *argType0 = @"?";
    NSString *argType1 = @"?";
    NSString *argType2 = @"?";
    NSString *argType3 = @"?";
    NSString *failReason = nil;
    NSString *detail = nil;
    uint64_t numberOfArguments = 0, methodReturnLength = 0;

    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op === registerWindowWithContextID:atLevel: begin ctrl=0x%llx context_id=0x%08x level=%.1f ===",
        (unsigned long long)ctrl, contextId, level]);
    if (!r_is_objc_ptr(ctrl)) {
        failReason = @"controller pointer invalid";
        goto finish;
    }

    sel = r_sel(selName);
    selOK = (sel != 0) && (r_last_call_ok() ? YES : NO);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step5 selector=0x%llx ok=%d",
        (unsigned long long)sel, selOK ? 1 : 0]);
    if (!selOK) {
        failReason = @"sel_registerName(registerWindowWithContextID:atLevel:) failed";
        goto finish;
    }

    sig = r_msg2(ctrl, "methodSignatureForSelector:", sel, 0, 0, 0);
    BOOL sigCallOK = (r_last_call_ok() ? YES : NO);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step6 methodSignatureForSelector -> 0x%llx call_ok=%d",
        (unsigned long long)sig, sigCallOK ? 1 : 0]);
    if (sig && sigCallOK) {
        sigSource = @"methodSignatureForSelector";
    } else {
        sig = 0;
        uint64_t msgSigCls = r_class("NSMethodSignature");
        BOOL msgSigClsOK = (msgSigCls != 0) && (r_last_call_ok() ? YES : NO);
        uint64_t typesBuf = r_alloc_str("v@:Id");
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step6b fallback NSMethodSignature=0x%llx call_ok=%d types_buf=0x%llx",
            (unsigned long long)msgSigCls, msgSigClsOK ? 1 : 0,
            (unsigned long long)typesBuf]);
        if (msgSigClsOK && typesBuf) {
            uint64_t fallbackSig = r_msg2(msgSigCls,
                                          "signatureWithObjCTypes:",
                                          typesBuf, 0, 0, 0);
            BOOL fallbackOK = (r_last_call_ok() ? YES : NO);
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] op step6b signatureWithObjCTypes(\"v@:Id\") -> 0x%llx call_ok=%d",
                (unsigned long long)fallbackSig, fallbackOK ? 1 : 0]);
            if (fallbackSig && fallbackOK) {
                sig = fallbackSig;
                sigSource = @"signatureWithObjCTypes:v@:Id";
                if (info) info->sigFromFallback = YES;
            }
        }
        if (typesBuf) r_free(typesBuf);
    }
    sigOK = (sig != 0);
    if (!sigOK) {
        failReason = @"no NSMethodSignature for registerWindowWithContextID:atLevel:";
        goto finish;
    }

    {
        uint64_t retained = r_msg2(sig, "retain", 0, 0, 0, 0);
        BOOL retainOK = (retained != 0) && (r_last_call_ok() ? YES : NO);
        if (retainOK) {
            sig = retained;
            sigRetained = YES;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step6c sig=0x%llx sig_source=%@ retain=0x%llx retain_ok=%d",
            (unsigned long long)sig, sigSource,
            (unsigned long long)retained, retainOK ? 1 : 0]);
    }
    numberOfArguments = r_msg2(sig, "numberOfArguments", 0, 0, 0, 0);
    BOOL nArgsOK = (r_last_call_ok() ? YES : NO);
    methodReturnLength = r_msg2(sig, "methodReturnLength", 0, 0, 0, 0);
    BOOL retLenOK = (r_last_call_ok() ? YES : NO);
    {
        static const char *const voidTypes[] = {"v"};
        static const char *const selfTypes[] = {"@"};
        static const char *const selTypes[] = {":"};
        static const char *const uintTypes[] = {"I", "Q", "L", "i", "l"};
        static const char *const doubleTypes[] = {"d", "f"};
        uint64_t retTypePtr = r_msg2(sig, "methodReturnType", 0, 0, 0, 0);
        if (retTypePtr && (r_last_call_ok() ? YES : NO)) {
            returnTypeName = KRECyanideRemoteTypeName(retTypePtr, voidTypes, 1);
        }
        uint64_t t0 = r_msg2(sig, "getArgumentTypeAtIndex:", 0, 0, 0, 0);
        if (t0 && (r_last_call_ok() ? YES : NO)) {
            argType0 = KRECyanideRemoteTypeName(t0, selfTypes, 1);
        }
        uint64_t t1 = r_msg2(sig, "getArgumentTypeAtIndex:", 1, 0, 0, 0);
        if (t1 && (r_last_call_ok() ? YES : NO)) {
            argType1 = KRECyanideRemoteTypeName(t1, selTypes, 1);
        }
        uint64_t t2 = r_msg2(sig, "getArgumentTypeAtIndex:", 2, 0, 0, 0);
        if (t2 && (r_last_call_ok() ? YES : NO)) {
            argType2 = KRECyanideRemoteTypeName(t2, uintTypes,
                                                sizeof(uintTypes) / sizeof(uintTypes[0]));
        }
        uint64_t t3 = r_msg2(sig, "getArgumentTypeAtIndex:", 3, 0, 0, 0);
        if (t3 && (r_last_call_ok() ? YES : NO)) {
            argType3 = KRECyanideRemoteTypeName(t3, doubleTypes,
                                                sizeof(doubleTypes) / sizeof(doubleTypes[0]));
        }
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step6d sig numberOfArguments=%llu call_ok=%d methodReturnLength=%llu call_ok=%d ret_type=%@ arg_types=[%@,%@,%@,%@]",
        (unsigned long long)numberOfArguments, nArgsOK ? 1 : 0,
        (unsigned long long)methodReturnLength, retLenOK ? 1 : 0,
        returnTypeName, argType0, argType1, argType2, argType3]);

    invCls = r_class("NSInvocation");
    BOOL invClsOK = (invCls != 0) && (r_last_call_ok() ? YES : NO);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step7 NSInvocation=0x%llx call_ok=%d",
        (unsigned long long)invCls, invClsOK ? 1 : 0]);
    if (!invClsOK) {
        failReason = @"NSInvocation class lookup failed";
        goto finish;
    }
    inv = r_msg2(invCls, "invocationWithMethodSignature:", sig, 0, 0, 0);
    BOOL invCallOK = (r_last_call_ok() ? YES : NO);
    invOK = (inv != 0) && invCallOK;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step7b invocationWithMethodSignature -> 0x%llx call_ok=%d",
        (unsigned long long)inv, invCallOK ? 1 : 0]);
    if (!invOK) {
        failReason = @"invocationWithMethodSignature: failed";
        goto finish;
    }
    {
        uint64_t retained = r_msg2(inv, "retain", 0, 0, 0, 0);
        BOOL retainOK = (retained != 0) && (r_last_call_ok() ? YES : NO);
        if (retainOK) {
            inv = retained;
            invRetained = YES;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step7c inv=0x%llx retain=0x%llx retain_ok=%d",
            (unsigned long long)inv, (unsigned long long)retained,
            retainOK ? 1 : 0]);
    }

    bufCtx = r_dlsym_call(R_TIMEOUT, "calloc", 1, 16, 0, 0, 0, 0, 0, 0);
    BOOL bufCtxCallOK = (bufCtx != 0) && (r_last_call_ok() ? YES : NO);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step8 calloc ctx_buf=0x%llx call_ok=%d",
        (unsigned long long)bufCtx, bufCtxCallOK ? 1 : 0]);
    bufLevel = r_dlsym_call(R_TIMEOUT, "calloc", 1, 16, 0, 0, 0, 0, 0, 0);
    BOOL bufLevelCallOK = (bufLevel != 0) && (r_last_call_ok() ? YES : NO);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step8 calloc level_buf=0x%llx call_ok=%d",
        (unsigned long long)bufLevel, bufLevelCallOK ? 1 : 0]);
    if (!bufCtx || !bufLevel || !bufCtxCallOK || !bufLevelCallOK) {
        failReason = @"remote calloc for invocation arguments failed";
        goto finish;
    }

    {
        uint64_t ctxBits = (uint64_t)contextId;
        uint64_t levelBits = 0;
        double levelCopy = level;
        memcpy(&levelBits, &levelCopy, sizeof(levelBits));
        BOOL writeCtxOK = remote_write(bufCtx, &ctxBits, sizeof(ctxBits)) ? YES : NO;
        BOOL writeLevelOK = remote_write(bufLevel, &levelBits, sizeof(levelBits)) ? YES : NO;
        uint64_t ctxRead = 0, levelRead = 0;
        BOOL readCtxOK = remote_read(bufCtx, &ctxRead, sizeof(ctxRead)) ? YES : NO;
        BOOL readLevelOK = remote_read(bufLevel, &levelRead, sizeof(levelRead)) ? YES : NO;
        BOOL ctxMatch = readCtxOK &&
            (uint32_t)(ctxRead & 0xffffffffULL) == contextId;
        BOOL levelMatch = readLevelOK && levelRead == levelBits;
        buffersOK = writeCtxOK && writeLevelOK && ctxMatch && levelMatch;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step8b arg buffers ctx_bits=0x%016llx level_bits=0x%016llx write_ctx=%d write_level=%d read_ctx=%d readback_ctx=0x%016llx ctx_match=%d read_level=%d readback_level=0x%016llx level_match=%d",
            (unsigned long long)ctxBits, (unsigned long long)levelBits,
            writeCtxOK ? 1 : 0, writeLevelOK ? 1 : 0,
            readCtxOK ? 1 : 0, (unsigned long long)ctxRead, ctxMatch ? 1 : 0,
            readLevelOK ? 1 : 0, (unsigned long long)levelRead,
            levelMatch ? 1 : 0]);
    }
    if (!buffersOK) {
        failReason = @"remote argument buffer write/readback failed";
        goto finish;
    }

    r_msg2(inv, "setTarget:", ctrl, 0, 0, 0);
    setTargetOK = r_last_call_ok() ? YES : NO;
    r_msg2(inv, "setSelector:", sel, 0, 0, 0);
    setSelectorOK = r_last_call_ok() ? YES : NO;
    r_msg2(inv, "setArgument:atIndex:", bufCtx, 2, 0, 0);
    setArgCtxOK = r_last_call_ok() ? YES : NO;
    r_msg2(inv, "setArgument:atIndex:", bufLevel, 3, 0, 0);
    setArgLevelOK = r_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step9 NSInvocation setup ctrl=0x%llx setTarget_ok=%d setSelector_ok=%d setArgument_ctx_index2_ok=%d setArgument_level_index3_ok=%d",
        (unsigned long long)ctrl, setTargetOK ? 1 : 0,
        setSelectorOK ? 1 : 0, setArgCtxOK ? 1 : 0, setArgLevelOK ? 1 : 0]);
    if (!setTargetOK || !setSelectorOK || !setArgCtxOK || !setArgLevelOK) {
        failReason = @"NSInvocation setup (setTarget/setSelector/setArgument) failed";
        goto finish;
    }

    (void)r_msg2_main(inv, "invoke", 0, 0, 0, 0);
    invokeMainOK = r_last_main_ok() ? YES : NO;
    invokeMainSent = r_last_main_sent() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step10 invoke via r_msg2_main(inv, \"invoke\") main_ok=%d main_sent=%d",
        invokeMainOK ? 1 : 0, invokeMainSent ? 1 : 0]);
    if (invokeMainOK) {
        invokeMode = @"main";
        invokeOK = YES;
    } else {
        invokeFallbackTried = YES;
        KRECyanideMinimalLogLine(@"[hosted] op step10b main invoke did not complete; fallback r_msg2(inv, \"invoke\") off-main");
        (void)r_msg2(inv, "invoke", 0, 0, 0, 0);
        invokeFallbackOK = r_last_call_ok() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step10b off-main invoke call_ok=%d",
            invokeFallbackOK ? 1 : 0]);
        invokeMode = invokeFallbackOK ? @"off-main-fallback" : @"failed";
        invokeOK = invokeFallbackOK;
    }
    {
        uint64_t ctxRead = 0, levelRead = 0;
        BOOL readC = remote_read(bufCtx, &ctxRead, 8) ? YES : NO;
        BOOL readL = remote_read(bufLevel, &levelRead, 8) ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step11 after invoke arg buffers read_ctx=%d ctx=0x%016llx read_level=%d level=0x%016llx",
            readC ? 1 : 0, (unsigned long long)ctxRead,
            readL ? 1 : 0, (unsigned long long)levelRead]);
    }
    if (!invokeOK) {
        failReason = @"invoke did not complete (main and off-main fallback failed)";
        goto finish;
    }

finish:;
    if (bufCtx) {
        (void)r_dlsym_call(R_TIMEOUT, "free", bufCtx, 0, 0, 0, 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op cleanup free(ctx_buf=0x%llx) call_ok=%d",
            (unsigned long long)bufCtx, r_last_call_ok() ? 1 : 0]);
    }
    if (bufLevel) {
        (void)r_dlsym_call(R_TIMEOUT, "free", bufLevel, 0, 0, 0, 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op cleanup free(level_buf=0x%llx) call_ok=%d",
            (unsigned long long)bufLevel, r_last_call_ok() ? 1 : 0]);
    }
    if (invRetained) {
        (void)r_msg2(inv, "release", 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op cleanup release(inv=0x%llx) call_ok=%d",
            (unsigned long long)inv, r_last_call_ok() ? 1 : 0]);
        invRetained = NO;
    }
    if (sigRetained) {
        (void)r_msg2(sig, "release", 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op cleanup release(sig=0x%llx) call_ok=%d",
            (unsigned long long)sig, r_last_call_ok() ? 1 : 0]);
        sigRetained = NO;
    }

    registersOK = selOK && sigOK && invOK && buffersOK && setTargetOK &&
                  setSelectorOK && setArgCtxOK && setArgLevelOK && invokeOK;
    if (!registersOK && !failReason.length) {
        failReason = @"hosted registration did not complete";
    }
    NSMutableString *verifySummary = [NSMutableString string];
    if (invokeOK) {
        // Give SpringBoard's main queue time to run the server-side
        // createSceneWithDefinition/attachSceneContext block (the live pump
        // runs its main run loop in 25-200 ms slices while we sleep).
        usleep(300000);
        KRECyanideInspectHostingClient(ctrl, contextId, info, verifySummary);
        KRECyanideInspectSpringBoardServer(contextId, info, verifySummary);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] VERIFY context_id=0x%08x register_ok=%d %@",
        contextId, registersOK ? 1 : 0, verifySummary]);

    if (info) {
        info->registerOK = registersOK ? YES : NO;
        info->invokeOK = invokeOK ? YES : NO;
        info->invokeMainOK = invokeMainOK ? YES : NO;
        info->invokeMainSent = invokeMainSent ? YES : NO;
        info->invokeFallbackTried = invokeFallbackTried ? YES : NO;
        info->invokeFallbackOK = invokeFallbackOK ? YES : NO;
        info->numberOfArguments = numberOfArguments;
        info->methodReturnLength = methodReturnLength;
    }
    detail = [NSString stringWithFormat:
        @"ctx=0x%08x sig_source=%@ ret_type=%@ arg_types=[%@,%@,%@,%@] nargs=%llu retlen=%llu invoke_mode=%@ invoke_ok=%d invoke_main_ok=%d invoke_main_sent=%d invoke_offmain_tried=%d invoke_offmain_ok=%d registered=%d %@%@",
        contextId, sigSource, returnTypeName, argType0, argType1,
        argType2, argType3, (unsigned long long)numberOfArguments,
        (unsigned long long)methodReturnLength, invokeMode,
        invokeOK ? 1 : 0, invokeMainOK ? 1 : 0, invokeMainSent ? 1 : 0,
        invokeFallbackTried ? 1 : 0, invokeFallbackOK ? 1 : 0,
        registersOK ? 1 : 0, verifySummary,
        registersOK ? @"" : [@" reason=" stringByAppendingString:failReason ?: @"unknown"]];
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op result ok=%d detail=%@", registersOK ? 1 : 0, detail]);
    if (detailOut) *detailOut = detail;
    return registersOK;
}

// Calls SBSAccessibilityWindowHostingController
// -registerWindowWithContextID:atLevel: for the app's UIWindow _contextId from
// inside SpringBoard (alloc/init/responds checks + KRECyanideRegisterContext).
static void KRECyanideRunHostedRegisterOp(unsigned int contextId,
                                          KRECyanideHostedOpInfo *info,
                                          BOOL *okOut,
                                          NSString **detailOut) {
    const double level = 10000010.0;
    uint64_t ctrlCls = 0;
    uint64_t ctrl = 0;
    BOOL clsFound = NO, allocOK = NO, initOK = NO;
    BOOL respondsRegister = NO, respondsUnregister = NO;
    BOOL clientPathOK = NO;
    BOOL directPathOK = NO;
    BOOL ok = NO;
    NSString *clientDetail = nil;
    NSString *directDetail = nil;
    NSString *detail = nil;
    NSString *failReason = nil;

    if (info) memset(info, 0, sizeof(*info));
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op === Hosted Window register begin context_id=0x%08x level=%.1f ===",
        contextId, level]);

    clsFound = KRECyanideHostedLookupClass(
        "SBSAccessibilityWindowHostingController", &ctrlCls);
    if (info) info->ctrlCls = ctrlCls;
    if (!clsFound) {
        KRECyanideMinimalLogLine(@"[hosted] client path skipped: SBSAccessibilityWindowHostingController class not found in SpringBoard (will try direct-server fallback)");
    } else {
        {
            uint64_t alloc = r_msg2(ctrlCls, "alloc", 0, 0, 0, 0);
            BOOL allocCallOK = r_last_call_ok() ? YES : NO;
            allocOK = (alloc != 0) && allocCallOK;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] op step2 ctrl_cls=0x%llx alloc=0x%llx call_ok=%d",
                (unsigned long long)ctrlCls, (unsigned long long)alloc,
                allocCallOK ? 1 : 0]);
            if (alloc) {
                ctrl = r_msg2(alloc, "init", 0, 0, 0, 0);
                initOK = (ctrl != 0) && r_last_call_ok();
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[hosted] op step3 ctrl=0x%llx init_ok=%d (leaked +1 on purpose: controller stays alive in SpringBoard so the registration persists after the session stops)",
                    (unsigned long long)ctrl, initOK ? 1 : 0]);
            }
        }
        if (info) info->ctrl = ctrl;
        if (!allocOK || !initOK) {
            KRECyanideMinimalLogLine(@"[hosted] client path unavailable: SBSAccessibilityWindowHostingController alloc/init failed (will try direct-server fallback)");
        } else {
            respondsRegister = r_responds(ctrl, "registerWindowWithContextID:atLevel:") ? YES : NO;
            respondsUnregister = r_responds(ctrl, "unregisterWindowWithContextID:") ? YES : NO;
            if (info) info->unregisterSupported = respondsUnregister;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] op step4 responds registerWindowWithContextID:atLevel:=%d unregisterWindowWithContextID:=%d",
                respondsRegister ? 1 : 0, respondsUnregister ? 1 : 0]);
            if (respondsRegister) {
                clientPathOK = KRECyanideRegisterContext(ctrl, contextId, level,
                                                         info, &clientDetail);
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[hosted] client path result ok=%d server_has_ctx=%d client_has_ctx=%d",
                    clientPathOK ? 1 : 0,
                    info ? (info->serverHasContext ? 1 : 0) : -1,
                    info ? (info->clientHasContext ? 1 : 0) : -1]);
            } else {
                KRECyanideMinimalLogLine(@"[hosted] client path unavailable: controller does not respond to registerWindowWithContextID:atLevel:");
            }
        }
    }

    ok = clientPathOK;
    detail = clientDetail;

    // If the client class was missing/failed, or the client call did not
    // produce a confirmed server scene, try the direct server method on
    // SpringBoard's main thread (no BSServiceConnection / client class needed).
    if (!ok || !(info && info->serverHasContext)) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] trying direct-server fallback (client_ok=%d server_has_ctx=%d client_has_ctx=%d)",
            clientPathOK ? 1 : 0,
            info ? (info->serverHasContext ? 1 : 0) : -1,
            info ? (info->clientHasContext ? 1 : 0) : -1]);
        KRECyanideHostedOpInfo directInfo;
        memset(&directInfo, 0, sizeof(directInfo));
        directPathOK = KRECyanideDirectServerRegister(contextId, level,
                                                      &directInfo,
                                                      &directDetail);
        if (directPathOK) {
            if (info) {
                BOOL clientHas = info->clientHasContext;
                long clientCount = info->clientDictCount;
                uint64_t clientConn = info->clientConnection;
                *info = directInfo;
                info->ctrlCls = ctrlCls;
                info->clsFound = clsFound;
                info->ctrl = ctrl;
                info->clientHasContext = clientHas;
                info->clientDictCount = clientCount;
                info->clientConnection = clientConn;
            }
            gKRWHostedCtrl = ctrl;
            gKRWHostedContextId = contextId;
            gKRWHostedCtrlPID = remote_call_current_pid();
            ok = YES;
        }
    }

    if (clientDetail.length && directDetail.length) {
        detail = [NSString stringWithFormat:@"client{%@} direct{%@}",
                  clientDetail, directDetail];
    } else if (directDetail.length) {
        detail = directDetail;
    } else if (clientDetail.length) {
        detail = clientDetail;
    }
    if (!detail.length) {
        if (!clsFound) {
            failReason = @"SBSAccessibilityWindowHostingController not found and direct-server fallback failed";
        } else {
            failReason = @"hosted registration failed (client and direct-server fallback)";
        }
        detail = [NSString stringWithFormat:
            @"ctx=0x%08x cls_found=%d ctrl_cls=0x%llx ctrl=0x%llx registered=0 reason=%@",
            contextId, clsFound ? 1 : 0, (unsigned long long)ctrlCls,
            (unsigned long long)ctrl, failReason ?: @"unknown"];
    } else if (!ok) {
        detail = [detail stringByAppendingFormat:@" registered=0 reason=%@",
                  failReason ?: (clsFound ? @"client and direct-server registration failed" : @"class missing and direct-server fallback failed")];
    }
    if (ok) {
        gKRWHostedCtrl = ctrl;
        gKRWHostedContextId = contextId;
        gKRWHostedCtrlPID = remote_call_current_pid();
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op result ok=%d detail=%@", ok ? 1 : 0, detail]);
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = detail;
}

// ---------------------------------------------------------------------------
// Test A: SpringBoard-owned UIWindow(s) + registration via the same path
// ---------------------------------------------------------------------------

static void KRECyanideHideAndReleaseSpringBoardWindow(uint64_t win,
                                                      const char *label) {
    if (!r_is_objc_ptr(win)) return;
    (void)r_msg2_main(win, "setHidden:", 1, 0, 0, 0);
    BOOL hideOK = r_last_main_ok() ? YES : NO;
    (void)r_msg2_main(win, "release", 0, 0, 0, 0);
    BOOL releaseOK = r_last_main_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] testA cleanup %s win=0x%llx setHidden_ok=%d release_ok=%d",
        label ? label : "?", (unsigned long long)win,
        hideOK ? 1 : 0, releaseOK ? 1 : 0]);
}

static uint64_t KRECyanideFindSpringBoardWindowScene(uint64_t app) {
    if (!r_is_objc_ptr(app)) return 0;
    uint64_t windows = r_msg2_main(app, "windows", 0, 0, 0, 0);
    BOOL windowsOK = r_is_objc_ptr(windows) && (r_last_main_ok() ? YES : NO);
    uint64_t scene = 0;
    long count = -1;
    if (windowsOK) {
        count = (long)(r_msg2_main(windows, "count", 0, 0, 0, 0) & 0xffffffffULL);
        if (count > 32) count = 32;
        for (long i = 0; i < count && !scene; i++) {
            uint64_t w = r_msg2_main(windows, "objectAtIndex:", (uint64_t)i,
                                     0, 0, 0);
            if (!r_is_objc_ptr(w) || !(r_last_main_ok() ? YES : NO)) continue;
            if (!r_responds(w, "windowScene")) continue;
            uint64_t s = r_msg2_main(w, "windowScene", 0, 0, 0, 0);
            if (r_is_objc_ptr(s) && (r_last_main_ok() ? YES : NO)) scene = s;
        }
    }
    if (!scene) {
        uint64_t scenes = r_msg2_main(app, "connectedScenes", 0, 0, 0, 0);
        if (r_is_objc_ptr(scenes) && (r_last_main_ok() ? YES : NO)) {
            uint64_t any = r_msg2_main(scenes, "anyObject", 0, 0, 0, 0);
            if (r_is_objc_ptr(any) && (r_last_main_ok() ? YES : NO)) {
                if (r_responds(any, "windowScene")) {
                    uint64_t s = r_msg2_main(any, "windowScene", 0, 0, 0, 0);
                    if (r_is_objc_ptr(s) && (r_last_main_ok() ? YES : NO)) {
                        scene = s;
                    }
                } else if (r_responds(any, "windows")) {
                    scene = any;
                }
            }
        }
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] testA scene lookup app=0x%llx windows=0x%llx count=%ld scene=0x%llx",
        (unsigned long long)app, (unsigned long long)windows, count,
        (unsigned long long)scene]);
    return r_is_objc_ptr(scene) ? scene : 0;
}

static const uint64_t KRWSBHUDWindowTag = 0x4b525748ULL; // "KRWH"

static void KRECyanideMarkSpringBoardHUDWindow(uint64_t win,
                                                const char *identifier) {
    if (!r_is_objc_ptr(win) || !identifier) return;
    (void)r_msg2_main(win, "setTag:", KRWSBHUDWindowTag, 0, 0, 0);
    BOOL tagOK = r_last_main_ok() ? YES : NO;
    uint64_t ident = r_nsstr_retained(identifier);
    BOOL identOK = NO;
    if (ident) {
        (void)r_msg2_main(win, "setAccessibilityIdentifier:", ident, 0, 0, 0);
        identOK = r_last_main_ok() ? YES : NO;
        r_release(ident);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] sweep mark HUD window=0x%llx tag=0x%llx tag_ok=%d identifier=%s ident_ok=%d",
        (unsigned long long)win, (unsigned long long)KRWSBHUDWindowTag,
        tagOK ? 1 : 0, identifier, identOK ? 1 : 0]);
}

// Hides and releases nothing, but hides any SpringBoard window previously
// marked by this harness (tag 0x4b525748 "KRWH" or accessibilityIdentifier
// prefix "KRW"), including its subviews (e.g. WKWebView) so a no-hold Test C2
// HUD left in SpringBoard can be dismissed by a fresh Duo session without
// respringing. Only KRW-marked windows are touched.
static unsigned int KRECyanideHideStaleSpringBoardHUDWindows(NSString *reason) {
    uint64_t app = KRECyanideSpringBoardAppObject();
    if (!r_is_objc_ptr(app)) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] sweep(%@): SpringBoard app unavailable", reason ?: @"?"]);
        return 0;
    }
    uint64_t windows = r_msg2_main(app, "windows", 0, 0, 0, 0);
    BOOL windowsOK = r_is_objc_ptr(windows) && (r_last_main_ok() ? YES : NO);
    if (!windowsOK) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] sweep(%@): windows unavailable 0x%llx",
            reason ?: @"?", (unsigned long long)windows]);
        return 0;
    }
    long count = (long)(r_msg2_main(windows, "count", 0, 0, 0, 0) & 0xffffffffULL);
    if (count > 64) count = 64;
    unsigned int hiddenCount = 0;
    for (long i = 0; i < count; i++) {
        uint64_t w = r_msg2_main(windows, "objectAtIndex:", (uint64_t)i,
                                 0, 0, 0);
        if (!r_is_objc_ptr(w) || !(r_last_main_ok() ? YES : NO)) continue;
        BOOL isKRW = NO;
        BOOL tagMatched = NO;
        if (r_responds(w, "tag")) {
            uint64_t tag = r_msg2_main(w, "tag", 0, 0, 0, 0);
            if ((r_last_main_ok() ? YES : NO) &&
                (tag & 0xffffffffULL) == (KRWSBHUDWindowTag & 0xffffffffULL)) {
                isKRW = YES;
                tagMatched = YES;
            }
        }
        NSString *ident = @"";
        if (r_responds(w, "accessibilityIdentifier")) {
            uint64_t istr = r_msg2_main(w, "accessibilityIdentifier",
                                        0, 0, 0, 0);
            if (r_is_objc_ptr(istr)) {
                char buf[128] = {0};
                if (r_read_nsstring(istr, buf, sizeof(buf))) {
                    ident = [NSString stringWithUTF8String:buf] ?: @"";
                    if ([ident hasPrefix:@"KRW"]) isKRW = YES;
                }
            }
        }
        if (!isKRW) continue;
        hiddenCount++;
        (void)r_msg2_main(w, "setHidden:", 1, 0, 0, 0);
        BOOL hideOK = r_last_main_ok() ? YES : NO;
        int hiddenSubviews = 0;
        uint64_t subs = r_msg2_main(w, "subviews", 0, 0, 0, 0);
        if (r_is_objc_ptr(subs)) {
            long sc = (long)(r_msg2_main(subs, "count", 0, 0, 0, 0) & 0xffffffffULL);
            if (sc > 32) sc = 32;
            for (long j = 0; j < sc; j++) {
                uint64_t sv = r_msg2_main(subs, "objectAtIndex:", (uint64_t)j,
                                          0, 0, 0);
                if (r_is_objc_ptr(sv)) {
                    (void)r_msg2_main(sv, "setHidden:", 1, 0, 0, 0);
                    hiddenSubviews++;
                }
            }
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] sweep(%@): HID stale HUD window=0x%llx tag_match=%d identifier=%@ hide_ok=%d hidden_subviews=%d (no release)",
            reason ?: @"?", (unsigned long long)w, tagMatched ? 1 : 0,
            ident.length ? ident : @"-", hideOK ? 1 : 0, hiddenSubviews]);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] sweep(%@): scanned=%ld hidden_stale_hud_windows=%u",
        reason ?: @"?", count, hiddenCount]);
    return hiddenCount;
}

static uint64_t KRECyanideRemoteColorFromCIString(NSString *ciColor) {
    uint64_t color = r_msg2(r_class("UIColor"), "whiteColor", 0, 0, 0, 0);
    NSString *trimmed = [ciColor stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (!trimmed.length) return color;
    uint64_t cs = r_nsstr_retained(trimmed.UTF8String ?: "");
    if (cs) {
        uint64_t ci = r_msg2(r_class("CIColor"), "colorWithString:", cs, 0, 0, 0);
        if (r_is_objc_ptr(ci)) {
            uint64_t converted = r_msg2(r_class("UIColor"),
                                        "colorWithCIColor:", ci, 0, 0, 0);
            if (r_is_objc_ptr(converted)) color = converted;
        }
        r_release(cs);
    }
    return color;
}

// Legacy overlay-poc v11 proven UILabel creation path (UILabel alloc/init,
// setText:, setTextColor:, preferredFontForTextStyle:, setBackgroundColor:,
// setTextAlignment:, setTranslatesAutoresizingMaskIntoConstraints:NO,
// addSubview:).
static uint64_t KRECyanideRemoteMakeLabel(uint64_t window, NSString *text,
                                          NSString *bgCI) {
    uint64_t cls = r_class("UILabel");
    if (!r_is_objc_ptr(cls)) return 0;
    uint64_t allocated = r_msg2_main(cls, "alloc", 0, 0, 0, 0);
    if (!allocated) return 0;
    uint64_t label = r_msg2_main(allocated, "init", 0, 0, 0, 0);
    if (!r_is_objc_ptr(label)) return 0;
    uint64_t t = r_nsstr_retained(text.UTF8String ?: "");
    if (t) {
        (void)r_msg2_main(label, "setText:", t, 0, 0, 0);
        r_release(t);
    }
    uint64_t white = r_msg2(r_class("UIColor"), "whiteColor", 0, 0, 0, 0);
    if (white) (void)r_msg2_main(label, "setTextColor:", white, 0, 0, 0);
    uint64_t style = r_nsstr_retained("UIFontTextStyleBody");
    if (style) {
        uint64_t font = r_msg2(r_class("UIFont"),
                               "preferredFontForTextStyle:", style, 0, 0, 0);
        if (font) (void)r_msg2_main(label, "setFont:", font, 0, 0, 0);
        r_release(style);
    }
    if (bgCI.length) {
        uint64_t bg = KRECyanideRemoteColorFromCIString(bgCI);
        if (bg) (void)r_msg2_main(label, "setBackgroundColor:", bg, 0, 0, 0);
    }
    (void)r_msg2_main(label, "setTextAlignment:", 1, 0, 0, 0);
    (void)r_msg2_main(label, "setTranslatesAutoresizingMaskIntoConstraints:",
                      0, 0, 0, 0);
    (void)r_msg2_main(window, "addSubview:", label, 0, 0, 0);
    return label;
}

static void KRECyanideRemotePinLabel(uint64_t window, uint64_t view,
                                     NSString *hFormat, NSString *vFormat) {
    if (!r_is_objc_ptr(view) || !r_is_objc_ptr(window)) return;
    uint64_t keyV = r_nsstr_retained("v");
    uint64_t views = keyV ? r_msg2(r_class("NSDictionary"),
                                   "dictionaryWithObject:forKey:",
                                   view, keyV, 0, 0) : 0;
    if (keyV) r_release(keyV);
    uint64_t cls = r_class("NSLayoutConstraint");
    if (!r_is_objc_ptr(views) || !r_is_objc_ptr(cls)) return;
    if (hFormat.length) {
        uint64_t fmt = r_nsstr_retained(hFormat.UTF8String ?: "");
        if (fmt) {
            uint64_t constraints = r_msg2(cls,
                "constraintsWithVisualFormat:options:metrics:views:",
                fmt, 0, 0, views);
            if (constraints) {
                (void)r_msg2_main(window, "addConstraints:", constraints, 0, 0, 0);
            }
            r_release(fmt);
        }
    }
    if (vFormat.length) {
        uint64_t fmt = r_nsstr_retained(vFormat.UTF8String ?: "");
        if (fmt) {
            uint64_t constraints = r_msg2(cls,
                "constraintsWithVisualFormat:options:metrics:views:",
                fmt, 0, 0, views);
            if (constraints) {
                (void)r_msg2_main(window, "addConstraints:", constraints, 0, 0, 0);
            }
            r_release(fmt);
        }
    }
}

static void KRECyanideRemoteClickThrough(uint64_t window) {
    if (!r_is_objc_ptr(window)) return;
    (void)r_msg2_main(window, "setUserInteractionEnabled:", 0, 0, 0, 0);
    (void)r_msg2_main(window, "setMultipleTouchEnabled:", 0, 0, 0, 0);
    (void)r_msg2_main(window, "setExclusiveTouch:", 0, 0, 0, 0);
    static const char *const selectors[] = {
        "_setWindowIgnoresHitTest:", "setWindowIgnoresHitTest:",
        "_setIgnoresHitTesting:", "setIgnoresHitTesting:",
        "setIgnoresHitTest:",
    };
    int applied = 0;
    for (size_t i = 0; i < sizeof(selectors) / sizeof(selectors[0]); i++) {
        if (r_responds(window, selectors[i])) {
            (void)r_msg2_main(window, selectors[i], 1, 0, 0, 0);
            applied++;
        }
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] testA click-through selectors applied=%d", applied]);
}

static void KRECyanideRunSpringBoardWindowOp(BOOL *okOut, NSString **detailOut) {
    uint64_t appCls = r_class("UIApplication");
    uint64_t app = r_is_objc_ptr(appCls) ?
        r_msg2_main(appCls, "sharedApplication", 0, 0, 0, 0) : 0;
    BOOL appMainOK = r_last_main_ok() ? YES : NO;
    if (!r_is_objc_ptr(app) && r_is_objc_ptr(appCls)) {
        app = r_msg2(appCls, "sharedApplication", 0, 0, 0, 0);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] testA step0 app_cls=0x%llx app=0x%llx main_ok=%d",
        (unsigned long long)appCls, (unsigned long long)app,
        appMainOK ? 1 : 0]);

    uint64_t scene = 0;
    uint64_t passiveCls = 0, uiWindowCls = 0, winCls = 0;
    uint64_t win1 = 0, win2 = 0;
    unsigned int ctx1 = 0, ctx2 = 0;
    const double level1 = 10000010.0;
    const double level2 = 10000010.5;
    const CGRect rect1 = CGRectMake(170.0, 140.0, 140.0, 140.0);
    const CGRect rect2 = CGRectMake(170.0, 300.0, 140.0, 140.0);
    uint64_t ctrlCls = 0, ctrl = 0;
    BOOL clsFound = NO, allocOK = NO, initOK = NO;
    BOOL respondsRegister = NO, respondsUnregister = NO;
    BOOL reg1 = NO, reg2 = NO;
    BOOL directUsed = NO;
    BOOL win1Shown = NO;
    BOOL win2Shown = NO;
    KRECyanideHostedOpInfo info1, info2;
    memset(&info1, 0, sizeof(info1));
    memset(&info2, 0, sizeof(info2));
    NSString *detail1 = nil, *detail2 = nil;
    NSString *failReason = nil;
    BOOL ok = NO;
    NSString *detail = nil;

    gKRWSBReg1OK = NO;
    gKRWSBReg2OK = NO;
    gKRWSBContext1 = 0;
    gKRWSBContext2 = 0;

    if (!r_is_objc_ptr(app)) {
        failReason = @"SpringBoard UIApplication sharedApplication unavailable";
        goto finish;
    }
    scene = KRECyanideFindSpringBoardWindowScene(app);
    if (!scene) {
        failReason = @"no SpringBoard UIWindowScene";
        goto finish;
    }
    (void)KRECyanideHideStaleSpringBoardHUDWindows(@"testA-pre");

    passiveCls = r_class("AXUIPassiveWindow");
    uiWindowCls = r_class("UIWindow");
    winCls = r_is_objc_ptr(passiveCls) ? passiveCls : uiWindowCls;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] testA classes AXUIPassiveWindow=0x%llx UIWindow=0x%llx chosen=0x%llx scene=0x%llx",
        (unsigned long long)passiveCls, (unsigned long long)uiWindowCls,
        (unsigned long long)winCls, (unsigned long long)scene]);
    if (!r_is_objc_ptr(winCls)) {
        failReason = @"no UIWindow class in SpringBoard";
        goto finish;
    }

    // A1: SpringBoard UIWindow attached to SpringBoard's UIWindowScene
    // (AXUIPassiveWindow preferred, as in overlay-poc v11). Replicate the
    // legacy v11 call sequence exactly: initWithWindowScene: (default
    // full-screen frame, no raw setFrame:), KVC windowLevel via NSNumber,
    // CIColor->UIColor translucent green background, UILabel subview pinned
    // with NSLayoutConstraint, click-through selectors, setHidden:NO (do NOT
    // makeKeyAndVisible; keeps SpringBoard's own key window intact).
    {
        uint64_t alloc = r_msg2_main(winCls, "alloc", 0, 0, 0, 0);
        if (r_is_objc_ptr(alloc) && (r_last_main_ok() ? YES : NO)) {
            win1 = r_msg2_main(alloc, "initWithWindowScene:", scene, 0, 0, 0);
            if (!(r_last_main_ok() ? YES : NO)) win1 = 0;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testA step1 A1 win=0x%llx init_ok=%d class=%@",
            (unsigned long long)win1, r_is_objc_ptr(win1) ? 1 : 0,
            r_is_objc_ptr(passiveCls) ? @"AXUIPassiveWindow" : @"UIWindow"]);
        if (r_is_objc_ptr(win1)) {
            KRECyanideMarkSpringBoardHUDWindow(win1, "KRWTestAHUD");
            uint64_t levelNum = r_msg2(r_class("NSNumber"),
                                       "numberWithInt:", 10000010, 0, 0, 0);
            uint64_t keyLevel = r_nsstr_retained("windowLevel");
            if (levelNum && keyLevel) {
                (void)r_msg2_main(win1, "setValue:forKey:",
                                  levelNum, keyLevel, 0, 0);
            }
            if (keyLevel) r_release(keyLevel);
            BOOL levelOK = r_last_main_ok() ? YES : NO;
            uint64_t bg = KRECyanideRemoteColorFromCIString(@"0.0 0.8 0.25 0.35");
            BOOL colorOK = r_is_objc_ptr(bg);
            if (bg) (void)r_msg2_main(win1, "setBackgroundColor:", bg, 0, 0, 0);
            uint64_t label = KRECyanideRemoteMakeLabel(win1,
                @"KRW TEST A (SpringBoard AXUIPassiveWindow) — press Stop to clean up",
                @"0.0 0.0 0.0 0.6");
            if (label) {
                KRECyanideRemotePinLabel(win1, label, @"H:|-20-[v]",
                                         @"V:|-100-[v]");
            }
            KRECyanideRemoteClickThrough(win1);
            (void)r_msg2_main(win1, "setHidden:", 0, 0, 0, 0);
            BOOL showCallOK = r_last_main_ok() ? YES : NO;
            uint64_t hiddenVal = r_msg2_main(win1, "isHidden", 0, 0, 0, 0);
            BOOL hiddenReadOK = r_last_main_ok() ? YES : NO;
            BOOL actuallyHidden = hiddenReadOK ? ((hiddenVal & 0xff) != 0) : YES;
            win1Shown = showCallOK && !actuallyHidden;
            long managed = -1;
            if (r_responds(win1, "_isWindowServerHostingManaged")) {
                managed = (long)(r_msg2(win1, "_isWindowServerHostingManaged",
                                        0, 0, 0, 0) & 0xff);
            }
            long ignores = -1;
            if (r_responds(win1, "_ignoresHitTest")) {
                ignores = (long)(r_msg2(win1, "_ignoresHitTest", 0, 0, 0, 0) & 0xff);
            }
            uint64_t win1Scene = 0;
            if (r_responds(win1, "windowScene")) {
                win1Scene = r_msg2(win1, "windowScene", 0, 0, 0, 0);
                if (!r_last_call_ok()) win1Scene = 0;
            }
            uint64_t rawCtx = 0;
            BOOL ctxOK = NO;
            if (r_responds(win1, "_contextId")) {
                rawCtx = r_msg2(win1, "_contextId", 0, 0, 0, 0);
                ctxOK = r_last_call_ok() ? YES : NO;
            }
            ctx1 = ctxOK ? (unsigned int)(rawCtx & 0xffffffffULL) : 0;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] testA step1 A1 configured win=0x%llx class=%@ level_ok=%d color_ok=%d label=0x%llx show_call_ok=%d isHidden=%d shown=%d windowScene=0x%llx isWindowServerHostingManaged=%ld ignoresHitTest=%ld _contextId=0x%08x ctx_ok=%d desc=%@",
                (unsigned long long)win1,
                r_is_objc_ptr(passiveCls) ? @"AXUIPassiveWindow" : @"UIWindow",
                levelOK ? 1 : 0, colorOK ? 1 : 0,
                (unsigned long long)label, showCallOK ? 1 : 0,
                actuallyHidden ? 1 : 0, win1Shown ? 1 : 0,
                (unsigned long long)win1Scene, managed, ignores, ctx1,
                ctxOK ? 1 : 0, KRECyanideRemoteObjectDescription(win1, 200)]);
        }
    }

    // A2: plain UIViewWindow created with initWithFrame: (no windowScene), cyan
    // 140x140 at (170,300), level 10000010.5. It should not be displayed by
    // SpringBoard's own scene; if its _contextId is non-zero and hosting shows
    // the cyan square over Home/apps, that is a direct hosting render proof.
    if (r_is_objc_ptr(uiWindowCls)) {
        uint64_t alloc2 = r_msg2_main(uiWindowCls, "alloc", 0, 0, 0, 0);
        if (r_is_objc_ptr(alloc2) && (r_last_main_ok() ? YES : NO)) {
            win2 = r_msg2_main_raw(alloc2, "initWithFrame:", &rect2,
                                   sizeof(rect2), NULL, 0, NULL, 0, NULL, 0);
            if (!(r_last_main_ok() ? YES : NO)) win2 = 0;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testA step2 A2 sceneless win=0x%llx init_ok=%d",
            (unsigned long long)win2, r_is_objc_ptr(win2) ? 1 : 0]);
        if (r_is_objc_ptr(win2)) {
            (void)r_msg2_main_raw(win2, "setWindowLevel:", &level2,
                                  sizeof(level2), NULL, 0, NULL, 0, NULL, 0);
            BOOL levelOK2 = r_last_main_ok() ? YES : NO;
            uint64_t cyan = r_msg2(r_class("UIColor"), "cyanColor", 0, 0, 0, 0);
            BOOL colorOK2 = (cyan != 0);
            if (cyan) {
                (void)r_msg2_main(win2, "setBackgroundColor:", cyan, 0, 0, 0);
            }
            (void)r_msg2_main(win2, "setHidden:", 0, 0, 0, 0);
            BOOL shownOK2 = r_last_main_ok() ? YES : NO;
            uint64_t hiddenVal2 = r_msg2_main(win2, "isHidden", 0, 0, 0, 0);
            BOOL hiddenReadOK2 = r_last_main_ok() ? YES : NO;
            BOOL actuallyHidden2 = hiddenReadOK2 ? ((hiddenVal2 & 0xff) != 0) : YES;
            win2Shown = shownOK2 && !actuallyHidden2;
            uint64_t win2Scene = 0;
            if (r_responds(win2, "windowScene")) {
                win2Scene = r_msg2(win2, "windowScene", 0, 0, 0, 0);
                if (!r_last_call_ok()) win2Scene = 0;
            }
            long managed2 = -1;
            if (r_responds(win2, "_isWindowServerHostingManaged")) {
                managed2 = (long)(r_msg2(win2, "_isWindowServerHostingManaged",
                                         0, 0, 0, 0) & 0xff);
            }
            uint64_t rawCtx2 = 0;
            BOOL ctxOK2 = NO;
            if (r_responds(win2, "_contextId")) {
                rawCtx2 = r_msg2(win2, "_contextId", 0, 0, 0, 0);
                ctxOK2 = r_last_call_ok() ? YES : NO;
            }
            ctx2 = ctxOK2 ? (unsigned int)(rawCtx2 & 0xffffffffULL) : 0;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] testA step2 A2 configured win=0x%llx class=UIWindow frame=@(%.0f,%.0f %.0fx%.0f) level=%.1f level_ok=%d color_ok=%d shown_ok=%d windowScene=0x%llx isWindowServerHostingManaged=%ld _contextId=0x%08x ctx_ok=%d",
                (unsigned long long)win2,
                rect2.origin.x, rect2.origin.y, rect2.size.width, rect2.size.height,
                level2, levelOK2 ? 1 : 0, colorOK2 ? 1 : 0, shownOK2 ? 1 : 0,
                (unsigned long long)win2Scene, managed2, ctx2, ctxOK2 ? 1 : 0]);
        }
    }

    if (!win1Shown && !ctx1 && !ctx2) {
        failReason = @"SpringBoard A1 test window was not shown and no context was available";
        goto finish;
    }

    clsFound = KRECyanideHostedLookupClass(
        "SBSAccessibilityWindowHostingController", &ctrlCls);
    if (!clsFound) {
        KRECyanideMinimalLogLine(@"[hosted] testA client path skipped: SBSAccessibilityWindowHostingController class not found in SpringBoard (will try direct-server fallback)");
    } else {
        uint64_t alloc = r_msg2(ctrlCls, "alloc", 0, 0, 0, 0);
        BOOL allocCallOK = r_last_call_ok() ? YES : NO;
        allocOK = r_is_objc_ptr(alloc) && allocCallOK;
        if (alloc) {
            ctrl = r_msg2(alloc, "init", 0, 0, 0, 0);
            initOK = r_is_objc_ptr(ctrl) && (r_last_call_ok() ? YES : NO);
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testA step3 ctrl_cls=0x%llx alloc=0x%llx alloc_ok=%d ctrl=0x%llx init_ok=%d",
            (unsigned long long)ctrlCls, (unsigned long long)alloc,
            allocOK ? 1 : 0, (unsigned long long)ctrl, initOK ? 1 : 0]);
        if (!allocOK || !initOK) {
            KRECyanideMinimalLogLine(@"[hosted] testA client path unavailable: SBSAccessibilityWindowHostingController alloc/init failed (will try direct-server fallback)");
        } else {
            respondsRegister = r_responds(ctrl, "registerWindowWithContextID:atLevel:") ? YES : NO;
            respondsUnregister = r_responds(ctrl, "unregisterWindowWithContextID:") ? YES : NO;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] testA step3b responds register=%d unregister=%d",
                respondsRegister ? 1 : 0, respondsUnregister ? 1 : 0]);
            if (respondsRegister) {
                if (ctx1) {
                    reg1 = KRECyanideRegisterContext(ctrl, ctx1, level1, &info1, &detail1);
                }
                if (ctx2) {
                    reg2 = KRECyanideRegisterContext(ctrl, ctx2, level2, &info2, &detail2);
                }
            }
        }
    }

    if (ctx1 && (!reg1 || !info1.serverHasContext)) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testA direct-server fallback for A1 ctx=0x%08x (client_reg=%d server_has_ctx=%d)",
            ctx1, reg1 ? 1 : 0, info1.serverHasContext ? 1 : 0]);
        KRECyanideHostedOpInfo directInfo;
        memset(&directInfo, 0, sizeof(directInfo));
        if (KRECyanideDirectServerRegister(ctx1, level1, &directInfo,
                                           NULL)) {
            BOOL clientHas = info1.clientHasContext;
            long clientCount = info1.clientDictCount;
            uint64_t clientConn = info1.clientConnection;
            info1 = directInfo;
            info1.clientHasContext = clientHas;
            info1.clientDictCount = clientCount;
            info1.clientConnection = clientConn;
            reg1 = YES;
            directUsed = YES;
        }
    }
    if (ctx2 && (!reg2 || !info2.serverHasContext)) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testA direct-server fallback for A2 ctx=0x%08x (client_reg=%d server_has_ctx=%d)",
            ctx2, reg2 ? 1 : 0, info2.serverHasContext ? 1 : 0]);
        KRECyanideHostedOpInfo directInfo;
        memset(&directInfo, 0, sizeof(directInfo));
        if (KRECyanideDirectServerRegister(ctx2, level2, &directInfo,
                                           NULL)) {
            BOOL clientHas = info2.clientHasContext;
            long clientCount = info2.clientDictCount;
            uint64_t clientConn = info2.clientConnection;
            info2 = directInfo;
            info2.clientHasContext = clientHas;
            info2.clientDictCount = clientCount;
            info2.clientConnection = clientConn;
            reg2 = YES;
            directUsed = YES;
        }
    }

    gKRWHostedCtrl = ctrl;
    gKRWHostedCtrlPID = remote_call_current_pid();
    gKRWHostedContextId = ctx1;
    gKRWHostedContextId2 = ctx2;
    gKRWSBTestWindow1 = win1;
    gKRWSBTestWindow2 = win2;
    gKRWSBContext1 = ctx1;
    gKRWSBContext2 = ctx2;
    gKRWSBReg1OK = reg1;
    gKRWSBReg2OK = reg2;
    gKRWSBWin1Shown = win1Shown;
    gKRWSBWin2Shown = win2Shown;
    gKRWSBInfo1ClientCount = info1.clientDictCount;
    gKRWSBInfo1ClientHas = info1.clientHasContext;
    gKRWSBInfo1ServerHas = info1.serverHasContext;
    gKRWSBInfo1SceneCount = info1.serverSceneCount;
    gKRWSBInfo1ScenePtr = info1.scenePtr;
    gKRWSBInfo1SceneActive = info1.sceneActive;
    gKRWSBInfo1SceneValid = info1.sceneValid;
    gKRWSBInfo2ClientCount = info2.clientDictCount;
    gKRWSBInfo2ClientHas = info2.clientHasContext;
    gKRWSBInfo2ServerHas = info2.serverHasContext;
    gKRWSBInfo2SceneCount = info2.serverSceneCount;
    gKRWSBInfo2ScenePtr = info2.scenePtr;
    gKRWSBInfo2SceneActive = info2.sceneActive;
    gKRWSBInfo2SceneValid = info2.sceneValid;
    BOOL registrationOK = (ctx1 != 0) && reg1 && (ctx2 == 0 || reg2) &&
         (directUsed ||
          (clsFound && allocOK && initOK && respondsRegister));
    ok = win1Shown || registrationOK;
    if (!ok) {
        failReason = ctx1 ? @"A1 context registered but A2 registration failed" :
                            @"A1 context registration failed";
    }

finish:;
    if (!ok) {
        // Failure path stops the session immediately, so no Stop cleanup is
        // possible: hide/release the SpringBoard test windows right now.
        if (r_is_objc_ptr(win1)) {
            KRECyanideHideAndReleaseSpringBoardWindow(win1, "A1-fail");
            gKRWSBTestWindow1 = 0;
        }
        if (r_is_objc_ptr(win2)) {
            KRECyanideHideAndReleaseSpringBoardWindow(win2, "A2-fail");
            gKRWSBTestWindow2 = 0;
        }
        if (ctrl && r_is_objc_ptr(ctrl) && respondsUnregister) {
            if (ctx1) {
                (void)r_msg2(ctrl, "unregisterWindowWithContextID:", ctx1, 0, 0, 0);
            }
            if (ctx2) {
                (void)r_msg2(ctrl, "unregisterWindowWithContextID:", ctx2, 0, 0, 0);
            }
            KRECyanideMinimalLogLine(@"[hosted] testA fail cleanup unregister attempted");
        }
        if (gKRWHostedUseDirectServer) {
            if (ctx1) (void)KRECyanideDirectServerEnd(ctx1, "A1-fail");
            if (ctx2) (void)KRECyanideDirectServerEnd(ctx2, "A2-fail");
            gKRWHostedServerObj = 0;
            gKRWHostedUseDirectServer = NO;
        }
    }
    if (!failReason.length && !ok) failReason = @"SpringBoard test window registration failed";
    detail = [NSString stringWithFormat:
        @"A1(green,scene,%@) win1_shown=%d ctx1=0x%08x reg1=%d invoke1=%@ client1=has:%d/count:%ld server1=has:%d/scenes:%ld scene1=0x%llx(active:%d valid:%d); A2(cyan,sceneless,UIWindow) win2_shown=%d ctx2=0x%08x reg2=%d invoke2=%@ client2=has:%d/count:%ld server2=has:%d/scenes:%ld scene2=0x%llx(active:%d valid:%d) direct_used=%d%@",
        r_is_objc_ptr(passiveCls) ? @"AXUIPassiveWindow" : @"UIWindow",
        win1Shown ? 1 : 0,
        ctx1, reg1 ? 1 : 0,
        detail1 ? @"see log" : @"not-run",
        info1.clientHasContext ? 1 : 0, info1.clientDictCount,
        info1.serverHasContext ? 1 : 0, info1.serverSceneCount,
        (unsigned long long)info1.scenePtr,
        info1.sceneActive ? 1 : 0, info1.sceneValid ? 1 : 0,
        win2Shown ? 1 : 0,
        ctx2, reg2 ? 1 : 0,
        detail2 ? @"see log" : @"not-run",
        info2.clientHasContext ? 1 : 0, info2.clientDictCount,
        info2.serverHasContext ? 1 : 0, info2.serverSceneCount,
        (unsigned long long)info2.scenePtr,
        info2.sceneActive ? 1 : 0, info2.sceneValid ? 1 : 0,
        directUsed ? 1 : 0,
        ok ? @"" : [@" reason=" stringByAppendingString:failReason ?: @"unknown"]];
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] testA result ok=%d detail=%@", ok ? 1 : 0, detail]);
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = detail;
}

static NSString *KRECyanideWebViewHTML(BOOL light, double autoHideSeconds,
                                        unsigned short httpPort) {
    NSString *commonStyle = @"html,body{margin:0;padding:0;width:100vw;height:100vh;background:transparent !important;color:#eafff2;font-family:-apple-system,Menlo,monospace;overflow:hidden}#box{position:absolute;left:16px;top:110px;width:205px;padding:9px 12px;border-radius:12px;background:rgba(4,16,12,.55);border:1px solid rgba(46,224,138,.8);color:#eafff2;box-shadow:0 4px 14px rgba(0,0,0,.28)}#n{font-size:18px;font-weight:800;letter-spacing:.5px}#sub{font-size:10px;opacity:.9;margin-top:2px}#h{font-size:10px;color:#9ff3c8;margin-top:2px}";
    NSString *template = nil;
    if (light) {
        template = [NSString stringWithFormat:@"<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><style>%@</style></head><body><div id=\"box\"><div id=\"n\">KRW LIGHT #0</div><div id=\"sub\">SpringBoard WKWebView light (1 s interval, no canvas, transparent bg) | <span id=\"t\">--:--:--</span></div><div id=\"h\">touch pass-through; tiny transparent HUD only</div></div><script>var AUTO=__AUTO__,BASE='__BASE__',n=0,alive=true,start=Date.now(),lastPing=0;function ping(path,extra){try{var u=BASE+path+'?t='+Date.now()+(extra?'&'+extra:'');var i=new Image();i.src=u;}catch(e){}}function hide(){if(!alive)return;alive=false;clearInterval(iv);ping('hide','n='+n);document.body.innerHTML='';document.documentElement.style.background='transparent';document.body.style.background='transparent';}function tick(){if(!alive)return;n++;document.getElementById('n').textContent='KRW LIGHT #'+n;document.getElementById('t').textContent=new Date().toLocaleTimeString();var now=Date.now();if(now-lastPing>=5000){lastPing=now;ping('tick','n='+n+'&up='+Math.floor((now-start)/1000));}}var iv=setInterval(tick,1000);ping('ready','light=1&auto='+AUTO);tick();if(AUTO>0){var end=Date.now()+AUTO*1000;setInterval(function(){if(!alive)return;var left=Math.max(0,Math.ceil((end-Date.now())/1000));document.getElementById('h').textContent='auto-clear in '+left+'s (transparent bg)';},1000);setTimeout(hide,AUTO*1000);}</script></body></html>", commonStyle];
    } else {
        template = [NSString stringWithFormat:@"<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><style>%@canvas{position:absolute;left:0;top:0;background:transparent}</style></head><body><canvas id=\"c\"></canvas><div id=\"box\"><div id=\"n\">KRW HUD #0</div><div id=\"sub\">SpringBoard WKWebView heavy (transparent bg, canvas+RAF) | <span id=\"t\">--:--:--</span></div><div id=\"h\">touch pass-through; tiny transparent HUD only</div></div><script>var AUTO=__AUTO__,BASE='__BASE__',n=0,alive=true,start=Date.now(),lastPing=0,c=document.getElementById('c'),x=c.getContext('2d');function ping(path,extra){try{var u=BASE+path+'?t='+Date.now()+(extra?'&'+extra:'');var i=new Image();i.src=u;}catch(e){}}function fit(){var r=window.devicePixelRatio||1;c.width=innerWidth*r;c.height=innerHeight*r;c.style.width=innerWidth+'px';c.style.height=innerHeight+'px';}addEventListener('resize',fit);fit();function hide(){if(!alive)return;alive=false;ping('hide','n='+n);document.body.innerHTML='';document.documentElement.style.background='transparent';document.body.style.background='transparent';}function maybePing(){var now=Date.now();if(now-lastPing>=5000){lastPing=now;ping('tick','n='+n+'&up='+Math.floor((now-start)/1000));}}function loop(){if(!alive)return;n++;document.getElementById('n').textContent='KRW HUD #'+n;document.getElementById('t').textContent=new Date().toLocaleTimeString();maybePing();var r=window.devicePixelRatio||1;x.clearRect(0,0,c.width,c.height);x.strokeStyle='rgba(46,224,138,.75)';x.lineWidth=2*r;x.beginPath();x.arc(c.width-44*r,150*r,(14+Math.sin(n/10)*4)*r,0,Math.PI*2);x.stroke();requestAnimationFrame(loop);}ping('ready','light=0&auto='+AUTO);loop();if(AUTO>0){var end=Date.now()+AUTO*1000;setInterval(function(){if(!alive)return;var left=Math.max(0,Math.ceil((end-Date.now())/1000));document.getElementById('h').textContent='auto-clear in '+left+'s (transparent bg)';},1000);setTimeout(hide,AUTO*1000);}</script></body></html>", commonStyle];
    }
    int autoInt = autoHideSeconds > 0.0 ? (int)(autoHideSeconds + 0.5) : 0;
    NSString *base = [NSString stringWithFormat:@"http:" @"/" @"/127.0.0.1:%u/",
                      (unsigned)httpPort];
    NSString *html = [template stringByReplacingOccurrencesOfString:@"__AUTO__"
        withString:[NSString stringWithFormat:@"%d", autoInt]];
    html = [html stringByReplacingOccurrencesOfString:@"__BASE__"
        withString:base];
    html = [html stringByReplacingOccurrencesOfString:@"__LIGHT__"
        withString:(light ? @"1" : @"0")];
    return html;
}

// Test C: SpringBoard-owned AXUIPassiveWindow + WKWebView HTML fallback.
// Same window recipe as Test A, with a WKWebView added as a subview and
// loadHTMLString:baseURL: loading a self-contained HTML HUD (JS counter +
// canvas animation). Session is held until Stop (which hides/releases the
// window and webview) so the owner can check Home/other apps.
static void KRECyanideRunSpringBoardWebViewOp(BOOL *okOut, NSString **detailOut) {
    uint64_t app = KRECyanideSpringBoardAppObject();
    uint64_t scene = app ? KRECyanideFindSpringBoardWindowScene(app) : 0;
    uint64_t passiveCls = r_class("AXUIPassiveWindow");
    uint64_t uiWindowCls = r_class("UIWindow");
    uint64_t winCls = r_is_objc_ptr(passiveCls) ? passiveCls : uiWindowCls;
    uint64_t win = 0, webView = 0, config = 0;
    uint64_t wkCls = 0, wkConfigCls = 0, webkitHandle = 0;
    uint64_t rootVC = 0;
    CGRect winBounds = CGRectMake(0.0, 0.0, 402.0, 874.0);
    BOOL rootVCSet = NO;
    long sceneOrient = -1, vcMask = -1, winMask = -1;
    long winShouldAuto = -1, winRotLand = -1, winRotPort = -1, winOrient = -1;
    unsigned short httpPort = 0;
    BOOL winShown = NO, webViewOK = NO, loadOK = NO, addOK = NO;
    BOOL overlayMode = gKRWSBWebViewOverlayPath.length > 0 ? YES : NO;
    NSString *failReason = nil;
    NSString *detail = nil;

    KRECyanideMinimalLogLine(overlayMode ?
        [NSString stringWithFormat:
            @"[h5gg] overlay === SpringBoard WKWebView loadRequest begin: page=%@ path=%@ light=%d hold_session=%d auto_hide_sec=%.0f ===",
            gKRWSBOverlayPage ?: @"?", gKRWSBWebViewOverlayPath,
            gKRWSBWebViewLightHTML ? 1 : 0,
            gKRWSBOverlayHoldSession ? 1 : 0,
            gKRWSBWebViewAutoHideSeconds] :
        @"[hosted] testC === SpringBoard WKWebView HTML fallback begin ===");
    gKRWSBWebViewShown = NO;
    gKRWSBWebViewRootVCSet = NO;
    gKRWSBSceneOrientation = -1;
    gKRWSBControllerMask = -1;
    gKRWSBWindowBoundsText = @"";
    gKRWSBWebViewFrameText = @"";
    if (!r_is_objc_ptr(app) || !r_is_objc_ptr(scene) ||
        !r_is_objc_ptr(winCls)) {
        failReason = @"SpringBoard app/scene/window class unavailable";
        goto finish;
    }
    (void)KRECyanideHideStaleSpringBoardHUDWindows(@"testC-pre");
    {
        uint64_t alloc = r_msg2_main(winCls, "alloc", 0, 0, 0, 0);
        if (r_is_objc_ptr(alloc) && (r_last_main_ok() ? YES : NO)) {
            win = r_msg2_main(alloc, "initWithWindowScene:", scene, 0, 0, 0);
            if (!(r_last_main_ok() ? YES : NO)) win = 0;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC step1 win=0x%llx class=%@",
            (unsigned long long)win,
            r_is_objc_ptr(passiveCls) ? @"AXUIPassiveWindow" : @"UIWindow"]);
        if (!r_is_objc_ptr(win)) {
            failReason = @"SpringBoard window init failed";
            goto finish;
        }
        KRECyanideMarkSpringBoardHUDWindow(win, "KRWWebViewHUD");
        uint64_t levelNum = r_msg2(r_class("NSNumber"),
                                   "numberWithInt:", 10000010, 0, 0, 0);
        uint64_t keyLevel = r_nsstr_retained("windowLevel");
        if (levelNum && keyLevel) {
            (void)r_msg2_main(win, "setValue:forKey:",
                              levelNum, keyLevel, 0, 0);
        }
        if (keyLevel) r_release(keyLevel);
        uint64_t bg = KRECyanideRemoteColorFromCIString(@"0.0 0.0 0.0 0.0");
        if (bg) (void)r_msg2_main(win, "setBackgroundColor:", bg, 0, 0, 0);
        KRECyanideRemoteClickThrough(win);
        (void)r_msg2_main(win, "setOpaque:", 0, 0, 0, 0);
        uint64_t winClear = r_msg2(r_class("UIColor"), "clearColor",
                                   0, 0, 0, 0);
        uint64_t winCGColor = winClear ?
            r_msg2(winClear, "CGColor", 0, 0, 0, 0) : 0;
        uint64_t winLayer = r_msg2_main(win, "layer", 0, 0, 0, 0);
        if (r_is_objc_ptr(winLayer)) {
            (void)r_msg2_main(winLayer, "setOpaque:", 0, 0, 0, 0);
            if (winCGColor) {
                (void)r_msg2_main(winLayer, "setBackgroundColor:",
                                  winCGColor, 0, 0, 0);
            }
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC window transparent: backgroundColor=clear opaque=NO layer=0x%llx layer_clear=%d click-through set (AXUIPassiveWindow _ignoresHitTest)",
            (unsigned long long)winLayer, winCGColor ? 1 : 0]);
        // Rotation support (G1): read the scene's current window bounds
        // instead of assuming portrait 402x874, then install a plain
        // UIViewController as rootViewController so UIKit rotates the window
        // with the SpringBoard windowScene. AXUIPassiveWindow subclasses
        // UIWindow, so -rootViewController/-supportedInterfaceOrientations
        // forwarding applies here (probed and logged below).
        CGRect readBounds;
        if (KRECyanideRemoteRectMain(win, "bounds", &readBounds) &&
            readBounds.size.width > 1.0 && readBounds.size.height > 1.0) {
            winBounds = readBounds;
        }
        (void)r_msg2_main(win, "setAutoresizesSubviews:", 1, 0, 0, 0);
        uint64_t vcCls = r_class("UIViewController");
        uint64_t allocVC = r_is_objc_ptr(vcCls) ?
            r_msg2_main(vcCls, "alloc", 0, 0, 0, 0) : 0;
        if (r_is_objc_ptr(allocVC) && (r_last_main_ok() ? YES : NO)) {
            rootVC = r_msg2_main(allocVC, "init", 0, 0, 0, 0);
            if (!(r_last_main_ok() ? YES : NO)) rootVC = 0;
        }
        if (r_is_objc_ptr(rootVC)) {
            uint64_t vcView = r_msg2_main(rootVC, "view", 0, 0, 0, 0);
            if (r_is_objc_ptr(vcView)) {
                if (winClear) {
                    (void)r_msg2_main(vcView, "setBackgroundColor:", winClear,
                                      0, 0, 0);
                }
                (void)r_msg2_main(vcView, "setOpaque:", 0, 0, 0, 0);
                (void)r_msg2_main(vcView, "setUserInteractionEnabled:", 0, 0, 0, 0);
                (void)r_msg2_main(vcView, "setAutoresizingMask:", 18, 0, 0, 0);
            }
            (void)r_msg2_main(win, "setRootViewController:", rootVC, 0, 0, 0);
            rootVCSet = (r_last_main_ok() ? YES : NO);
            if (rootVCSet) {
                gKRWSBWebViewRootVC = rootVC;
            } else {
                (void)r_msg2_main(rootVC, "release", 0, 0, 0, 0);
                rootVC = 0;
            }
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC rotation setup: win_bounds=%@ rootvc=0x%llx rootvc_set=%d window_autoresizes_subviews=1 flexible_mask=18",
            KRECyanideRectText(winBounds), (unsigned long long)rootVC,
            rootVCSet ? 1 : 0]);
        gKRWSBWebViewWindow = win;
    }
    {
        const char *webkitPath =
            "/System/Library/Frameworks/WebKit.framework/WebKit";
        uint64_t pathBuf = r_alloc_str(webkitPath);
        if (pathBuf) {
            webkitHandle = r_dlsym_call(10, "dlopen", pathBuf, 0x101,
                                        0, 0, 0, 0, 0, 0);
            NSString *dlErr = KRECyanideRemoteDlerror();
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] testC dlopen(WebKit) handle=0x%llx dlerror=%@",
                (unsigned long long)webkitHandle, dlErr]);
            r_free(pathBuf);
        }
        wkCls = KRECyanideLookupClassOnce("WKWebView", "testC");
        wkConfigCls = KRECyanideLookupClassOnce("WKWebViewConfiguration", "testC");
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC step2 WKWebView=0x%llx WKWebViewConfiguration=0x%llx",
            (unsigned long long)wkCls, (unsigned long long)wkConfigCls]);
        if (!r_is_objc_ptr(wkCls) || !r_is_objc_ptr(wkConfigCls)) {
            failReason = @"WKWebView/WKWebViewConfiguration unavailable in SpringBoard";
            goto finish;
        }
        uint64_t allocCfg = r_msg2_main(wkConfigCls, "alloc", 0, 0, 0, 0);
        if (r_is_objc_ptr(allocCfg) && (r_last_main_ok() ? YES : NO)) {
            config = r_msg2_main(allocCfg, "init", 0, 0, 0, 0);
            if (!(r_last_main_ok() ? YES : NO)) config = 0;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC step3 config=0x%llx", (unsigned long long)config]);
        if (!r_is_objc_ptr(config)) {
            failReason = @"WKWebViewConfiguration init failed";
            goto finish;
        }
        uint64_t allocWk = r_msg2_main(wkCls, "alloc", 0, 0, 0, 0);
        CGRect frame = winBounds;
        if (r_is_objc_ptr(allocWk) && (r_last_main_ok() ? YES : NO)) {
            webView = r_msg2_main_raw(allocWk, "initWithFrame:configuration:",
                                      &frame, sizeof(frame),
                                      &config, sizeof(config),
                                      NULL, 0, NULL, 0);
            if (!(r_last_main_ok() ? YES : NO)) webView = 0;
        }
        webViewOK = r_is_objc_ptr(webView);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC step4 webView=0x%llx ok=%d frame=%@",
            (unsigned long long)webView, webViewOK ? 1 : 0,
            KRECyanideRectText(frame)]);
        if (!webViewOK) {
            failReason = @"WKWebView initWithFrame:configuration: failed";
            goto finish;
        }
        gKRWSBWebView = webView;
        (void)r_msg2_main(webView, "setAutoresizingMask:", 18, 0, 0, 0);
        (void)r_msg2_main(webView, "setAutoresizesSubviews:", 1, 0, 0, 0);
        (void)r_msg2_main(webView, "setOpaque:", 0, 0, 0, 0);
        (void)r_msg2_main(webView, "setUserInteractionEnabled:", 0, 0, 0, 0);
        uint64_t clearColor = r_msg2(r_class("UIColor"), "clearColor",
                                     0, 0, 0, 0);
        uint64_t cgColor = clearColor ?
            r_msg2(clearColor, "CGColor", 0, 0, 0, 0) : 0;
        if (clearColor) {
            (void)r_msg2_main(webView, "setBackgroundColor:", clearColor,
                              0, 0, 0);
        }
        uint64_t webLayer = r_msg2_main(webView, "layer", 0, 0, 0, 0);
        if (r_is_objc_ptr(webLayer)) {
            (void)r_msg2_main(webLayer, "setOpaque:", 0, 0, 0, 0);
            if (cgColor) {
                (void)r_msg2_main(webLayer, "setBackgroundColor:", cgColor,
                                  0, 0, 0);
            }
        }
        uint64_t scroll = r_msg2_main(webView, "scrollView", 0, 0, 0, 0);
        if (r_is_objc_ptr(scroll)) {
            (void)r_msg2_main(scroll, "setOpaque:", 0, 0, 0, 0);
            (void)r_msg2_main(scroll, "setUserInteractionEnabled:", 0, 0, 0, 0);
            if (clearColor) {
                (void)r_msg2_main(scroll, "setBackgroundColor:", clearColor,
                                  0, 0, 0);
            }
            uint64_t scrollLayer = r_msg2_main(scroll, "layer", 0, 0, 0, 0);
            if (r_is_objc_ptr(scrollLayer)) {
                (void)r_msg2_main(scrollLayer, "setOpaque:", 0, 0, 0, 0);
                if (cgColor) {
                    (void)r_msg2_main(scrollLayer, "setBackgroundColor:",
                                      cgColor, 0, 0, 0);
                }
            }
            (void)r_msg2_main(scroll, "setBounces:", 0, 0, 0, 0);
            (void)r_msg2_main(scroll, "setScrollEnabled:", 0, 0, 0, 0);
            (void)r_msg2_main(scroll, "setAutoresizingMask:", 18, 0, 0, 0);
        }
        // Add the WKWebView to the rootViewController's view when available so
        // UIKit's rotation/layout pass resizes it with the window; keep a
        // flexible autoresizing mask and frame = window.bounds.
        uint64_t addTarget = win;
        uint64_t vcViewForAdd = (rootVCSet && r_is_objc_ptr(rootVC)) ?
            r_msg2_main(rootVC, "view", 0, 0, 0, 0) : 0;
        if (r_is_objc_ptr(vcViewForAdd)) addTarget = vcViewForAdd;
        (void)r_msg2_main(addTarget, "addSubview:", webView, 0, 0, 0);
        addOK = r_last_main_ok() ? YES : NO;
        (void)r_msg2_main_raw(webView, "setFrame:", &winBounds,
                              sizeof(winBounds), NULL, 0, NULL, 0, NULL, 0);
        {
            CGRect finalWinBounds = winBounds;
            CGRect finalWebFrame = winBounds;
            CGRect scrollFrame = CGRectMake(0.0, 0.0, 0.0, 0.0);
            BOOL haveWinBounds =
                KRECyanideRemoteRectMain(win, "bounds", &finalWinBounds);
            BOOL haveWebFrame =
                KRECyanideRemoteRectMain(webView, "frame", &finalWebFrame);
            BOOL haveScrollFrame = r_is_objc_ptr(scroll) ?
                KRECyanideRemoteRectMain(scroll, "frame", &scrollFrame) : NO;
            if (haveWinBounds) winBounds = finalWinBounds;
            gKRWSBWindowBoundsText = KRECyanideRectText(finalWinBounds);
            gKRWSBWebViewFrameText = KRECyanideRectText(finalWebFrame);
            if (r_is_objc_ptr(scene) &&
                r_responds(scene, "interfaceOrientation")) {
                sceneOrient = (long)r_msg2(scene, "interfaceOrientation",
                                           0, 0, 0, 0);
            }
            if (r_is_objc_ptr(rootVC) &&
                r_responds(rootVC, "supportedInterfaceOrientations")) {
                vcMask = (long)r_msg2(rootVC,
                                       "supportedInterfaceOrientations",
                                       0, 0, 0, 0);
            }
            if (r_responds(win, "supportedInterfaceOrientations")) {
                winMask = (long)r_msg2_main(win,
                                             "supportedInterfaceOrientations",
                                             0, 0, 0, 0);
            }
            if (r_responds(win, "shouldAutorotate")) {
                winShouldAuto = (long)(r_msg2_main(win, "shouldAutorotate",
                                                   0, 0, 0, 0) & 0xff);
            }
            if (r_responds(win, "_shouldAutorotateToInterfaceOrientation:")) {
                winRotLand = (long)(r_msg2_main(win,
                    "_shouldAutorotateToInterfaceOrientation:", 3, 0, 0, 0) &
                    0xff);
                winRotPort = (long)(r_msg2_main(win,
                    "_shouldAutorotateToInterfaceOrientation:", 1, 0, 0, 0) &
                    0xff);
            }
            if (r_responds(win, "interfaceOrientation")) {
                winOrient = (long)(r_msg2_main(win, "interfaceOrientation",
                                               0, 0, 0, 0) & 0xff);
            }
            long effectiveMask = winMask >= 0 ? winMask : vcMask;
            BOOL landscapeSupported =
                (effectiveMask >= 0) ? ((effectiveMask & 0x18) != 0) : YES;
            gKRWSBSceneOrientation = sceneOrient;
            gKRWSBControllerMask = effectiveMask;
            gKRWSBWebViewRootVCSet = rootVCSet;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"%@ scene_orient=%ld vc_mask=%ld win_mask=%ld effective_mask=%ld landscape_supported=%d win_should_autorotate=%ld win_should_rotate_landscape=%ld win_should_rotate_portrait=%ld win_orient=%ld rootvc=0x%llx rootvc_set=%d win_bounds=%@ webview_frame=%@ scroll_frame=%@ autoresizing_mask=18 scroll_autoresizing_mask=18",
                overlayMode ? @"[h5gg] overlay rotation" :
                              @"[hosted] testC rotation",
                sceneOrient, vcMask, winMask, effectiveMask,
                landscapeSupported ? 1 : 0, winShouldAuto, winRotLand,
                winRotPort, winOrient, (unsigned long long)rootVC,
                rootVCSet ? 1 : 0,
                haveWinBounds ? gKRWSBWindowBoundsText : @"?",
                haveWebFrame ? gKRWSBWebViewFrameText : @"?",
                haveScrollFrame ? KRECyanideRectText(scrollFrame) : @"?"]);
        }

        if (KREHUDHTTPServerPort() == 0) KREHUDHTTPServerStart();
        httpPort = KREHUDHTTPServerPort();
        NSString *baseURLString = httpPort ?
            [NSString stringWithFormat:@"http:" @"/" @"/127.0.0.1:%u/",
             (unsigned)httpPort] : nil;
        if (overlayMode) {
            if (httpPort == 0) {
                failReason = @"loopback HTTP server port unavailable for loadRequest";
            } else {
                NSString *urlString = [NSString stringWithFormat:
                    @"http:" @"/" @"/127.0.0.1:%u%@", (unsigned)httpPort,
                    gKRWSBWebViewOverlayPath];
                gKRWSBOverlayURL = urlString;
                uint64_t urlStr = r_nsstr_retained(urlString.UTF8String ?: "");
                uint64_t nsurl = 0;
                if (urlStr) {
                    nsurl = r_msg2(r_class("NSURL"), "URLWithString:",
                                   urlStr, 0, 0, 0);
                    r_release(urlStr);
                }
                uint64_t request = 0;
                if (r_is_objc_ptr(nsurl)) {
                    request = r_msg2(r_class("NSURLRequest"),
                                     "requestWithURL:", nsurl, 0, 0, 0);
                }
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[h5gg] overlay loadRequest url=%@ nsurl=0x%llx request=0x%llx",
                    urlString, (unsigned long long)nsurl,
                    (unsigned long long)request]);
                if (r_is_objc_ptr(request)) {
                    (void)r_msg2_main(webView, "loadRequest:", request,
                                      0, 0, 0);
                    loadOK = r_last_main_ok() ? YES : NO;
                } else {
                    failReason = @"NSURL/NSURLRequest creation failed for loadRequest";
                }
            }
            gKRWSBOverlayLoadRequestOK = loadOK;
        } else {
            NSString *html = KRECyanideWebViewHTML(gKRWSBWebViewLightHTML,
                                                   gKRWSBWebViewAutoHideSeconds,
                                                   httpPort);
            uint64_t htmlStr = r_nsstr_retained(html.UTF8String ?: "");
            uint64_t baseURL = 0;
            if (baseURLString.length) {
                uint64_t baseStr = r_nsstr_retained(baseURLString.UTF8String);
                if (baseStr) {
                    baseURL = r_msg2(r_class("NSURL"), "URLWithString:",
                                     baseStr, 0, 0, 0);
                    r_release(baseStr);
                }
            }
            if (htmlStr) {
                (void)r_msg2_main(webView, "loadHTMLString:baseURL:",
                                  htmlStr, baseURL, 0, 0);
                loadOK = r_last_main_ok() ? YES : NO;
                r_release(htmlStr);
            }
        }
        (void)r_msg2_main(win, "setHidden:", 0, 0, 0, 0);
        BOOL showCallOK = r_last_main_ok() ? YES : NO;
        uint64_t hiddenVal = r_msg2_main(win, "isHidden", 0, 0, 0, 0);
        BOOL hiddenReadOK = r_last_main_ok() ? YES : NO;
        winShown = showCallOK && hiddenReadOK && ((hiddenVal & 0xff) == 0);
        gKRWSBWebViewShown = winShown;
        long webOpaque = -1;
        if (r_responds(webView, "isOpaque")) {
            webOpaque = (long)(r_msg2_main(webView, "isOpaque",
                                           0, 0, 0, 0) & 0xff);
        }
        long scrollOpaque = -1;
        if (r_is_objc_ptr(scroll) && r_responds(scroll, "isOpaque")) {
            scrollOpaque = (long)(r_msg2_main(scroll, "isOpaque",
                                              0, 0, 0, 0) & 0xff);
        }
        long webUIE = -1;
        if (r_responds(webView, "isUserInteractionEnabled")) {
            webUIE = (long)(r_msg2_main(webView, "isUserInteractionEnabled",
                                        0, 0, 0, 0) & 0xff);
        }
        long winIgnores = -1;
        if (r_responds(win, "_ignoresHitTest")) {
            winIgnores = (long)(r_msg2_main(win, "_ignoresHitTest",
                                            0, 0, 0, 0) & 0xff);
        }
        if (overlayMode) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[h5gg] overlay step5 win=0x%llx webView=0x%llx add_ok=%d load_request_ok=%d win_shown=%d isHidden=%d light_html=%d hold_session=%d auto_hide_sec=%.0f http_port=%u url=%@ webview_opaque=%ld scroll_opaque=%ld webview_uie=%ld win_ignores=%ld transparent_pass_through=1 webview_desc=%@ win_desc=%@",
                (unsigned long long)win, (unsigned long long)webView,
                addOK ? 1 : 0, loadOK ? 1 : 0, winShown ? 1 : 0,
                hiddenReadOK ? (int)(hiddenVal & 0xff) : -1,
                gKRWSBWebViewLightHTML ? 1 : 0,
                gKRWSBOverlayHoldSession ? 1 : 0,
                gKRWSBWebViewAutoHideSeconds,
                (unsigned)httpPort, gKRWSBOverlayURL ?: @"-",
                webOpaque, scrollOpaque, webUIE, winIgnores,
                KRECyanideRemoteObjectDescription(webView, 200),
                KRECyanideRemoteObjectDescription(win, 200)]);
        } else {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] testC step5 win=0x%llx webView=0x%llx add_ok=%d load_html_ok=%d win_shown=%d isHidden=%d light_html=%d no_hold=%d auto_hide_sec=%.0f http_port=%u base_url=%@ webview_opaque=%ld scroll_opaque=%ld webview_uie=%ld win_ignores=%ld transparent_pass_through=1 webview_desc=%@ win_desc=%@",
                (unsigned long long)win, (unsigned long long)webView,
                addOK ? 1 : 0, loadOK ? 1 : 0, winShown ? 1 : 0,
                hiddenReadOK ? (int)(hiddenVal & 0xff) : -1,
                gKRWSBWebViewLightHTML ? 1 : 0,
                gKRWSBWebViewNoHold ? 1 : 0,
                gKRWSBWebViewAutoHideSeconds,
                (unsigned)httpPort, baseURLString ?: @"-",
                webOpaque, scrollOpaque, webUIE, winIgnores,
                KRECyanideRemoteObjectDescription(webView, 200),
                KRECyanideRemoteObjectDescription(win, 200)]);
        }
    }

finish:;
    BOOL ok = winShown && webViewOK && addOK && loadOK;
    if (!ok) {
        if (!failReason.length) {
            failReason = @"SpringBoard WKWebView HTML fallback failed";
        }
        if (r_is_objc_ptr(gKRWSBWebView)) {
            (void)r_msg2_main(gKRWSBWebView, "release", 0, 0, 0, 0);
            gKRWSBWebView = 0;
        }
        if (r_is_objc_ptr(gKRWSBWebViewWindow)) {
            KRECyanideHideAndReleaseSpringBoardWindow(gKRWSBWebViewWindow,
                                                      "C-fail");
            gKRWSBWebViewWindow = 0;
        }
        if (r_is_objc_ptr(gKRWSBWebViewRootVC)) {
            uint64_t failedVC = gKRWSBWebViewRootVC;
            gKRWSBWebViewRootVC = 0;
            gKRWSBWebViewRootVCSet = NO;
            (void)r_msg2_main(failedVC, "release", 0, 0, 0, 0);
        }
        gKRWSBWebViewShown = NO;
    }
    if (overlayMode) {
        detail = [NSString stringWithFormat:
            @"H5GG overlay(SpringBoard WKWebView loadRequest): page=%@ path=%@ mode=%@ light_html=%d auto_hide_sec=%.0f transparent_pass_through=1 http_port=%u webkit_handle=0x%llx win=0x%llx win_shown=%d webview=0x%llx webview_ok=%d add_ok=%d load_request_ok=%d url=%@%@",
            gKRWSBOverlayPage ?: @"?",
            gKRWSBOverlayPath ?: @"-",
            gKRWSBWebViewNoHold ? @"no-hold" : @"held",
            gKRWSBWebViewLightHTML ? 1 : 0, gKRWSBWebViewAutoHideSeconds,
            (unsigned)httpPort,
            (unsigned long long)webkitHandle, (unsigned long long)win,
            winShown ? 1 : 0, (unsigned long long)webView,
            webViewOK ? 1 : 0, addOK ? 1 : 0, loadOK ? 1 : 0,
            gKRWSBOverlayURL ?: @"-",
            ok ? @"" : [@" reason=" stringByAppendingString:failReason ?: @"unknown"]];
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] overlay result ok=%d detail=%@", ok ? 1 : 0, detail]);
    } else {
        detail = [NSString stringWithFormat:
            @"C(SpringBoard WKWebView HTML): mode=%@ light_html=%d auto_hide_sec=%.0f transparent_pass_through=1 http_port=%u webkit_handle=0x%llx win=0x%llx win_shown=%d webview=0x%llx webview_ok=%d add_ok=%d load_html_ok=%d%@",
            gKRWSBWebViewNoHold ? @"no-hold" : @"held",
            gKRWSBWebViewLightHTML ? 1 : 0, gKRWSBWebViewAutoHideSeconds,
            (unsigned)httpPort,
            (unsigned long long)webkitHandle, (unsigned long long)win,
            winShown ? 1 : 0, (unsigned long long)webView,
            webViewOK ? 1 : 0, addOK ? 1 : 0, loadOK ? 1 : 0,
            ok ? @"" : [@" reason=" stringByAppendingString:failReason ?: @"unknown"]];
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC result ok=%d detail=%@", ok ? 1 : 0, detail]);
    }
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = detail;
}

// Interactive floating icon + hidden menu window (H5GG GlobalView / Floating
// On Screen UX): creates (1) passive full-screen transparent HUD window (same
// C2 recipe, /ui/hud.html?bare=1), (2) an initially hidden interactive
// AXUIActiveWindow menu (up to 370x600) with direct subviews (NO
// rootViewController on AXUIActiveWindow), probe-tested show/hide selectors,
// a native X UIButton and a userInteractionEnabled WKWebView, and (3) a 50x50
// interactive AXUIActiveWindow icon (H5GG icon_50.png from upstream icon.png,
// cornerRadius 25, alpha 0.8) shown immediately; its UIButton target is the
// menu window with action=makeKeyAndVisible (or the first probe-supported
// alternative). All three windows are created in this one Duo session and
// marked with the KRW HUD tag; stop is immediate (no-hold default).
//
// The icon window is created/shown BEFORE the second (menu) WKWebView so a
// menu-webview failure can still leave a usable icon/menu window (partial
// success) and the detailed step2/step3 logs pinpoint the exact failing call.
static void KRECyanideRunSpringBoardInteractiveMenuOp(BOOL *okOut,
                                                      NSString **detailOut) {
    uint64_t app = KRECyanideSpringBoardAppObject();
    uint64_t scene = app ? KRECyanideFindSpringBoardWindowScene(app) : 0;
    uint64_t activeCls = r_class("AXUIActiveWindow");
    if (!r_is_objc_ptr(activeCls)) activeCls = r_class("UIWindow");
    BOOL ok = NO;
    BOOL hudOK = NO;
    BOOL partialIconMenu = NO;
    NSString *hudDetail = nil;
    NSString *failReason = nil;
    NSString *detail = nil;
    uint64_t menuWin = 0, menuWeb = 0, menuCloseBtn = 0;
    uint64_t iconWin = 0, iconBtn = 0;
    uint64_t hudWin = 0, hudWeb = 0;
    CGRect sceneBounds = CGRectMake(0.0, 0.0, 402.0, 874.0);
    unsigned short port = 0;
    uint64_t menuConfig = 0;
    BOOL menuHiddenOK = NO;
    BOOL iconShown = NO;
    BOOL iconImageLoaded = NO;

    KRECyanideMinimalLogLine(@"[h5gg] menu === interactive floating icon + hidden menu window begin (3 windows: passive HUD + icon AXUIActiveWindow + menu AXUIActiveWindow; NO rootVC on active windows; one Duo session) ===");
    gKRWSBIconImageLoaded = NO;
    gKRWSBInteractiveIconWindowShown = NO;
    gKRWSBInteractiveMenuHiddenInitial = YES;
    gKRWSBInteractiveMenuLoadOK = NO;
    gKRWSBInteractiveProbeMakeKeyAndVisible = NO;
    gKRWSBInteractiveProbeOrderFront = NO;
    gKRWSBInteractiveProbeOrderFrontArg = NO;
    gKRWSBInteractiveProbeSetHidden = NO;
    gKRWSBInteractiveShowSelector = @"";
    gKRWSBInteractiveMenuURL = @"";
    gKRWSBInteractiveHudURL = @"";
    gKRWSBMenuWindow = 0;
    gKRWSBMenuRootVC = 0;
    gKRWSBMenuWebView = 0;
    gKRWSBMenuCloseButton = 0;
    gKRWSBIconWindow = 0;
    gKRWSBIconRootVC = 0;
    gKRWSBIconButton = 0;
    gKRWSBInteractiveHudWindow = 0;
    gKRWSBInteractiveHudWebView = 0;

    if (!r_is_objc_ptr(app) || !r_is_objc_ptr(scene) ||
        !r_is_objc_ptr(activeCls)) {
        failReason = @"SpringBoard app/scene/AXUIActiveWindow unavailable";
        goto finish;
    }
    if (KREHUDHTTPServerPort() == 0) KREHUDHTTPServerStart();
    port = KREHUDHTTPServerPort();
    if (port == 0) {
        failReason = @"loopback HTTP server port unavailable";
        goto finish;
    }

    // 1) Passive full-screen transparent HUD/ESP window (proven C2 recipe).
    {
        NSString *hudPath = gKRWSBInteractiveHudPath.length ?
            gKRWSBInteractiveHudPath : @"/ui/hud.html?light=0&auto=0&bare=1";
        gKRWSBWebViewOverlayPath = hudPath;
        gKRWSBOverlayPath = hudPath;
        gKRWSBOverlayPage = @"menu-hud";
        gKRWSBOverlayURL = nil;
        gKRWSBOverlayHoldSession = gKRWSBInteractiveHoldSession;
        gKRWSBOverlayLoadRequestOK = NO;
        gKRWSBWebViewLightHTML = NO;
        gKRWSBWebViewNoHold = gKRWSBInteractiveHoldSession ? NO : YES;
        gKRWSBWebViewAutoHideSeconds = 0.0;
        gKRWSBWebViewShown = NO;
        KRECyanideRunSpringBoardWebViewOp(&hudOK, &hudDetail);
        gKRWSBWebViewOverlayPath = nil;
        hudWin = gKRWSBWebViewWindow;
        hudWeb = gKRWSBWebView;
        gKRWSBInteractiveHudWindow = hudWin;
        gKRWSBInteractiveHudWebView = hudWeb;
        gKRWSBInteractiveHudURL = gKRWSBOverlayURL ?: @"";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu step0 passive HUD: hud_ok=%d win=0x%llx webview=0x%llx url=%@ detail=%@",
            hudOK ? 1 : 0, (unsigned long long)hudWin,
            (unsigned long long)hudWeb,
            gKRWSBInteractiveHudURL ?: @"-", hudDetail ?: @""]);
        if (hudOK && r_is_objc_ptr(hudWin)) {
            CGRect readBounds;
            if (KRECyanideRemoteRectMain(hudWin, "bounds", &readBounds) &&
                readBounds.size.width > 1.0 && readBounds.size.height > 1.0) {
                sceneBounds = readBounds;
            }
        }
        if (sceneBounds.size.width < 1.0 || sceneBounds.size.height < 1.0) {
            sceneBounds = CGRectMake(0.0, 0.0, 402.0, 874.0);
        }
        if (!hudOK || !r_is_objc_ptr(hudWin) || !r_is_objc_ptr(hudWeb)) {
            failReason = [NSString stringWithFormat:
                @"passive HUD window failed: %@", hudDetail ?: @"unknown"];
            goto finish;
        }
    }

    // 2) Menu window (AXUIActiveWindow, initially hidden; NO rootVC, direct
    //    subviews) + real-instance selector probes + native X button + hide.
    {
        CGFloat menuW = MIN(370.0, sceneBounds.size.width - 16.0);
        CGFloat menuH = MIN(600.0, sceneBounds.size.height - 24.0);
        if (menuW < 180.0) menuW = sceneBounds.size.width;
        if (menuH < 180.0) menuH = sceneBounds.size.height;
        CGRect menuFrame = CGRectMake((sceneBounds.size.width - menuW) / 2.0,
                                      (sceneBounds.size.height - menuH) / 2.0,
                                      menuW, menuH);
        menuWin = KRECyanideCreateActiveWindow(activeCls, scene, menuFrame,
                                               10000013, nil);
        if (!r_is_objc_ptr(menuWin)) {
            failReason = @"menu AXUIActiveWindow creation failed";
            goto finish;
        }
        gKRWSBMenuWindow = menuWin;
        (void)r_msg2_main(menuWin, "setTag:", KRWSBHUDWindowTag, 0, 0, 0);
        BOOL tagOK = r_last_main_ok() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu step1 menu window: win=0x%llx frame=%@ tag_ok=%d rootvc=NONE direct_subviews=1",
            (unsigned long long)menuWin, KRECyanideRectText(menuFrame),
            tagOK ? 1 : 0]);
        // Probe the real AXUIActiveWindow instance BEFORE any WKWebView work.
        gKRWSBInteractiveProbeMakeKeyAndVisible =
            KRECyanideProbeRespondsMain(menuWin, "makeKeyAndVisible");
        gKRWSBInteractiveProbeOrderFront =
            KRECyanideProbeRespondsMain(menuWin, "_orderFrontWithoutMakingKey");
        gKRWSBInteractiveProbeOrderFrontArg =
            KRECyanideProbeRespondsMain(menuWin, "_orderFrontWithoutMakingKey:");
        gKRWSBInteractiveProbeSetHidden =
            KRECyanideProbeRespondsMain(menuWin, "setHidden:");
        BOOL probeOrderFront = KRECyanideProbeRespondsMain(menuWin, "orderFront:");
        BOOL probeOrderFrontRegardless =
            KRECyanideProbeRespondsMain(menuWin, "orderFrontRegardless");
        BOOL probeMakeKeyWindow =
            KRECyanideProbeRespondsMain(menuWin, "makeKeyWindow");
        BOOL probeBecomeKeyWindow =
            KRECyanideProbeRespondsMain(menuWin, "becomeKeyWindow");
        BOOL probeSetHiddenAnimated =
            KRECyanideProbeRespondsMain(menuWin, "setHidden:animated:");
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu step1b probe win=0x%llx makeKeyAndVisible=%d _orderFrontWithoutMakingKey=%d _orderFrontWithoutMakingKey:=%d orderFront:=%d orderFrontRegardless=%d makeKeyWindow=%d becomeKeyWindow=%d setHidden:=%d setHidden:animated:=%d",
            (unsigned long long)menuWin,
            gKRWSBInteractiveProbeMakeKeyAndVisible ? 1 : 0,
            gKRWSBInteractiveProbeOrderFront ? 1 : 0,
            gKRWSBInteractiveProbeOrderFrontArg ? 1 : 0,
            probeOrderFront ? 1 : 0, probeOrderFrontRegardless ? 1 : 0,
            probeMakeKeyWindow ? 1 : 0, probeBecomeKeyWindow ? 1 : 0,
            gKRWSBInteractiveProbeSetHidden ? 1 : 0,
            probeSetHiddenAnimated ? 1 : 0]);
        NSString *showSelector = gKRWSBInteractiveProbeMakeKeyAndVisible ?
            @"makeKeyAndVisible" :
            (gKRWSBInteractiveProbeOrderFront ?
                @"_orderFrontWithoutMakingKey" :
                (probeOrderFrontRegardless ? @"orderFrontRegardless" : @""));
        gKRWSBInteractiveShowSelector = showSelector;
        // Native X close button directly on the menu window (target=menuWin,
        // action=setHidden:).
        CGFloat xSize = 30.0;
        CGRect xFrame = CGRectMake(menuW - xSize - 4.0, 4.0, xSize, xSize);
        uint64_t xBtn = KRECyanideCreateButton(xFrame, @"×",
            @"0.72 0.14 0.14 0.94", 15.0, 1.5, @"1.0 1.0 1.0 0.85");
        if (r_is_objc_ptr(xBtn)) {
            (void)r_msg2_main(xBtn, "setAutoresizingMask:", 33, 0, 0, 0);
            uint64_t hideSel = r_sel("setHidden:");
            (void)r_msg2_main(xBtn, "addTarget:action:forControlEvents:",
                              menuWin, hideSel, 64, 0);
            BOOL targetOK = r_last_main_ok() ? YES : NO;
            (void)r_msg2_main(menuWin, "addSubview:", xBtn, 0, 0, 0);
            BOOL addOK = r_last_main_ok() ? YES : NO;
            menuCloseBtn = xBtn;
            gKRWSBMenuCloseButton = xBtn;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[h5gg] menu step1c close button: x_btn=0x%llx add_target_ok=%d add_subview_ok=%d target=menu_win(0x%llx) action=setHidden:",
                (unsigned long long)xBtn, targetOK ? 1 : 0, addOK ? 1 : 0,
                (unsigned long long)menuWin]);
        } else {
            KRECyanideMinimalLogLine(@"[h5gg] menu step1c close button creation FAILED");
        }
        (void)r_msg2_main(menuWin, "setHidden:", 1, 0, 0, 0);
        BOOL hideCallOK = r_last_main_ok() ? YES : NO;
        uint64_t hiddenNow = r_msg2_main(menuWin, "isHidden", 0, 0, 0, 0);
        BOOL hiddenReadOK = r_last_main_ok() ? YES : NO;
        menuHiddenOK = (hideCallOK && hiddenReadOK &&
                        ((hiddenNow & 0xff) != 0)) ? YES : NO;
        gKRWSBInteractiveMenuHiddenInitial = menuHiddenOK;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu step1d hide menu: hide_call_ok=%d hidden_read_ok=%d isHidden=%ld menu_hidden_initial=%d",
            hideCallOK ? 1 : 0, hiddenReadOK ? 1 : 0,
            hiddenReadOK ? (long)(hiddenNow & 0xff) : -1L,
            menuHiddenOK ? 1 : 0]);
    }

    // 3) Icon window (AXUIActiveWindow, 50x50, H5GG icon_50.png, alpha 0.8,
    //    cornerRadius 25) created/shown BEFORE the second WKWebView.
    {
        CGFloat iconSize = 50.0;
        CGRect iconFrame = CGRectMake(
            MAX(8.0, sceneBounds.size.width - iconSize - 12.0),
            MAX(60.0, sceneBounds.size.height / 2.0 - iconSize / 2.0),
            iconSize, iconSize);
        iconWin = KRECyanideCreateActiveWindow(activeCls, scene, iconFrame,
                                               10000014, nil);
        if (!r_is_objc_ptr(iconWin)) {
            failReason = @"icon AXUIActiveWindow creation failed";
            goto finish;
        }
        gKRWSBIconWindow = iconWin;
        (void)r_msg2_main(iconWin, "setTag:", KRWSBHUDWindowTag, 0, 0, 0);
        BOOL iconTagOK = r_last_main_ok() ? YES : NO;
        CGRect iconButtonFrame = CGRectMake(0.0, 0.0, iconSize, iconSize);
        uint64_t btn = KRECyanideCreateButton(iconButtonFrame, @"H5GG",
            @"0.07 0.12 0.10 0.55", 25.0, 2.0, @"0.18 0.88 0.54 0.9");
        if (r_is_objc_ptr(btn)) {
            uint64_t image = KRECyanideLoadRemoteIconImage(port);
            if (r_is_objc_ptr(image)) {
                (void)r_msg2_main(btn, "setBackgroundImage:forState:",
                                  image, 0, 0, 0);
                BOOL imageSetOK = r_last_main_ok() ? YES : NO;
                uint64_t empty = r_nsstr_retained("");
                if (empty) {
                    (void)r_msg2_main(btn, "setTitle:forState:", empty,
                                      0, 0, 0);
                    r_release(empty);
                }
                uint64_t clear = r_msg2(r_class("UIColor"), "clearColor",
                                        0, 0, 0, 0);
                if (clear) {
                    (void)r_msg2_main(btn, "setBackgroundColor:", clear,
                                      0, 0, 0);
                }
                iconImageLoaded = imageSetOK;
                gKRWSBIconImageLoaded = imageSetOK;
                if (imageSetOK) {
                    uint64_t btnLayer = r_msg2_main(btn, "layer", 0, 0, 0, 0);
                    if (r_is_objc_ptr(btnLayer)) {
                        double zeroWidth = 0.0;
                        (void)r_msg2_main_raw(btnLayer, "setBorderWidth:",
                                              &zeroWidth, sizeof(zeroWidth),
                                              NULL, 0, NULL, 0, NULL, 0);
                    }
                }
                r_release(image);
            } else {
                KRECyanideMinimalLogLine(@"[h5gg] menu step3 icon image load FAILED (fallback H5GG title button)");
            }
            double alpha = 0.8;
            (void)r_msg2_main_raw(btn, "setAlpha:", &alpha, sizeof(alpha),
                                  NULL, 0, NULL, 0, NULL, 0);
            (void)r_msg2_main(btn, "setAutoresizingMask:", 0, 0, 0, 0);
            if (gKRWSBInteractiveShowSelector.length) {
                uint64_t sel = r_sel(
                    gKRWSBInteractiveShowSelector.UTF8String);
                (void)r_msg2_main(btn, "addTarget:action:forControlEvents:",
                                  menuWin, sel, 64, 0);
            }
            (void)r_msg2_main(iconWin, "addSubview:", btn, 0, 0, 0);
            BOOL iconAddOK = r_last_main_ok() ? YES : NO;
            iconBtn = btn;
            gKRWSBIconButton = btn;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[h5gg] menu step3 icon button: win=0x%llx btn=0x%llx image_loaded=%d add_subview_ok=%d target=menu_win(0x%llx) action=%@ alpha=0.8 cornerRadius=25 tag_ok=%d",
                (unsigned long long)iconWin, (unsigned long long)btn,
                iconImageLoaded ? 1 : 0, iconAddOK ? 1 : 0,
                (unsigned long long)menuWin,
                gKRWSBInteractiveShowSelector.length ?
                    gKRWSBInteractiveShowSelector : @"(none)",
                iconTagOK ? 1 : 0]);
        } else {
            KRECyanideMinimalLogLine(@"[h5gg] menu step3 icon button creation FAILED");
        }
        (void)r_msg2_main(iconWin, "setHidden:", 0, 0, 0, 0);
        BOOL iconShowCallOK = r_last_main_ok() ? YES : NO;
        (void)r_msg2_main(iconWin, "makeKeyAndVisible", 0, 0, 0, 0);
        BOOL iconMakeKeyOK = r_last_main_ok() ? YES : NO;
        uint64_t hiddenVal = r_msg2_main(iconWin, "isHidden", 0, 0, 0, 0);
        BOOL hiddenReadOK = r_last_main_ok() ? YES : NO;
        iconShown = (iconShowCallOK && iconMakeKeyOK && hiddenReadOK &&
                     ((hiddenVal & 0xff) == 0)) ? YES : NO;
        gKRWSBInteractiveIconWindowShown = iconShown;
        uint64_t menuHiddenAfter = r_msg2_main(menuWin, "isHidden",
                                               0, 0, 0, 0);
        if (r_last_main_ok()) {
            menuHiddenOK = ((menuHiddenAfter & 0xff) != 0) ? YES : NO;
            gKRWSBInteractiveMenuHiddenInitial = menuHiddenOK;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu step3b icon shown: show_call_ok=%d make_key_ok=%d hidden_read_ok=%d isHidden=%ld icon_shown=%d menu_hidden_after_icon_show=%d",
            iconShowCallOK ? 1 : 0, iconMakeKeyOK ? 1 : 0,
            hiddenReadOK ? 1 : 0,
            hiddenReadOK ? (long)(hiddenVal & 0xff) : -1L,
            iconShown ? 1 : 0, menuHiddenOK ? 1 : 0]);
    }

    // 4) Menu WKWebView (second WKWebView in this SpringBoard process) with
    //    detailed step logs; added directly to menuWin (no rootVC).
    {
        uint64_t menuWkCls = KRECyanideLookupClassOnce("WKWebView", "menu");
        uint64_t menuWkConfigCls =
            KRECyanideLookupClassOnce("WKWebViewConfiguration", "menu");
        uint64_t allocCfg = 0;
        BOOL allocCfgMainOK = NO;
        if (r_is_objc_ptr(menuWkCls) && r_is_objc_ptr(menuWkConfigCls)) {
            allocCfg = r_msg2_main(menuWkConfigCls, "alloc", 0, 0, 0, 0);
            allocCfgMainOK = r_last_main_ok() ? YES : NO;
            if (r_is_objc_ptr(allocCfg) && allocCfgMainOK) {
                menuConfig = r_msg2_main(allocCfg, "init", 0, 0, 0, 0);
                if (!(r_last_main_ok() ? YES : NO)) menuConfig = 0;
            }
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu step4 config: wkCls=0x%llx cfgCls=0x%llx allocCfg=0x%llx alloc_main_ok=%d menuConfig=0x%llx",
            (unsigned long long)menuWkCls,
            (unsigned long long)menuWkConfigCls,
            (unsigned long long)allocCfg, allocCfgMainOK ? 1 : 0,
            (unsigned long long)menuConfig]);
        CGFloat menuW = MIN(370.0, sceneBounds.size.width - 16.0);
        CGFloat menuH = MIN(600.0, sceneBounds.size.height - 24.0);
        if (menuW < 180.0) menuW = sceneBounds.size.width;
        if (menuH < 180.0) menuH = sceneBounds.size.height;
        CGRect menuBounds = CGRectMake(0.0, 0.0, menuW, menuH);
        uint64_t allocWk = 0;
        BOOL allocWkMainOK = NO;
        if (r_is_objc_ptr(menuWkCls) && r_is_objc_ptr(menuConfig)) {
            allocWk = r_msg2_main(menuWkCls, "alloc", 0, 0, 0, 0);
            allocWkMainOK = r_last_main_ok() ? YES : NO;
            if (r_is_objc_ptr(allocWk) && allocWkMainOK) {
                menuWeb = r_msg2_main_raw(allocWk,
                    "initWithFrame:configuration:",
                    &menuBounds, sizeof(menuBounds),
                    &menuConfig, sizeof(menuConfig),
                    NULL, 0, NULL, 0);
                BOOL rawMainOK = r_last_main_ok() ? YES : NO;
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[h5gg] menu step4b webview init: allocWk=0x%llx alloc_main_ok=%d raw_return=0x%llx raw_main_ok=%d frame=%@",
                    (unsigned long long)allocWk, allocWkMainOK ? 1 : 0,
                    (unsigned long long)menuWeb, rawMainOK ? 1 : 0,
                    KRECyanideRectText(menuBounds)]);
                if (!rawMainOK) menuWeb = 0;
            } else {
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[h5gg] menu step4b webview alloc FAILED allocWk=0x%llx alloc_main_ok=%d",
                    (unsigned long long)allocWk, allocWkMainOK ? 1 : 0]);
            }
        } else {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[h5gg] menu step4b skipped webview creation (wkCls=0x%llx menuConfig=0x%llx)",
                (unsigned long long)menuWkCls,
                (unsigned long long)menuConfig]);
        }
        if (r_is_objc_ptr(menuWeb)) {
            gKRWSBMenuWebView = menuWeb;
            (void)r_msg2_main(menuWeb, "setAutoresizingMask:", 18, 0, 0, 0);
            (void)r_msg2_main(menuWeb, "setAutoresizesSubviews:", 1, 0, 0, 0);
            (void)r_msg2_main(menuWeb, "setOpaque:", 0, 0, 0, 0);
            (void)r_msg2_main(menuWeb, "setUserInteractionEnabled:", 1,
                              0, 0, 0);
            uint64_t clearColor = r_msg2(r_class("UIColor"), "clearColor",
                                         0, 0, 0, 0);
            uint64_t cgColor = clearColor ?
                r_msg2(clearColor, "CGColor", 0, 0, 0, 0) : 0;
            if (clearColor) {
                (void)r_msg2_main(menuWeb, "setBackgroundColor:", clearColor,
                                  0, 0, 0);
            }
            uint64_t webLayer = r_msg2_main(menuWeb, "layer", 0, 0, 0, 0);
            if (r_is_objc_ptr(webLayer)) {
                (void)r_msg2_main(webLayer, "setOpaque:", 0, 0, 0, 0);
                if (cgColor) {
                    (void)r_msg2_main(webLayer, "setBackgroundColor:",
                                      cgColor, 0, 0, 0);
                }
            }
            uint64_t menuScroll = r_msg2_main(menuWeb, "scrollView", 0, 0, 0, 0);
            if (r_is_objc_ptr(menuScroll)) {
                (void)r_msg2_main(menuScroll, "setOpaque:", 0, 0, 0, 0);
                (void)r_msg2_main(menuScroll, "setUserInteractionEnabled:", 1,
                                  0, 0, 0);
                if (clearColor) {
                    (void)r_msg2_main(menuScroll, "setBackgroundColor:",
                                      clearColor, 0, 0, 0);
                }
                uint64_t scrollLayer = r_msg2_main(menuScroll, "layer",
                                                   0, 0, 0, 0);
                if (r_is_objc_ptr(scrollLayer)) {
                    (void)r_msg2_main(scrollLayer, "setOpaque:", 0, 0, 0, 0);
                    if (cgColor) {
                        (void)r_msg2_main(scrollLayer, "setBackgroundColor:",
                                          cgColor, 0, 0, 0);
                    }
                }
                (void)r_msg2_main(menuScroll, "setAutoresizingMask:", 18,
                                  0, 0, 0);
                (void)r_msg2_main(menuScroll, "setScrollEnabled:", 1, 0, 0, 0);
                (void)r_msg2_main(menuScroll, "setBounces:", 1, 0, 0, 0);
            }
            (void)r_msg2_main(menuWin, "addSubview:", menuWeb, 0, 0, 0);
            BOOL webAddOK = r_last_main_ok() ? YES : NO;
            (void)r_msg2_main_raw(menuWeb, "setFrame:", &menuBounds,
                                  sizeof(menuBounds), NULL, 0, NULL, 0,
                                  NULL, 0);
            BOOL webFrameOK = r_last_main_ok() ? YES : NO;
            NSString *menuPath = gKRWSBInteractiveMenuPath.length ?
                gKRWSBInteractiveMenuPath : @"/ui/index.html?mode=menu";
            NSString *menuURLString = [NSString stringWithFormat:
                @"http://127.0.0.1:%u%@", (unsigned)port, menuPath];
            gKRWSBInteractiveMenuURL = menuURLString;
            uint64_t urlStr = r_nsstr_retained(menuURLString.UTF8String ?: "");
            uint64_t nsurl = urlStr ?
                r_msg2(r_class("NSURL"), "URLWithString:", urlStr,
                       0, 0, 0) : 0;
            if (urlStr) r_release(urlStr);
            uint64_t request = r_is_objc_ptr(nsurl) ?
                r_msg2(r_class("NSURLRequest"), "requestWithURL:", nsurl,
                       0, 0, 0) : 0;
            if (r_is_objc_ptr(request)) {
                (void)r_msg2_main(menuWeb, "loadRequest:", request, 0, 0, 0);
                gKRWSBInteractiveMenuLoadOK = r_last_main_ok() ? YES : NO;
            }
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[h5gg] menu step4c webview attached: add_subview_ok=%d set_frame_ok=%d load_request_ok=%d url=%@ user_interaction=YES",
                webAddOK ? 1 : 0, webFrameOK ? 1 : 0,
                gKRWSBInteractiveMenuLoadOK ? 1 : 0,
                gKRWSBInteractiveMenuURL ?: @"-"]);
        }
    }

    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] menu step5 windows: passive_hud=0x%llx/0x%llx hud_url=%@ | menu_win=0x%llx menu_web=0x%llx x_btn=0x%llx menu_hidden_initial=%d menu_load_ok=%d menu_url=%@ | icon_win=0x%llx icon_btn=0x%llx icon_shown=%d icon_image_loaded=%d target=%@",
        (unsigned long long)hudWin, (unsigned long long)hudWeb,
        gKRWSBInteractiveHudURL ?: @"-",
        (unsigned long long)menuWin, (unsigned long long)menuWeb,
        (unsigned long long)menuCloseBtn, menuHiddenOK ? 1 : 0,
        gKRWSBInteractiveMenuLoadOK ? 1 : 0,
        gKRWSBInteractiveMenuURL ?: @"-",
        (unsigned long long)iconWin, (unsigned long long)iconBtn,
        iconShown ? 1 : 0, iconImageLoaded ? 1 : 0,
        gKRWSBInteractiveTarget ?: @"Game"]);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] menu step5 probe: makeKeyAndVisible=%d _orderFrontWithoutMakingKey=%d _orderFrontWithoutMakingKey:=%d setHidden:=%d chosen_show_selector=%@ close_selector=setHidden: icon_target=menu_win(0x%llx) close_target=menu_win(0x%llx)",
        gKRWSBInteractiveProbeMakeKeyAndVisible ? 1 : 0,
        gKRWSBInteractiveProbeOrderFront ? 1 : 0,
        gKRWSBInteractiveProbeOrderFrontArg ? 1 : 0,
        gKRWSBInteractiveProbeSetHidden ? 1 : 0,
        gKRWSBInteractiveShowSelector.length ?
            gKRWSBInteractiveShowSelector : @"(none)",
        (unsigned long long)menuWin, (unsigned long long)menuWin]);

    ok = hudOK && r_is_objc_ptr(menuWin) && r_is_objc_ptr(menuWeb) &&
        r_is_objc_ptr(iconWin) && r_is_objc_ptr(iconBtn) && iconShown &&
        menuHiddenOK && gKRWSBInteractiveMenuLoadOK &&
        gKRWSBInteractiveShowSelector.length > 0;
    if (!ok) {
        partialIconMenu = iconShown && r_is_objc_ptr(iconWin) &&
            r_is_objc_ptr(iconBtn) && r_is_objc_ptr(menuWin) && menuHiddenOK;
        if (!failReason.length) {
            if (!r_is_objc_ptr(menuWeb)) {
                failReason = @"menu WKWebView creation failed (see step4/step4b logs)";
            } else if (!gKRWSBInteractiveMenuLoadOK) {
                failReason = @"menu WKWebView loadRequest failed";
            } else if (!iconShown) {
                failReason = @"icon window was not shown";
            } else if (!gKRWSBInteractiveShowSelector.length) {
                failReason = @"no show selector responded on menu AXUIActiveWindow";
            } else {
                failReason = @"interactive menu setup incomplete";
            }
        }
    }

finish:;
    if (!ok && !partialIconMenu) {
        // Deterministic cleanup of any partially created objects.
        if (r_is_objc_ptr(menuCloseBtn)) {
            (void)r_msg2_main(menuCloseBtn, "release", 0, 0, 0, 0);
        }
        if (r_is_objc_ptr(iconBtn)) {
            (void)r_msg2_main(iconBtn, "release", 0, 0, 0, 0);
        }
        if (r_is_objc_ptr(menuWeb)) {
            (void)r_msg2_main(menuWeb, "release", 0, 0, 0, 0);
        }
        if (r_is_objc_ptr(iconWin)) {
            KRECyanideHideAndReleaseSpringBoardWindow(iconWin,
                                                      "menu-fail-icon");
        }
        if (r_is_objc_ptr(menuWin)) {
            KRECyanideHideAndReleaseSpringBoardWindow(menuWin,
                                                      "menu-fail-menu");
        }
        if (r_is_objc_ptr(menuConfig)) {
            (void)r_msg2(menuConfig, "release", 0, 0, 0, 0);
        }
        if (r_is_objc_ptr(gKRWSBWebView)) {
            (void)r_msg2_main(gKRWSBWebView, "release", 0, 0, 0, 0);
            gKRWSBWebView = 0;
        }
        if (r_is_objc_ptr(gKRWSBWebViewWindow)) {
            KRECyanideHideAndReleaseSpringBoardWindow(gKRWSBWebViewWindow,
                                                      "menu-fail-hud");
            gKRWSBWebViewWindow = 0;
        }
        if (r_is_objc_ptr(gKRWSBWebViewRootVC)) {
            uint64_t vc = gKRWSBWebViewRootVC;
            gKRWSBWebViewRootVC = 0;
            (void)r_msg2_main(vc, "release", 0, 0, 0, 0);
        }
        gKRWSBIconWindow = 0;
        gKRWSBIconRootVC = 0;
        gKRWSBIconButton = 0;
        gKRWSBMenuWindow = 0;
        gKRWSBMenuRootVC = 0;
        gKRWSBMenuWebView = 0;
        gKRWSBMenuCloseButton = 0;
        gKRWSBInteractiveHudWindow = 0;
        gKRWSBInteractiveHudWebView = 0;
        gKRWSBWebViewShown = NO;
    } else if (!ok && partialIconMenu) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu PARTIAL SUCCESS: icon + menu window created/shown/hidden (icon_shown=1 menu_hidden=1) but menu WKWebView unavailable (menu_web=0x%llx); windows intentionally left in SpringBoard for icon/tap/X verification. reason=%@",
            (unsigned long long)menuWeb, failReason ?: @"unknown"]);
    }
    detail = [NSString stringWithFormat:
        @"Interactive menu(3 windows, H5GG Floating On Screen): passive_hud=0x%llx webview=0x%llx hud_url=%@ | menu_win=0x%llx menu_web=0x%llx x_btn=0x%llx menu_hidden_initial=%d menu_load_ok=%d menu_url=%@ | icon_win=0x%llx icon_btn=0x%llx icon_shown=%d icon_image_loaded=%d icon_alpha=0.8 icon_cornerRadius=25 | probe(makeKeyAndVisible=%d orderFront=%d orderFrontArg=%d setHidden=%d) show_selector=%@ close_selector=setHidden: target=%@ partial=%d%@",
        (unsigned long long)hudWin, (unsigned long long)hudWeb,
        gKRWSBInteractiveHudURL ?: @"-",
        (unsigned long long)menuWin, (unsigned long long)menuWeb,
        (unsigned long long)menuCloseBtn, menuHiddenOK ? 1 : 0,
        gKRWSBInteractiveMenuLoadOK ? 1 : 0,
        gKRWSBInteractiveMenuURL ?: @"-",
        (unsigned long long)iconWin, (unsigned long long)iconBtn,
        iconShown ? 1 : 0, iconImageLoaded ? 1 : 0,
        gKRWSBInteractiveProbeMakeKeyAndVisible ? 1 : 0,
        gKRWSBInteractiveProbeOrderFront ? 1 : 0,
        gKRWSBInteractiveProbeOrderFrontArg ? 1 : 0,
        gKRWSBInteractiveProbeSetHidden ? 1 : 0,
        gKRWSBInteractiveShowSelector.length ?
            gKRWSBInteractiveShowSelector : @"(none)",
        gKRWSBInteractiveTarget ?: @"Game",
        partialIconMenu ? 1 : 0,
        ok ? @"" : [@" reason=" stringByAppendingString:failReason ?: @"unknown"]];
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] menu result ok=%d partial=%d detail=%@",
        ok ? 1 : 0, partialIconMenu ? 1 : 0, detail]);
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = detail;
}

static void KRECyanideRunSpringBoardHUDCleanupOp(BOOL *okOut,
                                                 NSString **detailOut) {
    KRECyanideMinimalLogLine(@"[hosted] testCleanup === SpringBoard KRW HUD window cleanup begin ===");
    unsigned int hidden = KRECyanideHideStaleSpringBoardHUDWindows(@"cleanup-op");
    gKRWSBHUDCleanupHiddenCount = hidden;
    NSString *detail = [NSString stringWithFormat:
        @"hidden_stale_hud_windows=%u (only KRW-tagged/identifier windows were hidden; subviews hidden; no release)",
        hidden];
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] testCleanup result ok=1 detail=%@", detail]);
    if (okOut) *okOut = YES;
    if (detailOut) *detailOut = detail;
}

// Stops/cleans a SpringBoard-side Test A before the session is released:
// unregister both contexts (done by caller) then hide/release the windows on
// SpringBoard's main thread.
static void KRECyanideCleanupSpringBoardTestWindows(void) {
    uint64_t w1 = gKRWSBTestWindow1;
    uint64_t w2 = gKRWSBTestWindow2;
    uint64_t webView = gKRWSBWebView;
    uint64_t webViewWindow = gKRWSBWebViewWindow;
    uint64_t rootVC = gKRWSBWebViewRootVC;
    uint64_t menuWin = gKRWSBMenuWindow;
    uint64_t menuVC = gKRWSBMenuRootVC;
    uint64_t menuWeb = gKRWSBMenuWebView;
    uint64_t menuCloseBtn = gKRWSBMenuCloseButton;
    uint64_t iconWin = gKRWSBIconWindow;
    uint64_t iconVC = gKRWSBIconRootVC;
    uint64_t iconBtn = gKRWSBIconButton;
    gKRWSBTestWindow1 = 0;
    gKRWSBTestWindow2 = 0;
    gKRWSBWebView = 0;
    gKRWSBWebViewWindow = 0;
    gKRWSBWebViewRootVC = 0;
    gKRWSBWebViewRootVCSet = NO;
    gKRWSBMenuWindow = 0;
    gKRWSBMenuRootVC = 0;
    gKRWSBMenuWebView = 0;
    gKRWSBMenuCloseButton = 0;
    gKRWSBIconWindow = 0;
    gKRWSBIconRootVC = 0;
    gKRWSBIconButton = 0;
    gKRWSBInteractiveHudWindow = 0;
    gKRWSBInteractiveHudWebView = 0;
    gKRWSBInteractiveIconWindowShown = NO;
    if (r_is_objc_ptr(w1)) {
        KRECyanideHideAndReleaseSpringBoardWindow(w1, "A1-stop");
    }
    if (r_is_objc_ptr(w2)) {
        KRECyanideHideAndReleaseSpringBoardWindow(w2, "A2-stop");
    }
    if (r_is_objc_ptr(webView)) {
        (void)r_msg2_main(webView, "release", 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC cleanup release(webView=0x%llx) main_ok=%d",
            (unsigned long long)webView,
            r_last_main_ok() ? 1 : 0]);
    }
    if (r_is_objc_ptr(webViewWindow)) {
        KRECyanideHideAndReleaseSpringBoardWindow(webViewWindow, "C-stop");
    }
    if (r_is_objc_ptr(rootVC)) {
        (void)r_msg2_main(rootVC, "release", 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] testC cleanup release(rootVC=0x%llx) main_ok=%d",
            (unsigned long long)rootVC,
            r_last_main_ok() ? 1 : 0]);
    }
    // Interactive floating icon + menu window cleanup (page=menu).
    if (r_is_objc_ptr(menuCloseBtn)) {
        (void)r_msg2_main(menuCloseBtn, "release", 0, 0, 0, 0);
    }
    if (r_is_objc_ptr(iconBtn)) {
        (void)r_msg2_main(iconBtn, "release", 0, 0, 0, 0);
    }
    if (r_is_objc_ptr(menuWeb)) {
        (void)r_msg2_main(menuWeb, "release", 0, 0, 0, 0);
    }
    if (r_is_objc_ptr(iconWin)) {
        KRECyanideHideAndReleaseSpringBoardWindow(iconWin, "menu-icon-stop");
    }
    if (r_is_objc_ptr(menuWin)) {
        KRECyanideHideAndReleaseSpringBoardWindow(menuWin, "menu-window-stop");
    }
    if (r_is_objc_ptr(iconVC)) {
        (void)r_msg2_main(iconVC, "release", 0, 0, 0, 0);
    }
    if (r_is_objc_ptr(menuVC)) {
        (void)r_msg2_main(menuVC, "release", 0, 0, 0, 0);
    }
    if (r_is_objc_ptr(menuWin) || r_is_objc_ptr(iconWin) || r_is_objc_ptr(menuWeb)) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu cleanup released: icon_win=0x%llx icon_btn=0x%llx icon_rootvc=0x%llx menu_win=0x%llx menu_web=0x%llx x_btn=0x%llx menu_rootvc=0x%llx",
            (unsigned long long)iconWin, (unsigned long long)iconBtn,
            (unsigned long long)iconVC, (unsigned long long)menuWin,
            (unsigned long long)menuWeb, (unsigned long long)menuCloseBtn,
            (unsigned long long)menuVC]);
    }
}


// ---------------------------------------------------------------------------
// M2: dylib placement + dlopen via Cyanide Duo general session / remote_objc
// ---------------------------------------------------------------------------

// Placement uses Cyanide's own vendored terminus_sbx_escape() (Cyanide
// kexploit/terminus_sbx.m, unmodified), which uses the Cyanide Terminus
// backend KRW and issues/consumes real sandbox extension tokens for "/" and
// "/private/var". The old krw-engine KRESandboxEscape/krw_sandbox.{h,m} is NOT
// used (no krw-engine KRW / layout mixing).
static NSString *KRECyanideVariantBundlePath(NSString *variant) {
    NSString *name = [@"Krwtweak-" stringByAppendingString:variant];
    NSString *path = [[NSBundle mainBundle] pathForResource:name
                                                     ofType:@"dylib"
                                                inDirectory:@"Krwtweak"];
    if (!path.length) {
        path = [[NSBundle mainBundle] pathForResource:name ofType:@"dylib"];
    }
    return path;
}

static BOOL KRECyanidePlaceDylib(NSString *source, NSString *directory,
                                 NSString *fileName, NSString **outPath,
                                 NSString **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    BOOL isDirectory = NO;
    NSError *fmError = nil;
    if (![fm fileExistsAtPath:directory isDirectory:&isDirectory]) {
        if (![fm createDirectoryAtPath:directory
           withIntermediateDirectories:YES
                            attributes:nil
                                 error:&fmError]) {
            BOOL nowDirectory = NO;
            if (!([fm fileExistsAtPath:directory isDirectory:&nowDirectory] &&
                  nowDirectory)) {
                if (error) *error = [NSString stringWithFormat:
                    @"mkdir %@: %@", directory,
                    fmError.localizedDescription ?: @"unknown error"];
                return NO;
            }
        }
    } else if (!isDirectory) {
        if (error) *error = [NSString stringWithFormat:
            @"%@ exists but is not a directory", directory];
        return NO;
    }
    chmod(directory.fileSystemRepresentation, 0755);
    NSString *destination = [directory stringByAppendingPathComponent:fileName];
    [fm removeItemAtPath:destination error:nil];
    fmError = nil;
    if (![fm copyItemAtPath:source toPath:destination error:&fmError]) {
        if (error) *error = [NSString stringWithFormat:@"copy to %@: %@",
            destination, fmError.localizedDescription ?: @"unknown error"];
        return NO;
    }
    chmod(destination.fileSystemRepresentation, 0644);
    if (access(destination.fileSystemRepresentation, R_OK) != 0) {
        if (error) *error = [NSString stringWithFormat:
            @"%@ is not readable after copy (errno %d %s)",
            destination, errno, strerror(errno)];
        return NO;
    }
    if (outPath) *outPath = destination;
    return YES;
}

// Returns an array of variant records:
//   @{ @"variant": ..., @"source": ..., @"paths": @[ @{label, path}, ... ] }
// All files are placed BEFORE the Duo session is opened so the held SpringBoard
// window contains only the dlopen attempts.
static NSArray<NSDictionary<NSString *, id> *> *
KRECyanidePrepareInjectPayloads(NSString **errorOut) {
    KRECyanideMinimalLogLine(@"[M2] === payload prepare begin (sandbox escape + placement before Duo session) ===");
    if (!kernel_session_ready()) {
        if (errorOut) *errorOut = @"kernel_session_ready() is false; run Step 1 first";
        KRECyanideMinimalLogLine(@"[M2] refused: kernel_session_ready() is false; run Step 1 first");
        return nil;
    }

    BOOL escaped = terminus_sbx_is_escaped() ? YES : NO;
    if (!escaped) {
        NSString *sandboxError = nil;
        uint64_t startNs = KRECyanideNowNs();
        BOOL escapedNow = terminus_sbx_escape(&sandboxError) ? YES : NO;
        escaped = terminus_sbx_is_escaped() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] terminus_sbx_escape=%d is_escaped=%d ms=%.1f error=%@",
            escapedNow ? 1 : 0, escaped ? 1 : 0,
            (double)(KRECyanideNowNs() - startNs) / 1e6,
            sandboxError ?: @"none"]);
    } else {
        KRECyanideMinimalLogLine(@"[M2] terminus_sbx_is_escaped=1 (root file tokens already active)");
    }

    NSString *docs = [NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (!docs.length) docs = NSTemporaryDirectory();
    NSArray<NSDictionary<NSString *, NSString *> *> *directories = @[
        @{@"label": @"/private/var/tmp",
          @"path": @"/private/var/tmp/krwtweak-poc"},
        @{@"label": @"/private/var/mobile/Media",
          @"path": @"/private/var/mobile/Media/krwtweak-poc"},
        @{@"label": @"app Documents",
          @"path": [docs stringByAppendingPathComponent:@"krwtweak"]},
        @{@"label": @"/private/var/mobile/Library/Caches",
          @"path": @"/private/var/mobile/Library/Caches/krwtweak-poc"},
    ];

    // adhoc -> codesign-adhoc -> entitled -> unsigned (requested order).
    NSArray<NSString *> *variants = @[
        @"adhoc", @"codesign-adhoc", @"entitled", @"unsigned"
    ];
    NSMutableArray<NSDictionary<NSString *, id> *> *variantRecords =
        [NSMutableArray array];
    for (NSString *variant in variants) {
        NSString *source = KRECyanideVariantBundlePath(variant);
        if (!source.length) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M2] payload variant=%@ MISSING from app bundle Krwtweak/", variant]);
            continue;
        }
        struct stat sourceStat = {0};
        stat(source.fileSystemRepresentation, &sourceStat);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] payload variant=%@ source=%@ size=%lld",
            variant, source, (long long)sourceStat.st_size]);

        NSMutableArray<NSDictionary<NSString *, NSString *> *> *placed =
            [NSMutableArray array];
        for (NSDictionary<NSString *, NSString *> *dir in directories) {
            NSString *destination = nil;
            NSString *reason = nil;
            BOOL ok = KRECyanidePlaceDylib(source, dir[@"path"],
                                           source.lastPathComponent,
                                           &destination, &reason);
            if (ok && destination.length) {
                [placed addObject:@{@"label": dir[@"label"],
                                    @"path": destination}];
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[M2] placed variant=%@ [%@] -> %@ readable=1",
                    variant, dir[@"label"], destination]);
            } else {
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[M2] placement failed variant=%@ [%@] dir=%@ reason=%@",
                    variant, dir[@"label"], dir[@"path"],
                    reason ?: @"unknown error"]);
            }
        }
        if (placed.count) {
            [variantRecords addObject:@{
                @"variant": variant,
                @"source": source,
                @"paths": [placed copy],
            }];
        }
    }

    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] payload prepare done: escaped=%d variants_with_paths=%lu",
        escaped ? 1 : 0, (unsigned long)variantRecords.count]);
    if (variantRecords.count == 0) {
        if (errorOut) *errorOut = @"no Krwtweak dylib could be placed in a readable path";
        KRECyanideMinimalLogLine(@"[M2] payload prepare FAILED: no placed paths");
        return nil;
    }
    return [variantRecords copy];
}

static NSString *KRECyanideClassifyDlerror(NSString *text) {
    NSString *lower = text.lowercaseString ?: @"";
    if (!lower.length) return @"empty_dlerror";
    if ([lower containsString:@"no such file"] ||
        [lower containsString:@"cannot open"] ||
        ([lower containsString:@"not found"] && [lower containsString:@"image"])) {
        return @"path_or_image_missing";
    }
    if ([lower containsString:@"code signature"] ||
        [lower containsString:@"signature"] ||
        [lower containsString:@"amfi"] ||
        [lower containsString:@"not valid"] ||
        [lower containsString:@"cs_invalid"]) {
        return @"code_signature";
    }
    if ([lower containsString:@"library validation"] ||
        [lower containsString:@"library not loaded"] ||
        [lower containsString:@"different team"]) {
        return @"library_validation";
    }
    if ([lower containsString:@"sandbox"] ||
        [lower containsString:@"permission denied"] ||
        [lower containsString:@"operation not permitted"]) {
        return @"sandbox_or_permission_denied";
    }
    if ([lower containsString:@"mach-o"] ||
        [lower containsString:@"malformed"] ||
        [lower containsString:@"not a valid"] ||
        [lower containsString:@"architecture"] ||
        [lower containsString:@"cpu type"]) {
        return @"dyld_load_failure";
    }
    return @"other";
}

// Clears dlerror, mallocs+writes the path in SpringBoard, calls
// dlopen(path, RTLD_NOW) through Cyanide's remote_objc r_dlsym_call (which
// routes over the active Duo general session), and reads the full dlerror text
// on failure. Mutates record with return/error/classification.
static void KRECyanideAttemptDlopenPath(NSString *path, NSString *variant,
                                        NSString *label,
                                        NSMutableDictionary<NSString *, id> *record) {
    record[@"path"] = path ?: @"";
    record[@"variant"] = variant ?: @"";
    record[@"label"] = label ?: @"";
    record[@"success"] = @NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] dlopen attempt variant=%@ path=%@ [%@]",
        variant, path, label]);
    const char *cpath = path.UTF8String;
    if (!cpath) {
        record[@"dlerror"] = @"path encoding failed";
        record[@"classification"] = @"internal";
        return;
    }
    size_t length = strlen(cpath) + 1;

    // Clear stale dlerror state.
    uint64_t stale = r_dlsym_call(R_TIMEOUT, "dlerror",
                                  0, 0, 0, 0, 0, 0, 0, 0);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] dlerror(clear) -> %@ call_ok=%d",
        KRECyanideHex(stale), r_last_call_ok() ? 1 : 0]);

    uint64_t remoteString = r_dlsym_call(R_TIMEOUT, "malloc", length,
                                         0, 0, 0, 0, 0, 0, 0);
    BOOL mallocOK = r_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] malloc(%zu) -> %@ call_ok=%d",
        length, KRECyanideHex(remoteString), mallocOK ? 1 : 0]);
    if (!mallocOK || !remoteString) {
        NSString *message = [NSString stringWithFormat:
            @"malloc failed (call_ok=%d return=%@)",
            mallocOK ? 1 : 0, KRECyanideHex(remoteString)];
        record[@"dlerror"] = message;
        record[@"classification"] = @"internal";
        KRECyanideMinimalLogLine([NSString stringWithFormat:@"[M2] %@", message]);
        return;
    }

    if (!remote_write(remoteString, cpath, length)) {
        NSString *message = @"remote path write failed";
        record[@"dlerror"] = message;
        record[@"classification"] = @"internal";
        KRECyanideMinimalLogLine([NSString stringWithFormat:@"[M2] %@", message]);
        (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                           0, 0, 0, 0, 0, 0, 0);
        return;
    }
    if (length <= 1024) {
        char verify[1024] = {0};
        if (remote_read(remoteString, verify, length)) {
            BOOL matches = memcmp(verify, cpath, length) == 0;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M2] path write readback=%@ (%s)",
                matches ? @"OK" : @"MISMATCH", verify]);
            if (!matches) {
                record[@"dlerror"] = @"remote path readback mismatch";
                record[@"classification"] = @"internal";
                (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                                   0, 0, 0, 0, 0, 0, 0);
                return;
            }
        } else {
            KRECyanideMinimalLogLine(@"[M2] path write readback failed (remote_read)");
        }
    }

    uint64_t handle = r_dlsym_call(10, "dlopen", remoteString,
                                   2 /* RTLD_NOW */, 0, 0, 0, 0, 0, 0);
    BOOL callOK = r_last_call_ok() ? YES : NO;
    record[@"dlopen_ret"] = KRECyanideHex(handle);
    record[@"call_ok"] = @(callOK);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] dlopen(path, RTLD_NOW) variant=%@ call_ok=%d return=%@",
        variant, callOK ? 1 : 0, KRECyanideHex(handle)]);
    if (callOK && handle != 0) {
        record[@"success"] = @YES;
        record[@"handle"] = KRECyanideHex(handle);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] dlopen SUCCESS variant=%@ path=%@ handle=%@ (Krwtweak constructor should run; check KRW-TWEAK 56x56 window)",
            variant, path, KRECyanideHex(handle)]);
        (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                           0, 0, 0, 0, 0, 0, 0);
        return;
    }

    NSString *dlerrorText = @"";
    if (!callOK) {
        dlerrorText = @"dlopen remote call did not complete";
        KRECyanideMinimalLogLine([NSString stringWithFormat:@"[M2] %@", dlerrorText]);
    } else {
        uint64_t errorPointer = r_dlsym_call(R_TIMEOUT, "dlerror",
                                             0, 0, 0, 0, 0, 0, 0, 0);
        BOOL dlerrorOK = r_last_call_ok() ? YES : NO;
        if (dlerrorOK && errorPointer) {
            char buffer[2048] = {0};
            BOOL readOK = remote_read_string(errorPointer, buffer,
                                             sizeof(buffer) - 1);
            size_t got = readOK ? strlen(buffer) : 0;
            if (!readOK) {
                size_t chunk = 0;
                int currentPid = remote_call_current_pid();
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
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[M2] dlerror remote_read_string failed (pid=%d); fallback len=%zu",
                    currentPid, got]);
            }
            dlerrorText = [NSString stringWithUTF8String:buffer] ?:
                @"(non-UTF8 dlerror)";
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M2] dlerror ptr=%@ len=%zu -> %@",
                KRECyanideHex(errorPointer), got, dlerrorText]);
        } else {
            dlerrorText = [NSString stringWithFormat:
                @"(dlerror returned NULL; call_ok=%d ptr=%@)",
                dlerrorOK ? 1 : 0, KRECyanideHex(errorPointer)];
            KRECyanideMinimalLogLine([NSString stringWithFormat:@"[M2] %@", dlerrorText]);
        }
    }
    record[@"dlerror"] = dlerrorText;
    record[@"classification"] = KRECyanideClassifyDlerror(dlerrorText);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] dlopen FAILED variant=%@ path=%@ classification=%@ dlerror=%@",
        variant, path, record[@"classification"], dlerrorText]);
    (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                       0, 0, 0, 0, 0, 0, 0);
}

static void KRECyanideRunInjectTweakOp(
    NSArray<NSDictionary<NSString *, id> *> *variantRecords,
    NSMutableArray<NSMutableDictionary<NSString *, id> *> *attempts,
    BOOL *okOut, NSString **detailOut,
    NSString **successVariantOut, NSString **successHandleOut) {
    BOOL anySuccess = NO;
    NSString *successVariant = @"";
    NSString *successHandle = @"";
    NSString *successPath = @"";
    for (NSDictionary<NSString *, id> *variantRecord in variantRecords) {
        NSString *variant = variantRecord[@"variant"];
        NSArray<NSDictionary<NSString *, NSString *> *> *paths =
            variantRecord[@"paths"];
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] === variant %@: %lu placed path(s) ===",
            variant, (unsigned long)paths.count]);
        for (NSDictionary<NSString *, NSString *> *pathRecord in paths) {
            NSMutableDictionary<NSString *, id> *record =
                [NSMutableDictionary dictionary];
            KRECyanideAttemptDlopenPath(pathRecord[@"path"], variant,
                                        pathRecord[@"label"], record);
            [attempts addObject:record];
            if ([record[@"success"] boolValue]) {
                anySuccess = YES;
                successVariant = variant ?: @"";
                successHandle = record[@"handle"] ?: @"";
                successPath = record[@"path"] ?: @"";
                break;
            }
        }
        if (anySuccess) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M2] variant %@ SUCCESS; skipping remaining variants",
                variant]);
            break;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] variant %@ failed on all placed paths", variant]);
    }
    if (okOut) *okOut = anySuccess;
    if (successVariantOut) *successVariantOut = successVariant;
    if (successHandleOut) *successHandleOut = successHandle;
    if (detailOut) *detailOut = anySuccess ?
        [NSString stringWithFormat:
            @"dlopen SUCCESS variant=%@ handle=%@ path=%@ attempts=%lu",
            successVariant, successHandle, successPath,
            (unsigned long)attempts.count] :
        [NSString stringWithFormat:
            @"dlopen FAILED: all %lu attempt(s) across %lu variant(s); see [M2] dlerror lines",
            (unsigned long)attempts.count,
            (unsigned long)variantRecords.count];
}

// Holds the Duo session for 20 s with the live pump enabled (25 ms slices).
// This is the optional responsiveness test: if the pump works, SpringBoard's
// main run loop runs between slices and the device stays light; the session is
// still stopped immediately after the 20 s window.
static void KRECyanideRunHoldPumpOp(pid_t sessionPID, BOOL *okOut, NSString **detailOut) {
    const int holdSeconds = 20;
    BOOL heldAlive = YES;
    for (int sec = 1; sec <= holdSeconds; ++sec) {
        usleep(1000000);
        BOOL active = TerminusDuoGeneralSessionActive() &&
                      krw_duo_general_session_active();
        BOOL alive = KRECyanideProcessAlive(sessionPID);
        if ((sec % 5) == 0 || !active || !alive) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M1] LIVE_PUMP_HOLD t=%d/%ds active=%d remote_call_duo=%d springboard_pid=%d alive=%d (pump=on slice_ms=25; session is held only for this window)",
                sec, holdSeconds, active ? 1 : 0,
                remote_call_duo_session_active() ? 1 : 0,
                (int)sessionPID, alive ? 1 : 0]);
        }
        if (!active || !alive) {
            heldAlive = NO;
            break;
        }
    }
    BOOL activeAtEnd = TerminusDuoGeneralSessionActive() &&
                       krw_duo_general_session_active();
    BOOL ok = heldAlive && activeAtEnd;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"held=%ds live_pump=on slice_ms=25 session_active_at_end=%d springboard_alive=%d (then pumped off and stopped)",
        holdSeconds, activeAtEnd ? 1 : 0, heldAlive ? 1 : 0];
}

#pragma mark - Post-stop watchdog checks (+30 s / +60 s)

// Schedules two read-only checks after the session has been stopped. They only
// probe the SpringBoard pid with kill(pid, 0) and read the Duo lifecycle
// globals, proving whether the target survived after the session was released.
static void KRECyanideSchedulePostStopCheck(pid_t springboardPID, NSString *stepName) {
    if (springboardPID <= 1) return;
    NSString *label = [stepName copy];
    for (int i = 0; i < 2; ++i) {
        const int delaySeconds = (i == 0) ? 30 : 60;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                     (int64_t)delaySeconds * NSEC_PER_SEC),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            BOOL alive = KRECyanideProcessAlive(springboardPID);
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M1] POST_STOP_CHECK +%ds step=%@ springboard_pid=%d alive=%d duo_active=%d remote_call_duo=%d local_state=%d used_up=%d (session is not held; alive=1 means no respring detected)",
                delaySeconds, label, (int)springboardPID, alive ? 1 : 0,
                TerminusDuoGeneralSessionActive() ? 1 : 0,
                remote_call_duo_session_active() ? 1 : 0,
                remote_call_has_local_state() ? 1 : 0,
                TerminusDuoSessionUsedUp() ? 1 : 0]);
        });
    }
}

#pragma mark - One-shot test driver

static NSDictionary<NSString *, id> *
KRECyanideRunOneShotWithContext(KRECyanideOneShotStep step,
                                NSArray<NSDictionary<NSString *, id> *> *injectVariants,
                                unsigned int hostedContextId,
                                BOOL hostedKeepSession) {
    NSString *stepName = KRECyanideStepName(step);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] === ONE-SHOT begin: step=%@ keep_session=%d (Init -> live pump ON -> op -> pump OFF -> immediate Stop unless keep_session=1) ===",
        stepName, hostedKeepSession ? 1 : 0]);

    BOOL usedDuo = NO;
    NSString *path = @"none";
    NSString *errorText = @"";
    BOOL opRan = NO;
    BOOL opOK = NO;
    NSString *opDetail = @"skipped (init failed)";
    pid_t sessionPID = 0;
    NSMutableArray<NSMutableDictionary<NSString *, id> *> *injectAttempts = nil;
    BOOL injectSuccess = NO;
    NSString *injectVariant = @"";
    NSString *injectHandle = @"";
    KRECyanideHostedOpInfo hostedInfo;
    memset(&hostedInfo, 0, sizeof(hostedInfo));

    uint64_t initStartNs = KRECyanideNowNs();
    BOOL initOK = KRECyanideStartRemoteSession(&usedDuo, &path, &errorText);
    uint64_t initEndNs = KRECyanideNowNs();
    double initMs = (double)(initEndNs - initStartNs) / 1e6;

    if (initOK) {
        sessionPID = usedDuo ? krw_duo_general_session_pid() : remote_call_current_pid();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] init PASS step=%@ path=%@ session_pid=%d init_ms=%.1f; running op now (no hold wait)",
            stepName, path, (int)sessionPID, initMs]);

        uint64_t opStartNs = KRECyanideNowNs();
        switch (step) {
            case KRECyanideOneShotStepInitStop:
                // No remote operation at all: start -> stop immediately.
                opRan = NO;
                opOK = YES;
                opDetail = @"no remote call (init only)";
                break;
            case KRECyanideOneShotStepGetpid:
                opRan = YES;
                KRECyanideRunGetpidOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepMemory:
                opRan = YES;
                KRECyanideRunMemoryOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepAppWindows:
                opRan = YES;
                KRECyanideRunAppWindowsOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepViewSetTag:
                opRan = YES;
                KRECyanideRunViewSetTagOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepProcessInfo:
                opRan = YES;
                KRECyanideRunProcessInfoOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepHoldPump:
                opRan = YES;
                KRECyanideRunHoldPumpOp(sessionPID, &opOK, &opDetail);
                break;
            case KRECyanideOneShotStepBatch2c2f:
                opRan = YES;
                KRECyanideRunBatch2c2fOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepInjectTweak:
                opRan = YES;
                injectAttempts = [NSMutableArray array];
                KRECyanideRunInjectTweakOp(injectVariants, injectAttempts,
                                           &opOK, &opDetail,
                                           &injectVariant, &injectHandle);
                injectSuccess = opOK;
                break;
            case KRECyanideOneShotStepHostedWindow:
                opRan = YES;
                KRECyanideRunHostedRegisterOp(hostedContextId, &hostedInfo,
                                              &opOK, &opDetail);
                break;
            case KRECyanideOneShotStepSpringBoardWindow:
                opRan = YES;
                KRECyanideRunSpringBoardWindowOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepSpringBoardWebView:
                opRan = YES;
                KRECyanideRunSpringBoardWebViewOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepSpringBoardWebViewNoHold:
                opRan = YES;
                KRECyanideRunSpringBoardWebViewOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepSpringBoardHUDCleanup:
                opRan = YES;
                KRECyanideRunSpringBoardHUDCleanupOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepSpringBoardH5GGOverlay:
                opRan = YES;
                KRECyanideRunSpringBoardWebViewOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepSpringBoardInteractiveMenu:
                opRan = YES;
                KRECyanideRunSpringBoardInteractiveMenuOp(&opOK, &opDetail);
                break;
        }
        uint64_t opEndNs = KRECyanideNowNs();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] op result: step=%@ ran=%d ok=%d ms=%.1f detail=%@",
            stepName, opRan ? 1 : 0, opOK ? 1 : 0,
            (double)(opEndNs - opStartNs) / 1e6, opDetail ?: @""]);
    } else {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] init FAILED step=%@ path=%@ ms=%.1f error=%@ (no operation was run)",
            stepName, path, initMs, errorText.length ? errorText : @"unknown"]);
    }

    // Stop immediately after the single operation (or after a failed start on
    // the Duo path, where stop is a safe no-op when nothing was opened).
    uint64_t stopStartNs = KRECyanideNowNs();
    double holdMs = initOK ? (double)(stopStartNs - initEndNs) / 1e6 : 0.0;
    int stopRC = 0;
    BOOL stopOK = YES;
    BOOL sessionHeld = NO;
    if (initOK) {
        BOOL keepHostedSession = opOK &&
            (((step == KRECyanideOneShotStepHostedWindow) && hostedKeepSession) ||
             (step == KRECyanideOneShotStepSpringBoardWindow) ||
             (step == KRECyanideOneShotStepSpringBoardWebView) ||
             ((step == KRECyanideOneShotStepSpringBoardH5GGOverlay) &&
              gKRWSBOverlayHoldSession) ||
             ((step == KRECyanideOneShotStepSpringBoardInteractiveMenu) &&
              gKRWSBInteractiveHoldSession));
        if (keepHostedSession) {
            sessionHeld = YES;
            holdMs = (double)(KRECyanideNowNs() - initEndNs) / 1e6;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] KEEP SESSION: step=%@ keep_session=1 op_ok=1 -> pump stays ON slice_ms=25 and Duo session stays ACTIVE (not stopped yet); press Stop Hosted Window to unregister + pump OFF + TerminusDuoGeneralSessionStop. elapsed_ms=%.1f",
                stepName, holdMs]);
            KRECyanideLogSessionState(@"kept session state (hosted keep mode)");
        } else {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M1] STOP requested step=%@ hold_ms=%.1f (init return -> stop call; NOT held after this)",
                stepName, holdMs]);
            if (usedDuo) {
                stopOK = KRECyanideStopDuoSession(&stopRC);
            } else {
                stopOK = KRECyanideStopTaskRopSession(&stopRC);
            }
            KRECyanideLogSessionState(@"post-stop session state");
        }
    } else if (usedDuo) {
        // A failed Duo start may have partially attached; stop/cleanup is safe.
        KRECyanideMinimalLogLine(@"[M1] init failed on Duo path; calling TerminusDuoGeneralSessionStop() defensively");
        stopOK = KRECyanideStopDuoSession(&stopRC);
    }
    uint64_t stopEndNs = KRECyanideNowNs();
    double stopMs = sessionHeld ? 0.0 : (double)(stopEndNs - stopStartNs) / 1e6;

    BOOL springboardAlive = KRECyanideProcessAlive(sessionPID);
    if (initOK && !sessionHeld) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] STOPPED step=%@ stop_ok=%d stop_ms=%.1f hold_released=1 hold_ms=%.1f springboard_pid=%d alive_after_stop=%d usedUp=%d requiresReboot=%d",
            stepName, stopOK ? 1 : 0, stopMs, holdMs,
            (int)sessionPID, springboardAlive ? 1 : 0,
            TerminusDuoSessionUsedUp() ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
    } else if (initOK && sessionHeld) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] SESSION HELD step=%@ springboard_pid=%d alive=%d usedUp=0(pending stop) requiresReboot=%d active=%d",
            stepName, (int)sessionPID, springboardAlive ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0,
            TerminusDuoGeneralSessionActive() ? 1 : 0]);
    }

    // Same-process re-init probe: Cyanide's Duo worker accepts one connection
    // per app process. After a session is consumed, usedUp=1 and the next
    // same-process start must refuse locally (no worker start, target untouched).
    BOOL reinitAttempted = NO;
    BOOL reinitStarted = NO;
    NSString *reinitError = @"";
    if (initOK && usedDuo && !sessionHeld && TerminusDuoSessionUsedUp()) {
        reinitAttempted = YES;
        NSString *reErr = nil;
        reinitStarted = TerminusDuoGeneralSessionStartWithLogger(
            ^(NSString *line) { (void)line; }, &reErr);
        reinitError = reErr ?: @"";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] same-process REINIT probe (expected refusal by design): attempted=1 started=%d error=%@ usedUp=%d requiresReboot=%d",
            reinitStarted ? 1 : 0,
            reinitError.length ? reinitError : @"none",
            TerminusDuoSessionUsedUp() ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
        if (reinitStarted) {
            KRECyanideMinimalLogLine(@"[M1] WARNING: unexpected same-process re-init success; stopping it immediately");
            TerminusDuoGeneralSessionStop();
            stopOK = NO;
        }
    }

    if (initOK && usedDuo && !sessionHeld && sessionPID > 1) {
        KRECyanideSchedulePostStopCheck(sessionPID, stepName);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] POST_STOP_CHECK scheduled +30s/+60s for springboard_pid=%d (step=%@)",
            (int)sessionPID, stepName]);
    }

    BOOL ok = initOK && opOK && stopOK;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] === ONE-SHOT RESULT: step=%@ init_ok=%d op_ran=%d op_ok=%d stop_ok=%d hold_ms=%.1f ok=%d used_up=%d requires_reboot=%d error=%@ ===",
        stepName, initOK ? 1 : 0, opRan ? 1 : 0, opOK ? 1 : 0,
        stopOK ? 1 : 0, holdMs, ok ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0,
        TerminusDuoCleanupRequiresReboot() ? 1 : 0,
        (initOK && opOK && stopOK) ? @"none" : (errorText.length ? errorText : (opOK ? @"stop/cleanup" : @"op failed"))]);

    NSMutableDictionary<NSString *, id> *result = [@{
        @"ok": @(ok),
        @"init_ok": @(initOK),
        @"path": path ?: @"none",
        @"step": stepName,
        @"live_pump": @((initOK && usedDuo) ? YES : NO),
        @"op_ran": @(opRan),
        @"op_ok": @(opOK),
        @"op_detail": opDetail ?: @"",
        @"stop_ok": @(stopOK),
        @"stop_rc": @(stopRC),
        @"hold_ms": @(holdMs),
        @"init_ms": @(initMs),
        @"stop_ms": @(stopMs),
        @"session_pid": @(sessionPID),
        @"springboard_alive_after_stop": @(springboardAlive),
        @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
        @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
        @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
        @"reinit_attempted": @(reinitAttempted),
        @"reinit_started": @(reinitStarted),
        @"reinit_error": reinitError ?: @"",
        @"error": errorText ?: @"",
        @"kernel_ready": @(kernel_session_ready() ? YES : NO),
        @"session_held": @(sessionHeld),
    } mutableCopy];
    if (injectAttempts) {
        result[@"inject_success"] = @(injectSuccess);
        result[@"inject_variant"] = injectVariant ?: @"";
        result[@"inject_handle"] = injectHandle ?: @"";
        result[@"inject_attempts"] = [injectAttempts copy];
    }
    if (step == KRECyanideOneShotStepHostedWindow) {
        result[@"hosted_context_id"] = @(hostedContextId);
        result[@"hosted_cls_found"] = @(hostedInfo.clsFound ? YES : NO);
        result[@"hosted_ctrl"] = @(hostedInfo.ctrl);
        result[@"hosted_ctrl_cls"] = @(hostedInfo.ctrlCls);
        result[@"hosted_register_ok"] = @(opOK ? YES : NO);
        result[@"hosted_invoke_ok"] = @(hostedInfo.invokeOK ? YES : NO);
        result[@"hosted_invoke_main_ok"] = @(hostedInfo.invokeMainOK ? YES : NO);
        result[@"hosted_invoke_main_sent"] = @(hostedInfo.invokeMainSent ? YES : NO);
        result[@"hosted_invoke_offmain_ok"] = @(hostedInfo.invokeFallbackOK ? YES : NO);
        result[@"hosted_invoke_mode"] = hostedInfo.invokeOK ?
            (hostedInfo.invokeMainOK ? @"main" : @"off-main-fallback") : @"failed";
        result[@"hosted_sig_from_fallback"] = @(hostedInfo.sigFromFallback ? YES : NO);
        result[@"hosted_nargs"] = @(hostedInfo.numberOfArguments);
        result[@"hosted_retlen"] = @(hostedInfo.methodReturnLength);
        result[@"hosted_unregister_supported"] = @(hostedInfo.unregisterSupported ? YES : NO);
        result[@"hosted_client_dict_count"] = @(hostedInfo.clientDictCount);
        result[@"hosted_client_has_context"] = @(hostedInfo.clientHasContext ? YES : NO);
        result[@"hosted_client_connection"] = @(hostedInfo.clientConnection);
        result[@"hosted_server_ptr"] = @(hostedInfo.serverPtr);
        result[@"hosted_server_active_connections"] = @(hostedInfo.serverActiveConnections);
        result[@"hosted_server_connection_map_count"] = @(hostedInfo.serverConnectionMapCount);
        result[@"hosted_server_scene_count"] = @(hostedInfo.serverSceneCount);
        result[@"hosted_server_has_context"] = @(hostedInfo.serverHasContext ? YES : NO);
        result[@"hosted_scene_ptr"] = @(hostedInfo.scenePtr);
        result[@"hosted_scene_active"] = @(hostedInfo.sceneActive ? YES : NO);
        result[@"hosted_scene_valid"] = @(hostedInfo.sceneValid ? YES : NO);
    }
    if (step == KRECyanideOneShotStepSpringBoardWindow) {
        result[@"sb_win1_shown"] = @(gKRWSBWin1Shown ? YES : NO);
        result[@"sb_win2_shown"] = @(gKRWSBWin2Shown ? YES : NO);
        result[@"sb_ctx1"] = @(gKRWSBContext1);
        result[@"sb_ctx2"] = @(gKRWSBContext2);
        result[@"sb_reg1_ok"] = @(gKRWSBReg1OK ? YES : NO);
        result[@"sb_reg2_ok"] = @(gKRWSBReg2OK ? YES : NO);
        result[@"sb_client1_count"] = @(gKRWSBInfo1ClientCount);
        result[@"sb_client1_has_ctx"] = @(gKRWSBInfo1ClientHas ? YES : NO);
        result[@"sb_server1_has_ctx"] = @(gKRWSBInfo1ServerHas ? YES : NO);
        result[@"sb_scene1_count"] = @(gKRWSBInfo1SceneCount);
        result[@"sb_scene1_ptr"] = @(gKRWSBInfo1ScenePtr);
        result[@"sb_scene1_active"] = @(gKRWSBInfo1SceneActive ? YES : NO);
        result[@"sb_scene1_valid"] = @(gKRWSBInfo1SceneValid ? YES : NO);
        result[@"sb_client2_count"] = @(gKRWSBInfo2ClientCount);
        result[@"sb_client2_has_ctx"] = @(gKRWSBInfo2ClientHas ? YES : NO);
        result[@"sb_server2_has_ctx"] = @(gKRWSBInfo2ServerHas ? YES : NO);
        result[@"sb_scene2_count"] = @(gKRWSBInfo2SceneCount);
        result[@"sb_scene2_ptr"] = @(gKRWSBInfo2ScenePtr);
        result[@"sb_scene2_active"] = @(gKRWSBInfo2SceneActive ? YES : NO);
        result[@"sb_scene2_valid"] = @(gKRWSBInfo2SceneValid ? YES : NO);
    }
    if (step == KRECyanideOneShotStepSpringBoardWebView) {
        result[@"sb_c_webview_shown"] = @(gKRWSBWebViewShown ? YES : NO);
        result[@"sb_c_webview"] = @(gKRWSBWebView);
        result[@"sb_c_window"] = @(gKRWSBWebViewWindow);
        result[@"sb_c_light"] = @(gKRWSBWebViewLightHTML ? YES : NO);
        result[@"sb_c_auto_hide_sec"] = @(gKRWSBWebViewAutoHideSeconds);
        result[@"sb_c_no_hold"] = @NO;
    }
    if (step == KRECyanideOneShotStepSpringBoardWebViewNoHold) {
        result[@"sb_c_webview_shown"] = @(gKRWSBWebViewShown ? YES : NO);
        result[@"sb_c_webview"] = @(gKRWSBWebView);
        result[@"sb_c_window"] = @(gKRWSBWebViewWindow);
        result[@"sb_c_light"] = @(gKRWSBWebViewLightHTML ? YES : NO);
        result[@"sb_c_auto_hide_sec"] = @(gKRWSBWebViewAutoHideSeconds);
        result[@"sb_c_no_hold"] = @YES;
    }
    if (step == KRECyanideOneShotStepSpringBoardHUDCleanup) {
        result[@"sb_hud_cleanup_hidden"] = @(gKRWSBHUDCleanupHiddenCount);
    }
    if (step == KRECyanideOneShotStepSpringBoardH5GGOverlay) {
        result[@"sb_c_webview_shown"] = @(gKRWSBWebViewShown ? YES : NO);
        result[@"sb_c_webview"] = @(gKRWSBWebView);
        result[@"sb_c_window"] = @(gKRWSBWebViewWindow);
        result[@"sb_c_light"] = @(gKRWSBWebViewLightHTML ? YES : NO);
        result[@"sb_c_auto_hide_sec"] = @(gKRWSBWebViewAutoHideSeconds);
        result[@"sb_c_no_hold"] = @(gKRWSBWebViewNoHold ? YES : NO);
        result[@"sb_c_overlay_page"] = gKRWSBOverlayPage ?: @"";
        result[@"sb_c_overlay_path"] = gKRWSBOverlayPath ?: @"";
        result[@"sb_c_overlay_url"] = gKRWSBOverlayURL ?: @"";
        result[@"sb_c_load_request_ok"] = @(gKRWSBOverlayLoadRequestOK ? YES : NO);
    }
    if (step == KRECyanideOneShotStepSpringBoardWebView ||
        step == KRECyanideOneShotStepSpringBoardWebViewNoHold ||
        step == KRECyanideOneShotStepSpringBoardH5GGOverlay) {
        result[@"sb_c_rotation_rootvc_set"] = @(gKRWSBWebViewRootVCSet ? YES : NO);
        result[@"sb_c_rotation_mask"] = @(gKRWSBControllerMask);
        result[@"sb_c_rotation_scene_orientation"] = @(gKRWSBSceneOrientation);
        result[@"sb_c_window_bounds"] = gKRWSBWindowBoundsText ?: @"";
        result[@"sb_c_webview_frame"] = gKRWSBWebViewFrameText ?: @"";
        NSString *interactiveDetail = result[@"op_detail"];
        result[@"sb_menu_partial"] = @(
            [interactiveDetail isKindOfClass:NSString.class] &&
            [interactiveDetail rangeOfString:@"partial=1"].location != NSNotFound
                ? YES : NO);
    }
    if (step == KRECyanideOneShotStepSpringBoardInteractiveMenu) {
        result[@"sb_menu_mode"] = @"floating-icon+hidden-menu";
        result[@"sb_passive_hud_window"] = @(gKRWSBInteractiveHudWindow);
        result[@"sb_passive_hud_webview"] = @(gKRWSBInteractiveHudWebView);
        result[@"sb_passive_hud_url"] = gKRWSBInteractiveHudURL ?: @"";
        result[@"sb_icon_window"] = @(gKRWSBIconWindow);
        result[@"sb_icon_rootvc"] = @(gKRWSBIconRootVC);
        result[@"sb_icon_button"] = @(gKRWSBIconButton);
        result[@"sb_icon_shown"] = @(gKRWSBInteractiveIconWindowShown ? YES : NO);
        result[@"sb_icon_image_loaded"] = @(gKRWSBIconImageLoaded ? YES : NO);
        result[@"sb_icon_alpha"] = @0.8;
        result[@"sb_icon_corner_radius"] = @25.0;
        result[@"sb_menu_window"] = @(gKRWSBMenuWindow);
        result[@"sb_menu_rootvc"] = @(gKRWSBMenuRootVC);
        result[@"sb_menu_webview"] = @(gKRWSBMenuWebView);
        result[@"sb_menu_close_button"] = @(gKRWSBMenuCloseButton);
        result[@"sb_menu_hidden_initial"] = @(gKRWSBInteractiveMenuHiddenInitial ? YES : NO);
        result[@"sb_menu_load_ok"] = @(gKRWSBInteractiveMenuLoadOK ? YES : NO);
        result[@"sb_menu_url"] = gKRWSBInteractiveMenuURL ?: @"";
        result[@"sb_menu_target"] = gKRWSBInteractiveTarget ?: @"Game";
        result[@"sb_menu_show_selector"] = gKRWSBInteractiveShowSelector ?: @"";
        result[@"sb_menu_close_selector"] = @"setHidden:";
        result[@"sb_menu_probe_makeKeyAndVisible"] = @(gKRWSBInteractiveProbeMakeKeyAndVisible ? YES : NO);
        result[@"sb_menu_probe_orderFront"] = @(gKRWSBInteractiveProbeOrderFront ? YES : NO);
        result[@"sb_menu_probe_orderFrontArg"] = @(gKRWSBInteractiveProbeOrderFrontArg ? YES : NO);
        result[@"sb_menu_probe_setHidden"] = @(gKRWSBInteractiveProbeSetHidden ? YES : NO);
        result[@"sb_c_rotation_rootvc_set"] = @(gKRWSBWebViewRootVCSet ? YES : NO);
        result[@"sb_c_rotation_mask"] = @(gKRWSBControllerMask);
        result[@"sb_c_rotation_scene_orientation"] = @(gKRWSBSceneOrientation);
        result[@"sb_c_window_bounds"] = gKRWSBWindowBoundsText ?: @"";
        result[@"sb_c_webview_frame"] = gKRWSBWebViewFrameText ?: @"";
    }
    return [result copy];
}

static NSDictionary<NSString *, id> *KRECyanideRunOneShot(KRECyanideOneShotStep step) {
    return KRECyanideRunOneShotWithContext(step, nil, 0, NO);
}

NSDictionary<NSString *, id> *KRECyanideMinimalOneShotInitStop(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepInitStop);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotGetpid(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepGetpid);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotMemory(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepMemory);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotAppWindows(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepAppWindows);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotViewSetTag(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepViewSetTag);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotProcessInfo(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepProcessInfo);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotHoldPump(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepHoldPump);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotBatch2c2f(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepBatch2c2f);
}

NSDictionary<NSString *, id> *KRECyanideMinimalInjectTweakAllVariants(void) {
    KRECyanideMinimalLogLine(@"[M2] === Inject Tweak all variants begin (placement -> Duo session -> dlopen 4 variants -> immediate stop) ===");
    NSString *prepError = nil;
    NSArray<NSDictionary<NSString *, id> *> *variantRecords =
        KRECyanidePrepareInjectPayloads(&prepError);
    if (variantRecords.count == 0) {
        NSString *message = prepError ?: @"no payload could be placed";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] Inject Tweak aborted before opening a Duo session: %@",
            message]);
        return @{
            @"ok": @NO,
            @"init_ok": @NO,
            @"path": @"none",
            @"step": @"inject-tweak-all-variants",
            @"live_pump": @NO,
            @"op_ran": @NO,
            @"op_ok": @NO,
            @"op_detail": message,
            @"stop_ok": @YES,
            @"stop_rc": @0,
            @"hold_ms": @0.0,
            @"init_ms": @0.0,
            @"stop_ms": @0.0,
            @"session_pid": @0,
            @"springboard_alive_after_stop": @NO,
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"reinit_attempted": @NO,
            @"reinit_started": @NO,
            @"reinit_error": @"",
            @"error": message,
            @"kernel_ready": @(kernel_session_ready() ? YES : NO),
            @"inject_success": @NO,
            @"inject_variant": @"",
            @"inject_handle": @"",
            @"inject_attempts": @[],
        };
    }
    return KRECyanideRunOneShotWithContext(KRECyanideOneShotStepInjectTweak,
                                           variantRecords, 0, NO);
}

NSDictionary<NSString *, id> *KRECyanideMinimalHostedWindowRegister(unsigned int contextId, BOOL keepSessionAlive) {
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === Hosted Window Test begin: context_id=0x%08x level=10000010.0 keep_session=%d (local window already created in this app) ===",
        contextId, keepSessionAlive ? 1 : 0]);
    if (contextId == 0) {
        NSString *message = @"context_id is 0 (local UIWindow/_contextId creation failed); no Duo session was opened";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] refused: %@", message]);
        return @{
            @"ok": @NO,
            @"init_ok": @NO,
            @"path": @"none",
            @"step": @"hosted-window-register",
            @"live_pump": @NO,
            @"op_ran": @NO,
            @"op_ok": @NO,
            @"op_detail": message,
            @"stop_ok": @YES,
            @"stop_rc": @0,
            @"hold_ms": @0.0,
            @"init_ms": @0.0,
            @"stop_ms": @0.0,
            @"session_pid": @0,
            @"springboard_alive_after_stop": @NO,
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"reinit_attempted": @NO,
            @"reinit_started": @NO,
            @"reinit_error": @"",
            @"error": message,
            @"kernel_ready": @(kernel_session_ready() ? YES : NO),
            @"session_held": @NO,
            @"hosted_context_id": @(contextId),
            @"hosted_cls_found": @NO,
            @"hosted_ctrl": @0,
            @"hosted_ctrl_cls": @0,
            @"hosted_register_ok": @NO,
            @"hosted_invoke_ok": @NO,
            @"hosted_invoke_main_ok": @NO,
            @"hosted_invoke_main_sent": @NO,
            @"hosted_invoke_offmain_ok": @NO,
            @"hosted_invoke_mode": @"not-run",
            @"hosted_sig_from_fallback": @NO,
            @"hosted_nargs": @0,
            @"hosted_retlen": @0,
            @"hosted_unregister_supported": @NO,
        };
    }
    NSDictionary<NSString *, id> *result =
        KRECyanideRunOneShotWithContext(KRECyanideOneShotStepHostedWindow,
                                        nil, contextId, keepSessionAlive);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === Hosted Window Test end: ok=%d init_ok=%d register_ok=%d session_held=%d stop_ok=%d invoke_mode=%@ alive=%d error=%@ ===",
        [result[@"ok"] boolValue] ? 1 : 0,
        [result[@"init_ok"] boolValue] ? 1 : 0,
        [result[@"hosted_register_ok"] boolValue] ? 1 : 0,
        [result[@"session_held"] boolValue] ? 1 : 0,
        [result[@"stop_ok"] boolValue] ? 1 : 0,
        result[@"hosted_invoke_mode"] ?: @"?",
        [result[@"springboard_alive_after_stop"] boolValue] ? 1 : 0,
        result[@"error"] ?: @""]);
    return result;
}

NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardWindowTest(void) {
    KRECyanideMinimalLogLine(@"[hosted] === Test A SpringBoard window begin (A1=AXUIPassiveWindow/UIWindow green 140x140 at (170,140) attached to SpringBoard scene; A2=plain UIWindow initWithFrame: cyan 140x140 at (170,300) sceneless; both registered via SBSAccessibilityWindowHostingController registerWindowWithContextID:atLevel: from SpringBoard; session held until Stop cleans up) ===");
    NSDictionary<NSString *, id> *result =
        KRECyanideRunOneShotWithContext(KRECyanideOneShotStepSpringBoardWindow,
                                        nil, 0, YES);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === Test A SpringBoard window end: ok=%d init_ok=%d op_ok=%d session_held=%d ctx1=0x%08x reg1=%d server1_has=%d scene1=0x%llx active=%d ctx2=0x%08x reg2=%d server2_has=%d scene2=0x%llx active=%d error=%@ ===",
        [result[@"ok"] boolValue] ? 1 : 0,
        [result[@"init_ok"] boolValue] ? 1 : 0,
        [result[@"op_ok"] boolValue] ? 1 : 0,
        [result[@"session_held"] boolValue] ? 1 : 0,
        [result[@"sb_ctx1"] unsignedIntValue],
        [result[@"sb_reg1_ok"] boolValue] ? 1 : 0,
        [result[@"sb_server1_has_ctx"] boolValue] ? 1 : 0,
        [result[@"sb_scene1_ptr"] unsignedLongLongValue],
        [result[@"sb_scene1_active"] boolValue] ? 1 : 0,
        [result[@"sb_ctx2"] unsignedIntValue],
        [result[@"sb_reg2_ok"] boolValue] ? 1 : 0,
        [result[@"sb_server2_has_ctx"] boolValue] ? 1 : 0,
        [result[@"sb_scene2_ptr"] unsignedLongLongValue],
        [result[@"sb_scene2_active"] boolValue] ? 1 : 0,
        result[@"error"] ?: @""]);
    return result;
}

NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardWebViewTestEx(BOOL lightHTML,
                                                                        BOOL holdSession,
                                                                        double autoHideSeconds) {
    gKRWSBWebViewOverlayPath = nil;
    gKRWSBOverlayPath = nil;
    gKRWSBOverlayPage = nil;
    gKRWSBOverlayURL = nil;
    gKRWSBOverlayHoldSession = NO;
    gKRWSBOverlayLoadRequestOK = NO;
    gKRWSBWebViewRootVCSet = NO;
    gKRWSBSceneOrientation = -1;
    gKRWSBControllerMask = -1;
    gKRWSBWindowBoundsText = @"";
    gKRWSBWebViewFrameText = @"";
    gKRWSBWebViewLightHTML = lightHTML ? YES : NO;
    gKRWSBWebViewNoHold = holdSession ? NO : YES;
    gKRWSBWebViewAutoHideSeconds = autoHideSeconds > 0.0 ? autoHideSeconds : 0.0;
    gKRWSBWebViewShown = NO;
    KRECyanideOneShotStep step = holdSession ?
        KRECyanideOneShotStepSpringBoardWebView :
        KRECyanideOneShotStepSpringBoardWebViewNoHold;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === %@ begin (AXUIPassiveWindow full-screen + WKWebView loadHTMLString; light_html=%d hold_session=%d auto_hide_sec=%.0f; %@) ===",
        holdSession ? @"Test C" : @"Test C2",
        lightHTML ? 1 : 0, holdSession ? 1 : 0,
        gKRWSBWebViewAutoHideSeconds,
        holdSession ? @"Duo session held until Stop cleans up"
                    : @"Duo session stops immediately; window/webview intentionally left alive in SpringBoard"]);
    NSDictionary<NSString *, id> *result =
        KRECyanideRunOneShotWithContext(step, nil, 0, holdSession);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === %@ end: ok=%d init_ok=%d op_ok=%d session_held=%d stop_ok=%d against_used_up=%d webview_shown=%d webview=0x%llx window=0x%llx light_html=%d auto_hide_sec=%.0f detail=%@ error=%@ ===",
        holdSession ? @"Test C" : @"Test C2",
        [result[@"ok"] boolValue] ? 1 : 0,
        [result[@"init_ok"] boolValue] ? 1 : 0,
        [result[@"op_ok"] boolValue] ? 1 : 0,
        [result[@"session_held"] boolValue] ? 1 : 0,
        [result[@"stop_ok"] boolValue] ? 1 : 0,
        [result[@"used_up"] boolValue] ? 1 : 0,
        [result[@"sb_c_webview_shown"] boolValue] ? 1 : 0,
        [result[@"sb_c_webview"] unsignedLongLongValue],
        [result[@"sb_c_window"] unsignedLongLongValue],
        [result[@"sb_c_light"] boolValue] ? 1 : 0,
        [result[@"sb_c_auto_hide_sec"] doubleValue],
        result[@"op_detail"] ?: @"",
        result[@"error"] ?: @""]);
    if (!holdSession && [result[@"ok"] boolValue]) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] Test C2 note: Duo session STOPPED (session_held=0 stop_ok=%d alive=%d used_up=%d); SpringBoard HUD window/webview intentionally left alive with NO held session. HTML auto-clears its content after %.0f s; relaunch app and press Cleanup Old HUD Windows (fresh Duo session) or respring/reboot to remove sooner.",
            [result[@"stop_ok"] boolValue] ? 1 : 0,
            [result[@"springboard_alive_after_stop"] boolValue] ? 1 : 0,
            [result[@"used_up"] boolValue] ? 1 : 0,
            gKRWSBWebViewAutoHideSeconds]);
    }
    return result;
}

NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardH5GGOverlay(
    NSString *pathAndQuery, NSString *pageName, BOOL lightHTML,
    BOOL holdSession, double autoHideSeconds) {
    gKRWSBWebViewOverlayPath = pathAndQuery.length ? [pathAndQuery copy] : nil;
    gKRWSBOverlayPath = pathAndQuery.length ? [pathAndQuery copy] : @"";
    gKRWSBOverlayPage = pageName.length ? [pageName copy] : @"?";
    gKRWSBOverlayURL = nil;
    gKRWSBOverlayHoldSession = holdSession ? YES : NO;
    gKRWSBOverlayLoadRequestOK = NO;
    gKRWSBWebViewRootVCSet = NO;
    gKRWSBSceneOrientation = -1;
    gKRWSBControllerMask = -1;
    gKRWSBWindowBoundsText = @"";
    gKRWSBWebViewFrameText = @"";
    gKRWSBWebViewLightHTML = lightHTML ? YES : NO;
    gKRWSBWebViewNoHold = holdSession ? NO : YES;
    gKRWSBWebViewAutoHideSeconds = autoHideSeconds > 0.0 ? autoHideSeconds : 0.0;
    gKRWSBWebViewShown = NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] === H5GG overlay begin (SpringBoard AXUIPassiveWindow + transparent WKWebView loadRequest; page=%@ path=%@ light=%d hold_session=%d auto_hide_sec=%.0f; %@) ===",
        gKRWSBOverlayPage, gKRWSBOverlayPath, lightHTML ? 1 : 0,
        holdSession ? 1 : 0, gKRWSBWebViewAutoHideSeconds,
        holdSession ? @"Duo session held until h5gg_overlay_stop cleans up"
                    : @"Duo session stops immediately; window/webview intentionally left alive in SpringBoard"]);
    NSDictionary<NSString *, id> *result =
        KRECyanideRunOneShotWithContext(KRECyanideOneShotStepSpringBoardH5GGOverlay,
                                        nil, 0, holdSession);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] === H5GG overlay end: ok=%d init_ok=%d op_ok=%d session_held=%d stop_ok=%d used_up=%d webview_shown=%d webview=0x%llx window=0x%llx load_request_ok=%d url=%@ detail=%@ error=%@ ===",
        [result[@"ok"] boolValue] ? 1 : 0,
        [result[@"init_ok"] boolValue] ? 1 : 0,
        [result[@"op_ok"] boolValue] ? 1 : 0,
        [result[@"session_held"] boolValue] ? 1 : 0,
        [result[@"stop_ok"] boolValue] ? 1 : 0,
        [result[@"used_up"] boolValue] ? 1 : 0,
        [result[@"sb_c_webview_shown"] boolValue] ? 1 : 0,
        [result[@"sb_c_webview"] unsignedLongLongValue],
        [result[@"sb_c_window"] unsignedLongLongValue],
        [result[@"sb_c_load_request_ok"] boolValue] ? 1 : 0,
        result[@"sb_c_overlay_url"] ?: @"-",
        result[@"op_detail"] ?: @"",
        result[@"error"] ?: @""]);
    gKRWSBWebViewOverlayPath = nil;
    if (!holdSession && [result[@"ok"] boolValue]) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] overlay note: Duo session STOPPED (session_held=0 stop_ok=%d alive=%d used_up=%d); SpringBoard H5GG overlay window/webview intentionally left alive with NO held session. WebContent now talks to http://127.0.0.1:<port>/h5gg + /ui/*; remove with h5gg_overlay_stop / cleanup_old_hud (fresh app launch + one Duo session) or respring/reboot.",
            [result[@"stop_ok"] boolValue] ? 1 : 0,
            [result[@"springboard_alive_after_stop"] boolValue] ? 1 : 0,
            [result[@"used_up"] boolValue] ? 1 : 0]);
    }
    return result;
}

NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardInteractiveMenu(
    NSString *menuPathAndQuery, NSString *targetName, BOOL lightHTML,
    BOOL holdSession, double autoHideSeconds) {
    gKRWSBInteractiveMenuPath = menuPathAndQuery.length ?
        [menuPathAndQuery copy] : @"/ui/index.html?mode=menu";
    gKRWSBInteractiveTarget = targetName.length ? [targetName copy] : @"Game";
    gKRWSBInteractiveHudPath = @"";
    gKRWSBInteractiveHoldSession = holdSession ? YES : NO;
    gKRWSBWebViewLightHTML = lightHTML ? YES : NO;
    gKRWSBWebViewNoHold = holdSession ? NO : YES;
    gKRWSBWebViewAutoHideSeconds =
        autoHideSeconds > 0.0 ? autoHideSeconds : 0.0;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] === interactive menu overlay begin (3 windows: passive HUD + H5GG icon AXUIActiveWindow + hidden menu AXUIActiveWindow; target=%@ menu=%@ hold_session=%d auto_hide_sec=%.0f) ===",
        gKRWSBInteractiveTarget, gKRWSBInteractiveMenuPath,
        holdSession ? 1 : 0, gKRWSBWebViewAutoHideSeconds]);
    NSDictionary<NSString *, id> *result =
        KRECyanideRunOneShotWithContext(
            KRECyanideOneShotStepSpringBoardInteractiveMenu, nil, 0,
            holdSession);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] === interactive menu overlay end: ok=%d partial=%d init_ok=%d op_ok=%d session_held=%d stop_ok=%d used_up=%d icon=0x%llx icon_shown=%d icon_btn=0x%llx menu=0x%llx menu_hidden=%d x_btn=0x%llx webview=0x%llx show_selector=%@ detail=%@ error=%@ ===",
        [result[@"ok"] boolValue] ? 1 : 0,
        [result[@"sb_menu_partial"] boolValue] ? 1 : 0,
        [result[@"init_ok"] boolValue] ? 1 : 0,
        [result[@"op_ok"] boolValue] ? 1 : 0,
        [result[@"session_held"] boolValue] ? 1 : 0,
        [result[@"stop_ok"] boolValue] ? 1 : 0,
        [result[@"used_up"] boolValue] ? 1 : 0,
        [result[@"sb_icon_window"] unsignedLongLongValue],
        [result[@"sb_icon_shown"] boolValue] ? 1 : 0,
        [result[@"sb_icon_button"] unsignedLongLongValue],
        [result[@"sb_menu_window"] unsignedLongLongValue],
        [result[@"sb_menu_hidden_initial"] boolValue] ? 1 : 0,
        [result[@"sb_menu_close_button"] unsignedLongLongValue],
        [result[@"sb_menu_webview"] unsignedLongLongValue],
        result[@"sb_menu_show_selector"] ?: @"-",
        result[@"op_detail"] ?: @"",
        result[@"error"] ?: @""]);
    gKRWSBInteractiveMenuPath = nil;
    if (!holdSession && [result[@"ok"] boolValue]) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu note: Duo session STOPPED (session_held=0 stop_ok=%d alive=%d used_up=%d); icon/menu windows intentionally left alive in SpringBoard with NO held session (icon tap -> menu show selector %@; X -> setHidden:). Remove with h5gg_overlay_stop / cleanup_old_hud (fresh app launch + one Duo session) or respring/reboot.",
            [result[@"stop_ok"] boolValue] ? 1 : 0,
            [result[@"springboard_alive_after_stop"] boolValue] ? 1 : 0,
            [result[@"used_up"] boolValue] ? 1 : 0,
            result[@"sb_menu_show_selector"] ?: @"makeKeyAndVisible"]);
    }
    if (!holdSession && ![result[@"ok"] boolValue] &&
        [result[@"sb_menu_partial"] boolValue]) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] menu partial note: Duo session STOPPED (stop_ok=%d alive=%d used_up=%d); icon/menu windows left alive for icon tap/X verification (menu WKWebView missing; see step4/step4b logs). Remove with h5gg_overlay_stop / cleanup_old_hud after relaunch or respring.",
            [result[@"stop_ok"] boolValue] ? 1 : 0,
            [result[@"springboard_alive_after_stop"] boolValue] ? 1 : 0,
            [result[@"used_up"] boolValue] ? 1 : 0]);
    }
    return result;
}

NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardWebViewTest(void) {
    return KRECyanideMinimalSpringBoardWebViewTestEx(NO, YES, 0.0);
}

NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardHUDCleanup(void) {
    KRECyanideMinimalLogLine(@"[hosted] === Cleanup Old HUD Windows begin (one Duo session: hide KRW-tagged SpringBoard HUD windows + subviews; no release; immediate stop) ===");
    NSDictionary<NSString *, id> *result =
        KRECyanideRunOneShotWithContext(KRECyanideOneShotStepSpringBoardHUDCleanup,
                                        nil, 0, NO);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === Cleanup Old HUD Windows end: ok=%d init_ok=%d op_ok=%d hidden=%u stop_ok=%d alive=%d detail=%@ error=%@ ===",
        [result[@"ok"] boolValue] ? 1 : 0,
        [result[@"init_ok"] boolValue] ? 1 : 0,
        [result[@"op_ok"] boolValue] ? 1 : 0,
        [result[@"sb_hud_cleanup_hidden"] unsignedIntValue],
        [result[@"stop_ok"] boolValue] ? 1 : 0,
        [result[@"springboard_alive_after_stop"] boolValue] ? 1 : 0,
        result[@"op_detail"] ?: @"",
        result[@"error"] ?: @""]);
    return result;
}

NSDictionary<NSString *, id> *KRECyanideMinimalHostedWindowStopSession(void) {
    KRECyanideMinimalLogLine(@"[hosted] === Stop Hosted Window session begin (keep-session cleanup) ===");
    BOOL active = TerminusDuoGeneralSessionActive() ||
                  krw_duo_general_session_active() ||
                  remote_call_duo_session_active() ||
                  remote_call_has_local_state();
    if (!active) {
        KRECyanideMinimalLogLine(@"[hosted] stop session: no active Duo session (already stopped); nothing to stop");
        return @{
            @"ok": @YES,
            @"session_was_active": @NO,
            @"stop_ok": @YES,
            @"stop_rc": @0,
            @"stop_ms": @0.0,
            @"unregister_attempted": @NO,
            @"unregister_ok": @NO,
            @"reinit_attempted": @NO,
            @"reinit_started": @NO,
            @"reinit_error": @"",
            @"springboard_pid": @0,
            @"springboard_alive_after_stop": @NO,
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"error": @"",
        };
    }

    pid_t sessionPID = krw_duo_general_session_pid();
    if (sessionPID <= 1) sessionPID = remote_call_current_pid();
    int currentRemotePID = remote_call_current_pid();
    BOOL unregisterAttempted = NO;
    BOOL unregisterOK = NO;
    BOOL unregister2Attempted = NO;
    BOOL unregister2OK = NO;
    if (gKRWHostedCtrl && r_is_objc_ptr(gKRWHostedCtrl) &&
        (gKRWHostedContextId != 0 || gKRWHostedContextId2 != 0)) {
        if (gKRWHostedCtrlPID > 1 && currentRemotePID == gKRWHostedCtrlPID) {
            unregisterAttempted = YES;
            BOOL responds = r_responds(gKRWHostedCtrl,
                                       "unregisterWindowWithContextID:") ? YES : NO;
            if (responds) {
                if (gKRWHostedContextId != 0) {
                    (void)r_msg2(gKRWHostedCtrl, "unregisterWindowWithContextID:",
                                 (uint64_t)gKRWHostedContextId, 0, 0, 0);
                    unregisterOK = r_last_call_ok() ? YES : NO;
                    KRECyanideMinimalLogLine([NSString stringWithFormat:
                        @"[hosted] stop session: unregisterWindowWithContextID(0x%08x) ctrl=0x%llx call_ok=%d",
                        gKRWHostedContextId, (unsigned long long)gKRWHostedCtrl,
                        unregisterOK ? 1 : 0]);
                }
                if (gKRWHostedContextId2 != 0) {
                    unregister2Attempted = YES;
                    (void)r_msg2(gKRWHostedCtrl, "unregisterWindowWithContextID:",
                                 (uint64_t)gKRWHostedContextId2, 0, 0, 0);
                    unregister2OK = r_last_call_ok() ? YES : NO;
                    KRECyanideMinimalLogLine([NSString stringWithFormat:
                        @"[hosted] stop session: unregisterWindowWithContextID2(0x%08x) ctrl=0x%llx call_ok=%d",
                        gKRWHostedContextId2, (unsigned long long)gKRWHostedCtrl,
                        unregister2OK ? 1 : 0]);
                }
            } else {
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[hosted] stop session: ctrl=0x%llx does not respond to unregisterWindowWithContextID:",
                    (unsigned long long)gKRWHostedCtrl]);
            }
        } else {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] stop session: skip unregister (stored ctrl pid=%d != current remote pid=%d)",
                gKRWHostedCtrlPID, currentRemotePID]);
        }
    } else {
        KRECyanideMinimalLogLine(@"[hosted] stop session: no stored SpringBoard controller/context (nothing to unregister)");
    }

    BOOL directEndAttempted = NO;
    BOOL directEnd1OK = NO;
    BOOL directEnd2OK = NO;
    if (gKRWHostedUseDirectServer && r_is_objc_ptr(gKRWHostedServerObj) &&
        (gKRWHostedContextId != 0 || gKRWHostedContextId2 != 0)) {
        directEndAttempted = YES;
        if (gKRWHostedContextId != 0) {
            directEnd1OK = KRECyanideDirectServerEnd(gKRWHostedContextId, "stop");
        }
        if (gKRWHostedContextId2 != 0) {
            directEnd2OK = KRECyanideDirectServerEnd(gKRWHostedContextId2, "stop2");
        }
    }

    // Test A: hide + release the SpringBoard-owned green/cyan test windows
    // while the session is still active (their pointers are SpringBoard heap).
    if (gKRWSBTestWindow1 || gKRWSBTestWindow2 ||
        gKRWSBWebView || gKRWSBWebViewWindow) {
        KRECyanideCleanupSpringBoardTestWindows();
    }

    uint64_t stopStartNs = KRECyanideNowNs();
    int stopRC = 0;
    BOOL stopOK = KRECyanideStopDuoSession(&stopRC);
    double stopMs = (double)(KRECyanideNowNs() - stopStartNs) / 1e6;
    KRECyanideLogSessionState(@"post-stop session state (hosted keep stop)");
    BOOL springboardAlive = KRECyanideProcessAlive(sessionPID);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] stop session done: unregister_attempted=%d unregister_ok=%d unregister2_attempted=%d unregister2_ok=%d direct_end_attempted=%d direct_end1_ok=%d direct_end2_ok=%d stop_ok=%d stop_rc=%d stop_ms=%.1f springboard_pid=%d alive_after_stop=%d usedUp=%d requiresReboot=%d",
        unregisterAttempted ? 1 : 0, unregisterOK ? 1 : 0,
        unregister2Attempted ? 1 : 0, unregister2OK ? 1 : 0,
        directEndAttempted ? 1 : 0, directEnd1OK ? 1 : 0, directEnd2OK ? 1 : 0,
        stopOK ? 1 : 0, stopRC, stopMs, (int)sessionPID,
        springboardAlive ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0,
        TerminusDuoCleanupRequiresReboot() ? 1 : 0]);

    BOOL reinitAttempted = NO;
    BOOL reinitStarted = NO;
    NSString *reinitError = @"";
    if (TerminusDuoSessionUsedUp()) {
        reinitAttempted = YES;
        NSString *reErr = nil;
        reinitStarted = TerminusDuoGeneralSessionStartWithLogger(
            ^(NSString *line) { (void)line; }, &reErr);
        reinitError = reErr ?: @"";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] stop session same-process REINIT probe (expected refusal by design): attempted=1 started=%d error=%@ usedUp=%d requiresReboot=%d",
            reinitStarted ? 1 : 0,
            reinitError.length ? reinitError : @"none",
            TerminusDuoSessionUsedUp() ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
        if (reinitStarted) {
            KRECyanideMinimalLogLine(@"[hosted] WARNING: unexpected same-process re-init success; stopping it immediately");
            TerminusDuoGeneralSessionStop();
            stopOK = NO;
        }
    }
    if (sessionPID > 1) {
        KRECyanideSchedulePostStopCheck(sessionPID, @"hosted-window-keep-stop");
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] POST_STOP_CHECK scheduled +30s/+60s for springboard_pid=%d (step=hosted-window-keep-stop)",
            (int)sessionPID]);
    }

    unsigned int savedCtx1 = gKRWHostedContextId;
    unsigned int savedCtx2 = gKRWHostedContextId2;
    gKRWHostedCtrl = 0;
    gKRWHostedContextId = 0;
    gKRWHostedContextId2 = 0;
    gKRWHostedCtrlPID = 0;
    gKRWHostedServerObj = 0;
    gKRWHostedUseDirectServer = NO;
    BOOL unregisterAllOK = (!unregisterAttempted || unregisterOK) &&
                           (!unregister2Attempted || unregister2OK);
    BOOL directEndOKAll = !directEndAttempted ||
        ((savedCtx1 == 0 || directEnd1OK) &&
         (savedCtx2 == 0 || directEnd2OK));
    BOOL ok = stopOK && unregisterAllOK && directEndOKAll;
    return @{
        @"ok": @(ok),
        @"session_was_active": @YES,
        @"stop_ok": @(stopOK),
        @"stop_rc": @(stopRC),
        @"stop_ms": @(stopMs),
        @"unregister_attempted": @(unregisterAttempted),
        @"unregister_ok": @(unregisterOK),
        @"unregister2_attempted": @(unregister2Attempted),
        @"unregister2_ok": @(unregister2OK),
        @"direct_end_attempted": @(directEndAttempted),
        @"direct_end1_ok": @(directEnd1OK),
        @"direct_end2_ok": @(directEnd2OK),
        @"reinit_attempted": @(reinitAttempted),
        @"reinit_started": @(reinitStarted),
        @"reinit_error": reinitError ?: @"",
        @"springboard_pid": @(sessionPID),
        @"springboard_alive_after_stop": @(springboardAlive),
        @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
        @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
        @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
        @"error": stopOK ? @"" : @"TerminusDuoGeneralSessionStop did not fully release the session",
    };
}

NSDictionary<NSString *, id> *KRECyanideMinimalStopExploit(void) {
    KRECyanideMinimalLogLine(@"[stop] === Stop / Cleanup Exploit begin (held session → kernel_session_shutdown → terminus_backend_shutdown → krw_deinit) ===");
    BOOL sessionActive = TerminusDuoGeneralSessionActive() ||
                         krw_duo_general_session_active() ||
                         remote_call_duo_session_active() ||
                         remote_call_has_local_state();
    NSDictionary<NSString *, id> *heldStop = nil;
    if (sessionActive) {
        KRECyanideMinimalLogLine(@"[stop] active Duo/RemoteCall session detected; stopping held session first (pump OFF + TerminusDuoGeneralSessionStop + unregister/cleanup)");
        heldStop = KRECyanideMinimalHostedWindowStopSession();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[stop] held session stop result: ok=%d stop_ok=%d session_was_active=%d alive=%d used_up=%d requires_reboot=%d error=%@",
            [heldStop[@"ok"] boolValue] ? 1 : 0,
            [heldStop[@"stop_ok"] boolValue] ? 1 : 0,
            [heldStop[@"session_was_active"] boolValue] ? 1 : 0,
            [heldStop[@"springboard_alive_after_stop"] boolValue] ? 1 : 0,
            [heldStop[@"used_up"] boolValue] ? 1 : 0,
            [heldStop[@"requires_reboot"] boolValue] ? 1 : 0,
            heldStop[@"error"] ?: @""]);
    } else {
        KRECyanideMinimalLogLine(@"[stop] no active Duo/RemoteCall session");
    }

    BOOL entitlementsWerePatched = NO;
    BOOL entitlementRestoreOK = YES;
    if (krw_is_ready()) {
        NSDictionary *borrowStatus = KRECyanideMinimalBorrowStatus();
        entitlementsWerePatched =
            [borrowStatus[@"patched"] boolValue] ? YES : NO;
        if (entitlementsWerePatched) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[stop] borrowed entitlements active (donor=%@ pid=%@ alias=%@); restoring H+0x10 before kernel shutdown",
                borrowStatus[@"donor"] ?: @"?",
                borrowStatus[@"donor_pid"] ?: @0,
                borrowStatus[@"fake_readonly_alias"] ?: @"?"]);
            NSDictionary *restore = KRECyanideMinimalRestoreEntitlements();
            entitlementRestoreOK = [restore[@"ok"] boolValue] ? YES : NO;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[stop] entitlements restore: ok=%d was_patched=%d restored_raw=%@ csops_after_has_displayable=%d error=%@",
                entitlementRestoreOK ? 1 : 0,
                [restore[@"was_patched"] boolValue] ? 1 : 0,
                restore[@"restored_raw"] ?: @"?",
                [restore[@"csops_after_has_displayable"] boolValue] ? 1 : 0,
                restore[@"error"] ?: @""]);
        }
    }

    BOOL readyBefore = kernel_session_ready() ? YES : NO;
    BOOL activeBefore = terminus_backend_is_active() ? YES : NO;
    BOOL krwReadyBefore = krw_is_ready() ? YES : NO;
    BOOL duoUsedUpBefore = TerminusDuoSessionUsedUp() ? YES : NO;
    BOOL shutdownOK = kernel_session_shutdown();
    int shutdownRC = shutdownOK ? 0 : -1;
    BOOL readyAfter = kernel_session_ready() ? YES : NO;
    BOOL activeAfter = terminus_backend_is_active() ? YES : NO;
    BOOL krwReadyAfter = krw_is_ready() ? YES : NO;
    BOOL needsRestart = terminus_backend_needs_restart() ? YES : NO;
    BOOL needsReopen = terminus_backend_needs_reopen() ? YES : NO;
    BOOL requiresReboot = TerminusDuoCleanupRequiresReboot() ? YES : NO;
    BOOL reopenSuffices = TerminusDuoCleanupReopenSuffices() ? YES : NO;
    BOOL duoUsedUpAfter = TerminusDuoSessionUsedUp() ? YES : NO;
    NSString *krwErr = krw_last_error() ?: @"";
    BOOL stopOK = (shutdownRC == 0) && !readyAfter && !activeAfter &&
                  !krwReadyAfter && entitlementRestoreOK;
    BOOL ok = stopOK && !needsRestart;
    BOOL safeToClose = stopOK && !needsRestart;
    BOOL canReexploitKernel = ok;
    BOOL canReexploitSameProcess = ok && !duoUsedUpAfter;
    gKRECyanideStoppedCleanly = safeToClose && !needsRestart;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[stop] kernel_session_shutdown ok=%d before(ready=%d active=%d krw_ready=%d) after(ready=%d active=%d krw_ready=%d) needs_restart=%d needs_reopen=%d duo_used_up_before=%d after=%d requires_reboot=%d reopen_suffices=%d rcc=%d krw_error=%@",
        shutdownOK ? 1 : 0, readyBefore ? 1 : 0, activeBefore ? 1 : 0,
        krwReadyBefore ? 1 : 0, readyAfter ? 1 : 0, activeAfter ? 1 : 0,
        krwReadyAfter ? 1 : 0, needsRestart ? 1 : 0, needsReopen ? 1 : 0,
        duoUsedUpBefore ? 1 : 0, duoUsedUpAfter ? 1 : 0,
        requiresReboot ? 1 : 0, reopenSuffices ? 1 : 0, shutdownRC, krwErr]);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[stop] RESULT: ok=%d stop_ok=%d safe_to_close_app=%d can_reexploit_kernel_same_process=%d can_reexploit_same_process=%d duo_used_up=%d needs_reopen=%d needs_restart=%d requires_reboot=%d reopen_suffices=%d (clean Stop restores the Cyanide carrier; app relaunch suffices for a new Duo session, device reboot only if needs_restart=1)",
        ok ? 1 : 0, stopOK ? 1 : 0, safeToClose ? 1 : 0,
        canReexploitKernel ? 1 : 0, canReexploitSameProcess ? 1 : 0,
        duoUsedUpAfter ? 1 : 0, needsReopen ? 1 : 0, needsRestart ? 1 : 0,
        requiresReboot ? 1 : 0, reopenSuffices ? 1 : 0]);
    return @{
        @"ok": @(ok),
        @"stop_ok": @(stopOK),
        @"shutdown_rc": @(shutdownRC),
        @"ready_before": @(readyBefore),
        @"active_before": @(activeBefore),
        @"krw_ready_before": @(krwReadyBefore),
        @"ready_after": @(readyAfter),
        @"active_after": @(activeAfter),
        @"krw_ready_after": @(krwReadyAfter),
        @"needs_restart": @(needsRestart),
        @"needs_reopen": @(needsReopen),
        @"requires_reboot": @(requiresReboot),
        @"reopen_suffices": @(reopenSuffices),
        @"duo_used_up": @(duoUsedUpAfter),
        @"duo_used_up_before": @(duoUsedUpBefore),
        @"held_session_stopped": @(heldStop != nil),
        @"entitlements_were_patched": @(entitlementsWerePatched),
        @"entitlement_restore_ok": @(entitlementRestoreOK),
        @"safe_to_close_app": @(safeToClose),
        @"can_reexploit_kernel_same_process": @(canReexploitKernel),
        @"can_reexploit_same_process": @(canReexploitSameProcess),
        @"error": krwErr ?: @"",
    };
}

NSDictionary<NSString *, id> *KRECyanideMinimalStatus(void) {
    BOOL ready = KRECyanideKernelReadyCheap();
    BOOL active = terminus_backend_is_active() ? YES : NO;
    BOOL krwReady = ready;
    uint64_t base = ready ? g_kernel_base : 0;
    uint64_t slide = ready ? g_kernel_slide : 0;
    BOOL usedUp = TerminusDuoSessionUsedUp() ? YES : NO;
    BOOL requiresReboot = TerminusDuoCleanupRequiresReboot() ? YES : NO;
    BOOL reopenSuffices = TerminusDuoCleanupReopenSuffices() ? YES : NO;
    BOOL needsRestart = terminus_backend_needs_restart() ? YES : NO;
    BOOL needsReopen = terminus_backend_needs_reopen() ? YES : NO;
    BOOL canReexploitKernel = !needsRestart && !requiresReboot;
    BOOL canReexploitSameProcess = canReexploitKernel && !usedUp && !needsReopen;
    return @{
        @"version": @"mcp-eval-1",
        @"kernel_ready": @(ready),
        @"kernel_active": @(ready),
        @"backend_active": @(active),
        @"backend": @"cyanide-beta7-terminus-krw",
        @"krw_ready": @(krwReady),
        @"ksafe_available": @(ksafe_available() ? YES : NO),
        @"kernel_base": KRECyanideHex(base),
        @"kernel_slide": KRECyanideHex(slide),
        @"profile": @(terminus_backend_profile_name() ?: "?"),
        @"needs_restart": @(needsRestart),
        @"needs_reopen": @(needsReopen),
        @"kernel_stopped": @(gKRECyanideStoppedCleanly && !ready),
        @"can_reexploit_kernel_same_process": @(canReexploitKernel),
        @"can_reexploit_same_process": @(canReexploitSameProcess),
        @"remote_local_state": @(remote_call_has_local_state() ? YES : NO),
        @"remote_target_pid": @(remote_call_current_pid()),
        @"remote_call_duo_active": @(remote_call_duo_session_active() ? YES : NO),
        @"remote_call_pid": @(remote_call_current_pid()),
        @"duo_active": @(TerminusDuoGeneralSessionActive() ? YES : NO),
        @"duo_manager_active": @(krw_duo_general_session_active() ? YES : NO),
        @"duo_pid": @(krw_duo_general_session_pid()),
        @"duo_generation": @(krw_duo_general_session_generation()),
        @"duo_loss": @((NSInteger)krw_duo_general_session_loss()),
        @"duo_session_active": @(TerminusDuoGeneralSessionActive() ? YES : NO),
        @"duo_session_used_up": @(usedUp),
        @"used_up": @(usedUp),
        @"cleanup_requires_reboot": @(requiresReboot),
        @"requires_reboot": @(requiresReboot),
        @"reopen_suffices": @(reopenSuffices),
        @"pump_supported": @(krw_duo_general_pump_supported() ? YES : NO),
        @"gKernelUsesMTE": @(gKernelUsesMTE ? YES : NO),
        @"device_has_mte": @(device_has_mte() ? YES : NO),
        @"log_path": KRECyanideMinimalLogPath(),
    };
}

NSDictionary<NSString *, id> *KRECyanideMinimalDuoInitHold(int pumpMs) {
    if (pumpMs <= 0) pumpMs = 25;
    if (pumpMs < 5) pumpMs = 5;
    if (pumpMs > 200) pumpMs = 200;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[mcp] duo_init_hold begin pump_ms=%d kernel_ready=%d krw_ready=%d duo_active=%d usedUp=%d requiresReboot=%d",
        pumpMs, KRECyanideKernelReadyCheap() ? 1 : 0, krw_is_ready() ? 1 : 0,
        TerminusDuoGeneralSessionActive() ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0,
        TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
    if (!KRECyanideKernelReadyCheap()) {
        NSString *message =
            @"kernel session is not ready; run run_exploit first";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[mcp] duo_init_hold refused: %@", message]);
        return @{
            @"ok": @NO,
            @"already_active": @NO,
            @"path": @"none",
            @"duo_active": @NO,
            @"duo_pid": @0,
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"pump_ms": @(pumpMs),
            @"kernel_ready": @NO,
            @"error": message,
        };
    }
    if (TerminusDuoCleanupRequiresReboot()) {
        NSString *message = TerminusDuoCleanupReopenSuffices() ?
            @"a previous Duo session needs an app relaunch first (force-quit and reopen the app)" :
            @"a previous Duo session requires a device reboot before retrying";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[mcp] duo_init_hold refused: %@", message]);
        return @{
            @"ok": @NO,
            @"already_active": @NO,
            @"path": @"none",
            @"duo_active": @(TerminusDuoGeneralSessionActive() ? YES : NO),
            @"duo_pid": @0,
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @YES,
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"pump_ms": @(pumpMs),
            @"kernel_ready": @YES,
            @"error": message,
        };
    }
    if (TerminusDuoGeneralSessionActive() &&
        krw_duo_general_session_active()) {
        remote_call_set_live_main_loop_pump(true, (unsigned)pumpMs);
        pid_t pid = krw_duo_general_session_pid();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[mcp] duo_init_hold: session already active; pump refreshed slice_ms=%d duo_pid=%d",
            pumpMs, (int)pid]);
        return @{
            @"ok": @YES,
            @"already_active": @YES,
            @"path": @"already-active",
            @"duo_active": @YES,
            @"duo_pid": @(pid),
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @NO,
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"pump_ms": @(pumpMs),
            @"kernel_ready": @YES,
            @"error": @"",
        };
    }
    if (TerminusDuoSessionUsedUp()) {
        NSString *message =
            @"Duo session already used up in this app process (usedUp=1): "
            @"force-quit and reopen the app, run run_exploit, then duo_init_hold";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[mcp] duo_init_hold refused: %@", message]);
        return @{
            @"ok": @NO,
            @"already_active": @NO,
            @"path": @"none",
            @"duo_active": @NO,
            @"duo_pid": @0,
            @"used_up": @YES,
            @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"pump_ms": @(pumpMs),
            @"kernel_ready": @YES,
            @"error": message,
        };
    }
    BOOL usedDuo = NO;
    NSString *path = @"none";
    NSString *errorText = @"";
    BOOL started = KRECyanideStartRemoteSession(&usedDuo, &path, &errorText);
    pid_t sessionPID = 0;
    if (started) {
        remote_call_set_live_main_loop_pump(true, (unsigned)pumpMs);
        sessionPID = krw_duo_general_session_pid();
        if (sessionPID <= 1) sessionPID = remote_call_current_pid();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[mcp] duo_init_hold: session HELD pump ON slice_ms=%d path=%@ usedDuo=%d duo_active=%d duo_pid=%d requiresReboot=%d reopen_suffices=%d",
            pumpMs, path, usedDuo ? 1 : 0,
            TerminusDuoGeneralSessionActive() ? 1 : 0, (int)sessionPID,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0,
            TerminusDuoCleanupReopenSuffices() ? 1 : 0]);
        KRECyanideLogSessionState(@"duo_init_hold held session state");
    } else {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[mcp] duo_init_hold FAILED path=%@ usedUp=%d requiresReboot=%d error=%@",
            path, TerminusDuoSessionUsedUp() ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0, errorText]);
    }
    return @{
        @"ok": @(started),
        @"already_active": @NO,
        @"path": path ?: @"none",
        @"duo_active": @(TerminusDuoGeneralSessionActive() ? YES : NO),
        @"duo_pid": @(started ? sessionPID : 0),
        @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
        @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
        @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
        @"pump_ms": @(pumpMs),
        @"kernel_ready": @(KRECyanideKernelReadyCheap()),
        @"error": started ? @"" : (errorText ?: @"duo session start failed"),
    };
}

NSDictionary<NSString *, id> *KRECyanideMinimalRuntimeState(void) {
    BOOL ready = KRECyanideKernelReadyCheap();
    BOOL duoActive = TerminusDuoGeneralSessionActive() ? YES : NO;
    BOOL remoteDuo = remote_call_duo_session_active() ? YES : NO;
    BOOL windowVisible = KRWHostedWindowIsVisible() ? YES : NO;
    return @{
        @"kernel_ready": @(ready),
        @"kernel_active": @(ready),
        @"backend_active": @(terminus_backend_is_active() ? YES : NO),
        @"krw_ready": @(ready),
        @"kernel_stopped": @(gKRECyanideStoppedCleanly && !ready),
        @"duo_active": @(duoActive),
        @"session_held": @(duoActive && remoteDuo),
        @"duo_manager_active": @(krw_duo_general_session_active() ? YES : NO),
        @"remote_duo_active": @(remoteDuo),
        @"remote_local_state": @(remote_call_has_local_state() ? YES : NO),
        @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
        @"hosted_window_visible": @(windowVisible),
        @"hosted_context_id": @(KRWHostedWindowContextId()),
        @"hosted_ticks": @(KRWHostedWindowTickCount()),
    };
}
