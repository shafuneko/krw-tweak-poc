#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Minimal M1/M1.5 build: full vendored Cyanide beta-7 Terminus/KRW + TaskRop
// stack (unmodified), no krw-engine kernel runtime.
// Step 1 runs Cyanide's kernel_session_start().
// Step 2 tests are ONE-SHOT: each call opens Cyanide's SpringBoard RemoteCall
// session (Duo general session on 42-bit Duo targets, TaskRop
// init_remote_call("SpringBoard", false) fallback), runs at most one
// operation, and stops the session immediately. The session is never held.
// Cyanide's Duo worker allows one session per app process (usedUp=1 after a
// session), so one test consumes the current app launch; relaunch the app
// before running another test.

// Appends one line to Documents/krw-engine.log and Documents/krw-tweak-inject.log
// with a timestamp, flushing and fsyncing both files immediately so the trace
// survives a panic/reboot.
FOUNDATION_EXPORT void KRECyanideMinimalLogLine(NSString *line);

// Absolute path of the primary log (Documents/krw-engine.log).
FOUNDATION_EXPORT NSString *KRECyanideMinimalLogPath(void);

// Absolute path of the hosted/Duo log (Documents/krw-hosted.log). Hosted,
// keep-alive, Duo and API-scan lines are mirrored here with fsync per line.
FOUNDATION_EXPORT NSString *KRECyanideMinimalHostedLogPath(void);

// Reads the last maxBytes of Documents/krw-engine.log for the UI log view.
FOUNDATION_EXPORT NSString *KRECyanideMinimalReadLog(NSUInteger maxBytes);

// Step 1: Cyanide's kernel_session_start() (its own Terminus ANE/KRW chain,
// offsets_init, target_profile/kernelcache/KASLR, ksafe, kutils).
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalKernelStart(void);

// Step 2 one-shot tests: Init -> (optional single operation) -> immediate Stop.
// Each returns a dictionary with ok/init_ok/path/step/op_ran/op_ok/op_detail/
// stop_ok/hold_ms/used_up/requires_reboot/springboard_alive_after_stop/error.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalOneShotInitStop(void);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalOneShotGetpid(void);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalOneShotMemory(void);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalOneShotAppWindows(void);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalOneShotViewSetTag(void);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalOneShotProcessInfo(void);
// Optional responsiveness test: Init -> live main loop pump ON (25 ms slices)
// -> hold 20 s -> pump OFF -> immediate Stop.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalOneShotHoldPump(void);

// 2c-2f in one session: getpid -> malloc/write/read/free ->
// UIApplication.sharedApplication/windows/isKindOfClass: ->
// UIView alloc/init/setTag:1337/tag/release -> NSProcessInfo processIdentifier
// -> pump OFF -> immediate Stop. All steps are logged; Stop always runs.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalOneShotBatch2c2f(void);

// M2 Inject Tweak: place all four bundled Krwtweak-*.dylib variants into a
// SpringBoard-readable path (Cyanide terminus_sbx_escape + copy), open one Duo
// session, and try dlopen(path, RTLD_NOW) for adhoc -> codesign-adhoc ->
// entitled -> unsigned, collecting full dlerror text, then pump OFF and stop.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalInjectTweakAllVariants(void);

// Hosted Window Test: opens one Duo general session (pump ON 25 ms), calls
// SBSAccessibilityWindowHostingController
//   registerWindowWithContextID:<contextId> atLevel:10000010.0
// from inside SpringBoard using NSInvocation (unsigned int + double argument
// buffers written into SpringBoard memory), and logs every step. The local
// UIWindow + _contextId come from krw_hosted_window.h.
// keepSessionAlive == NO: pump OFF and TerminusDuoGeneralSessionStop()
//   immediately after the call (default one-shot).
// keepSessionAlive == YES: if the invocation completes, keep the Duo session
//   and live pump ON until KRECyanideMinimalHostedWindowStopSession() (Stop
//   button: optional unregisterWindowWithContextID: + pump OFF + stop).
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalHostedWindowRegister(unsigned int contextId, BOOL keepSessionAlive);

// Stops the Duo session kept alive by KRECyanideMinimalHostedWindowRegister
// (keepSessionAlive=YES): attempts unregisterWindowWithContextID: on the
// stored SpringBoard controller, turns the pump OFF, calls
// TerminusDuoGeneralSessionStop(), probes same-process re-init and schedules
// the +30 s/+60 s SpringBoard liveness checks. Safe no-op when no session is
// active.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalHostedWindowStopSession(void);

// Test A (split test): create SpringBoard-owned test windows inside
// SpringBoard (A1 = AXUIPassiveWindow/UIWindow green 140x140 at (170,140)
// attached to SpringBoard's UIWindowScene; A2 = plain UIWindow
// initWithFrame: cyan 140x140 at (170,300), no windowScene), register both
// _contextIds via SBSAccessibilityWindowHostingController from SpringBoard,
// verify client/server state, and keep the Duo session + live pump held until
// KRECyanideMinimalHostedWindowStopSession() (Stop) unregisters both contexts,
// hides/releases the windows on SpringBoard's main thread, then stops.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardWindowTest(void);

// Test C (fallback): SpringBoard-owned AXUIPassiveWindow/UIWindow (legacy
// overlay-poc v11 recipe) with a WKWebView subview loading a self-contained
// HTML HUD (JS counter + canvas animation) via loadHTMLString:baseURL:.
// Duo session + live pump stay held until Stop (which hides/releases window
// and webview, then stops the session).
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardWebViewTest(void);

// Test C / C2 with variants:
//   lightHTML: YES = light HTML (no canvas/RAF, 1 s setInterval counter only),
//              NO = heavy HTML (canvas + requestAnimationFrame animation)
//   holdSession: YES = Test C (Duo session + live pump held until Stop cleans
//                up window/webview); NO = Test C2 (Duo session stopped
//                immediately; SpringBoard window + WKWebView intentionally
//                left alive with no held session; autoHideSeconds > 0 makes
//                the HTML self-clear its content after that many seconds)
//   autoHideSeconds: 0 = no auto-clear (used with held Test C); e.g. 300 for
//                    no-hold Test C2.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardWebViewTestEx(BOOL lightHTML, BOOL holdSession, double autoHideSeconds);

// H5GG G1/G2 overlay: same transparent SpringBoard AXUIPassiveWindow + clear
// WKWebView recipe as Test C2, but loads `pathAndQuery` from the app's
// loopback HTTP server with loadRequest: (instead of loadHTMLString:), e.g.
//   /ui/index.html?lang=ja   -> H5GG Index-ja UI + sync-XHR h5gg shim
//   /ui/menu?name=mod.html   -> saved/bundled mod menu HTML (+ shim)
//   /ui/selftest.html        -> G2 demo page (beacons /selftest)
//   /ui/hud.html?light=1&auto=300 -> transparent HUD page
// holdSession == NO (default, C2 style): Duo session stops immediately after
// loadRequest; the SpringBoard window/webview stays alive with no held session
// (remove with h5gg_overlay_stop / cleanup_old_hud on a fresh app launch, or
// respring/reboot). holdSession == YES keeps the Duo session + live pump until
// h5gg_overlay_stop / hosted_window_stop / duo_stop cleans it up.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardH5GGOverlay(
    NSString *pathAndQuery, NSString *pageName, BOOL lightHTML,
    BOOL holdSession, double autoHideSeconds);

// H5GG GlobalView "Floating On Screen" UX: one Duo session creates three
// SpringBoard windows: (1) passive full-screen transparent HUD/ESP window
// (/ui/hud.html?bare=1), (2) a 50x50 interactive AXUIActiveWindow icon with
// the bundled H5GG icon.png (cornerRadius 25, alpha 0.8; UIButton target =
// menu window, action = probe-selected show selector, normally
// makeKeyAndVisible), and (3) an initially hidden interactive AXUIActiveWindow
// menu (up to 370x600) with a userInteractionEnabled WKWebView loading
// menuPathAndQuery (/ui/index.html?mode=menu...) and a native X UIButton
// (target = menu window, action = setHidden:). holdSession == NO (default):
// the Duo session stops immediately; the windows stay alive in SpringBoard and
// the icon opens the menu without any RemoteCall. targetName is shown/attached
// by the menu page (default "Game").
FOUNDATION_EXPORT NSDictionary<NSString *, id> *
KRECyanideMinimalSpringBoardInteractiveMenu(
    NSString *menuPathAndQuery, NSString *targetName, BOOL lightHTML,
    BOOL holdSession, double autoHideSeconds);

// One-shot cleanup for no-hold Test C2 HUDs: walks SpringBoard's UIApplication
// windows and hides any window marked by this harness (tag 0x4b525748 "KRWH"
// or accessibilityIdentifier prefix "KRW") plus its subviews (WKWebView);
// never releases unknown references. Stops the Duo session immediately (not
// held). Does not touch system windows.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalSpringBoardHUDCleanup(void);

// Stop / Cleanup: stops any held Duo/RemoteCall session (pump OFF + cleanup),
// then calls Cyanide's kernel_session_shutdown() (terminus_backend_shutdown →
// krw_deinit), which restores the socket carrier. Logs before/after state,
// needs_restart / needs_reopen / requires_reboot / reopen_suffices so the
// owner can confirm a clean Stop (requiresReboot=0) and whether the same
// process can Run Exploit again (or only needs an app relaunch, no device
// reboot). Returns ok/stop_ok/ready_after/.../safe_to_close_app.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalStopExploit(void);

FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalStatus(void);

// MCP support (mcp-eval): full status snapshot used by engine_status, and
// duo_init_hold which opens Cyanide's Duo general session and leaves it HELD
// with the live main-loop pump ON (pump_ms 5...200, default 25) so later
// eval_js sb.* calls run in that session.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalDuoInitHold(int pumpMs);

// Lightweight snapshot polled by the Swift UI (and engine_status) so the
// screen reflects operations started from MCP.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalRuntimeState(void);

NS_ASSUME_NONNULL_END
