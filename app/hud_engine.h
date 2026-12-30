#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Native H5GG-compatible HUD engine (h5gg.hud.*).
/// All drawing is staged locally and published to the SpringBoard
/// AXUIPassiveWindow overlay only on KREHudCommit. This API never writes to
/// game process memory (read-only policy preserved).

FOUNDATION_EXPORT BOOL KREHudReady(void);
FOUNDATION_EXPORT BOOL KREHudEnabled(void);
FOUNDATION_EXPORT BOOL KREHudEnable(BOOL enabled,
                                    NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT void KREHudClearStaging(void);
FOUNDATION_EXPORT BOOL KREHudStageBox(double x, double y, double w, double h,
                                      NSString *color, double thickness,
                                      BOOL hasThickness);
FOUNDATION_EXPORT BOOL KREHudStageText(double x, double y, NSString *text,
                                       NSString *color, double size,
                                       BOOL hasSize);
FOUNDATION_EXPORT BOOL KREHudStageLine(double x1, double y1, double x2,
                                       double y2, NSString *color,
                                       double thickness, BOOL hasThickness);
FOUNDATION_EXPORT BOOL KREHudCommit(NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREHudStatus(void);

/// Native-driven JS loops: the GCD timer calls fn() inside the WKWebView page
/// (window.__krwHudLoopFns[loopId]) so WebKit's background setInterval
/// throttling does not stop the loop.
FOUNDATION_EXPORT BOOL KREHudStartJSLoop(NSString *loopId, double ms,
                                         NSString * _Nullable * _Nullable error);

/// Stops a specific loop (JS or MCP test loop). Passing nil/empty stops all.
FOUNDATION_EXPORT BOOL KREHudStopLoop(NSString * _Nullable loopId);
FOUNDATION_EXPORT void KREHudStopAllLoops(void);

/// MCP-driven loop: a native timer repeatedly commits a small moving test
/// pattern so agents can verify the overlay without loading ESP JS.
FOUNDATION_EXPORT BOOL KREHudStartTestLoop(double ms,
                                           NSString * _Nullable * _Nullable error);

/// Shows (YES) or hides (NO) the 48x48 SpringBoard floating launcher icon
/// (UIWindow with accessibilityIdentifier "KRWEngineIcon", level 1000002).
/// Tapping the icon activates KRW Engine via a probed SBApplication 0-arg
/// selector (activate/launch/resume...). Does not change HUD ready state.
FOUNDATION_EXPORT BOOL KREHudShowLauncherIcon(BOOL visible,
                                              NSString * _Nullable * _Nullable error);

/// Toggle / set the SpringBoard floating H5GG menu window visibility.
/// The icon page calls this via sync XHR /h5gg h5gg.overlay.toggleMenu.
FOUNDATION_EXPORT BOOL KREHudToggleMenu(NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL KREHudSetMenuVisible(BOOL visible,
                                            NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL KREHudMenuVisible(void);

/// Long-press confirmation dialog on the overlay icon:
/// show/hide the confirm window ("Respring" / "End overlay" / "Cancel").
FOUNDATION_EXPORT BOOL KREHudShowConfirmMenu(NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL KREHudHideConfirmMenu(NSString * _Nullable * _Nullable error);
/// action: "respring" | "exit" (hide all overlay windows) | "cancel".
FOUNDATION_EXPORT BOOL KREHudConfirmAction(NSString *action,
                                           NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL KREHudRespring(NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL KREHudOverlayExit(NSString * _Nullable * _Nullable error);

/// Clears ready/enabled state and stops all loops (called when KRW stops).
FOUNDATION_EXPORT void KREHudResetForStop(void);

NS_ASSUME_NONNULL_END
