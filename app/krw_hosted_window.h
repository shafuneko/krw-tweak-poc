#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Local (in-process) side of the Hosted Window Test.
//
// Creates a KRWHostedTestWindow (UIWindow subclass whose
// -_isWindowServerHostingManaged returns NO, matching TrollSpeed's
// HUDMainWindow) attached to the app's foreground UIWindowScene, with a
// 140x140 bright green panel at the top-left showing "KRW HOSTED #N"
// (1 s NSTimer) and a small status line. The window is hidden=NO and
// makeKeyAndVisible'd, then its CAContext id is read with -[UIWindow _contextId]
// (guarded by respondsToSelector:). The id is passed to the SpringBoard-side
// Duo registration in cyanide_minimal_bridge.m.
//
// Every step is logged with KRECyanideMinimalLogLine (Documents/krw-engine.log,
// fsync per line). The 1 s tick is also logged with the app state so the log
// shows whether the app's main run loop keeps running after Home/background.

// Shows the local test window and returns its _contextId (0 on failure).
// MUST be called on the main thread. Returns the same id until Hide.
FOUNDATION_EXPORT unsigned int KRWHostedWindowShow(void);

// Hides the local test window (hidden=YES), stops the 1 s timer and restores
// the previous key window. Thread-safe (dispatches to main if needed).
FOUNDATION_EXPORT void KRWHostedWindowHide(void);

// Updates the small status text inside the green panel (thread-safe).
FOUNDATION_EXPORT void KRWHostedWindowSetStatus(NSString *status);

// Window class variant: 0 = KRWHostedTestWindow (TrollSpeed
// _isWindowServerHostingManaged NO + passthrough, no secure overrides),
// 1 = KRWHostedSecureTestWindow (also _isSecure YES and
// _shouldCreateContextAsSecure YES, exactly like TrollSpeed/SkydiveiOS; this
// needs com.apple.QuartzCore.secure-mode to succeed).
FOUNDATION_EXPORT void KRWHostedWindowSetVariant(NSUInteger variant);

FOUNDATION_EXPORT BOOL KRWHostedWindowIsVisible(void);
FOUNDATION_EXPORT unsigned int KRWHostedWindowContextId(void);
FOUNDATION_EXPORT unsigned long KRWHostedWindowTickCount(void);
// Human-readable one-line state for the app UI (safe from any thread).
FOUNDATION_EXPORT NSString *KRWHostedWindowSummary(void);

NS_ASSUME_NONNULL_END
