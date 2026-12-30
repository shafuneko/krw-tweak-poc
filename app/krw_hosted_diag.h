#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// App-process diagnostics for the Hosted Window Test investigation:
// - KRWHostedEntitlementSummary: reads the app's own code-signing entitlements
//   (SecTask + csops XML) for the keys TrollSpeed/SkydiveiOS/codex-music carry
//   (com.apple.springboard.accessibility-window-hosting,
//   com.apple.QuartzCore.displayable-context, secure-mode, backboard.client,
//   platform-application, ...). Logs and returns a one-line summary.
FOUNDATION_EXPORT NSString *KRWHostedEntitlementSummary(void);

// Test B: from this app process (NOT SpringBoard), dlopen SpringBoardServices,
// instantiate SBSAccessibilityWindowHostingController, call
// registerWindowWithContextID:atLevel:10000010.0 via NSInvocation for the local
// window's contextId (expected to be rejected by SpringBoard's server because
// this app has no com.apple.springboard.accessibility-window-hosting
// entitlement; same-process exemption does not apply), inspect the client-side
// ivars (_connection, _registeredWindowContextIDsToLevel) before/after a 1 s
// wait, and catch/log any NSException. No Duo session is used.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRWHostedSelfCallDiagnostics(unsigned int contextId);

// Entitlement/QuartzCore probe: tries to create a remote CAContext with
// kCAContextDisplayable=YES / kCAContextIgnoresHitTest=YES / kCAContextDisplayId=1
// via +[CAContext remoteContextWithOptions:] and logs valid/contextId/displayId.
// An ordinary-signed app without com.apple.QuartzCore.displayable-context is
// expected to get displayId=0 / invalid (see tapp-ios iOS 27.2 QuartzCore gate).
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRWHostedCAContextDisplayableProbe(void);

NS_ASSUME_NONNULL_END
