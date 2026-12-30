#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// SpringBoard-side class/method discovery for the iOS 26/27 hosting API
// (SBSAccessibilityWindowHostingController was removed from
// SpringBoardServices in iOS 26). Must be called while a Duo session is
// active (remote_objc). Enumerates loaded SpringBoard/Accessibility/
// FrontBoard/BackBoard images, filters class names and method names for
// Hosting / AccessibilityWindow / AXUIHost / HUDWindow / WindowHost /
// PassiveWindow / RemoteOverlay / OverlayWindow / DisplayContext / CAContext /
// SceneHosting / ContextID / HostWindow, probes candidate selectors on
// matches, and probes hardcoded old/new candidate class names. Every step is
// logged with fsync via KRECyanideMinimalLogLine; returns a one-line summary.
FOUNDATION_EXPORT NSString *KRWCyanideScanSpringBoardHostingAPI(NSString *tag);

// App-process class/method discovery (local ObjC runtime, no Duo needed):
// scans all classes loaded in this app plus classes from dlopen of
// AccessibilityUIService / AccessibilityUtilities / AccessibilityUIUtilities /
// SpringBoardServices, filters the same keywords, and logs matches.
FOUNDATION_EXPORT NSString *KRWHostedScanAppHostingAPI(void);

NS_ASSUME_NONNULL_END
