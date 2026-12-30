#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Cyanide KRW port of the cetacean hosted_overlay entitlement helper
// (OSEntitlementsReadOnly redirect). All functions require Step 1
// (kernel_session_start) to be READY. Every step is logged with
// KRECyanideMinimalLogLine (fsync per line to Documents/krw-engine.log).

// Read-only inspection of this app's own code-signing entitlements:
// proc -> p_textvp -> vnode -> ubc_info -> cs_blob -> OSEntitlements (H) ->
// OSEntitlementsReadOnly (R), R's embedded DER/XML entitlement blobs, key
// presence (hosting / QuartzCore displayable-context / secure-mode / ...),
// plus csops XML before/after and this process's SecTask values.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalEntitlementProbe(void);

// Locates a running donor process (or uses donorName when non-empty) whose
// OSEntitlementsReadOnly carries com.apple.QuartzCore.displayable-context and
// com.apple.QuartzCore.secure-mode (preferring one that also has
// com.apple.springboard.accessibility-window-hosting; candidates:
// assistivetouchd, AccessibilityUIServer, axassetsd, SpringBoard, backboardd,
// Preferences, ...), copies the donor's OSEntitlementsReadOnly (0xF0 bytes)
// into an app-owned mmap page exposed at a kernel physical-aperture alias,
// rewrites the owner back-reference to this app's OSEntitlements object,
// points this app's OSEntitlements->readOnly (H+0x10) at that copy, and
// verifies the borrowed keys through csops(CS_OPS_ENTITLEMENTS_BLOB). No
// cs_blob / amfi.OSEntitlements read-only kernel zone is written; only this
// app's own OSEntitlements H+0x10 pointer is changed.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalBorrowEntitlements(NSString * _Nullable donorName);

// Restores H+0x10 to its original value after a verified write and unmaps the
// fake ReadOnly page. Safe no-op when nothing was borrowed. MUST be called
// (KRECyanideMinimalStopExploit calls it automatically) before the app exits
// if entitlements were borrowed.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalRestoreEntitlements(void);

FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalBorrowStatus(void);

NS_ASSUME_NONNULL_END
