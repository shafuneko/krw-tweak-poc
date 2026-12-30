#import <Foundation/Foundation.h>

#import "engine_bridge.h"

NS_ASSUME_NONNULL_BEGIN

/// Read-only kernel inspection of this process's code-signing chain:
/// proc -> p_textvp -> vnode -> ubc_info -> cs_blob -> OSEntitlements object
/// (H) -> OSEntitlementsReadOnly (R), plus the embedded superblob / XML / DER
/// entitlements and the live csops(CS_OPS_ENTITLEMENTS_BLOB) XML. Logs every
/// discovered offset and pointer (also returns them in the result dictionary).
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREEntitlementProbe(KRELogBlock _Nullable log,
                    NSString *_Nullable *_Nullable error);

/// Locates a running donor process whose code-signing entitlements contain
/// `com.apple.springboard.accessibility-window-hosting` (candidates:
/// assistivetouchd, AccessibilityUIServer, SpringBoard, backboardd, ...;
/// optionally `donorName` is tried first), copies the donor's
/// OSEntitlementsReadOnly object (0xF0 bytes) into an aperture-mapped
/// user page, rewrites the owner back-reference to this process's
/// OSEntitlements object, and points this process's
/// OSEntitlements->readOnly pointer (H+0x10) at that copy. Verifies the
/// result through csops(CS_OPS_ENTITLEMENTS_BLOB). No read-only kernel zone
/// (cs_blob / amfi.OSEntitlements) is written.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREBorrowEntitlements(NSString * _Nullable donorName,
                      KRELogBlock _Nullable log,
                      NSString *_Nullable *_Nullable error);

/// Restores this process's original OSEntitlements->readOnly pointer.
FOUNDATION_EXPORT BOOL KRERestoreEntitlements(
    KRELogBlock _Nullable log,
    NSString *_Nullable *_Nullable error);

/// Full ZContainer / non-PAC alternative overlay test:
///   1. optionally borrows the donor's entitlements (KREBorrowEntitlements)
///   2. optionally grants P_PLATFORM to this app
///   3. on the main thread creates a KRWHostedWindow (windowLevel 10000010,
///      56x56-style HUD panel, 1 s timer) and calls
///      -[SBSAccessibilityWindowHostingController registerWindowWithContextID:atLevel:]
///      via NSInvocation with the window's _contextId.
/// Call from a background queue; UIKit work is dispatched to the main queue.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREHostedOverlayTest(BOOL borrowEntitlements,
                     NSString * _Nullable donorName,
                     BOOL grantPlatform,
                     KRELogBlock _Nullable log,
                     NSString *_Nullable *_Nullable error);

/// Hides the hosted window on the main thread (entitlement patch is kept
/// until KRERestoreEntitlements / KREHostedOverlayShutdown).
FOUNDATION_EXPORT void KREHostedOverlayStop(void);

/// Current hosted-overlay / entitlement state summary.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREHostedOverlayStatus(void);

/// Restores entitlements synchronously (if patched) and hides the hosted
/// window / stops its timer. Safe to call from any thread and at exit.
FOUNDATION_EXPORT void KREHostedOverlayShutdown(void);

NS_ASSUME_NONNULL_END
