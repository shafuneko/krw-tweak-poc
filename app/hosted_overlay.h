#import <Foundation/Foundation.h>

#import "engine_bridge.h"

NS_ASSUME_NONNULL_BEGIN

/// Read-only kernel inspection of THIS process only (self-only probe):
/// csops -> proc -> p_textvp -> vnode -> ubc_info -> cs_blob ->
/// OSEntitlements object (H) -> OSEntitlementsReadOnly (R), plus the embedded
/// superblob / XML / DER entitlements and csops(CS_OPS_ENTITLEMENTS_BLOB) XML.
/// Never snapshots processes and never probes donor processes. Every step is
/// fsynced to Documents/krw-hosted.log; reads are bounded, range-checked and
/// exception-guarded.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREEntitlementProbe(KRELogBlock _Nullable log,
                    NSString *_Nullable *_Nullable error);

/// Separate read-only donor scan (process snapshot + probes of assistivetouchd,
/// AccessibilityUIServer, axassetsd, SpringBoard, backboardd, Preferences).
/// Kept out of KREEntitlementProbe so self-chain issues can be isolated first.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREEntitlementProbeDonors(KRELogBlock _Nullable log,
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
/// Every line is appended to Documents/krw-hosted.log with fsync() and
/// mirrored to the in-app log.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREBorrowEntitlements(NSString * _Nullable donorName,
                      KRELogBlock _Nullable log,
                      NSString *_Nullable *_Nullable error);

/// Restores this process's original OSEntitlements->readOnly pointer (H+0x10)
/// and unmaps the fake aperture-backed ReadOnly page after a verified write.
FOUNDATION_EXPORT BOOL KRERestoreEntitlements(
    KRELogBlock _Nullable log,
    NSString *_Nullable *_Nullable error);

/// Full ZContainer / non-PAC alternative overlay test:
///   1. optionally borrows the donor's entitlements (reuses an existing
///      borrow instead of re-patching)
///   2. optionally grants P_PLATFORM to this app
///   3. on the main thread creates a KRWHostedWindow (windowLevel 10000010,
///      bright 56x56 HUD panel with tick/tap counters, 1 s timer) and calls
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

/// Sets whether the hosted window participates in hit testing. Default NO
/// mirrors TrollSpeed's pass-through HUD (_ignoresHitTest = YES). YES makes
/// _ignoresHitTest return NO and enables the panel's tap counter for a touch
/// test. Safe to call from any thread (UI updates run on the main thread).
FOUNDATION_EXPORT void KREHostedOverlaySetInteractive(BOOL interactive);

/// Current hosted-overlay / entitlement state summary.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREHostedOverlayStatus(void);

/// Hides/unregisters the hosted window first, then restores entitlements
/// synchronously (if patched) and stops the timer. Safe to call from any
/// thread and at exit.
FOUNDATION_EXPORT void KREHostedOverlayShutdown(void);

/// Absolute path of the fsync-per-line hosted overlay log
/// (Documents/krw-hosted.log).
FOUNDATION_EXPORT NSString *KREHostedLogPath(void);

/// Best-effort emergency teardown for fatal Objective-C exceptions: fsyncs a
/// marker line and calls krw_deinit() so the socket carrier restores its
/// receive queue before process exit (avoiding the sbflush panic).
FOUNDATION_EXPORT void KREHostedEmergencyTeardown(NSString * _Nullable reason);

NS_ASSUME_NONNULL_END
