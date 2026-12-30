#import <Foundation/Foundation.h>

#import "krw.h"
#import "duo_worker_io.h"

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT BOOL krw_duo_remotecall_milestone_is_supported(void);

// A failed worker request must not fall back to controller-local kernel I/O.
FOUNDATION_EXPORT BOOL krw_duo_attach_worker_io(
    RCDuoWorkerIO *io, NSError **error);
FOUNDATION_EXPORT void krw_duo_detach_worker_io(void);
FOUNDATION_EXPORT BOOL krw_duo_worker_io_quarantined(void);

FOUNDATION_EXPORT BOOL krw_duo_remote_call(
    void (^ _Nullable progress)(NSInteger stage),
    krw_log_block_t _Nullable logger,
    NSError **error);

// Runs only the cross-process getpid call and restores the target. It does
// not create the visual overlay. `remotePID` receives SpringBoard's PID.
FOUNDATION_EXPORT BOOL krw_duo_getpid(
    pid_t *remotePID,
    krw_log_block_t _Nullable logger,
    NSError **error);

// Creates (enable = YES) or hides (enable = NO) the KRW Engine SpringBoard
// overlay. The full-screen window is an AXUIPassiveWindow (touch-through on
// the validated iPhone 18,3 / 27.2.1 setup) with a translucent red tint, a
// centered "KRW Engine" label, a bottom bar, and a small interactive EXIT
// window whose button calls [UIApplication sharedApplication]
// terminateWithSuccess. Windows are tagged with accessibilityIdentifier
// "KRWEngineOverlay" / "KRWEngineExit" and stay visible after this app exits;
// a later call on the same boot finds and reuses them, so ON/OFF are
// idempotent across launches.
FOUNDATION_EXPORT BOOL krw_duo_overlay_control(
    BOOL enable,
    void (^ _Nullable progress)(NSInteger stage),
    krw_log_block_t _Nullable logger,
    NSError **error);

// Applies one native overlay action to SpringBoard windows:
// HUD AXUIPassiveWindow "KRWEngineHud" (level 1000000, passive) + EXIT
// "KRWEngineHudExit" (level 1000001), interactive icon "KRWEngineIcon"
// (level 1000002) and interactive floating menu "KRWEngineMenu"
// (level 1000001). Icon and menu host WKWebView (or UIWebView fallback)
// pages loaded from baseURL (/ui/icon.html and /ui/index.html).
// action: 0 = commit HUD frame (primitives {kind:"box"/"text"/"line"}),
// 1 = enable HUD + EXIT + icon/menu (menu hidden), 2 = hide HUD + EXIT +
// menu (icon stays), 3 = show icon + ensure menu (menu hidden, applies
// layout), 4 = hide icon + menu, 5 = toggle menu visibility, 6 = show
// long-press confirm window, 7 = hide confirm window, 8 = respring
// (terminateWithSuccess), 9 = end overlay (hide HUD/EXIT/icon/menu/confirm).
// icon/menu X/Y/W/H are screen-pt layout hints (<=0 falls back to defaults:
// icon right-center 56x56, menu 370x420 centered). Each call runs one Duo
// RemoteCall session and requires the worker I/O attached (KREHudApply).
// Drawing uses pooled views/diffing and never writes game process memory.
FOUNDATION_EXPORT BOOL krw_duo_hud_apply(
    NSArray<NSDictionary<NSString *, id> *> * _Nullable primitives,
    NSInteger action,
    double screenWidth,
    double screenHeight,
    NSString * _Nullable baseURL,
    double iconX, double iconY,
    double menuX, double menuY,
    double menuWidth, double menuHeight,
    krw_log_block_t _Nullable logger,
    NSError **error);

// Persistent general Duo RemoteCall session used by the SpringBoard dylib
// injection PoC. The session parks SpringBoard's first thread on a return
// sentinel and serves target function calls and target memory reads/writes
// until krw_duo_general_session_stop() is called. The worker I/O session must
// be attached before starting (the caller opens it like the HUD overlay
// path). The target is always SpringBoard (pid resolved internally); the
// game process is never targeted.
FOUNDATION_EXPORT BOOL krw_duo_general_session_start(
    krw_log_block_t _Nullable logger, NSError **error);
FOUNDATION_EXPORT void krw_duo_general_session_stop(void);
FOUNDATION_EXPORT BOOL krw_duo_general_session_active(void);
FOUNDATION_EXPORT pid_t krw_duo_general_session_pid(void);
FOUNDATION_EXPORT uint64_t krw_duo_general_session_generation(void);
/// Calls a function by libsystem/dyld-shared-cache symbol name (resolved in
/// this app, then translated to SpringBoard's shared-cache slide). Up to 8
/// integer/pointer arguments in x0..x7; the return value is written to
/// `result` when non-NULL.
FOUNDATION_EXPORT BOOL krw_duo_general_call_name(
    const char *name, const uint64_t * _Nullable args,
    uint64_t * _Nullable result, NSError **error);
/// Reads/writes target user virtual memory while the session is active.
/// Reads use a shared-cache load gadget executed in SpringBoard; writes use
/// target malloc scratch + setjmp spills + memcpy.
FOUNDATION_EXPORT BOOL krw_duo_general_read(
    uint64_t address, void *buffer, size_t size, NSError **error);
/// Reads a NUL-terminated C string from target memory using 8-byte load
/// gadget reads and stops at the first NUL (up to maxSize - 1 bytes). The
/// output buffer is always NUL-terminated on success.
FOUNDATION_EXPORT BOOL krw_duo_general_read_cstring(
    uint64_t address, char *buffer, size_t maxSize,
    size_t * _Nullable outLength, NSError **error);
FOUNDATION_EXPORT BOOL krw_duo_general_write(
    uint64_t address, const void *buffer, size_t size, NSError **error);

/// Detailed PACIA self-test diagnostics for logs / UI. Unlike
/// krw_duo_pac_self_test() this runs the PACIA instruction unconditionally
/// (no Duo layout prerequisite) and returns input / modifier / signed value /
/// low-bits match / pac_present / layout_supported / pass / error. If the
/// process runs as plain arm64 (for example a guest app loaded by
/// LiveContainer's LiveProcess extension via dlopen), PACIA is a NOP and the
/// signed value equals the input.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *krw_duo_pac_diagnostics(void);

NS_ASSUME_NONNULL_END
