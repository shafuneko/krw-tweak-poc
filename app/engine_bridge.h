#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^KRELogBlock)(NSString *line);

FOUNDATION_EXPORT NSNotificationName const KREAttachDidChangeNotification;

/// Shared attached-process state (used by the WKWebView h5gg bridge and MCP).
FOUNDATION_EXPORT void KRESetAttachedProcess(pid_t pid,
                                             NSString * _Nullable name);
FOUNDATION_EXPORT pid_t KREAttachedPID(void);
FOUNDATION_EXPORT NSString *KREAttachedName(void);
FOUNDATION_EXPORT NSString *KREEngineVersion(void);

/// Installs an uncaught NSException handler that logs to the hosted log and
/// calls KREHostedEmergencyTeardown() (best-effort krw_deinit) so the socket
/// carrier is restored before abort() closes its descriptors.
FOUNDATION_EXPORT void KREInstallCrashExceptionHandler(void);

/// Runs KASLR + the kernel exploit + target layout resolution + the process
/// memory self-test. Call from a background thread. Returns YES when kernel
/// R/W and the live layout are ready. The memory write gate stays closed
/// (read-only mode) until the user explicitly opts in.
FOUNDATION_EXPORT BOOL KRERunExploit(KRELogBlock log);

/// Restores kernel state owned by KRW and releases its carrier. SpringBoard
/// overlay windows, if any, are not affected.
FOUNDATION_EXPORT BOOL KREStopExploit(KRELogBlock log);

FOUNDATION_EXPORT BOOL KREExploitReady(void);
FOUNDATION_EXPORT NSString *KREExploitSummary(void);
FOUNDATION_EXPORT NSString *KREKernelSlideText(void);
FOUNDATION_EXPORT NSString *KREKernelBaseText(void);
FOUNDATION_EXPORT NSString *KRECarrierText(void);

/// Serializes Duo RemoteCall / worker I/O sessions across the app (overlay,
/// HUD and the dylib injection engine share one worker session at a time).
FOUNDATION_EXPORT NSRecursiveLock *KREDuoWorkerLock(void);

/// Kernel R/W process enumeration (allproc list, PID hash fallback).
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KREListProcesses(NSString * _Nullable * _Nullable error);

/// Process memory read/write through the target task's page tables and the
/// 42-bit physical aperture. Writes are refused while the write gate is closed.
FOUNDATION_EXPORT BOOL KREReadMemory(pid_t pid, uint64_t address, size_t length,
                                     NSData * _Nullable * _Nullable output,
                                     NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL KREWriteMemory(pid_t pid, uint64_t address,
                                      NSData *data,
                                      NSString * _Nullable * _Nullable error);

/// vm_map region listing for the attached process.
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KREListRegions(pid_t pid, NSString * _Nullable * _Nullable error);

/// Creates/shows or hides the SpringBoard overlay through Duo RemoteCall.
/// The overlay uses an AXUIPassiveWindow (touch-through) plus a small
/// interactive EXIT window. Requires KRW ready and a resolved 42-bit target.
FOUNDATION_EXPORT BOOL KRESetOverlayEnabled(
    BOOL enable,
    void (^ _Nullable progress)(NSInteger stage),
    KRELogBlock log,
    NSString * _Nullable * _Nullable error);

/// Low-level HUD overlay action used by hud_engine.m:
/// action 0 = commit frame, 1 = create/show HUD + EXIT + overlay icon/menu
/// (menu initially hidden), 2 = hide HUD + EXIT + menu (icon stays),
/// 3 = show icon + ensure menu (icon only path, applies layout), 4 = hide
/// icon + menu, 5 = toggle menu visibility, 6 = show long-press confirm
/// window, 7 = hide confirm window, 8 = respring (terminateWithSuccess),
/// 9 = end overlay (hide HUD/EXIT/icon/menu/confirm).
/// Runs a single Duo RemoteCall session (worker I/O attached) for the action.
FOUNDATION_EXPORT BOOL KREHudApply(
    NSArray<NSDictionary<NSString *, id> *> * _Nullable primitives,
    NSInteger action, double screenWidth, double screenHeight,
    NSString * _Nullable baseURL,
    double iconX, double iconY, double menuX, double menuY,
    double menuWidth, double menuHeight,
    NSString * _Nullable * _Nullable error);

/// Formats bytes as a classic hex dump.
FOUNDATION_EXPORT NSString *KREHexDump(NSData *data, uint64_t baseAddress);

/// Parses "0x1234", "1234", or "ff" into an unsigned 64-bit value.
FOUNDATION_EXPORT BOOL KREParseHexUInt64(NSString *text,
                                         uint64_t * _Nonnull value);

/// Parses "de ad be ef", "0xde 0xad 0xbe 0xef", or "deadbeef" into bytes.
FOUNDATION_EXPORT NSData * _Nullable KREParseHexBytes(NSString *text);

NS_ASSUME_NONNULL_END
