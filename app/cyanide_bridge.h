#import <Foundation/Foundation.h>
#import "engine_bridge.h"

NS_ASSUME_NONNULL_BEGIN

// Cyanide beta-7 TaskRop RemoteCall integration (vendor/cyanide).
// All functions except the status helpers require the krw-engine exploit to
// be READY and are intended to be called from a background work queue.

FOUNDATION_EXPORT BOOL KRECyanideEnsureRemoteCall(KRELogBlock _Nullable log,
                                                  NSString *_Nullable *_Nullable error);
FOUNDATION_EXPORT void KRECyanideDisconnect(KRELogBlock _Nullable log);
FOUNDATION_EXPORT void KRECyanideShutdown(void);
FOUNDATION_EXPORT BOOL KRECyanideIsConnected(void);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideStatus(void);
FOUNDATION_EXPORT NSString *KRECyanideStatusText(void);

// Generic bridge (exposed to UI / MCP).
FOUNDATION_EXPORT uint64_t KRECyanideCallNameTimeout(
    NSString *name, NSArray<NSNumber *> * _Nullable args, int timeoutSeconds,
    BOOL *_Nullable callOK, NSString *_Nullable *_Nullable error);
FOUNDATION_EXPORT NSData *_Nullable KRECyanideReadMemory(
    uint64_t address, size_t length, NSString *_Nullable *_Nullable error);
FOUNDATION_EXPORT BOOL KRECyanideWriteMemory(
    uint64_t address, NSData *data, NSString *_Nullable *_Nullable error);
FOUNDATION_EXPORT NSString *_Nullable KRECyanideReadCString(
    uint64_t address, size_t maxLength, NSString *_Nullable *_Nullable error);
FOUNDATION_EXPORT uint64_t KRECyanideClass(NSString *name);
FOUNDATION_EXPORT uint64_t KRECyanideSelector(NSString *name);
FOUNDATION_EXPORT uint64_t KRECyanideNSString(NSString *string, BOOL retained);
FOUNDATION_EXPORT BOOL KRECyanideResponds(uint64_t object, NSString *selector);
FOUNDATION_EXPORT uint64_t KRECyanideMsgSend(
    uint64_t object, NSString *selector,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
FOUNDATION_EXPORT uint64_t KRECyanideMsgSendMain(
    uint64_t object, NSString *selector,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
FOUNDATION_EXPORT uint64_t KRECyanideMsgSendSel(
    uint64_t object, uint64_t selector,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);

// Inject Tweak helper: clears dlerror, mallocs+writes the path in SpringBoard,
// calls dlopen(path, RTLD_NOW) through the Cyanide TaskRop session, and reads
// dlerror on failure. Caller passes an attempt record dictionary to fill.
FOUNDATION_EXPORT BOOL KRECyanideDlopenPath(
    NSString *path, KRELogBlock _Nullable log, BOOL verifyReadback,
    NSMutableDictionary<NSString *, id> *record,
    NSString *_Nullable *_Nullable error);

// Native equivalent of Cyanide QuickLoader's overlay-poc.js v11
// (AXUIPassiveWindow full-screen pass-through + corner EXIT button).
FOUNDATION_EXPORT NSDictionary<NSString *, id> *_Nullable KRECyanideOverlayTest(
    KRELogBlock _Nullable log, NSString *_Nullable *_Nullable error);
FOUNDATION_EXPORT void KRECyanideOverlayStop(KRELogBlock _Nullable log);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideOverlayStatus(void);
FOUNDATION_EXPORT BOOL KRECyanideOverlayIsActive(void);

NS_ASSUME_NONNULL_END
