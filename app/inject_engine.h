#import <Foundation/Foundation.h>

#import "engine_bridge.h"

NS_ASSUME_NONNULL_BEGIN

/// Dylib signing variants bundled in Resources/Krwtweak:
/// "adhoc" (ldid -S), "codesign-adhoc" (codesign -s -, CS_ADHOC),
/// "entitled" (ldid -S + tweak/entitlements.plist),
/// "unsigned" (no LC_CODE_SIGNATURE).
FOUNDATION_EXPORT NSArray<NSString *> *KREInjectVariantNames(void);

/// Full path of the dedicated injection report log
/// (Documents/krw-tweak-inject.log).
FOUNDATION_EXPORT NSString *KREInjectLogPath(void);

/// Sets P_PLATFORM (proc->p_flag |= 0x80000000) on this app process via kernel
/// R/W. Experimental alternative suggested for code-signing / sandbox work;
/// uses the 24B156 proc p_flag offset 0x454 with a readback sanity check.
FOUNDATION_EXPORT BOOL KREGrantPlatformToSelf(
    KRELogBlock _Nullable log, NSString *_Nullable *_Nullable error);

/// Injects the bundled Krwtweak-<variant>.dylib into SpringBoard:
///   0. logs runtime diagnostics (process arch, LiveContainer/LiveProcess
///      detection, raw PACIA self-test) and aborts early with a clear message
///      when PACIA produces no signature (e.g. LiveContainer guest process)
///   1. places the dylib in the app's Documents and (with sandbox escape when
///      needed) /private/var/tmp, /var/mobile/Library/Caches, /var/mobile/Media
///   2. optionally grants this app P_PLATFORM
///   3. opens a Duo general RemoteCall session against SpringBoard
///   4. per candidate path: malloc -> write path -> dlopen(path, RTLD_NOW);
///      on failure calls dlerror() and reads the full string back
/// Always targets SpringBoard only (never a game process). Returns a result
/// dictionary (success, attempts[{path,label,dlopen_ret,dlerror,...}], ...);
/// returns nil with `error` when preconditions or the Duo session fail.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable KREInjectTweak(
    NSString *variant,
    BOOL allowSandboxEscape,
    BOOL grantPlatform,
    KRELogBlock _Nullable log,
    NSString *_Nullable *_Nullable error);

/// Last KREInjectTweak result dictionary (for MCP / UI status).
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREInjectStatus(void);

/// Appends one timestamped line to Documents/krw-tweak-inject.log. Used by the
/// vendored Cyanide TaskRop compat logger so its printf/log_user output is
/// chronological with the inject log.
FOUNDATION_EXPORT void KREInjectAppendExternal(NSString *line);

NS_ASSUME_NONNULL_END
