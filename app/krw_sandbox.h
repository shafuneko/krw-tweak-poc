#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^KRESandboxLogBlock)(NSString *line);

/// Re-consumes sandbox extension tokens cached for the current boot, if any.
/// Tokens are stored in Documents/krwtweak/sandbox_tokens.plist by
/// KRESandboxEscape() so a later launch in the same boot can write to
/// /private/var/tmp without touching the kernel again.
FOUNDATION_EXPORT BOOL KRESandboxConsumeCachedTokens(
    KRESandboxLogBlock _Nullable log);

/// Vesper-style zero-length sandbox extension escape (A19 safe; cred labels
/// are never touched). Locates this process's own consumed read-write sandbox
/// extension through proc -> proc_ro -> ucred -> cr_label -> label policy ->
/// sandbox -> extension set, clears only the extension's length field with a
/// zero-only kernel write (making the extension a prefix of every path),
/// issues path tokens for `paths` while widened, releases the widened handle,
/// then consumes and caches the tokens in this process.
/// Returns the paths for which a token was issued and consumed, or nil with
/// `error` on failure. Requires KRW ready and the Duo layout resolved; must
/// run before the Duo worker I/O session is attached.
FOUNDATION_EXPORT NSArray<NSString *> * _Nullable KRESandboxEscape(
    NSArray<NSString *> *paths,
    KRESandboxLogBlock _Nullable log,
    NSString *_Nullable *_Nullable error);

/// YES when at least one sandbox extension token consumed by this process is
/// currently active.
FOUNDATION_EXPORT BOOL KRESandboxTokenActive(void);

/// Short human-readable status of the sandbox escape / cached tokens.
FOUNDATION_EXPORT NSString *KRESandboxStatus(void);

NS_ASSUME_NONNULL_END
