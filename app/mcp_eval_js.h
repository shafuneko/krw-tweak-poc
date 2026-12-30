#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Milliseconds left before the current eval_js call hits its deadline
/// (returns a large value when no eval is active). Bridge functions call this
/// so long native loops (sb.classList, sleep_ms) cannot outlive timeout_ms.
FOUNDATION_EXPORT int64_t KREMCPEvalRemainingMs(void);

/// Evaluates `code` in a fresh JavaScriptCore JSGlobalContext with the
/// krw.* / app.* / sb.* bridge installed (see app/mcp_eval_prelude.js).
/// Always returns a JSON-ready dictionary:
///   ok, result, result_type, result_json, logs, console, error, timed_out,
///   timeout_ms, elapsed_ms
/// `isErrorOut` is YES when the script threw, timed out, or setup failed.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREMCPEvalJavaScript(
    NSString *code, NSInteger timeoutMs, BOOL * _Nullable isErrorOut);

NS_ASSUME_NONNULL_END
