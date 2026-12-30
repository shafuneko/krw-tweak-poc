#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Collects runtime environment diagnostics for the current process without
/// touching the kernel:
///   - process / parent / bundle / kernel-vs-dyld executable paths
///   - architecture of the dyld main image (image 0), this app's own image,
///     sysctl.proc_cputype / sysctl.proc_cpusubtype and hw.cpusubtype
///   - LiveContainer / LiveProcess wrapper detection (bundle path, parent
///     process, LP_/LC_ environment variables, hooked executable path,
///     loaded images)
///   - PACIA self-test values (krw_duo_pac_diagnostics)
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRERuntimeDiagnostics(void);

/// Flat "runtime ..." lines for logs / UI / report files.
FOUNDATION_EXPORT NSArray<NSString *> *KRERuntimeDiagnosticsLines(
    NSDictionary<NSString *, id> *diagnostics);

/// YES when the process looks like a LiveContainer guest running inside the
/// LiveProcess app extension (guest executable dlopen'ed into an arm64 host).
FOUNDATION_EXPORT BOOL KRERuntimeIsLiveContainer(
    NSDictionary<NSString *, id> *diagnostics);

/// Returns nil when the PACIA self-test passed; otherwise a clear message
/// explaining that PACIA produced no signature (and, when LiveContainer is
/// detected, telling the user to install/launch the IPA directly instead of
/// through LiveContainer).
FOUNDATION_EXPORT NSString * _Nullable KRERuntimePacFailureMessage(
    NSDictionary<NSString *, id> *diagnostics);

NS_ASSUME_NONNULL_END
