#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Minimal M0/M1 build: full vendored Cyanide beta-7 Terminus/KRW + TaskRop
// stack (unmodified), no krw-engine kernel runtime.
// Step 1 runs Cyanide's kernel_session_start().
// Step 2 runs only Cyanide's RemoteCall session init for SpringBoard:
//   - on 42-bit Duo targets (iPhone18,3/24B156) Cyanide's own path
//     TerminusDuoGeneralSessionStartWithLogger() (its Settings UI path);
//   - on non-Duo targets the TaskRop fallback init_remote_call("SpringBoard", false).
// Step 2 never calls getpid, malloc, remote_read/write or objc_msgSend.

// Appends one line to Documents/krw-engine.log and Documents/krw-tweak-inject.log
// with a timestamp, flushing and fsyncing both files immediately so the trace
// survives a panic/reboot.
FOUNDATION_EXPORT void KRECyanideMinimalLogLine(NSString *line);

// Absolute path of the primary log (Documents/krw-engine.log).
FOUNDATION_EXPORT NSString *KRECyanideMinimalLogPath(void);

// Reads the last maxBytes of Documents/krw-engine.log for the UI log view.
FOUNDATION_EXPORT NSString *KRECyanideMinimalReadLog(NSUInteger maxBytes);

// Step 1: Cyanide's kernel_session_start() (its own Terminus ANE/KRW chain,
// offsets_init, target_profile/kernelcache/KASLR, ksafe, kutils).
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalKernelStart(void);

// Step 2: only RemoteCall session init for SpringBoard through Cyanide beta-7's
// vendored path (Duo general session when supported, else TaskRop
// init_remote_call("SpringBoard", false)). Does not run getpid or any objc_msgSend.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalRemoteCallInitOnly(void);

// Optional cleanup if init succeeded.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalRemoteCallDestroy(void);

FOUNDATION_EXPORT NSDictionary<NSString *, id> *KRECyanideMinimalStatus(void);

NS_ASSUME_NONNULL_END
