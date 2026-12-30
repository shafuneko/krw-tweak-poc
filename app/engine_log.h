#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Posted on the main queue after any log line is written or the log is cleared.
FOUNDATION_EXPORT NSNotificationName const KRELogDidChangeNotification;

/// Appends one or more lines to Documents/krw-engine.log, NSLog, and the
/// in-memory tail shown by the app. Safe to call from any thread.
FOUNDATION_EXPORT void KRELogWrite(NSString *line);
FOUNDATION_EXPORT void KRELogFormat(NSString *format, ...)
    NS_FORMAT_FUNCTION(1, 2);

/// Runtime log settings persisted in NSUserDefaults:
/// level 0 = all (debug), 1 = info, 2 = warnings+, 3 = errors only.
FOUNDATION_EXPORT void KRELogSetLevel(NSInteger level);
FOUNDATION_EXPORT NSInteger KRELogLevel(void);
FOUNDATION_EXPORT void KRELogSetFileSaveEnabled(BOOL enabled);
FOUNDATION_EXPORT BOOL KRELogFileSaveEnabled(void);

/// Snapshot of the most recent in-memory log lines (oldest first).
FOUNDATION_EXPORT NSArray<NSString *> *KRELogRecentLines(void);

/// Full path of Documents/krw-engine.log.
FOUNDATION_EXPORT NSString *KRELogFilePath(void);

/// Truncates the log file and clears the in-memory tail.
FOUNDATION_EXPORT void KRELogClear(void);

/// One-line description of the running device and build.
FOUNDATION_EXPORT NSString *KREDeviceSummary(void);

NS_ASSUME_NONNULL_END
