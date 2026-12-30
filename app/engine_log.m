// engine_log.m
//
// Thin adapter for the krw-engine-v2 engine sources ported into this app.
// All lines go through KRECyanideMinimalLogLine (write + fsync to
// Documents/krw-engine.log and Documents/krw-tweak-inject.log) so the H5GG
// bridge logs are durable and visible via MCP get_logs without a second log
// file writer.

#import "engine_log.h"

#import "cyanide_minimal.h"

#import <Foundation/Foundation.h>
#import <stdatomic.h>
#import <stdarg.h>
#import <string.h>
#import <sys/sysctl.h>
#import <unistd.h>

NSNotificationName const KRELogDidChangeNotification =
    @"KRELogDidChangeNotification";

static _Atomic NSInteger gKRELogLevel = 0;
static _Atomic BOOL gKRELogFileSaveEnabled = YES;

void KRELogWrite(NSString *line) {
    if (!line.length) return;
    KRECyanideMinimalLogLine(line);
}

void KRELogFormat(NSString *format, ...) {
    if (!format.length) return;
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    if (line.length) KRECyanideMinimalLogLine(line);
}

void KRELogSetLevel(NSInteger level) {
    if (level < 0) level = 0;
    if (level > 3) level = 3;
    atomic_store_explicit(&gKRELogLevel, level, memory_order_relaxed);
}

NSInteger KRELogLevel(void) {
    return atomic_load_explicit(&gKRELogLevel, memory_order_relaxed);
}

void KRELogSetFileSaveEnabled(BOOL enabled) {
    atomic_store_explicit(&gKRELogFileSaveEnabled, enabled ? YES : NO,
                          memory_order_relaxed);
}

BOOL KRELogFileSaveEnabled(void) {
    return atomic_load_explicit(&gKRELogFileSaveEnabled, memory_order_relaxed);
}

NSArray<NSString *> *KRELogRecentLines(void) {
    return @[];
}

NSString *KRELogFilePath(void) {
    return KRECyanideMinimalLogPath();
}

void KRELogClear(void) {
    KRELogWrite(@"[engine] KRELogClear is a no-op (durable Cyanide log)");
}

static NSString *KRELogSysctlString(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) {
        return @"?";
    }
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"?";
    }
    NSString *value = [NSString stringWithUTF8String:data.bytes];
    return value.length ? value : @"?";
}

NSString *KREDeviceSummary(void) {
    return [NSString stringWithFormat:@"%@ / iOS %@ (%@)",
        KRELogSysctlString("hw.machine"),
        KRELogSysctlString("kern.osproductversion"),
        KRELogSysctlString("kern.osversion")];
}
