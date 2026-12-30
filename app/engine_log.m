#import "engine_log.h"

#import <sys/sysctl.h>
#import <unistd.h>

NSNotificationName const KRELogDidChangeNotification =
    @"KRELogDidChangeNotification";

static const NSUInteger kKRELogMaxLines = 800;
static NSLock *KRELogLock(void) {
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        lock = [NSLock new];
    });
    return lock;
}

static NSMutableArray<NSString *> *KRELogLines(void) {
    static NSMutableArray<NSString *> *lines;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        lines = [NSMutableArray array];
    });
    return lines;
}

static NSFileHandle *KRELogHandle(void) {
    static NSFileHandle *handle;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *path = KRELogFilePath();
        NSFileManager *manager = [NSFileManager defaultManager];
        if (![manager fileExistsAtPath:path]) {
            [manager createFileAtPath:path contents:nil attributes:nil];
        }
        handle = [NSFileHandle fileHandleForWritingAtPath:path];
        @try {
            [handle seekToEndOfFile];
        } @catch (__unused NSException *exception) {
            handle = nil;
        }
    });
    return handle;
}

static NSString *KRESysctlString(const char *name) {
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

NSString *KRELogFilePath(void) {
    static NSString *path;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *documents = [NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents"];
        [[NSFileManager defaultManager]
            createDirectoryAtPath:documents
      withIntermediateDirectories:YES
                       attributes:nil
                            error:nil];
        path = [documents stringByAppendingPathComponent:@"krw-engine.log"];
    });
    return path;
}

NSString *KREDeviceSummary(void) {
    NSString *version =
        [NSBundle.mainBundle objectForInfoDictionaryKey:
            @"CFBundleShortVersionString"];
    if (![version isKindOfClass:NSString.class]) version = @"0.1";
    return [NSString stringWithFormat:@"%@ (%@) / iOS %@ (%@) / KRW Engine %@",
        KRESysctlString("hw.machine"), KRESysctlString("hw.model"),
        KRESysctlString("kern.osproductversion"),
        KRESysctlString("kern.osversion"), version];
}

static NSDateFormatter *KRELogFormatter(void) {
    static NSDateFormatter *formatter;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        formatter = [NSDateFormatter new];
        formatter.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
        formatter.dateFormat = @"HH:mm:ss.SSS";
    });
    return formatter;
}

NSInteger KRELogLevel(void) {
    id value = [NSUserDefaults.standardUserDefaults objectForKey:@"KRWLogLevel"];
    if (![value isKindOfClass:NSNumber.class]) return 0;
    NSInteger level = [value integerValue];
    if (level < 0) level = 0;
    if (level > 3) level = 3;
    return level;
}

void KRELogSetLevel(NSInteger level) {
    if (level < 0) level = 0;
    if (level > 3) level = 3;
    [NSUserDefaults.standardUserDefaults setInteger:level forKey:@"KRWLogLevel"];
}

BOOL KRELogFileSaveEnabled(void) {
    id value = [NSUserDefaults.standardUserDefaults
        objectForKey:@"KRWLogSaveEnabled"];
    if (![value isKindOfClass:NSNumber.class]) return YES;
    return [value boolValue];
}

void KRELogSetFileSaveEnabled(BOOL enabled) {
    [NSUserDefaults.standardUserDefaults setBool:enabled
                                          forKey:@"KRWLogSaveEnabled"];
}

static BOOL KRELogLinePassesLevel(NSString *line, NSInteger level) {
    if (level <= 0) return YES;
    NSString *lower = line.lowercaseString;
    BOOL isError = [lower containsString:@"fail"] ||
        [lower containsString:@"error"] ||
        [lower containsString:@"exception"] ||
        [lower containsString:@"panic"];
    if (level >= 3) return isError;
    BOOL isWarning = isError || [lower containsString:@"warn"] ||
        [lower containsString:@"refused"] ||
        [lower containsString:@"mismatch"];
    if (level >= 2) return isWarning;
    return ![lower containsString:@"[debug]"];
}

void KRELogWrite(NSString *line) {
    if (line == nil) line = @"";
    if (!KRELogLinePassesLevel(line, KRELogLevel())) return;
    NSArray<NSString *> *parts = [line componentsSeparatedByString:@"\n"];
    if (parts.count == 0) return;

    NSLock *lock = KRELogLock();
    [lock lock];
    NSMutableArray<NSString *> *entries = [NSMutableArray array];
    NSDate *now = [NSDate date];
    NSString *stamp = [KRELogFormatter() stringFromDate:now];
    for (NSString *part in parts) {
        if (part.length == 0 && parts.count > 1) continue;
        [entries addObject:[NSString stringWithFormat:@"[%@] %@", stamp, part]];
    }
    if (entries.count == 0) {
        [lock unlock];
        return;
    }
    NSMutableArray<NSString *> *lines = KRELogLines();
    [lines addObjectsFromArray:entries];
    if (lines.count > kKRELogMaxLines) {
        [lines removeObjectsInRange:NSMakeRange(0, lines.count - kKRELogMaxLines)];
    }
    NSFileHandle *handle = KRELogFileSaveEnabled() ? KRELogHandle() : nil;
    NSData *data = [[[entries componentsJoinedByString:@"\n"]
        stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    if (handle && data) {
        @try {
            [handle seekToEndOfFile];
            [handle writeData:data];
        } @catch (__unused NSException *exception) {
        }
    }
    [lock unlock];

    for (NSString *entry in entries) {
        NSLog(@"[KRW Engine] %@", entry);
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter]
            postNotificationName:KRELogDidChangeNotification
                          object:nil];
    });
}

void KRELogFormat(NSString *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:arguments];
    va_end(arguments);
    KRELogWrite(line);
}

NSArray<NSString *> *KRELogRecentLines(void) {
    NSLock *lock = KRELogLock();
    [lock lock];
    NSArray<NSString *> *copy = [KRELogLines() copy];
    [lock unlock];
    return copy ?: @[];
}

void KRELogClear(void) {
    NSLock *lock = KRELogLock();
    [lock lock];
    [KRELogLines() removeAllObjects];
    NSFileHandle *handle = KRELogHandle();
    if (handle) {
        @try {
            [handle truncateFileAtOffset:0];
            [handle seekToFileOffset:0];
        } @catch (__unused NSException *exception) {
        }
    }
    [lock unlock];
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter]
            postNotificationName:KRELogDidChangeNotification
                          object:nil];
    });
}
