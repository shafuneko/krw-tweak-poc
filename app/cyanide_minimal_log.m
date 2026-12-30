// cyanide_minimal_log.m
//
// Implements Cyanide's LogTextView.h logging surface for the minimal M1 build.
// Every line is written immediately with write(2) and fsync(2) to both
// Documents/krw-engine.log and Documents/krw-tweak-inject.log so the trace is
// durable across a panic/reboot (owner requirement for the init-only test).

#import "cyanide_minimal.h"

#import <Foundation/Foundation.h>
#import <fcntl.h>
#import <limits.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdbool.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <time.h>
#import <unistd.h>

static pthread_mutex_t gLogLock = PTHREAD_MUTEX_INITIALIZER;
static int gEngineFD = -1;
static int gInjectFD = -1;
static int gHostedFD = -1;
static char gEnginePath[PATH_MAX];
static char gInjectPath[PATH_MAX];
static char gHostedPath[PATH_MAX];
static bool gLogVerbose = true;

static NSString *KREMinimalDocumentsDirectory(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = paths.firstObject;
    if (docs.length) return docs;
    return NSTemporaryDirectory();
}

static NSString *KREMinimalEnginePath(void) {
    return [KREMinimalDocumentsDirectory()
        stringByAppendingPathComponent:@"krw-engine.log"];
}

static NSString *KREMinimalInjectPath(void) {
    return [KREMinimalDocumentsDirectory()
        stringByAppendingPathComponent:@"krw-tweak-inject.log"];
}

static NSString *KREMinimalHostedPath(void) {
    return [KREMinimalDocumentsDirectory()
        stringByAppendingPathComponent:@"krw-hosted.log"];
}

static void KREMinimalOpenLogsLocked(void) {
    if (gEngineFD >= 0) return;
    NSString *engine = KREMinimalEnginePath();
    NSString *inject = KREMinimalInjectPath();
    NSString *hosted = KREMinimalHostedPath();
    const char *engineC = engine.fileSystemRepresentation;
    const char *injectC = inject.fileSystemRepresentation;
    const char *hostedC = hosted.fileSystemRepresentation;
    if (engineC) {
        strlcpy(gEnginePath, engineC, sizeof(gEnginePath));
        gEngineFD = open(gEnginePath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (injectC) {
        strlcpy(gInjectPath, injectC, sizeof(gInjectPath));
        gInjectFD = open(gInjectPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (hostedC) {
        strlcpy(gHostedPath, hostedC, sizeof(gHostedPath));
        gHostedFD = open(gHostedPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
}

static void KREMinimalTimestamp(char *out, size_t outSize) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm;
    localtime_r(&tv.tv_sec, &tm);
    snprintf(out, outSize, "%04d-%02d-%02d %02d:%02d:%02d.%03d",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
             tm.tm_min, tm.tm_sec, (int)(tv.tv_usec / 1000));
}

static void KREMinimalWriteAll(int fd, const char *bytes, size_t length) {
    if (fd < 0 || !bytes || !length) return;
    size_t written = 0;
    while (written < length) {
        ssize_t amount = write(fd, bytes + written, length - written);
        if (amount <= 0) break;
        written += (size_t)amount;
    }
    fsync(fd);
}

static bool KREMinimalLineMirrorsToHostedLog(const char *text) {
    if (!text) return false;
    return strstr(text, "[hosted]") != NULL ||
           strstr(text, "[keepalive]") != NULL ||
           strstr(text, "[duo]") != NULL ||
           strstr(text, "[apiscan]") != NULL ||
           strstr(text, "[HUD]") != NULL ||
           strstr(text, "[h5gg]") != NULL ||
           strstr(text, "[selftest]") != NULL ||
           strstr(text, "[hudhttp]") != NULL;
}

static void KREMinimalAppendLocked(const char *text, bool timestamp) {
    if (!text || !text[0]) return;
    KREMinimalOpenLogsLocked();
    char buffer[4096];
    int length;
    if (timestamp) {
        char stamp[64];
        KREMinimalTimestamp(stamp, sizeof(stamp));
        length = snprintf(buffer, sizeof(buffer), "%s %s", stamp, text);
    } else {
        length = snprintf(buffer, sizeof(buffer), "%s", text);
    }
    if (length <= 0) return;
    size_t usable = (size_t)length;
    if (usable >= sizeof(buffer)) usable = sizeof(buffer) - 1;
    if (usable == 0 || buffer[usable - 1] != '\n') {
        if (usable + 1 < sizeof(buffer)) {
            buffer[usable++] = '\n';
        }
    }
    KREMinimalWriteAll(gEngineFD, buffer, usable);
    KREMinimalWriteAll(gInjectFD, buffer, usable);
    if (KREMinimalLineMirrorsToHostedLog(buffer)) {
        KREMinimalWriteAll(gHostedFD, buffer, usable);
    }
    // Also mirror to stderr for Console/idevicesyslog captures (unbuffered).
    KREMinimalWriteAll(STDERR_FILENO, buffer, usable);
}

void KRECyanideMinimalLogLine(NSString *line) {
    if (!line.length) return;
    const char *utf8 = line.UTF8String;
    if (!utf8) return;
    pthread_mutex_lock(&gLogLock);
    KREMinimalAppendLocked(utf8, true);
    pthread_mutex_unlock(&gLogLock);
}

NSString *KRECyanideMinimalLogPath(void) {
    return KREMinimalEnginePath();
}

NSString *KRECyanideMinimalHostedLogPath(void) {
    return KREMinimalHostedPath();
}

NSString *KRECyanideMinimalReadLog(NSUInteger maxBytes) {
    if (maxBytes == 0) maxBytes = 256 * 1024;
    NSString *path = KREMinimalEnginePath();
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return @"";
    off_t size = lseek(fd, 0, SEEK_END);
    if (size <= 0) {
        close(fd);
        return @"";
    }
    off_t start = 0;
    if ((off_t)maxBytes < size) start = size - (off_t)maxBytes;
    if (lseek(fd, start, SEEK_SET) < 0) {
        close(fd);
        return @"";
    }
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)(size - start)];
    ssize_t got = read(fd, data.mutableBytes, data.length);
    close(fd);
    if (got <= 0) return @"";
    data.length = (NSUInteger)got;
    const uint8_t *bytes = data.bytes;
    NSUInteger begin = 0;
    if (start > 0) {
        // Skip the first partial line when we started mid-file.
        const uint8_t *newline = memchr(bytes, '\n', data.length);
        if (newline) begin = (NSUInteger)(newline - bytes) + 1;
    }
    NSData *slice = [data subdataWithRange:
        NSMakeRange(begin, data.length - begin)];
    NSString *text = [[NSString alloc] initWithData:slice
                                           encoding:NSUTF8StringEncoding];
    if (!text) {
        text = [[NSString alloc] initWithData:slice
                                     encoding:NSISOLatin1StringEncoding] ?: @"";
    }
    return text ?: @"";
}

// ---------------------------------------------------------------------------
// Cyanide LogTextView.h declarations
// ---------------------------------------------------------------------------

const char *cyanide_build_stamp(void) {
    return "krw-tweak-poc minimal M1 (vendored Cyanide beta-7)";
}

void log_init(void) {
    pthread_mutex_lock(&gLogLock);
    KREMinimalOpenLogsLocked();
    pthread_mutex_unlock(&gLogLock);
}

void log_write(const char *msg) {
    if (!msg || !msg[0]) return;
    pthread_mutex_lock(&gLogLock);
    KREMinimalAppendLocked(msg, true);
    pthread_mutex_unlock(&gLogLock);
}

void log_write_raw_no_timestamp(const char *msg) {
    if (!msg || !msg[0]) return;
    pthread_mutex_lock(&gLogLock);
    KREMinimalAppendLocked(msg, false);
    pthread_mutex_unlock(&gLogLock);
}

void log_set_verbose(BOOL enabled) {
    gLogVerbose = enabled != NO;
}

BOOL log_verbose_enabled(void) {
    return gLogVerbose ? YES : NO;
}

void log_user(const char *fmt, ...) {
    if (!fmt) return;
    char buffer[3072];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    pthread_mutex_lock(&gLogLock);
    KREMinimalAppendLocked(buffer, true);
    pthread_mutex_unlock(&gLogLock);
}

void log_session_begin(void) {}
unsigned log_session_begin_if_none(void) { return 0; }
void log_session_finish(unsigned session) { (void)session; }
void log_session_end(void) {}
void log_session_flush(void) {
    pthread_mutex_lock(&gLogLock);
    KREMinimalOpenLogsLocked();
    if (gEngineFD >= 0) fsync(gEngineFD);
    if (gInjectFD >= 0) fsync(gInjectFD);
    if (gHostedFD >= 0) fsync(gHostedFD);
    pthread_mutex_unlock(&gLogLock);
}
void log_session_run_finished(void) { log_session_flush(); }
BOOL log_session_critical_begin(void) { return NO; }
void log_session_critical_end(BOOL switched) { (void)switched; }
void log_live_flush(void) { log_session_flush(); }
NSString *log_most_recent_session_path(void) { return KREMinimalEnginePath(); }
NSString *log_current_session_path(void) { return KREMinimalEnginePath(); }
NSString *log_inapp_buffer_snapshot(void) {
    return KRECyanideMinimalReadLog(128 * 1024);
}
void log_set_rc_filter(BOOL hideRoutineRemoteCall) {
    (void)hideRoutineRemoteCall;
}

// Cyanide RemoteCall.m calls this only for its launchd thread-count diagnostic.
int procmgr_task_thread_count_offset(void) { return -1; }
