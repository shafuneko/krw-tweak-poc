// mcp_server.m
//
// LAN MCP server (JSON-RPC 2.0, Streamable HTTP: POST /mcp) for the Cyanide
// beta-7 minimal PoC app (mcp-eval branch).
//
// Endpoint:  http://<LAN-IP>:<port>/mcp   (default port 8765, 0.0.0.0 bind)
// Auth:      Authorization: Bearer <token>  or  X-API-Key: <token>
//            token is random per app launch; URL + token are shown in the app
//            UI and logged to Documents/krw-engine.log at startup.
// Transport: JSON responses (text/event-stream responses are also accepted by
//            scripts/mcp_engine_driver.py). Stateless: no Mcp-Session-Id is
//            required. POST /mcp returns 204 for notifications.
//
// Tools: engine_status, get_logs, run_exploit, stop_exploit, duo_init_hold,
//        duo_stop, duo_status, hosted_window_start, hosted_window_stop,
//        test_a, test_b, eval_js.
//
// Threading:
//   - the accept loop accepts connections serially and spawns one detached
//     thread per request, so engine_status / get_logs answer even while a long
//     run_exploit or eval_js call is running;
//   - state-changing tools are serialized by gToolLock and executed on the
//     Swift model's serial workQueue (KREMCPSRunOnWorkQueue) so they cannot
//     race UI button actions;
//   - UIKit work (local hosted window, audio keep-alive) runs on the main
//     thread via dispatch_sync.
//
// Every tool call is logged as `[mcp] tools/call name=... args=... -> ok/error
// elapsed_ms=... result=...` with fsync (KRECyanideMinimalLogLine). The raw
// listen URL and token are logged once at startup.

#import "mcp_server.h"

#import "cyanide_minimal.h"
#import "krw_hosted_diag.h"
#import "krw_hosted_window.h"
#import "krw_hud_http_server.h"
#import "mcp_eval_js.h"
#import "engine_bridge.h"
#import "engine_mem.h"
#import "engine_process.h"
#import "h5gg_engine.h"
#import "h5gg_ui.h"

#import "../vendor/cyanide/Cyanide/kexploit/kernel_session.h"
#import "../vendor/cyanide/Cyanide/kexploit/ksafe.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_backend.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_duo_selftest.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/duo_milestone.h"
#import "../vendor/cyanide/Cyanide/TaskRop/RemoteCall.h"
#import "../vendor/cyanide/Cyanide/tweaks/remote_objc.h"

#import <arpa/inet.h>
#import <errno.h>
#import <fcntl.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <netinet/in.h>
#import <pthread.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <time.h>
#import <unistd.h>

// Audio keep-alive hooks implemented in CyanideMinimalApp.swift via @_cdecl
// (they dispatch to the main thread internally).
extern int KREMinimalAudioKeepAliveStart(void);
extern void KREMinimalAudioKeepAliveStop(void);
extern int KREMinimalAudioKeepAliveActive(void);

static const size_t kKREMCPMaxHeaderBytes = 64 * 1024;
static const size_t kKREMCPMaxBodyBytes = 2 * 1024 * 1024;
static const uint16_t kKREMCPDefaultPort = 8765;
static const NSUInteger kKREMCPMaxLogTailLines = 5000;
static const NSUInteger kKREMCPMaxLogTailBytes = 8 * 1024 * 1024;

static dispatch_queue_t gKREMCPWorkQueue = nil;
static void *kKREMCPQueueSpecificKey = &kKREMCPQueueSpecificKey;
static NSRecursiveLock *gKREMCPToolLock = nil;
static NSDictionary *gKREMCPLastStopResult = nil;
static NSDictionary *gKREMCPLastDuoInitResult = nil;
static NSDictionary *gKREMCPLastRunExploitResult = nil;

@interface KREMCPServer ()
@property (nonatomic, readwrite, getter=isRunning) BOOL running;
@property (nonatomic, readwrite) uint16_t port;
@property (nonatomic, copy, readwrite) NSString *token;
@property (nonatomic, strong) NSLock *stateLock;
@property (nonatomic, assign) int listenFD;
@property (nonatomic, assign) NSUInteger generation;
- (void)acceptLoopWithFD:(int)listenFD generation:(NSUInteger)generation;
- (void)handleClient:(int)client;
@end

#pragma mark - Logging / locking helpers

static uint64_t KREMCPNowNs(void) {
    return (uint64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static void KREMCPLog(NSString *line) {
    if (!line.length) return;
    KRECyanideMinimalLogLine([@"[mcp] " stringByAppendingString:line]);
}

static void KREMCPLogFormat(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void KREMCPLogFormat(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    if (line.length) {
        KRECyanideMinimalLogLine([@"[mcp] " stringByAppendingString:line]);
    }
}

static NSRecursiveLock *KREMCPToolLock(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gKREMCPToolLock = [[NSRecursiveLock alloc] init];
        gKREMCPToolLock.name = @"krw.mcp.tool";
    });
    return gKREMCPToolLock;
}

static dispatch_queue_t KREMCPFallbackQueue(void) {
    static dispatch_queue_t queue = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("krw.mcp.tools.fallback",
                                      DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

void KREMCPBridgeSetWorkQueue(dispatch_queue_t queue) {
    @synchronized([KREMCPServer class]) {
        gKREMCPWorkQueue = queue;
        if (queue) {
            dispatch_queue_set_specific(queue, kKREMCPQueueSpecificKey,
                                        kKREMCPQueueSpecificKey, NULL);
        }
    }
}

static BOOL KREMCPIsOnWorkQueue(void) {
    dispatch_queue_t queue = nil;
    @synchronized([KREMCPServer class]) {
        queue = gKREMCPWorkQueue;
    }
    if (!queue) return NO;
    return dispatch_get_specific(kKREMCPQueueSpecificKey) ==
           kKREMCPQueueSpecificKey;
}

static id KREMCPSRunOnWorkQueue(id (^block)(void)) {
    dispatch_queue_t queue = nil;
    @synchronized([KREMCPServer class]) {
        queue = gKREMCPWorkQueue;
    }
    if (!queue) queue = KREMCPFallbackQueue();
    if (KREMCPIsOnWorkQueue()) {
        return block();
    }
    __block id result = nil;
    __block NSException *caught = nil;
    dispatch_sync(queue, ^{
        @autoreleasepool {
            @try {
                result = block();
            } @catch (NSException *ex) {
                caught = ex;
            }
        }
    });
    if (caught) @throw caught;
    return result;
}

static id KREMCPSRunOnMainSync(id (^block)(void)) {
    if ([NSThread isMainThread]) return block();
    __block id result = nil;
    __block NSException *caught = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            @try {
                result = block();
            } @catch (NSException *ex) {
                caught = ex;
            }
        }
    });
    if (caught) @throw caught;
    return result;
}

#pragma mark - Small helpers

static NSString *KREMCPJSONString(id object) {
    if (!object) return nil;
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:object
                                                   options:0
                                                     error:&error];
    if (!data) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSString *KREMCPJSONStringPretty(id object) {
    if (!object) return nil;
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:object
                                                   options:NSJSONWritingPrettyPrinted |
                                                           NSJSONWritingSortedKeys
                                                     error:&error];
    if (!data) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSString *KREMCPOneLine(NSString *text, NSUInteger maxLength) {
    if (!text.length) return @"";
    NSString *line = [text stringByReplacingOccurrencesOfString:@"\r"
                                                     withString:@"\\r"];
    line = [line stringByReplacingOccurrencesOfString:@"\n"
                                           withString:@"\\n"];
    line = [line stringByReplacingOccurrencesOfString:@"\t"
                                           withString:@"\\t"];
    if (line.length > maxLength) {
        line = [[line substringToIndex:maxLength] stringByAppendingString:@"..."];
    }
    return line;
}

static BOOL KREMCPHasArg(NSDictionary *arguments, NSString *key) {
    id value = arguments[key];
    return value != nil && ![value isKindOfClass:NSNull.class];
}

static NSString * _Nullable KREMCPStringArg(NSDictionary *arguments,
                                            NSString *key) {
    id value = arguments[key];
    if ([value isKindOfClass:NSString.class]) return value;
    if ([value isKindOfClass:NSNumber.class]) return [value stringValue];
    return nil;
}

static NSInteger KREMCPIntegerArg(NSDictionary *arguments, NSString *key,
                                  NSInteger fallback) {
    id value = arguments[key];
    if ([value isKindOfClass:NSNumber.class]) return [value integerValue];
    if ([value isKindOfClass:NSString.class]) return [value integerValue];
    return fallback;
}

static BOOL KREMCPBoolArg(NSDictionary *arguments, NSString *key,
                          BOOL fallback) {
    id value = arguments[key];
    if ([value isKindOfClass:NSNumber.class]) return [value boolValue] ? YES : NO;
    if ([value isKindOfClass:NSString.class]) {
        NSString *lower = [(NSString *)value lowercaseString];
        if ([lower isEqualToString:@"true"] || [lower isEqualToString:@"1"] ||
            [lower isEqualToString:@"yes"]) return YES;
        if ([lower isEqualToString:@"false"] || [lower isEqualToString:@"0"] ||
            [lower isEqualToString:@"no"]) return NO;
    }
    return fallback;
}

static BOOL KREMCPLightArg(NSDictionary *arguments, NSString *key,
                           BOOL fallback) {
    id value = arguments[key];
    if ([value isKindOfClass:NSString.class]) {
        NSString *lower = [(NSString *)value lowercaseString];
        if ([lower isEqualToString:@"light"] || [lower isEqualToString:@"lite"]) {
            return YES;
        }
        if ([lower isEqualToString:@"heavy"] || [lower isEqualToString:@"full"]) {
            return NO;
        }
    }
    return KREMCPBoolArg(arguments, key, fallback);
}

static NSString *KREMCPTrim(NSString *value) {
    if (![value isKindOfClass:NSString.class]) return @"";
    return [value stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
}

static BOOL KREMCPParseAddress(id raw, uint64_t *address) {
    if (!address) return NO;
    if ([raw isKindOfClass:NSNumber.class]) {
        long long signedValue = [raw longLongValue];
        if (signedValue < 0) return NO;
        *address = (uint64_t)signedValue;
        return YES;
    }
    if (![raw isKindOfClass:NSString.class]) return NO;
    NSString *trimmed = [KREMCPTrim((NSString *)raw) lowercaseString];
    if (!trimmed.length) return NO;
    if ([trimmed hasPrefix:@"0x"]) {
        return KREParseHexUInt64(trimmed, address);
    }
    const char *text = trimmed.UTF8String;
    if (!text) return NO;
    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || !end || end == text || *end != '\0') return NO;
    *address = (uint64_t)value;
    return YES;
}

static uint64_t KREMCPUInt64Arg(NSDictionary *arguments, NSString *key,
                                uint64_t fallback) {
    id value = arguments[key];
    if (!value || [value isKindOfClass:NSNull.class]) return fallback;
    if ([value isKindOfClass:NSNumber.class]) {
        long long signedValue = [value longLongValue];
        return signedValue < 0 ? fallback : (uint64_t)signedValue;
    }
    if ([value isKindOfClass:NSString.class]) {
        NSString *trimmed = [KREMCPTrim((NSString *)value) lowercaseString];
        if (!trimmed.length) return fallback;
        int base = [trimmed hasPrefix:@"0x"] ? 16 : 10;
        const char *text = trimmed.UTF8String;
        if (!text) return fallback;
        errno = 0;
        char *end = NULL;
        unsigned long long parsed =
            strtoull([trimmed hasPrefix:@"0x"] ? text + 2 : text, &end, base);
        if (errno == 0 && end && *end == '\0') return (uint64_t)parsed;
    }
    return fallback;
}

static NSString *KREMCPAsciiDump(NSData *data, NSUInteger maxBytes) {
    const uint8_t *bytes = data.bytes;
    NSUInteger length = MIN(data.length, maxBytes);
    NSMutableString *ascii = [NSMutableString string];
    for (NSUInteger offset = 0; offset < length; offset += 16) {
        NSUInteger count = MIN((NSUInteger)16, length - offset);
        [ascii appendFormat:@"%08lx  ", (unsigned long)offset];
        for (NSUInteger i = 0; i < count; ++i) {
            uint8_t c = bytes[offset + i];
            [ascii appendFormat:@"%c", (c >= 0x20 && c <= 0x7e) ? (char)c : '.'];
        }
        [ascii appendString:@"\n"];
    }
    if (data.length > maxBytes) {
        [ascii appendFormat:@"... (%lu more bytes)\n",
            (unsigned long)(data.length - maxBytes)];
    }
    return ascii;
}

static NSString *KREMCPArgSummary(NSDictionary *arguments) {
    if (!arguments.count) return @"{}";
    NSMutableDictionary *summary = [NSMutableDictionary dictionary];
    for (NSString *key in arguments) {
        id value = arguments[key];
        if ([key isEqualToString:@"code"] && [value isKindOfClass:NSString.class]) {
            summary[key] = KREMCPOneLine(value, 1200);
        } else if ([value isKindOfClass:NSString.class]) {
            summary[key] = KREMCPOneLine(value, 160);
        } else if ([value isKindOfClass:NSNumber.class] ||
                   [value isKindOfClass:NSNull.class]) {
            summary[key] = value;
        } else {
            summary[key] = [NSString stringWithFormat:@"<%@>",
                            NSStringFromClass([value class])];
        }
    }
    NSString *json = KREMCPJSONString(summary) ?: @"{}";
    if (json.length > 800) {
        json = [[json substringToIndex:800] stringByAppendingString:@"..."];
    }
    return json;
}

static NSString *KREMCPDocumentsPath(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = paths.firstObject;
    return docs.length ? docs : NSHomeDirectory();
}

#pragma mark - Log reading

static NSArray<NSString *> *KREMCPReadLogTailLines(
    NSString *path, NSInteger tailLines, NSUInteger maxBytes,
    NSArray<NSString *> * _Nullable filterTags) {
    if (!path.length) return @[];
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return @[];
    off_t size = lseek(fd, 0, SEEK_END);
    if (size <= 0) {
        close(fd);
        return @[];
    }
    off_t readSize = size;
    if ((off_t)maxBytes > 0 && readSize > (off_t)maxBytes) {
        readSize = (off_t)maxBytes;
    }
    off_t start = size - readSize;
    if (lseek(fd, start, SEEK_SET) < 0) {
        close(fd);
        return @[];
    }
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)readSize];
    ssize_t got = read(fd, data.mutableBytes, data.length);
    close(fd);
    if (got <= 0) return @[];
    data.length = (NSUInteger)got;
    NSString *text = [[NSString alloc] initWithData:data
                                           encoding:NSUTF8StringEncoding];
    if (!text) {
        text = [[NSString alloc] initWithData:data
                                     encoding:NSISOLatin1StringEncoding] ?: @"";
    }
    NSArray<NSString *> *rawLines = [text componentsSeparatedByString:@"\n"];
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    for (NSString *line in rawLines) {
        if (start > 0 && lines.count == 0 && rawLines.count > 1 &&
            line == rawLines.firstObject) {
            // Skip the first (likely partial) line when we started mid-file.
            continue;
        }
        if (line.length == 0) continue;
        if (filterTags.count) {
            BOOL matched = NO;
            for (NSString *tag in filterTags) {
                if ([line rangeOfString:tag].location != NSNotFound) {
                    matched = YES;
                    break;
                }
            }
            if (!matched) continue;
        }
        [lines addObject:line];
    }
    if (tailLines <= 0) tailLines = 200;
    if ((NSUInteger)tailLines < lines.count) {
        return [lines subarrayWithRange:NSMakeRange(
            lines.count - (NSUInteger)tailLines, (NSUInteger)tailLines)];
    }
    return [lines copy];
}

#pragma mark - MCP tool definitions

static NSDictionary *KREMCPTool(NSString *name, NSString *description,
                                NSDictionary *properties,
                                NSArray<NSString *> *required) {
    NSMutableDictionary *schema = [NSMutableDictionary dictionaryWithDictionary:@{
        @"type": @"object",
        @"properties": properties ?: @{},
    }];
    if (required.count) schema[@"required"] = required;
    return @{@"name": name,
             @"description": description,
             @"inputSchema": schema};
}

static NSArray<NSDictionary *> *KREMCPToolDefinitions(void) {
    return @[
        KREMCPTool(@"engine_status",
            @"Cyanide kernel session state (kernel_ready/active/backend/kernel_base/kernel_slide/profile), Duo session state (duo_active, duo_pid, used_up, requires_reboot, reopen_suffices, can_reexploit_kernel_same_process, can_reexploit_same_process), hosted window state, audio keep-alive, last tool results and MCP info (endpoint/port/version).",
            @{}, @[]),
        KREMCPTool(@"get_logs",
            @"Return the tail of a durable fsync'd log. file=engine (default) -> Documents/krw-engine.log; file=hosted -> Documents/krw-hosted.log (hosted/keepalive/duo/apiscan lines, falls back to filtering krw-engine.log); file=inject -> Documents/krw-tweak-inject.log. tail (alias count) defaults to 200 lines (max 5000).",
            @{@"tail": @{@"type": @"integer",
                  @"description": @"Number of trailing lines (default 200, max 5000)"},
              @"count": @{@"type": @"integer",
                  @"description": @"Alias for tail (mcp_engine_driver get_logs --count)"},
              @"file": @{@"type": @"string",
                  @"enum": @[@"engine", @"hosted", @"inject"],
                  @"description": @"engine (default), hosted, or inject"}},
            @[]),
        KREMCPTool(@"run_exploit",
            @"Step 1: run Cyanide kernel_session_start() when the kernel session is not ready yet (no-op returning already_ready=1 when ready). Returns the result dictionary and the last log lines. Blocks until the exploit finishes.",
            @{}, @[]),
        KREMCPTool(@"stop_exploit",
            @"Stop / Cleanup: hides the local hosted window, stops audio keep-alive, stops any held Duo session (unregister/cleanup) and calls kernel_session_shutdown -> terminus_backend_shutdown -> krw_deinit. Returns stop_ok, safe_to_close_app, can_reexploit_*, requires_reboot, reopen_suffices and the last log lines.",
            @{}, @[]),
        KREMCPTool(@"duo_init_hold",
            @"Open Cyanide's Duo general session to SpringBoard and keep it HELD with the live main-loop pump ON (default 25 ms, range 5..200). After this, eval_js sb.* calls run in that session. Fails clearly when the one-session-per-process Duo worker is already used up (force-quit and reopen the app to reset).",
            @{@"pump_ms": @{@"type": @"integer",
                  @"description": @"Live main-loop pump slice in ms (default 25, clamped 5..200)"}},
            @[]),
        KREMCPTool(@"duo_stop",
            @"Turn the live pump OFF and call TerminusDuoGeneralSessionStop() (also unregisters/cleans up hosted-test state). Returns stop_ok, session_was_active, used_up, requires_reboot and reopen_suffices. Safe no-op when no session is active.",
            @{}, @[]),
        KREMCPTool(@"duo_status",
            @"Duo session status only: kernel_ready, duo_active, duo_pid, used_up, requires_reboot, reopen_suffices, remote_call_duo_active, remote_call_local_state, pump_supported.",
            @{}, @[]),
        KREMCPTool(@"hosted_window_start",
            @"UI 'Hosted Window Test' equivalent: starts the silent-audio keep-alive, creates the local KRWHostedTestWindow (variant 0) or KRWHostedSecureTestWindow (variant 1), reads its _contextId, and registers it from inside SpringBoard over one Duo session (keep_session=1 keeps the Duo session + pump held until hosted_window_stop; default 0 stops the session immediately after register).",
            @{@"keep_session": @{@"type": @"boolean",
                  @"description": @"Keep the Duo session alive after register (default false)"},
              @"variant": @{@"type": @"integer",
                  @"description": @"0 = KRWHostedTestWindow (default), 1 = secure override variant"}},
            @[]),
        KREMCPTool(@"hosted_window_stop",
            @"Hide the local hosted window and, when a Duo session is active/held (keep-session, test_a, test_c), unregister + clean up SpringBoard state, turn the pump OFF and stop the session. Safe no-op for the session when it was already one-shot stopped.",
            @{}, @[]),
        KREMCPTool(@"test_a",
            @"UI 'Test A' equivalent: create SpringBoard-owned test windows (AXUIPassiveWindow + sceneless UIWindow), register both _contextIds from SpringBoard; holds the Duo session + live pump until hosted_window_stop / duo_stop / stop_exploit cleans up.",
            @{}, @[]),
        KREMCPTool(@"test_b",
            @"UI 'Test B' equivalent (no Duo session): app-side entitlement/CAContext probe + SBSAccessibilityWindowHostingController self-call + app hosting-class scan. Creates the local hosted window (and audio keep-alive) if not visible.",
            @{}, @[]),
        KREMCPTool(@"test_c",
            @"UI 'Test C' transparent SpringBoard WKWebView HUD (held): transparent AXUIPassiveWindow + clear WKWebView + tiny transparent HTML HUD with loopback ready/tick/hide beacons. Duo session + live pump stay HELD until hosted_window_stop / duo_stop / stop_exploit cleans up. light=false (default) = heavy HTML (canvas+RAF); light=true = light HTML (1 s setInterval counter, no canvas). keep_session=false turns it into no-hold mode (same as test_c2). Starts silent-audio keep-alive if needed.",
            @{@"light": @{@"type": @"boolean",
                  @"description": @"false (default) = heavy HTML canvas+RAF; true = light HTML 1 s counter (may also pass \"light\"/\"heavy\")"},
              @"keep_session": @{@"type": @"boolean",
                  @"description": @"Default true (Test C held). false = no-hold like Test C2"},
              @"auto_hide_sec": @{@"type": @"integer",
                  @"description": @"HTML auto-clear seconds (default 0 for held test_c, 300 when keep_session=false)"}},
            @[]),
        KREMCPTool(@"test_c2",
            @"UI 'Test C2' no-hold transparent SpringBoard WKWebView HUD: opens one Duo session, creates the transparent AXUIPassiveWindow + clear WKWebView + tiny transparent HTML HUD (ready/tick/hide beacons to app loopback HTTP:18765..18784), then STOPS the Duo session immediately. The SpringBoard HUD/window intentionally stays alive with NO held session (HTML self-clears after auto_hide_sec, default 300 s); app audio keep-alive stays on. Use cleanup_old_hud (fresh app launch + one Duo session) or respring/reboot to remove sooner. light=false (default) = heavy HTML; light=true = light HTML. keep_session=true turns it into held Test C.",
            @{@"light": @{@"type": @"boolean",
                  @"description": @"false (default) = heavy HTML canvas+RAF; true = light HTML 1 s counter (may also pass \"light\"/\"heavy\")"},
              @"keep_session": @{@"type": @"boolean",
                  @"description": @"Default false (no hold). true = held Test C"},
              @"auto_hide_sec": @{@"type": @"integer",
                  @"description": @"HTML auto-clear seconds (default 300)"}},
            @[]),
        KREMCPTool(@"cleanup_old_hud",
            @"UI 'Cleanup Old HUD Windows' equivalent: opens one Duo session, walks SpringBoard's UIApplication windows, hides KRW-tagged (tag 0x4b525748 'KRWH' or accessibilityIdentifier prefix 'KRW') stale Test A/C/C2 HUD windows and their subviews (no release; system windows untouched), then stops the Duo session immediately. Returns sb_hud_cleanup_hidden and stop/alive/used_up info. Needs a fresh Duo session (usedUp=0; relaunch after a previous test).",
            @{}, @[]),
        KREMCPTool(@"hud_http_status",
            @"Return the loopback HUD HTTP server status [hudhttp]: started, port (127.0.0.1:18765..18784), ready_count, tick_count, hide_count, request_count, last_route, last_ready, last_tick, last_hide, last_tick_time, status_text, plus recent_hudhttp (last 25 fsynced [hudhttp] READY/TICK/HIDE/REQUEST lines from Documents/krw-engine.log).",
            @{}, @[]),
        KREMCPTool(@"h5gg_bridge_call",
            @"Call the same handler as POST http://127.0.0.1:<port>/h5gg from the PC (loopback only). `cmd` is H5GG-style with or without the h5gg. prefix: require, setFloatTolerance, searchNumber/searchExact, next, searchNearby, getValue, setValue, editAll, getResults, getResultsCount, clearResults, getRangesList, getLocalScripts, getProcList, setTargetProc (pid or process name), getVmRegions (all vm_map regions), plus krw.status, krw.lastError, krw.pmSelfTest, krw.scanBudget, h5gg.overlayLog. `args` may be a positional array (H5GG style) or a named object (value/type/low/high/addr/val/count/skip/name/pid/filter...). Returns {ok, cmd, result, lastError, elapsed_ms, write_enabled}.",
            @{@"cmd": @{@"type": @"string",
                  @"description": @"Command name, e.g. getProcList, setTargetProc, getRangesList, searchNumber, getResults, getValue, krw.status"},
              @"args": @{@"description": @"Positional args array or named args object (optional)"},
              @"args_array": @{@"type": @"array",
                  @"description": @"Alias for args when passing a positional array"}},
            @[@"cmd"]),
        KREMCPTool(@"h5gg_script_put",
            @"Store a mod menu / script (.html, .htm or .js, max 8 MiB) in Documents/scripts/<name> so it appears in GET /ui/scripts, the H5GG Index-ja script list (local section) and MCP h5gg_script_list. Returns path and loopback URLs (/ui/menu?name=... for HTML with the h5gg shim injected, /ui/script?name=... for JS).",
            @{@"name": @{@"type": @"string",
                  @"description": @"Safe basename ending in .html, .htm or .js (no slashes)"},
              @"content": @{@"type": @"string",
                  @"description": @"Full file content (UTF-8)"}},
            @[@"name", @"content"]),
        KREMCPTool(@"h5gg_script_list",
            @"Return the same JSON catalog as GET http://127.0.0.1:<port>/ui/scripts: scripts from Documents/scripts (+ Documents/www, Documents) and the bundled default_scripts directory, with name, source (documents|default), default flag, kind, size, url_path and absolute loopback url, plus default_scripts/local_scripts names and counts.",
            @{}, @[]),
        KREMCPTool(@"h5gg_overlay_start",
            @"G1/G2 H5GG overlay. page=index (default) -> passive SpringBoard AXUIPassiveWindow + WKWebView loadRequest /ui/index.html (H5GG Index-ja UI + h5gg shim; auto-attaches target process, no process picker; auto_hide_sec applies). page=menu -> H5GG GlobalView Floating-On-Screen UX in one Duo session: passive full-screen transparent HUD window + small interactive AXUIActiveWindow icon (H5GG icon.png 50x50, cornerRadius 25, alpha 0.8; tap -> menu window makeKeyAndVisible) + initially hidden interactive AXUIActiveWindow menu (up to 370x600, userInteractionEnabled WKWebView loading /ui/index.html?mode=menu&target=<target>, or /ui/menu?name=<name> when name is given; native X button -> setHidden:). page=script -> /ui/script?name=<name>; page=selftest -> /ui/selftest.html (G2 demo; beacons /selftest); page=hud -> /ui/hud.html?light=&auto= (ready/tick/hide/resize beacons); page=icon -> /ui/icon.html. All pages get the common auto-hide/tick shim (auto_hide_sec). Default keep_session=false (C2 style: Duo session stops immediately, windows stay alive in SpringBoard). Starts silent-audio keep-alive. Use h5gg_overlay_stop / cleanup_old_hud to remove (fresh app launch + one Duo session).",
            @{@"page": @{@"type": @"string",
                  @"enum": @[@"index", @"hud", @"menu", @"script", @"selftest", @"icon"],
                  @"description": @"index (default), hud, menu (interactive icon + hidden menu window), script, selftest or icon"},
              @"name": @{@"type": @"string",
                  @"description": @"Script/menu file name for page=menu (loaded in the interactive menu WKWebView; default is Index-ja mode=menu) or page=script (e.g. esp_default.html or a Documents/scripts file)"},
              @"light": @{@"type": @"boolean",
                  @"description": @"HUD page only: true = light 1 s counter, false (default) = heavy canvas+RAF"},
              @"keep_session": @{@"type": @"boolean",
                  @"description": @"true = keep Duo session + live pump held until h5gg_overlay_stop; default false (C2 no-hold, immediate stop)"},
              @"auto_hide_sec": @{@"type": @"integer",
                  @"description": @"HUD page auto-clear seconds (default 300 when keep_session=false; 0 otherwise)"},
              @"lang": @{@"type": @"string",
                  @"description": @"index page language: ja (default), en or zh"},
              @"proc": @{@"type": @"string",
                  @"description": @"target process name: selftest target, or index/menu auto-attach target (default Game; alias target)"},
              @"target": @{@"type": @"string",
                  @"description": @"Auto-attach target process name for index/menu pages (default Game)"},
              @"pid": @{@"type": @"integer",
                  @"description": @"selftest target pid (instead of proc name)"},
              @"value": @{@"type": @"string",
                  @"description": @"selftest explicit known search value (optional)"},
              @"type": @{@"type": @"string",
                  @"description": @"selftest value type (default I32)"},
              @"low": @{@"type": @"string",
                  @"description": @"selftest explicit search low address (optional)"},
              @"high": @{@"type": @"string",
                  @"description": @"selftest explicit search high address (optional)"}},
            @[]),
        KREMCPTool(@"h5gg_overlay_stop",
            @"Remove the H5GG SpringBoard overlay window: if a Duo session is held (h5gg_overlay_start keep_session=true / test_c held) it unregisters + releases the window and stops the session; otherwise it opens one fresh Duo session and hides all KRW-tagged SpringBoard HUD/overlay windows (same as cleanup_old_hud) then stops immediately. Requires a fresh Duo session (usedUp=0) for the no-hold case; after usedUp use cleanup_old_hud after relaunch or respring/reboot.",
            @{}, @[]),
        KREMCPTool(@"h5gg_write_gate",
            @"Open or close the process-memory write gate for the H5GG bridge (setValue / editAll). Default is closed (read-only; writes refused). The gate is closed again by h5gg_write_gate enabled=false, run_exploit (fresh start) and stop_exploit.",
            @{@"enabled": @{@"type": @"boolean",
                  @"description": @"true = allow process writes (setValue/editAll), false = read-only (default)"}},
            @[@"enabled"]),
        KREMCPTool(@"list_processes",
            @"Lightweight running-process list via Cyanide kernel R/W allproc walk (same engine as h5gg.getProcList; kernel_task/pid 0 excluded; sysctl fallback only if allproc yields nothing). Returns pid, name, uid, gid, kaddr, nameSource; optional search filters name/pid/kaddr.",
            @{@"search": @{@"type": @"string",
                  @"description": @"Optional substring filter (name, pid, uid, gid, kaddr)"}},
            @[]),
        KREMCPTool(@"attach",
            @"Attach to a process by pid or name (same target state as h5gg.setTargetProc; memory/scan tools default to it). Clears scan results and range cache. Returns the attached pid/name/status.",
            @{@"pid": @{@"type": @"integer",
                  @"description": @"Process id (kernel_task/0 is rejected)"},
              @"name": @{@"type": @"string",
                  @"description": @"Process name, e.g. Game, SpringBoard or 荒野探検"}},
            @[]),
        KREMCPTool(@"list_regions",
            @"List target vm_map regions (start/end/size/prot/protString/isSubMap via the iOS 27 xnu-13432 layout) and detected Mach-O modules (same engine as h5gg.getVmRegions/getRangesList). pid defaults to the attached process.",
            @{@"pid": @{@"type": @"integer",
                  @"description": @"Process id (defaults to the attached process)"}},
            @[]),
        KREMCPTool(@"read_memory",
            @"Read process memory (1..65536 bytes) through Cyanide KRW page-table walk + physical aperture. Returns hex bytes followed by an ASCII dump. pid defaults to the attached process.",
            @{@"addr": @{@"type": @"string",
                  @"description": @"User virtual address, hex (0x...) or decimal"},
              @"length": @{@"type": @"integer", @"description": @"1..65536 bytes"},
              @"pid": @{@"type": @"integer",
                  @"description": @"Process id (defaults to the attached process)"}},
            @[@"addr", @"length"]),
        KREMCPTool(@"write_memory",
            @"Write hex bytes to process memory and verify by readback (same KREPMWrite path as h5gg.setValue). Refused while the write gate is closed; open it first with h5gg_write_gate enabled=true. pid defaults to the attached process.",
            @{@"addr": @{@"type": @"string",
                  @"description": @"User virtual address, hex (0x...) or decimal"},
              @"hexdata": @{@"type": @"string",
                  @"description": @"Whole hex bytes, e.g. '01 02 ff' or 'deadbeef'"},
              @"pid": @{@"type": @"integer",
                  @"description": @"Process id (defaults to the attached process)"}},
            @[@"addr", @"hexdata"]),
        KREMCPTool(@"get_value",
            @"Read a typed value at an address (same engine as h5gg.getValue). Types: I8, U8, I16, U16, I32, U32, I64, U64, F32, F64. pid defaults to the attached process.",
            @{@"addr": @{@"type": @"string",
                  @"description": @"User virtual address, hex (0x...) or decimal"},
              @"type": @{@"type": @"string",
                  @"description": @"I8/U8/I16/U16/I32/U32/I64/U64/F32/F64"},
              @"pid": @{@"type": @"integer",
                  @"description": @"Process id (defaults to the attached process)"}},
            @[@"addr", @"type"]),
        KREMCPTool(@"set_value",
            @"Write a typed value at an address (same engine as h5gg.setValue). Refused while the write gate is closed; open it first with h5gg_write_gate enabled=true. pid defaults to the attached process.",
            @{@"addr": @{@"type": @"string"},
              @"value": @{@"type": @"string"},
              @"type": @{@"type": @"string",
                  @"description": @"I8/U8/I16/U16/I32/U32/I64/U64/F32/F64"},
              @"pid": @{@"type": @"integer",
                  @"description": @"Process id (defaults to the attached process)"}},
            @[@"addr", @"value", @"type"]),
        KREMCPTool(@"scan_number",
            @"H5GG searchNumber engine: scan writable regions in [start,end) for an exact value or range (a~b / a～b), or refine existing results. mode=new clears first, mode=next filters the current result list with the new value, mode=auto (default) does first-scan then refine. maxBytes bounds bytes read (default 16 MiB, max 256 MiB). Types: I8..U64, F32, F64.",
            @{@"value": @{@"type": @"string",
                  @"description": @"Value to search (e.g. '100', '50~100', '2.5～7.5')"},
              @"type": @{@"type": @"string",
                  @"description": @"I8/U8/I16/U16/I32/U32/I64/U64/F32/F64"},
              @"start": @{@"type": @"string",
                  @"description": @"Search start address (hex 0x..., default 0x0; alias: low)"},
              @"end": @{@"type": @"string",
                  @"description": @"Search end address (hex 0x..., default 0x8000000000; alias: high)"},
              @"maxBytes": @{@"type": @"integer",
                  @"description": @"Scan budget in bytes (default 16 MiB, max 256 MiB)"},
              @"mode": @{@"type": @"string",
                  @"enum": @[@"auto", @"new", @"next"],
                  @"description": @"auto (default), new (clear then first scan) or next (refine existing results)"}},
            @[@"value", @"type"]),
        KREMCPTool(@"get_results",
            @"Return current scan results (same as h5gg.getResults): array of {address, value, type}; address/value are strings. count defaults to 100 (max 10000), offset skips leading results.",
            @{@"count": @{@"type": @"integer",
                  @"description": @"Max rows to return (default 100, max 10000)"},
              @"offset": @{@"type": @"integer",
                  @"description": @"Skip leading results (default 0)"}},
            @[]),
        KREMCPTool(@"clear_results",
            @"Clear H5GG scan results and reset the first-scan state (same as h5gg.clearResults).",
            @{}, @[]),
        KREMCPTool(@"eval_js",
            @"Evaluate JavaScript in an in-app JavaScriptCore JSContext and return the final expression/return value, console.log lines and exceptions as JSON. Bridge globals (synchronous): log, sleep_ms, hex, krw.* (kernel R/W), app.* (class/classList/sel/nsstr/responds/dlopen/dlsym/msg in this app; platform-only daemon frameworks such as SpringBoard.framework are blocked in app.dlopen), sb.* (SpringBoard via held Duo session: class/sel/responds/nsstr/msg/msgMain/callName/dlopen/malloc/free/read/write/read8..64/probeClasses/images/findClasses (fast candidate probe by default; opts.mode='full' or fullClassList for exhaustive objc_getClassList)/nsvalueRect/makeWindow/retain/release). sb.* fails clearly without an active Duo session (call duo_init_hold first). WARNING: if this app crashes or is force-quit while the kernel R/W carrier is active, the carrier may remain live and cause a kernel panic/reboot; call stop_exploit (or Stop/Cleanup) before closing and avoid risky app-process operations.",
            @{@"code": @{@"type": @"string",
                  @"description": @"JavaScript source; the completion value is returned"},
              @"timeout_ms": @{@"type": @"integer",
                  @"description": @"Execution timeout in ms (default 15000, 100..120000)"}},
            @[@"code"]),
    ];
}

#pragma mark - Tool results

static NSDictionary *KREMCPText(NSString *text, BOOL isError) {
    return @{
        @"content": @[@{@"type": @"text", @"text": text ?: @""}],
        @"isError": @(isError),
    };
}

static NSDictionary *KREMCPJSONResult(id object, BOOL isError) {
    return KREMCPText(KREMCPJSONStringPretty(object) ?: @"{}", isError);
}

static NSDictionary *KREMCPResultWithLogTail(NSDictionary *result,
                                             NSInteger tailLines) {
    NSArray<NSString *> *tail = KREMCPReadLogTailLines(
        KRECyanideMinimalLogPath(), tailLines, 4 * 1024 * 1024, nil);
    return @{
        @"ok": [result[@"ok"] isKindOfClass:NSNumber.class] ? result[@"ok"] : @NO,
        @"result": result ?: @{},
        @"log_tail": tail ?: @[],
    };
}

static BOOL KREMCPDuoSessionActive(void) {
    return TerminusDuoGeneralSessionActive() ||
           krw_duo_general_session_active() ||
           remote_call_duo_session_active() ||
           remote_call_has_local_state();
}

// Cheap readiness probe (no kernel read): safe from HTTP threads while
// eval_js / RemoteCall is running.
static BOOL KREMCPKernelReadyCheap(void) {
    return (terminus_backend_is_active() && g_kernel_base != 0) ? YES : NO;
}

#pragma mark - Tool implementations

static NSDictionary *KREMCPExecuteTool(NSString *toolName,
                                       NSDictionary *arguments,
                                       BOOL *isErrorOut) {
    KREMCPServer *server = [KREMCPServer sharedServer];

    if ([toolName isEqualToString:@"engine_status"]) {
        NSMutableDictionary *out =
            [NSMutableDictionary dictionaryWithDictionary:
                KRECyanideMinimalStatus()];
        out[@"hosted"] = @{
            @"window_visible": @(KRWHostedWindowIsVisible() ? YES : NO),
            @"context_id": @(KRWHostedWindowContextId()),
            @"ticks": @(KRWHostedWindowTickCount()),
            @"summary": KRWHostedWindowSummary() ?: @"",
            @"session_held": @((TerminusDuoGeneralSessionActive() &&
                                remote_call_duo_session_active()) ? YES : NO),
        };
        out[@"audio_keepalive"] = @(KREMinimalAudioKeepAliveActive() ? YES : NO);
        out[@"hud_http"] = KREHUDHTTPServerStatus() ?: @{};
        NSString *h5ggBase = KREHUDHTTPServerBaseURL();
        NSDictionary *h5ggHTTP = KREHUDHTTPServerStatus() ?: @{};
        out[@"h5gg"] = @{
            @"bridge_url": h5ggBase.length ?
                [h5ggBase stringByAppendingString:@"/h5gg"] : @"",
            @"ui_index_url": h5ggBase.length ?
                [h5ggBase stringByAppendingString:@"/ui/index.html"] : @"",
            @"scripts_url": h5ggBase.length ?
                [h5ggBase stringByAppendingString:@"/ui/scripts"] : @"",
            @"h5gg_version": @(KREH5GGVersion()),
            @"write_enabled": @(KREWriteAccessEnabled() ? YES : NO),
            @"attached_pid": @(KREAttachedPID()),
            @"attached_name": KREAttachedName() ?: @"",
            @"results_count": @(KREH5GGResultsCount()),
            @"scan_budget": @(KREH5GGScanBudget()),
            @"latest_error": KREH5GGLatestError() ?: @"",
            @"scripts_dir": KREH5GGUIScriptsDirectory(),
            @"default_scripts_dir": KREH5GGUIDefaultScriptsDirectory() ?: @"",
            @"scripts_count": @([KREH5GGUIListScripts() count]),
            @"h5gg_http_last_cmd": h5ggHTTP[@"h5gg_last_cmd"] ?: @"",
            @"selftest_count": h5ggHTTP[@"selftest_count"] ?: @0,
            @"selftest_last_step": h5ggHTTP[@"selftest_last_step"] ?: @"",
            @"selftest_last_ok": h5ggHTTP[@"selftest_last_ok"] ?: @NO,
        };
        out[@"target"] = @{
            @"attached": @(KREAttachedPID() > 0 ? YES : NO),
            @"pid": @(KREAttachedPID()),
            @"name": KREAttachedName() ?: @"",
            @"uid": @(KREAttachedUID()),
            @"gid": @(KREAttachedGID()),
            @"kaddr": [NSString stringWithFormat:@"0x%llx", KREAttachedKaddr()],
        };
        out[@"scan"] = @{
            @"results_count": @(KREH5GGResultsCount()),
            @"scan_budget": @(KREH5GGScanBudget()),
            @"last_error": KREH5GGLatestError() ?: @"",
            @"write_enabled": @(KREWriteAccessEnabled() ? YES : NO),
        };
        out[@"mcp"] = @{
            @"running": @(server.isRunning),
            @"port": @(server.port),
            @"endpoint": server.endpointURL ?: @"",
            @"token": server.token ?: @"",
            @"version": @"mcp-eval-1",
            @"tools": @([KREMCPToolDefinitions() count]),
        };
        out[@"last_run_exploit"] = gKREMCPLastRunExploitResult
            ?: (id)NSNull.null;
        out[@"last_duo_init"] = gKREMCPLastDuoInitResult ?: (id)NSNull.null;
        out[@"last_stop"] = gKREMCPLastStopResult ?: (id)NSNull.null;
        return KREMCPJSONResult(out, NO);
    }

    if ([toolName isEqualToString:@"get_logs"]) {
        NSString *file = KREMCPStringArg(arguments, @"file") ?: @"engine";
        file = file.lowercaseString;
        NSInteger tail = KREMCPIntegerArg(arguments, @"tail", 0);
        if (tail <= 0) tail = KREMCPIntegerArg(arguments, @"count", 200);
        if (tail <= 0) tail = 200;
        if ((NSUInteger)tail > kKREMCPMaxLogTailLines) {
            tail = (NSInteger)kKREMCPMaxLogTailLines;
        }
        NSString *docs = KREMCPDocumentsPath();
        NSArray<NSString *> *lines = @[];
        if ([file isEqualToString:@"engine"]) {
            lines = KREMCPReadLogTailLines(KRECyanideMinimalLogPath(), tail,
                                           kKREMCPMaxLogTailBytes, nil);
        } else if ([file isEqualToString:@"hosted"]) {
            lines = KREMCPReadLogTailLines(KRECyanideMinimalHostedLogPath(),
                                           tail, kKREMCPMaxLogTailBytes, nil);
            if (lines.count == 0) {
                NSArray<NSString *> *tags = @[@"[hosted]", @"[keepalive]",
                                              @"[duo]", @"[apiscan]", @"[HUD]",
                                              @"[h5gg]", @"[selftest]",
                                              @"[hudhttp]"];
                lines = KREMCPReadLogTailLines(KRECyanideMinimalLogPath(),
                                               tail, kKREMCPMaxLogTailBytes,
                                               tags);
            }
        } else if ([file isEqualToString:@"inject"]) {
            NSString *path = [docs stringByAppendingPathComponent:
                @"krw-tweak-inject.log"];
            lines = KREMCPReadLogTailLines(path, tail,
                                           kKREMCPMaxLogTailBytes, nil);
        } else {
            return KREMCPText([NSString stringWithFormat:
                @"get_logs: unknown file '%@' (use engine, hosted or inject)",
                file], YES);
        }
        return KREMCPText([lines componentsJoinedByString:@"\n"], NO);
    }

    if ([toolName isEqualToString:@"run_exploit"]) {
        if (KREMCPKernelReadyCheap()) {
            NSMutableDictionary *out =
                [NSMutableDictionary dictionaryWithDictionary:
                    KRECyanideMinimalStatus()];
            out[@"already_ready"] = @YES;
            return KREMCPJSONResult(out, NO);
        }
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalKernelStart();
        });
        result = result ?: @{@"ok": @NO, @"error": @"kernel_session_start returned nil"};
        gKREMCPLastRunExploitResult = [result copy];
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        if (ok) {
            KRESetWriteAccess(NO);
            KREH5GGResetEngineState();
        }
        if (ok) {
            KREMCPLog(@"WARNING: kernel R/W carrier is now active; if this app crashes or is force-quit without stop_exploit / Stop-Cleanup, the carrier may stay live and panic/reboot the device. Never dlopen SpringBoard.framework/SpringBoard in this app process (blocked in app.dlopen) and prefer sb.* for SpringBoard inspection.");
        }
        NSMutableDictionary *out = [KREMCPResultWithLogTail(result, 100)
            mutableCopy];
        out[@"already_ready"] = @NO;
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"stop_exploit"]) {
        KREMCPSRunOnMainSync(^id{
            KRWHostedWindowHide();
            return nil;
        });
        KREMCPSRunOnMainSync(^id{
            KREMinimalAudioKeepAliveStop();
            return nil;
        });
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalStopExploit();
        });
        result = result ?: @{@"ok": @NO, @"error": @"stop returned nil"};
        gKREMCPLastStopResult = [result copy];
        KREH5GGResetEngineState();
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        NSDictionary *out = KREMCPResultWithLogTail(result, 120);
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"duo_init_hold"]) {
        NSInteger pumpMs = KREMCPIntegerArg(arguments, @"pump_ms", 25);
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalDuoInitHold((int)pumpMs);
        });
        result = result ?: @{@"ok": @NO, @"error": @"duo_init_hold returned nil"};
        gKREMCPLastDuoInitResult = [result copy];
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        NSDictionary *out = KREMCPResultWithLogTail(result, 80);
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"duo_stop"]) {
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalHostedWindowStopSession();
        });
        result = result ?: @{@"ok": @NO, @"error": @"duo_stop returned nil"};
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        NSDictionary *out = KREMCPResultWithLogTail(result, 80);
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"duo_status"]) {
        NSDictionary *status = KRECyanideMinimalStatus();
        NSArray<NSString *> *keys = @[
            @"kernel_ready", @"krw_ready", @"kernel_stopped",
            @"duo_active", @"duo_manager_active", @"duo_pid",
            @"duo_generation", @"duo_loss", @"remote_call_duo_active",
            @"remote_call_local_state", @"remote_call_pid",
            @"used_up", @"requires_reboot", @"reopen_suffices",
            @"cleanup_requires_reboot", @"needs_reopen", @"needs_restart",
            @"pump_supported", @"can_reexploit_kernel_same_process",
            @"can_reexploit_same_process"
        ];
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        for (NSString *key in keys) {
            if (status[key]) out[key] = status[key];
        }
        out[@"session_held"] = @(([status[@"duo_active"] boolValue] &&
                                  [status[@"remote_call_duo_active"] boolValue])
                                 ? YES : NO);
        return KREMCPJSONResult(out, NO);
    }

    if ([toolName isEqualToString:@"hosted_window_start"]) {
        BOOL keepSession = KREMCPBoolArg(arguments, @"keep_session", NO);
        NSInteger variant = KREMCPIntegerArg(arguments, @"variant", 0) ? 1 : 0;
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"hosted_window_start: kernel session is not ready; call run_exploit first (after stop_exploit re-run run_exploit)",
                YES);
        }
        if (KREMCPDuoSessionActive()) {
            return KREMCPText(
                @"hosted_window_start: a Duo session is already active/held; call duo_stop or stop_exploit first",
                YES);
        }
        if (TerminusDuoSessionUsedUp()) {
            return KREMCPText(
                @"hosted_window_start: Duo session already used up in this app process (usedUp=1); force-quit and reopen the app, run run_exploit, then retry",
                YES);
        }
        if (KRWHostedWindowIsVisible()) {
            return KREMCPText(
                @"hosted_window_start: hosted window is already visible; call hosted_window_stop first",
                YES);
        }
        __block unsigned int contextId = 0;
        __block NSString *mainError = nil;
        KREMCPSRunOnMainSync(^id{
            KREMinimalAudioKeepAliveStart();
            KRWHostedWindowSetVariant((NSUInteger)variant);
            contextId = KRWHostedWindowShow();
            if (contextId == 0) {
                mainError = @"local UIWindow/_contextId creation failed (contextId=0); Duo session was not opened";
            }
            return nil;
        });
        if (contextId == 0) {
            return KREMCPText([NSString stringWithFormat:
                @"hosted_window_start: %@", mainError ?: @"contextId=0"], YES);
        }
        NSString *ctxText = [NSString stringWithFormat:@"0x%08x", contextId];
        NSMutableDictionary *launch = [@{
            @"hosted_context_id": @(contextId),
            @"keep_session": @(keepSession),
            @"variant": @(variant),
        } mutableCopy];
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalHostedWindowRegister(contextId, keepSession);
        });
        result = result ?: @{@"ok": @NO, @"error": @"register returned nil"};
        launch[@"result"] = result;
        launch[@"hosted_window"] = KRWHostedWindowSummary() ?: @"";
        launch[@"ok"] = @([result[@"ok"] boolValue] ? YES : NO);
        KREMCPLogFormat(
            @"hosted_window_start ctx=%@ keep_session=%d variant=%d register_ok=%d session_held=%d",
            ctxText, keepSession ? 1 : 0, (int)variant,
            [result[@"ok"] boolValue] ? 1 : 0,
            [result[@"session_held"] boolValue] ? 1 : 0);
        NSDictionary *out = KREMCPResultWithLogTail(launch, 100);
        return KREMCPJSONResult(out, ![result[@"ok"] boolValue]);
    }

    if ([toolName isEqualToString:@"hosted_window_stop"]) {
        KREMCPSRunOnMainSync(^id{
            KRWHostedWindowHide();
            return nil;
        });
        BOOL active = KREMCPDuoSessionActive();
        __block NSDictionary *stopResult = nil;
        if (active) {
            stopResult = KREMCPSRunOnWorkQueue(^id{
                return KRECyanideMinimalHostedWindowStopSession();
            });
        }
        NSMutableDictionary *out = [@{
            @"ok": @YES,
            @"hidden": @(KRWHostedWindowIsVisible() ? NO : YES),
            @"session_was_active": @(active),
            @"hosted_window": KRWHostedWindowSummary() ?: @"",
        } mutableCopy];
        out[@"stop"] = stopResult ?: (id)NSNull.null;
        BOOL isError = NO;
        if (stopResult && ![stopResult[@"ok"] boolValue]) isError = YES;
        if (stopResult) out[@"ok"] = @(isError ? NO : YES);
        NSDictionary *full = KREMCPResultWithLogTail(out, 100);
        return KREMCPJSONResult(full, isError);
    }

    if ([toolName isEqualToString:@"test_a"]) {
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"test_a: kernel session is not ready; call run_exploit first",
                YES);
        }
        if (KREMCPDuoSessionActive()) {
            return KREMCPText(
                @"test_a: a Duo session is already active/held; call hosted_window_stop, duo_stop or stop_exploit first",
                YES);
        }
        if (TerminusDuoSessionUsedUp()) {
            return KREMCPText(
                @"test_a: Duo session already used up in this app process (usedUp=1); force-quit and reopen the app, run run_exploit, then retry",
                YES);
        }
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalSpringBoardWindowTest();
        });
        result = result ?: @{@"ok": @NO, @"error": @"test_a returned nil"};
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        NSDictionary *out = KREMCPResultWithLogTail(result, 120);
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"test_b"]) {
        if (KREMCPDuoSessionActive()) {
            return KREMCPText(
                @"test_b: a Duo session is currently active/held; call duo_stop or stop_exploit first (Test B itself does not use Duo)",
                YES);
        }
        __block unsigned int contextId = 0;
        KREMCPSRunOnMainSync(^id{
            if (!KRWHostedWindowIsVisible()) {
                KREMinimalAudioKeepAliveStart();
                KRWHostedWindowSetVariant(0);
                contextId = KRWHostedWindowShow();
            } else {
                contextId = KRWHostedWindowContextId();
            }
            return nil;
        });
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRWHostedSelfCallDiagnostics(contextId);
        });
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        if ([result isKindOfClass:NSDictionary.class]) {
            [out addEntriesFromDictionary:result];
        }
        out[@"ok"] = @YES;
        out[@"hosted_context_id"] = @(contextId);
        NSDictionary *full = KREMCPResultWithLogTail(out, 100);
        return KREMCPJSONResult(full, NO);
    }

    if ([toolName isEqualToString:@"test_c"] ||
        [toolName isEqualToString:@"test_c2"]) {
        BOOL isC2 = [toolName isEqualToString:@"test_c2"];
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText([NSString stringWithFormat:
                @"%@: kernel session is not ready; call run_exploit first",
                toolName], YES);
        }
        if (KREMCPDuoSessionActive()) {
            return KREMCPText([NSString stringWithFormat:
                @"%@: a Duo session is already active/held; call hosted_window_stop, duo_stop or stop_exploit first",
                toolName], YES);
        }
        if (TerminusDuoSessionUsedUp()) {
            return KREMCPText([NSString stringWithFormat:
                @"%@: Duo session already used up in this app process (usedUp=1); force-quit and reopen the app, run run_exploit, then retry",
                toolName], YES);
        }
        BOOL light = KREMCPLightArg(arguments, @"light", NO);
        BOOL holdSession = KREMCPBoolArg(arguments, @"keep_session",
                                         isC2 ? NO : YES);
        NSInteger defaultAuto = holdSession ? 0 : 300;
        NSInteger autoHide = KREMCPIntegerArg(arguments, @"auto_hide_sec",
                                              defaultAuto);
        if (autoHide < 0) autoHide = 0;
        if (autoHide > 86400) autoHide = 86400;
        KREMCPSRunOnMainSync(^id{
            KREMinimalAudioKeepAliveStart();
            return nil;
        });
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalSpringBoardWebViewTestEx(
                light, holdSession, (double)autoHide);
        });
        result = result ?: @{@"ok": @NO,
                             @"error": [NSString stringWithFormat:
                                 @"%@ returned nil", toolName]};
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithDictionary:
            KREMCPResultWithLogTail(result, 180)];
        out[@"test"] = isC2 ? @"test_c2" : @"test_c";
        out[@"light"] = @(light);
        out[@"keep_session"] = @(holdSession);
        out[@"auto_hide_sec"] = @(autoHide);
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"cleanup_old_hud"]) {
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"cleanup_old_hud: kernel session is not ready; call run_exploit first",
                YES);
        }
        if (KREMCPDuoSessionActive()) {
            return KREMCPText(
                @"cleanup_old_hud: a Duo session is already active/held; call hosted_window_stop, duo_stop or stop_exploit first",
                YES);
        }
        if (TerminusDuoSessionUsedUp()) {
            return KREMCPText(
                @"cleanup_old_hud: Duo session already used up in this app process (usedUp=1); force-quit and reopen the app, run run_exploit, then retry",
                YES);
        }
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalSpringBoardHUDCleanup();
        });
        result = result ?: @{@"ok": @NO,
                             @"error": @"cleanup_old_hud returned nil"};
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        NSDictionary *out = KREMCPResultWithLogTail(result, 140);
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"hud_http_status"]) {
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithDictionary:
            KREHUDHTTPServerStatus() ?: @{}];
        out[@"status_text"] = KREHUDHTTPServerStatusText() ?: @"";
        NSArray<NSString *> *recent = KREMCPReadLogTailLines(
            KRECyanideMinimalLogPath(), 25, 4 * 1024 * 1024,
            @[@"[hudhttp]"]);
        out[@"recent_hudhttp"] = recent ?: @[];
        out[@"recent_selftest"] = KREMCPReadLogTailLines(
            KRECyanideMinimalLogPath(), 60, 4 * 1024 * 1024,
            @[@"[selftest]"]) ?: @[];
        out[@"recent_resize"] = KREMCPReadLogTailLines(
            KRECyanideMinimalLogPath(), 60, 4 * 1024 * 1024,
            @[@"[hudhttp] RESIZE"]) ?: @[];
        out[@"recent_h5gg"] = KREMCPReadLogTailLines(
            KRECyanideMinimalLogPath(), 60, 4 * 1024 * 1024,
            @[@"[h5gg]"]) ?: @[];
        out[@"write_enabled"] = @(KREWriteAccessEnabled() ? YES : NO);
        out[@"attached_pid"] = @(KREAttachedPID());
        out[@"attached_name"] = KREAttachedName() ?: @"";
        out[@"results_count"] = @(KREH5GGResultsCount());
        out[@"hosted_window"] = KRWHostedWindowSummary() ?: @"";
        return KREMCPJSONResult(out, NO);
    }

    if ([toolName isEqualToString:@"list_processes"]) {
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"list_processes: kernel session is not ready; call run_exploit first",
                YES);
        }
        NSString *search = KREMCPStringArg(arguments, @"search");
        NSString *error = nil;
        NSArray<NSDictionary<NSString *, id> *> *list =
            KREListProcessesMatching(search.length ? search : nil, &error);
        if (!list) {
            return KREMCPText(error ?: @"process listing failed", YES);
        }
        NSMutableArray<NSDictionary<NSString *, id> *> *rows =
            [NSMutableArray arrayWithCapacity:list.count];
        for (NSDictionary<NSString *, id> *process in list) {
            if ([process[@"pid"] intValue] <= 0) continue;
            [rows addObject:@{
                @"pid": process[@"pid"] ?: @0,
                @"name": process[@"name"] ?: @"?",
                @"uid": process[@"uid"] ?: @0,
                @"gid": process[@"gid"] ?: @0,
                @"kaddr": process[@"proc"] ?: @"0x0",
                @"nameSource": process[@"nameSource"] ?: @"unknown",
            }];
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] mcp list_processes count=%lu source=%@ search=%@",
            (unsigned long)rows.count, KREProcessSnapshotSource() ?: @"?",
            search.length ? KREMCPOneLine(search, 80) : @"-"]);
        return KREMCPJSONResult(rows, NO);
    }

    if ([toolName isEqualToString:@"attach"]) {
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"attach: kernel session is not ready; call run_exploit first",
                YES);
        }
        NSString *argText = nil;
        if (KREMCPHasArg(arguments, @"pid")) {
            NSInteger pid = KREMCPIntegerArg(arguments, @"pid", 0);
            if (pid <= 0) {
                return KREMCPText(
                    @"attach: kernel_task (pid 0) and invalid pids are not supported; pass an app process pid",
                    YES);
            }
            argText = [NSString stringWithFormat:@"%ld", (long)pid];
        } else {
            NSString *name = KREMCPStringArg(arguments, @"name");
            if (!name.length) {
                return KREMCPText(@"attach requires pid or name", YES);
            }
            NSString *error = nil;
            NSArray<NSDictionary<NSString *, id> *> *list =
                KREListProcessesMatching(nil, &error);
            if (!list) {
                return KREMCPText(error ?: @"process listing failed", YES);
            }
            NSMutableArray<NSDictionary<NSString *, id> *> *exact =
                [NSMutableArray array];
            NSMutableArray<NSDictionary<NSString *, id> *> *folded =
                [NSMutableArray array];
            for (NSDictionary<NSString *, id> *process in list) {
                if ([process[@"pid"] intValue] <= 0) continue;
                NSString *processName = process[@"name"] ?: @"";
                if ([processName isEqualToString:name]) [exact addObject:process];
                if ([processName caseInsensitiveCompare:name] == NSOrderedSame) {
                    [folded addObject:process];
                }
            }
            NSArray<NSDictionary<NSString *, id> *> *matches =
                exact.count ? exact : folded;
            if (matches.count > 1) {
                NSMutableArray *pids = [NSMutableArray array];
                for (NSDictionary *process in matches) {
                    [pids addObject:process[@"pid"] ?: @0];
                }
                return KREMCPText([NSString stringWithFormat:
                    @"multiple processes named %@ (pids %@); pass pid",
                    name, [pids componentsJoinedByString:@","]], YES);
            }
            argText = name;
        }
        id result = KREH5GGCall(@"h5gg.setTargetProc", @[argText]);
        NSString *lastError = KREH5GGLatestError() ?: @"";
        BOOL ok = [result isKindOfClass:NSNumber.class] && [result boolValue];
        if (!ok) {
            return KREMCPText([NSString stringWithFormat:@"attach: %@",
                lastError.length ? lastError : @"setTargetProc failed"], YES);
        }
        NSDictionary<NSString *, id> *status =
            KREH5GGCall(@"krw.status", nil) ?: @{};
        NSMutableDictionary *out = [status mutableCopy];
        out[@"ok"] = @YES;
        out[@"attached"] = @YES;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] mcp attach pid=%@ name=%@",
            out[@"attachedPid"] ?: @0, out[@"attachedName"] ?: @""]);
        return KREMCPJSONResult(out, NO);
    }

    if ([toolName isEqualToString:@"list_regions"]) {
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"list_regions: kernel session is not ready; call run_exploit first",
                YES);
        }
        NSInteger pid = KREMCPHasArg(arguments, @"pid") ?
            KREMCPIntegerArg(arguments, @"pid", 0) : KREAttachedPID();
        if (pid <= 0) {
            return KREMCPText(@"no process attached (pass pid or call attach)",
                              YES);
        }
        NSString *regionError = nil;
        NSArray<NSDictionary<NSString *, id> *> *regions =
            KREListRegions((pid_t)pid, &regionError);
        if (!regions) {
            return KREMCPText(regionError ?: @"region listing failed", YES);
        }
        NSMutableArray<NSDictionary<NSString *, id> *> *regionRows =
            [NSMutableArray arrayWithCapacity:regions.count];
        for (NSDictionary<NSString *, id> *region in regions) {
            uint64_t start = [region[@"start"] unsignedLongLongValue];
            uint64_t end = [region[@"end"] unsignedLongLongValue];
            [regionRows addObject:@{
                @"start": [NSString stringWithFormat:@"0x%llx", start],
                @"end": [NSString stringWithFormat:@"0x%llx", end],
                @"size": @(end - start),
                @"prot": region[@"prot"] ?: @0,
                @"protString": region[@"protString"] ?: @"---",
                @"isSubMap": region[@"isSubMap"] ?: @NO,
            }];
        }
        NSString *moduleError = nil;
        NSArray<NSDictionary<NSString *, id> *> *modules =
            KREH5GGRangesList((pid_t)pid, @"", &moduleError) ?: @[];
        NSMutableDictionary *out = [@{
            @"pid": @(pid),
            @"attached_pid": @(KREAttachedPID()),
            @"is_attached": @(pid == KREAttachedPID() ? YES : NO),
            @"regions": regionRows,
            @"region_count": @(regionRows.count),
            @"modules": modules,
            @"module_count": @(modules.count),
        } mutableCopy];
        if (moduleError.length) out[@"modules_error"] = moduleError;
        return KREMCPJSONResult(out, NO);
    }

    if ([toolName isEqualToString:@"read_memory"]) {
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"read_memory: kernel session is not ready; call run_exploit first",
                YES);
        }
        NSInteger pid = KREMCPHasArg(arguments, @"pid") ?
            KREMCPIntegerArg(arguments, @"pid", 0) : KREAttachedPID();
        if (pid <= 0) {
            return KREMCPText(@"no process attached (pass pid or call attach)",
                              YES);
        }
        uint64_t address = 0;
        if (!KREMCPParseAddress(arguments[@"addr"], &address)) {
            return KREMCPText(@"addr must be a hex (0x...) or decimal address",
                              YES);
        }
        NSInteger length = KREMCPIntegerArg(arguments, @"length", 0);
        if (length <= 0 || length > 65536) {
            return KREMCPText(@"length must be 1..65536", YES);
        }
        NSData *data = nil;
        NSString *error = nil;
        if (!KREReadMemory((pid_t)pid, address, (size_t)length, &data,
                           &error)) {
            return KREMCPText(error ?: @"memory read failed", YES);
        }
        const uint8_t *bytes = data.bytes;
        NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 2];
        for (NSUInteger i = 0; i < data.length; ++i) {
            [hex appendFormat:@"%02x", bytes[i]];
        }
        NSString *ascii = KREMCPAsciiDump(data, 4096);
        NSString *text = [NSString stringWithFormat:@"%@\n\nASCII:\n%@",
            hex, ascii];
        return KREMCPText(text, NO);
    }

    if ([toolName isEqualToString:@"write_memory"]) {
        if (!KREWriteAccessEnabled()) {
            return KREMCPText(
                @"read-only mode: write gate is closed; call h5gg_write_gate enabled=true first",
                YES);
        }
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"write_memory: kernel session is not ready; call run_exploit first",
                YES);
        }
        NSInteger pid = KREMCPHasArg(arguments, @"pid") ?
            KREMCPIntegerArg(arguments, @"pid", 0) : KREAttachedPID();
        if (pid <= 0) {
            return KREMCPText(@"no process attached (pass pid or call attach)",
                              YES);
        }
        uint64_t address = 0;
        if (!KREMCPParseAddress(arguments[@"addr"], &address)) {
            return KREMCPText(@"addr must be a hex (0x...) or decimal address",
                              YES);
        }
        NSData *data = KREParseHexBytes(KREMCPStringArg(arguments, @"hexdata"));
        if (!data || data.length == 0) {
            return KREMCPText(@"hexdata must contain whole hex bytes (e.g. 01 02 ff)",
                              YES);
        }
        NSString *error = nil;
        if (!KREWriteMemory((pid_t)pid, address, data, &error)) {
            return KREMCPText(error ?: @"memory write failed", YES);
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] mcp write_memory pid=%d addr=0x%llx len=%lu ok",
            (int)pid, address, (unsigned long)data.length]);
        return KREMCPText([NSString stringWithFormat:
            @"wrote %lu byte(s) to 0x%llx (readback verified)",
            (unsigned long)data.length, address], NO);
    }

    if ([toolName isEqualToString:@"get_value"]) {
        NSInteger pid = KREMCPHasArg(arguments, @"pid") ?
            KREMCPIntegerArg(arguments, @"pid", 0) : KREAttachedPID();
        if (pid <= 0) {
            return KREMCPText(@"no process attached (pass pid or call attach)",
                              YES);
        }
        NSString *address = KREMCPStringArg(arguments, @"addr") ?:
            KREMCPStringArg(arguments, @"address");
        NSString *type = KREMCPStringArg(arguments, @"type");
        if (!address.length || !type.length) {
            return KREMCPText(@"get_value requires addr and type", YES);
        }
        NSString *error = nil;
        NSString *value = KREH5GGGetValue((pid_t)pid, address, type, &error);
        if (error.length) return KREMCPText(error, YES);
        return KREMCPText(value ?: @"", NO);
    }

    if ([toolName isEqualToString:@"set_value"]) {
        if (!KREWriteAccessEnabled()) {
            return KREMCPText(
                @"read-only mode: write gate is closed; call h5gg_write_gate enabled=true first",
                YES);
        }
        NSInteger pid = KREMCPHasArg(arguments, @"pid") ?
            KREMCPIntegerArg(arguments, @"pid", 0) : KREAttachedPID();
        if (pid <= 0) {
            return KREMCPText(@"no process attached (pass pid or call attach)",
                              YES);
        }
        NSString *address = KREMCPStringArg(arguments, @"addr") ?:
            KREMCPStringArg(arguments, @"address");
        NSString *type = KREMCPStringArg(arguments, @"type");
        NSString *value = KREMCPStringArg(arguments, @"value");
        if (!address.length || !type.length || value == nil) {
            return KREMCPText(@"set_value requires addr, value and type", YES);
        }
        NSString *error = nil;
        if (!KREH5GGSetValue((pid_t)pid, address, value, type, &error)) {
            return KREMCPText(error ?: @"set_value failed", YES);
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] mcp set_value pid=%d addr=%@ type=%@ value=%@ ok",
            (int)pid, address, type, value]);
        return KREMCPText(@"ok", NO);
    }

    if ([toolName isEqualToString:@"scan_number"]) {
        NSString *value = KREMCPStringArg(arguments, @"value");
        NSString *type = KREMCPStringArg(arguments, @"type");
        if (!value.length || !type.length) {
            return KREMCPText(@"scan_number requires value and type", YES);
        }
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"scan_number: kernel session is not ready; call run_exploit first",
                YES);
        }
        NSString *start = KREMCPStringArg(arguments, @"start") ?:
            KREMCPStringArg(arguments, @"low") ?: @"0x0";
        NSString *end = KREMCPStringArg(arguments, @"end") ?:
            KREMCPStringArg(arguments, @"high") ?: @"0x8000000000";
        uint64_t maxBytes = KREMCPUInt64Arg(arguments, @"maxBytes", 0);
        NSString *mode = [KREMCPTrim(KREMCPStringArg(arguments, @"mode"))
            lowercaseString];
        if (!mode.length) mode = @"auto";
        if (![mode isEqualToString:@"auto"] && ![mode isEqualToString:@"new"] &&
            ![mode isEqualToString:@"next"]) {
            return KREMCPText(@"mode must be auto, new, or next", YES);
        }
        if ([mode isEqualToString:@"new"]) {
            KREH5GGClearResults();
        }
        NSString *error = nil;
        NSDictionary<NSString *, id> *stats = nil;
        if ([mode isEqualToString:@"next"]) {
            stats = KREH5GGNext(value, type, &error);
        } else {
            stats = KREH5GGSearchNumber(value, type, start, end, maxBytes,
                                        &error);
        }
        if (!stats) {
            return KREMCPText(error ?: @"scan failed", YES);
        }
        return KREMCPJSONResult(stats, NO);
    }

    if ([toolName isEqualToString:@"get_results"]) {
        NSInteger count = KREMCPIntegerArg(arguments, @"count", 100);
        if (count <= 0) count = 100;
        if (count > 10000) count = 10000;
        NSInteger offset = KREMCPIntegerArg(arguments, @"offset", 0);
        if (offset < 0) offset = 0;
        NSArray<NSDictionary<NSString *, id> *> *rows =
            KREH5GGGetResults(count, offset);
        return KREMCPJSONResult(rows ?: @[], NO);
    }

    if ([toolName isEqualToString:@"clear_results"]) {
        KREH5GGClearResults();
        return KREMCPText(@"cleared", NO);
    }

    if ([toolName isEqualToString:@"h5gg_bridge_call"]) {
        NSString *cmd = KREMCPStringArg(arguments, @"cmd");
        if (!cmd.length) {
            return KREMCPText(@"h5gg_bridge_call: missing required argument 'cmd'", YES);
        }
        id rawArgs = arguments[@"args"];
        if (!rawArgs) rawArgs = arguments[@"args_array"];
        if (!rawArgs) {
            NSMutableDictionary *rest = [arguments mutableCopy];
            [rest removeObjectForKey:@"cmd"];
            [rest removeObjectForKey:@"args"];
            [rest removeObjectForKey:@"args_array"];
            rawArgs = rest.count ? rest : nil;
        }
        uint64_t startNs = KREMCPNowNs();
        id result = NSNull.null;
        NSString *exceptionText = nil;
        @try {
            result = KREH5GGCall(cmd, rawArgs) ?: NSNull.null;
        } @catch (NSException *ex) {
            exceptionText = [NSString stringWithFormat:@"%@: %@", ex.name,
                ex.reason ?: @""];
            result = NSNull.null;
        }
        double elapsedMs = (double)(KREMCPNowNs() - startNs) / 1e6;
        NSString *lastError = KREH5GGLatestError() ?: @"";
        if (!lastError.length && exceptionText.length) lastError = exceptionText;
        BOOL ok = lastError.length == 0 ? YES : NO;
        NSMutableDictionary *out = [@{
            @"ok": @(ok),
            @"cmd": cmd,
            @"result": result,
            @"lastError": lastError,
            @"elapsed_ms": @(elapsedMs),
            @"write_enabled": @(KREWriteAccessEnabled() ? YES : NO),
            @"attached_pid": @(KREAttachedPID()),
            @"attached_name": KREAttachedName() ?: @"",
        } mutableCopy];
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] mcp bridge_call cmd=%@ ok=%d ms=%.1f lastError=%@",
            KREMCPOneLine(cmd, 80), ok ? 1 : 0, elapsedMs,
            lastError.length ? KREMCPOneLine(lastError, 200) : @"none"]);
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"h5gg_script_put"]) {
        NSString *name = KREMCPStringArg(arguments, @"name");
        id contentValue = arguments[@"content"];
        if (![contentValue isKindOfClass:NSString.class]) {
            return KREMCPText(@"h5gg_script_put: missing required string argument 'content'",
                              YES);
        }
        if (!name.length) {
            return KREMCPText(@"h5gg_script_put: missing required argument 'name'", YES);
        }
        NSString *error = nil;
        NSDictionary<NSString *, id> *info = KREH5GGUIPutScript(name,
            (NSString *)contentValue, &error);
        if (!info) {
            return KREMCPText([NSString stringWithFormat:
                @"h5gg_script_put: %@", error ?: @"write failed"], YES);
        }
        if (KREHUDHTTPServerPort() == 0) KREHUDHTTPServerStart();
        NSString *base = KREHUDHTTPServerBaseURL();
        NSMutableDictionary *out = [info mutableCopy];
        out[@"ok"] = @YES;
        NSString *urlPath = out[@"url_path"] ?: @"";
        out[@"url"] = base.length ?
            [base stringByAppendingString:urlPath] : urlPath;
        out[@"scripts_url"] = base.length ?
            [base stringByAppendingString:@"/ui/scripts"] : @"";
        out[@"scripts_count"] = @([KREH5GGUIListScripts() count]);
        return KREMCPJSONResult(out, NO);
    }

    if ([toolName isEqualToString:@"h5gg_script_list"]) {
        if (KREHUDHTTPServerPort() == 0) KREHUDHTTPServerStart();
        NSDictionary<NSString *, id> *catalog =
            KREH5GGUIScriptCatalog(KREHUDHTTPServerPort());
        return KREMCPJSONResult(catalog, NO);
    }

    if ([toolName isEqualToString:@"h5gg_write_gate"]) {
        if (!KREMCPHasArg(arguments, @"enabled")) {
            return KREMCPText(@"h5gg_write_gate: missing required argument 'enabled'",
                              YES);
        }
        BOOL enabled = KREMCPBoolArg(arguments, @"enabled", NO);
        KRESetWriteAccess(enabled);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] mcp write_gate enabled=%d read_only=%d",
            enabled ? 1 : 0, enabled ? 0 : 1]);
        NSDictionary *out = @{
            @"ok": @YES,
            @"write_enabled": @(KREWriteAccessEnabled() ? YES : NO),
            @"read_only": @(KREWriteAccessEnabled() ? NO : YES),
            @"attached_pid": @(KREAttachedPID()),
            @"attached_name": KREAttachedName() ?: @"",
            @"note": enabled ?
                @"process memory writes (h5gg setValue/editAll) are now allowed; call h5gg_write_gate enabled=false when done" :
                @"read-only mode restored (setValue/editAll are refused)",
        };
        return KREMCPJSONResult(out, NO);
    }

    if ([toolName isEqualToString:@"h5gg_overlay_start"]) {
        NSString *page = KREMCPStringArg(arguments, @"page") ?: @"index";
        NSString *pageLower = page.lowercaseString;
        NSString *name = KREMCPStringArg(arguments, @"name");
        BOOL light = KREMCPLightArg(arguments, @"light", NO);
        BOOL holdSession = KREMCPBoolArg(arguments, @"keep_session", NO);
        NSInteger defaultAuto =
            ([pageLower isEqualToString:@"hud"] && !holdSession) ? 300 : 0;
        NSInteger autoHide = KREMCPIntegerArg(arguments, @"auto_hide_sec",
                                              defaultAuto);
        if (autoHide < 0) autoHide = 0;
        if (autoHide > 86400) autoHide = 86400;
        NSString *lang = KREMCPStringArg(arguments, @"lang") ?: @"ja";
        NSString *targetName = KREMCPStringArg(arguments, @"target") ?:
            KREMCPStringArg(arguments, @"proc") ?: @"Game";
        BOOL interactiveMenu = [pageLower isEqualToString:@"menu"];
        NSMutableDictionary<NSString *, NSString *> *extra =
            [NSMutableDictionary dictionary];
        for (NSString *key in @[@"proc", @"pid", @"value", @"type", @"low",
                                @"high", @"tolerance", @"attach_by_name",
                                @"target"]) {
            NSString *value = KREMCPStringArg(arguments, key);
            if (value.length) extra[key] = value;
        }
        NSString *error = nil;
        NSString *path = nil;
        if (interactiveMenu) {
            if (name.length) {
                path = KREH5GGUIOverlayPath(@"menu", name, light,
                    (double)autoHide, lang, nil, &error);
            } else {
                NSMutableDictionary<NSString *, NSString *> *menuExtra =
                    [NSMutableDictionary dictionary];
                menuExtra[@"mode"] = @"menu";
                menuExtra[@"target"] = targetName;
                path = KREH5GGUIOverlayPath(@"index", nil, light,
                    (double)autoHide, lang, menuExtra, &error);
            }
        } else {
            path = KREH5GGUIOverlayPath(page, name, light,
                (double)autoHide, lang, extra.count ? extra : nil, &error);
        }
        if (!path.length) {
            return KREMCPText([NSString stringWithFormat:
                @"h5gg_overlay_start: %@", error ?: @"invalid page"], YES);
        }
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"h5gg_overlay_start: kernel session is not ready; call run_exploit first (after stop_exploit re-run run_exploit)",
                YES);
        }
        if (KREMCPDuoSessionActive()) {
            return KREMCPText(
                @"h5gg_overlay_start: a Duo session is already active/held; call h5gg_overlay_stop, hosted_window_stop, duo_stop or stop_exploit first",
                YES);
        }
        if (TerminusDuoSessionUsedUp()) {
            return KREMCPText(
                @"h5gg_overlay_start: Duo session already used up in this app process (usedUp=1); force-quit and reopen the app, run run_exploit, then retry",
                YES);
        }
        KREMCPSRunOnMainSync(^id{
            KREMinimalAudioKeepAliveStart();
            return nil;
        });
        if (KREHUDHTTPServerPort() == 0) KREHUDHTTPServerStart();
        if (KREHUDHTTPServerPort() == 0) {
            return KREMCPText(
                @"h5gg_overlay_start: loopback HTTP server is not listening (127.0.0.1:18765..18784 unavailable); no Duo session was opened",
                YES);
        }
        __block NSDictionary *result = nil;
        if (interactiveMenu) {
            result = KREMCPSRunOnWorkQueue(^id{
                return KRECyanideMinimalSpringBoardInteractiveMenu(
                    path, targetName, light, holdSession, (double)autoHide);
            });
        } else {
            result = KREMCPSRunOnWorkQueue(^id{
                return KRECyanideMinimalSpringBoardH5GGOverlay(path, pageLower,
                                                             light, holdSession,
                                                             (double)autoHide);
            });
        }
        result = result ?: @{@"ok": @NO,
                             @"error": @"h5gg_overlay_start returned nil"};
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithDictionary:
            KREMCPResultWithLogTail(result, 200)];
        NSString *base = KREHUDHTTPServerBaseURL();
        out[@"page"] = pageLower;
        out[@"mode"] = interactiveMenu ? @"interactive-floating-menu" :
                                         @"passive-overlay";
        out[@"target"] = targetName;
        out[@"path"] = path;
        out[@"loopback_base"] = base;
        out[@"overlay_url"] = base.length ?
            [base stringByAppendingString:path] : path;
        out[@"light"] = @(light);
        out[@"keep_session"] = @(holdSession);
        out[@"auto_hide_sec"] = @(autoHide);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] mcp overlay_start page=%@ mode=%@ target=%@ path=%@ ok=%d url=%@",
            pageLower, out[@"mode"], targetName, path, ok ? 1 : 0,
            out[@"overlay_url"]]);
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"h5gg_overlay_stop"]) {
        if (KREMCPDuoSessionActive()) {
            __block NSDictionary *stopResult = nil;
            stopResult = KREMCPSRunOnWorkQueue(^id{
                return KRECyanideMinimalHostedWindowStopSession();
            });
            stopResult = stopResult ?: @{@"ok": @NO,
                                         @"error": @"stop returned nil"};
            BOOL ok = [stopResult[@"ok"] boolValue] ? YES : NO;
            NSMutableDictionary *out =
                [NSMutableDictionary dictionaryWithDictionary:
                    KREMCPResultWithLogTail(stopResult, 140)];
            out[@"mode"] = @"held-session-cleanup";
            return KREMCPJSONResult(out, !ok);
        }
        if (!KREMCPKernelReadyCheap()) {
            return KREMCPText(
                @"h5gg_overlay_stop: kernel session is not ready; call run_exploit first",
                YES);
        }
        if (TerminusDuoSessionUsedUp()) {
            return KREMCPText(
                @"h5gg_overlay_stop: no held session and the one Duo session of this app process is already used up (usedUp=1); force-quit and reopen the app, run run_exploit, then cleanup_old_hud / h5gg_overlay_stop, or respring/reboot",
                YES);
        }
        __block NSDictionary *result = nil;
        result = KREMCPSRunOnWorkQueue(^id{
            return KRECyanideMinimalSpringBoardHUDCleanup();
        });
        result = result ?: @{@"ok": @NO,
                             @"error": @"cleanup returned nil"};
        BOOL ok = [result[@"ok"] boolValue] ? YES : NO;
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithDictionary:
            KREMCPResultWithLogTail(result, 160)];
        out[@"mode"] = @"fresh-session-cleanup";
        return KREMCPJSONResult(out, !ok);
    }

    if ([toolName isEqualToString:@"eval_js"]) {
        NSString *code = KREMCPStringArg(arguments, @"code");
        if (!code) code = KREMCPStringArg(arguments, @"js");
        if (!code) code = KREMCPStringArg(arguments, @"script");
        if (![code isKindOfClass:NSString.class] || code.length == 0) {
            return KREMCPText(@"eval_js: missing required argument 'code'", YES);
        }
        NSInteger timeoutMs = KREMCPIntegerArg(arguments, @"timeout_ms", 15000);
        __block NSDictionary *payload = nil;
        payload = KREMCPSRunOnWorkQueue(^id{
            BOOL evalError = NO;
            return KREMCPEvalJavaScript(code, timeoutMs, &evalError);
        });
        payload = payload ?: @{@"ok": @NO, @"error": @"eval_js returned nil"};
        BOOL ok = [payload[@"ok"] boolValue] ? YES : NO;
        NSString *text = KREMCPJSONString(payload) ?: @"{}";
        return KREMCPText(text, !ok);
    }

    return KREMCPText([NSString stringWithFormat:@"unknown tool: %@", toolName],
                      YES);
}

NSDictionary<NSString *, id> *KREMCPHandleTool(
    NSString *toolName, NSDictionary<NSString *, id> *arguments,
    BOOL *isErrorOut) {
    if (isErrorOut) *isErrorOut = NO;
    if (![toolName isKindOfClass:NSString.class] || toolName.length == 0) {
        if (isErrorOut) *isErrorOut = YES;
        return KREMCPText(@"tools/call: missing tool name", YES);
    }
    if (![arguments isKindOfClass:NSDictionary.class]) arguments = @{};
    uint64_t startNs = KREMCPNowNs();
    NSString *argSummary = KREMCPArgSummary(arguments);
    BOOL serialized = !([toolName isEqualToString:@"engine_status"] ||
                        [toolName isEqualToString:@"get_logs"] ||
                        [toolName isEqualToString:@"duo_status"] ||
                        [toolName isEqualToString:@"hud_http_status"]);
    NSRecursiveLock *lock = KREMCPToolLock();
    if (serialized) [lock lock];
    if (serialized) {
        KREMCPLogFormat(@"tools/call begin name=%@ args=%@",
                        toolName, argSummary);
    }
    BOOL isError = NO;
    NSDictionary *result = nil;
    @try {
        result = KREMCPExecuteTool(toolName, arguments, &isError);
    } @catch (NSException *ex) {
        isError = YES;
        result = KREMCPText([NSString stringWithFormat:
            @"tool %@ raised NSException: %@", toolName,
            ex.reason ?: ex.name], YES);
    } @finally {
        if (serialized) [lock unlock];
    }
    double elapsedMs = (double)(KREMCPNowNs() - startNs) / 1e6;
    NSString *resultPreview = @"";
    id content = result[@"content"];
    if ([content isKindOfClass:NSArray.class] && [content count] > 0) {
        id first = [content objectAtIndex:0];
        if ([first isKindOfClass:NSDictionary.class] &&
            [[first objectForKey:@"text"] isKindOfClass:NSString.class]) {
            resultPreview = KREMCPOneLine([first objectForKey:@"text"], 400);
        }
    }
    KREMCPLogFormat(
        @"tools/call name=%@ args=%@ -> %@ elapsed_ms=%.1f result=\"%@\"",
        toolName, argSummary, isError ? @"error" : @"ok", elapsedMs,
        resultPreview);
    if (isErrorOut) *isErrorOut = isError;
    return result ?: KREMCPText(@"tool returned nil", YES);
}

#pragma mark - JSON-RPC 2.0

NSString * _Nullable KREHandleMCPJSONRPC(NSString *body) {
    NSData *data = [body dataUsingEncoding:NSUTF8StringEncoding];
    NSError *parseError = nil;
    id object = data ? [NSJSONSerialization JSONObjectWithData:data
                                                       options:0
                                                         error:&parseError]
                     : nil;
    if (!object) {
        return KREMCPJSONString(@{
            @"jsonrpc": @"2.0",
            @"id": NSNull.null,
            @"error": @{@"code": @-32700, @"message": @"Parse error"},
        });
    }
    if (![object isKindOfClass:NSDictionary.class]) {
        return KREMCPJSONString(@{
            @"jsonrpc": @"2.0",
            @"id": NSNull.null,
            @"error": @{@"code": @-32600, @"message": @"Invalid Request"},
        });
    }
    NSDictionary *request = object;
    BOOL hasID = request[@"id"] != nil;
    id requestID = hasID ? request[@"id"] : NSNull.null;
    NSString *method = [request[@"method"] isKindOfClass:NSString.class]
        ? request[@"method"] : nil;
    id params = request[@"params"];
    if (!method || !([request[@"jsonrpc"] isEqual:@"2.0"])) {
        if (!hasID) return nil;
        return KREMCPJSONString(@{
            @"jsonrpc": @"2.0",
            @"id": requestID,
            @"error": @{@"code": @-32600, @"message": @"Invalid Request"},
        });
    }
    // Notifications (notifications/initialized, etc.) get HTTP 204.
    if ([method hasPrefix:@"notifications/"] || !hasID) {
        return nil;
    }

    id result = nil;
    NSDictionary *errorObject = nil;
    if ([method isEqualToString:@"initialize"]) {
        NSString *protocol = @"2025-06-18";
        NSString *clientName = @"?";
        if ([params isKindOfClass:NSDictionary.class]) {
            if ([params[@"protocolVersion"] isKindOfClass:NSString.class]) {
                protocol = params[@"protocolVersion"];
            }
            id clientInfo = params[@"clientInfo"];
            if ([clientInfo isKindOfClass:NSDictionary.class] &&
                [clientInfo[@"name"] isKindOfClass:NSString.class]) {
                clientName = clientInfo[@"name"];
            }
        }
        KREMCPLogFormat(@"rpc initialize client=%@ protocol=%@",
                        KREMCPOneLine(clientName, 80), protocol);
        result = @{
            @"protocolVersion": protocol,
            @"capabilities": @{@"tools": @{}},
            @"serverInfo": @{
                @"name": @"krw-tweak-poc-cyanide-mcp",
                @"version": @"mcp-eval-1",
            },
            @"instructions":
                @"KRW Tweak PoC (Cyanide beta-7 minimal + MCP eval bridge). "
                @"Workflow: run_exploit (kernel_session_start) -> duo_init_hold "
                @"(opens and holds the SpringBoard Duo session with the live "
                @"pump ON) -> eval_js (krw.*/app.*/sb.*) -> get_logs -> "
                @"duo_stop -> stop_exploit. One Duo session per app process: "
                @"after duo_stop / stop_exploit force-quit and reopen the app "
                @"to get a fresh session. sb.* calls fail clearly without an "
                @"active Duo session or after usedUp. Logs are fsynced to "
                @"Documents/krw-engine.log (get_logs file=engine|hosted). "
                @"H5GG bridge (G1/G2): h5gg_script_put / h5gg_script_list "
                @"(Documents/scripts + bundled default_scripts, same as "
                @"GET /ui/scripts), h5gg_bridge_call (same handler as POST "
                @"/h5gg on 127.0.0.1:18765..18784: getProcList, "
                @"setTargetProc, getRangesList, searchNumber, getResults, "
                @"getValue, ...; read-only unless h5gg_write_gate enabled=true), "
                @"h5gg_overlay_start (SpringBoard transparent WKWebView "
                @"loadRequest of /ui/index.html | /ui/menu?name=... | "
                @"/ui/selftest.html | /ui/hud.html; C2 no-hold default) and "
                @"h5gg_overlay_stop. Memory tools share the same engine: "
                @"list_processes, attach, list_regions, read_memory, "
                @"write_memory (write gate), get_value, set_value (write gate), "
                @"scan_number, get_results, clear_results; engine_status "
                @"includes target/scan state.",
        };
    } else if ([method isEqualToString:@"ping"]) {
        result = @{};
    } else if ([method isEqualToString:@"tools/list"]) {
        result = @{@"tools": KREMCPToolDefinitions()};
    } else if ([method isEqualToString:@"tools/call"]) {
        if (![params isKindOfClass:NSDictionary.class] ||
            ![params[@"name"] isKindOfClass:NSString.class]) {
            errorObject = @{@"code": @-32602,
                            @"message": @"Invalid params: expected {name, arguments}"};
        } else {
            NSString *toolName = params[@"name"];
            NSDictionary *arguments =
                [params[@"arguments"] isKindOfClass:NSDictionary.class]
                    ? params[@"arguments"] : @{};
            BOOL toolError = NO;
            NSDictionary *toolResult = KREMCPHandleTool(toolName, arguments,
                                                        &toolError);
            result = toolResult;
        }
    } else {
        errorObject = @{
            @"code": @-32601,
            @"message": [NSString stringWithFormat:@"Method not found: %@",
                         method],
        };
    }
    if (errorObject) {
        return KREMCPJSONString(@{
            @"jsonrpc": @"2.0",
            @"id": requestID,
            @"error": errorObject,
        });
    }
    return KREMCPJSONString(@{
        @"jsonrpc": @"2.0",
        @"id": requestID,
        @"result": result ?: @{},
    });
}

#pragma mark - HTTP server

static int KREMCPWriteAll(int fd, const void *buffer, size_t length) {
    const uint8_t *bytes = buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t written = send(fd, bytes + done, length - done, 0);
        if (written < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (written == 0) return -1;
        done += (size_t)written;
    }
    return 0;
}

static BOOL KREMCPTokensEqual(NSString *expected, NSString *provided) {
    if (!expected.length || !provided.length) return NO;
    NSData *a = [expected dataUsingEncoding:NSUTF8StringEncoding];
    NSData *b = [provided dataUsingEncoding:NSUTF8StringEncoding];
    if (!a || !b || a.length != b.length) return NO;
    const uint8_t *ab = a.bytes;
    const uint8_t *bb = b.bytes;
    uint8_t diff = 0;
    for (NSUInteger i = 0; i < a.length; i++) diff |= (uint8_t)(ab[i] ^ bb[i]);
    return diff == 0;
}

static NSString *KREMCPPeerDescription(int client) {
    struct sockaddr_storage storage;
    socklen_t length = sizeof(storage);
    if (getpeername(client, (struct sockaddr *)&storage, &length) != 0) {
        return @"?";
    }
    char host[INET6_ADDRSTRLEN] = {0};
    int port = 0;
    if (storage.ss_family == AF_INET) {
        struct sockaddr_in *addr = (struct sockaddr_in *)&storage;
        inet_ntop(AF_INET, &addr->sin_addr, host, sizeof(host));
        port = ntohs(addr->sin_port);
    } else if (storage.ss_family == AF_INET6) {
        struct sockaddr_in6 *addr = (struct sockaddr_in6 *)&storage;
        inet_ntop(AF_INET6, &addr->sin6_addr, host, sizeof(host));
        port = ntohs(addr->sin6_port);
    }
    return host[0] ? [NSString stringWithFormat:@"%s:%d", host, port] : @"?";
}

typedef struct {
    void *server;  // KREMCPServer retained via __bridge_retained
    int fd;
} KREMCPClientContext;

typedef struct {
    void *server;  // KREMCPServer retained via __bridge_retained
    int fd;
    uint64_t generation;
} KREMCPAcceptArgs;

static void *KREMCPClientThread(void *arg) {
    @autoreleasepool {
        KREMCPClientContext *context = (KREMCPClientContext *)arg;
        if (!context) return NULL;
        KREMCPServer *server =
            (__bridge_transfer KREMCPServer *)context->server;
        int client = context->fd;
        free(context);
        @try {
            [server handleClient:client];
        } @catch (NSException *ex) {
            KREMCPLogFormat(@"client thread exception: %@", ex.reason ?: ex.name);
        }
        close(client);
        (void)server;
    }
    return NULL;
}

static void *KREMCPAcceptThread(void *arg) {
    @autoreleasepool {
        KREMCPAcceptArgs *acceptContext = (KREMCPAcceptArgs *)arg;
        if (!acceptContext) return NULL;
        KREMCPServer *server =
            (__bridge_transfer KREMCPServer *)acceptContext->server;
        int fd = acceptContext->fd;
        NSUInteger generation = (NSUInteger)acceptContext->generation;
        free(acceptContext);
        [server acceptLoopWithFD:fd generation:generation];
        (void)server;
    }
    return NULL;
}

@implementation KREMCPServer

+ (instancetype)sharedServer {
    static KREMCPServer *server = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        server = [[KREMCPServer alloc] init];
    });
    return server;
}

+ (instancetype)shared {
    return [self sharedServer];
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _stateLock = [NSLock new];
        self.listenFD = -1;
        self.port = kKREMCPDefaultPort;
        uint8_t randomBytes[16] = {0};
        arc4random_buf(randomBytes, sizeof(randomBytes));
        NSMutableString *token = [NSMutableString stringWithCapacity:32];
        for (int i = 0; i < 16; ++i) {
            [token appendFormat:@"%02x", randomBytes[i]];
        }
        self.token = token;
    }
    return self;
}

+ (NSString *)localIPv4Address {
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) != 0 || !interfaces) return @"127.0.0.1";
    NSString *fallback = nil;
    NSString *preferred = nil;
    for (struct ifaddrs *entry = interfaces; entry; entry = entry->ifa_next) {
        if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET) continue;
        if ((entry->ifa_flags & IFF_LOOPBACK) != 0) continue;
        if ((entry->ifa_flags & IFF_UP) == 0) continue;
        char address[INET_ADDRSTRLEN] = {0};
        struct sockaddr_in *socketAddress =
            (struct sockaddr_in *)entry->ifa_addr;
        if (!inet_ntop(AF_INET, &socketAddress->sin_addr, address,
                       sizeof(address))) continue;
        NSString *text = [NSString stringWithUTF8String:address];
        if (!text.length) continue;
        if (strcmp(entry->ifa_name, "en0") == 0) {
            preferred = text;
            break;
        }
        if (!fallback) fallback = text;
    }
    freeifaddrs(interfaces);
    return preferred ?: fallback ?: @"127.0.0.1";
}

- (NSString *)endpointURL {
    uint16_t port = self.port ? self.port : kKREMCPDefaultPort;
    return [NSString stringWithFormat:@"http://%@:%u/mcp",
        [KREMCPServer localIPv4Address], (unsigned)port];
}

- (BOOL)startOnPort:(uint16_t)port error:(NSString **)error {
    if (error) *error = nil;
    [self.stateLock lock];
    if (self.running) {
        if (error) *error = @"MCP server is already running";
        [self.stateLock unlock];
        return NO;
    }
    uint16_t requestedPort = port ? port : kKREMCPDefaultPort;
    int fd = -1;
    uint16_t boundPort = 0;
    BOOL usedFallback = NO;
    for (int attempt = 0; attempt < 2; attempt++) {
        uint16_t tryPort = attempt == 0 ? requestedPort : 0;
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            if (error) *error = [NSString stringWithFormat:
                @"socket() failed: %s", strerror(errno)];
            [self.stateLock unlock];
            return NO;
        }
        int reuse = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        struct sockaddr_in address = {0};
        address.sin_len = sizeof(address);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        address.sin_port = htons(tryPort);
        if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
            int bindError = errno;
            close(fd);
            fd = -1;
            if (attempt == 0 && (bindError == EADDRINUSE || bindError == EACCES)) {
                usedFallback = YES;
                continue;
            }
            if (error) *error = [NSString stringWithFormat:
                @"bind(%u) failed: %s", (unsigned)requestedPort,
                strerror(bindError)];
            [self.stateLock unlock];
            return NO;
        }
        if (listen(fd, 16) != 0) {
            if (error) *error = [NSString stringWithFormat:
                @"listen() failed: %s", strerror(errno)];
            close(fd);
            [self.stateLock unlock];
            return NO;
        }
        struct sockaddr_in actual = {0};
        socklen_t actualLength = sizeof(actual);
        if (getsockname(fd, (struct sockaddr *)&actual, &actualLength) == 0) {
            boundPort = ntohs(actual.sin_port);
        } else {
            boundPort = tryPort;
        }
        break;
    }
    if (fd < 0 || boundPort == 0) {
        if (error) *error = @"unable to bind MCP listen socket";
        if (fd >= 0) close(fd);
        [self.stateLock unlock];
        return NO;
    }
    self.listenFD = fd;
    self.generation = self.generation + 1;
    self.port = boundPort;
    self.running = YES;
    KREMCPAcceptArgs *acceptArgs = calloc(1, sizeof(*acceptArgs));
    if (!acceptArgs) {
        if (error) *error = @"out of memory for accept args";
        self.running = NO;
        self.listenFD = -1;
        close(fd);
        [self.stateLock unlock];
        return NO;
    }
    acceptArgs->server = (__bridge_retained void *)self;
    acceptArgs->fd = fd;
    acceptArgs->generation = (uint64_t)self.generation;
    pthread_t acceptThread;
    pthread_attr_t attributes;
    pthread_attr_init(&attributes);
    pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
    int created = pthread_create(&acceptThread, &attributes,
                                 KREMCPAcceptThread,
                                 acceptArgs);
    pthread_attr_destroy(&attributes);
    if (created != 0) {
        if (error) *error = [NSString stringWithFormat:
            @"pthread_create failed: %d", created];
        id released = (__bridge_transfer id)acceptArgs->server;
        (void)released;
        free(acceptArgs);
        self.running = NO;
        close(fd);
        self.listenFD = -1;
        [self.stateLock unlock];
        return NO;
    }
    NSString *endpoint = self.endpointURL;
    NSString *token = self.token;
    [self.stateLock unlock];

    KREMCPLogFormat(
        @"server listening on 0.0.0.0:%u endpoint=%@ bind=%u%s token=%@ auth=\"Authorization: Bearer <token>\" or \"X-API-Key: <token>\"",
        (unsigned)boundPort, endpoint, (unsigned)requestedPort,
        usedFallback ? " (fallback ephemeral port)" : "", token);
    KREMCPLogFormat(
        @"tools: engine_status, get_logs, run_exploit, stop_exploit, duo_init_hold, duo_stop, duo_status, hosted_window_start, hosted_window_stop, test_a, test_b, eval_js");
    return YES;
}

- (void)stop {
    [self.stateLock lock];
    BOOL wasRunning = self.running;
    self.running = NO;
    int fd = self.listenFD;
    self.listenFD = -1;
    self.generation = self.generation + 1;
    [self.stateLock unlock];
    if (fd >= 0) {
        shutdown(fd, SHUT_RDWR);
        close(fd);
    }
    if (wasRunning) KREMCPLog(@"server stopped");
}

- (void)acceptLoopWithFD:(int)listenFD generation:(NSUInteger)generation {
    for (;;) {
        @autoreleasepool {
            [self.stateLock lock];
            BOOL running = self.running;
            NSUInteger current = self.generation;
            [self.stateLock unlock];
            if (!running || current != generation || listenFD < 0) break;
            struct sockaddr_in clientAddress = {0};
            socklen_t clientLength = sizeof(clientAddress);
            int client = accept(listenFD, (struct sockaddr *)&clientAddress,
                                &clientLength);
            if (client < 0) {
                if (errno == EINTR) continue;
                [self.stateLock lock];
                running = self.running && self.generation == generation;
                [self.stateLock unlock];
                if (!running) break;
                usleep(50000);
                continue;
            }
            struct timeval receiveTimeout = {.tv_sec = 15, .tv_usec = 0};
            struct timeval sendTimeout = {.tv_sec = 300, .tv_usec = 0};
            int noSigPipe = 1;
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe,
                       sizeof(noSigPipe));
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &receiveTimeout,
                       sizeof(receiveTimeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout,
                       sizeof(sendTimeout));
            KREMCPClientContext *context = calloc(1, sizeof(*context));
            if (!context) {
                close(client);
                continue;
            }
            context->server = (__bridge_retained void *)self;
            context->fd = client;
            pthread_attr_t attributes;
            pthread_attr_init(&attributes);
            pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
            pthread_t thread;
            int created = pthread_create(&thread, &attributes,
                                         KREMCPClientThread, context);
            pthread_attr_destroy(&attributes);
            if (created != 0) {
                id released = (__bridge_transfer id)context->server;
                (void)released;
                free(context);
                close(client);
                usleep(10000);
            }
        }
    }
}

- (void)sendResponse:(int)client status:(int)status reason:(NSString *)reason
         contentType:(NSString *)contentType body:(NSData *)body
      extraHeaders:(NSString *)extraHeaders {
    NSData *bodyData = body ?: [NSData data];
    NSMutableString *headers = [NSMutableString stringWithFormat:
        @"HTTP/1.1 %d %@\r\nContent-Length: %lu\r\nConnection: close\r\n",
        status, reason, (unsigned long)bodyData.length];
    if (contentType.length) {
        [headers appendFormat:@"Content-Type: %@\r\n", contentType];
    }
    if (extraHeaders.length) [headers appendString:extraHeaders];
    [headers appendString:@"\r\n"];
    NSData *headerData = [headers dataUsingEncoding:NSUTF8StringEncoding];
    KREMCPWriteAll(client, headerData.bytes, headerData.length);
    if (bodyData.length) KREMCPWriteAll(client, bodyData.bytes, bodyData.length);
}

- (void)handleClient:(int)client {
    NSMutableData *requestData = [NSMutableData data];
    uint8_t buffer[4096];
    NSData *headerTerminator = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
    NSRange headerRange = NSMakeRange(NSNotFound, 0);
    while (requestData.length <= kKREMCPMaxHeaderBytes) {
        ssize_t received = recv(client, buffer, sizeof(buffer), 0);
        if (received <= 0) return;
        [requestData appendBytes:buffer length:(NSUInteger)received];
        headerRange = [requestData rangeOfData:headerTerminator
                                       options:0
                                         range:NSMakeRange(0, requestData.length)];
        if (headerRange.location != NSNotFound) break;
    }
    if (headerRange.location == NSNotFound) {
        NSData *body = [@"{\"error\":\"bad request\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:400 reason:@"Bad Request"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:nil];
        return;
    }
    NSData *headerData = [requestData subdataWithRange:
        NSMakeRange(0, headerRange.location)];
    NSString *headerText = [[NSString alloc] initWithData:headerData
                                                 encoding:NSUTF8StringEncoding];
    if (!headerText) {
        headerText = [[NSString alloc] initWithData:headerData
                                           encoding:NSISOLatin1StringEncoding];
    }
    NSArray<NSString *> *lines = [headerText componentsSeparatedByString:@"\r\n"];
    if (lines.count == 0) {
        NSData *body = [@"{\"error\":\"bad request\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:400 reason:@"Bad Request"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:nil];
        return;
    }
    NSArray<NSString *> *requestLine = [lines[0] componentsSeparatedByString:@" "];
    if (requestLine.count < 2) {
        NSData *body = [@"{\"error\":\"bad request\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:400 reason:@"Bad Request"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:nil];
        return;
    }
    NSString *method = requestLine[0];
    NSString *fullPath = requestLine[1];
    NSString *path = fullPath;
    NSString *queryString = @"";
    NSRange queryRange = [path rangeOfString:@"?"];
    if (queryRange.location != NSNotFound) {
        queryString = [path substringFromIndex:queryRange.location + 1];
        path = [path substringToIndex:queryRange.location];
    }
    (void)queryString;
    NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
    for (NSUInteger i = 1; i < lines.count; ++i) {
        NSRange colon = [lines[i] rangeOfString:@":"];
        if (colon.location == NSNotFound) continue;
        NSString *key = [[[lines[i] substringToIndex:colon.location]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]
            lowercaseString];
        NSString *value = [[lines[i] substringFromIndex:colon.location + 1]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (key.length) headers[key] = value;
    }
    NSString *expectHeader = headers[@"expect"];
    if (expectHeader &&
        [expectHeader caseInsensitiveCompare:@"100-continue"] == NSOrderedSame) {
        const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
        KREMCPWriteAll(client, cont, strlen(cont));
    }
    NSUInteger contentLength = (NSUInteger)[headers[@"content-length"] integerValue];
    if (contentLength > kKREMCPMaxBodyBytes) {
        NSData *body = [@"{\"error\":\"payload too large\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:413 reason:@"Payload Too Large"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:nil];
        return;
    }
    NSUInteger bodyStart = headerRange.location + headerRange.length;
    NSMutableData *bodyData = [NSMutableData data];
    if (requestData.length > bodyStart) {
        [bodyData appendData:[requestData subdataWithRange:
            NSMakeRange(bodyStart, requestData.length - bodyStart)]];
    }
    while (bodyData.length < contentLength) {
        ssize_t received = recv(client, buffer,
            MIN(sizeof(buffer), contentLength - bodyData.length), 0);
        if (received <= 0) break;
        [bodyData appendBytes:buffer length:(NSUInteger)received];
    }
    if (bodyData.length > contentLength) {
        [bodyData setLength:contentLength];
    }
    NSString *peer = KREMCPPeerDescription(client);

    if ([method isEqualToString:@"OPTIONS"]) {
        [self sendResponse:client status:204 reason:@"No Content"
               contentType:nil body:[NSData data]
              extraHeaders:@"Allow: GET, POST, OPTIONS\r\n"];
        return;
    }

    // Authentication: Bearer token or X-API-Key.
    NSString *authorization = headers[@"authorization"];
    NSString *provided = nil;
    if ([authorization.lowercaseString hasPrefix:@"bearer "]) {
        provided = [authorization substringFromIndex:7];
        provided = [provided stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceCharacterSet]];
    }
    if (!provided.length) {
        provided = headers[@"x-api-key"];
        provided = [provided stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceCharacterSet]];
    }
    if (!KREMCPTokensEqual(self.token, provided)) {
        KREMCPLogFormat(@"http 401 %@ %@ from %@ (missing/invalid token)",
                        method, path, peer);
        NSData *body = [@"{\"error\":\"unauthorized\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:401 reason:@"Unauthorized"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:@"WWW-Authenticate: Bearer\r\n"];
        return;
    }

    if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/"]) {
        NSString *info = [NSString stringWithFormat:
            @"KRW Tweak PoC MCP server (mcp-eval-1)\n"
             "Endpoint: POST %@\n"
             "Auth: Authorization: Bearer <token> or X-API-Key: <token>\n"
             "Tools: engine_status, get_logs, run_exploit, stop_exploit, "
             "duo_init_hold, duo_stop, duo_status, hosted_window_start, "
             "hosted_window_stop, test_a, test_b, eval_js\n",
            self.endpointURL ?: @"/mcp"];
        NSData *body = [info dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:200 reason:@"OK"
               contentType:@"text/plain; charset=utf-8" body:body
              extraHeaders:@"Cache-Control: no-store\r\n"];
        return;
    }
    if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/mcp"]) {
        NSData *body = [@"{\"error\":\"use POST /mcp with JSON-RPC 2.0\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:405 reason:@"Method Not Allowed"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:@"Allow: POST, OPTIONS\r\n"];
        return;
    }
    if (![method isEqualToString:@"POST"] || ![path isEqualToString:@"/mcp"]) {
        NSData *body = [@"{\"error\":\"not found\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:404 reason:@"Not Found"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:nil];
        return;
    }
    NSString *requestBody = [[NSString alloc] initWithData:bodyData
                                                  encoding:NSUTF8StringEncoding];
    if (!requestBody) {
        NSData *body = [@"{\"error\":\"invalid utf-8\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:400 reason:@"Bad Request"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:nil];
        return;
    }
    uint64_t startNs = KREMCPNowNs();
    NSString *responseBody = nil;
    @try {
        responseBody = KREHandleMCPJSONRPC(requestBody);
    } @catch (NSException *exception) {
        KREMCPLogFormat(@"handler exception: %@", exception.reason ?: exception.name);
        responseBody = @"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}";
    }
    double elapsedMs = (double)(KREMCPNowNs() - startNs) / 1e6;
    if (!responseBody) {
        KREMCPLogFormat(@"http 204 POST /mcp from %@ bytes=%lu elapsed_ms=%.1f (notification)",
                        peer, (unsigned long)bodyData.length, elapsedMs);
        [self sendResponse:client status:204 reason:@"No Content"
               contentType:nil body:[NSData data]
              extraHeaders:@"Cache-Control: no-store\r\n"];
        return;
    }
    KREMCPLogFormat(@"http 200 POST /mcp from %@ bytes=%lu response_bytes=%lu elapsed_ms=%.1f",
                    peer, (unsigned long)bodyData.length,
                    (unsigned long)responseBody.length, elapsedMs);
    NSData *body = [responseBody dataUsingEncoding:NSUTF8StringEncoding];
    [self sendResponse:client status:200 reason:@"OK"
           contentType:@"application/json; charset=utf-8" body:body
          extraHeaders:@"Cache-Control: no-store\r\n"];
}

@end

#pragma mark - C accessors

KREMCPServer *KREMCPSharedServer(void) {
    return [KREMCPServer sharedServer];
}

NSString *KREMCPEndpointURLForPort(uint16_t port) {
    if (port == 0) port = kKREMCPDefaultPort;
    return [NSString stringWithFormat:@"http://%@:%u/mcp",
        [KREMCPServer localIPv4Address], (unsigned)port];
}

BOOL KREMCPServerAutoStart(void) {
    KREMCPServer *server = [KREMCPServer sharedServer];
    if (server.isRunning) return YES;
    NSString *error = nil;
    BOOL ok = [server startOnPort:kKREMCPDefaultPort error:&error];
    if (!ok) {
        KREMCPLogFormat(@"auto-start failed: %@", error ?: @"unknown error");
    }
    return ok;
}
