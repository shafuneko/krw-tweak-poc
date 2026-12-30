#import "krw_hud_http_server.h"
#import "cyanide_minimal.h"

#import <arpa/inet.h>
#import <dispatch/dispatch.h>
#import <errno.h>
#import <netinet/in.h>
#import <stdio.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <unistd.h>

static int gListenFD = -1;
static unsigned short gPort = 0;
static dispatch_queue_t gServerQueue = nil;
static NSLock *gStatusLock = nil;
static unsigned long long gReadyCount = 0;
static unsigned long long gTickCount = 0;
static unsigned long long gHideCount = 0;
static unsigned long long gRequestCount = 0;
static NSString *gLastReady = @"";
static NSString *gLastTick = @"";
static NSString *gLastHide = @"";
static NSString *gLastRoute = @"";
static NSString *gLastTickTimestamp = @"";

static NSString *KREHUDTrim(NSString *value, NSUInteger maxLen) {
    if (!value) return @"";
    if (value.length <= maxLen) return value;
    return [[value substringToIndex:maxLen] stringByAppendingString:@"..."];
}

static void KREHUDHandleRequest(const char *rawRequest, ssize_t length) {
    if (!rawRequest || length <= 0) return;
    char request[4096];
    size_t copyLen = (size_t)length;
    if (copyLen >= sizeof(request)) copyLen = sizeof(request) - 1;
    memcpy(request, rawRequest, copyLen);
    request[copyLen] = '\0';
    char method[16] = {0};
    char target[2048] = {0};
    if (sscanf(request, "%15s %2047s", method, target) != 2) return;
    NSString *targetStr = [NSString stringWithUTF8String:target] ?: @"";
    NSString *route = targetStr;
    NSString *query = @"";
    NSRange question = [targetStr rangeOfString:@"?"];
    if (question.location != NSNotFound) {
        route = [targetStr substringToIndex:question.location];
        query = [targetStr substringFromIndex:question.location + 1];
    }
    NSString *trimmedQuery = KREHUDTrim(query, 220);
    NSString *timestamp = @"";
    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"HH:mm:ss";
    timestamp = [formatter stringFromDate:[NSDate date]] ?: @"";

    unsigned long long readyNow = 0, tickNow = 0, hideNow = 0, reqNow = 0;
    [gStatusLock lock];
    gRequestCount++;
    reqNow = gRequestCount;
    gLastRoute = route ?: @"";
    if ([route isEqualToString:@"/ready"]) {
        gReadyCount++;
        readyNow = gReadyCount;
        gLastReady = trimmedQuery;
    } else if ([route isEqualToString:@"/tick"]) {
        gTickCount++;
        tickNow = gTickCount;
        gLastTick = trimmedQuery;
        gLastTickTimestamp = timestamp;
    } else if ([route isEqualToString:@"/hide"]) {
        gHideCount++;
        hideNow = gHideCount;
        gLastHide = trimmedQuery;
    }
    [gStatusLock unlock];

    if ([route isEqualToString:@"/ready"]) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hudhttp] READY #%llu method=%s route=%@ query=%@ (WebContent JS executed and reached app loopback server)",
            readyNow, method, route, trimmedQuery]);
    } else if ([route isEqualToString:@"/tick"]) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hudhttp] TICK #%llu method=%s route=%@ query=%@ (WebContent JS still running)",
            tickNow, method, route, trimmedQuery]);
    } else if ([route isEqualToString:@"/hide"]) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hudhttp] HIDE #%llu method=%s route=%@ query=%@ (HTML auto-clear fired; body transparent)",
            hideNow, method, route, trimmedQuery]);
    } else {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hudhttp] REQUEST #%llu method=%s route=%@ query=%@",
            reqNow, method, route, trimmedQuery]);
    }
}

static void KREHUDAcceptLoop(void) {
    while (gListenFD >= 0) {
        int clientFD = accept(gListenFD, NULL, NULL);
        if (clientFD < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval timeout;
        timeout.tv_sec = 1;
        timeout.tv_usec = 0;
        setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   sizeof(timeout));
        char buffer[4096];
        ssize_t n = recv(clientFD, buffer, sizeof(buffer) - 1, 0);
        if (n > 0) {
            buffer[n] = '\0';
            KREHUDHandleRequest(buffer, n);
        }
        const char *response =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 2\r\n"
            "Connection: close\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Cache-Control: no-store\r\n"
            "\r\n"
            "OK";
        (void)send(clientFD, response, strlen(response), 0);
        close(clientFD);
    }
}

void KREHUDHTTPServerStart(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gStatusLock = [[NSLock alloc] init];
        gServerQueue = dispatch_queue_create("krw.hud.http",
                                             DISPATCH_QUEUE_SERIAL);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hudhttp] socket() failed errno=%d", errno]);
            return;
        }
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        unsigned short chosen = 0;
        for (unsigned short candidate = 18765; candidate < 18785; candidate++) {
            addr.sin_port = htons(candidate);
            if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                chosen = candidate;
                break;
            }
        }
        if (chosen == 0) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hudhttp] bind 127.0.0.1:18765..18784 failed errno=%d",
                errno]);
            close(fd);
            return;
        }
        if (listen(fd, 16) != 0) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hudhttp] listen failed errno=%d", errno]);
            close(fd);
            return;
        }
        socklen_t len = sizeof(addr);
        if (getsockname(fd, (struct sockaddr *)&addr, &len) == 0) {
            chosen = ntohs(addr.sin_port);
        }
        gListenFD = fd;
        gPort = chosen;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hudhttp] listening 127.0.0.1:%u (loopback HUD ready/tick beacons)",
            (unsigned)gPort]);
        dispatch_async(gServerQueue, ^{
            KREHUDAcceptLoop();
        });
    });
}

unsigned short KREHUDHTTPServerPort(void) {
    return gPort;
}

NSDictionary<NSString *, id> *KREHUDHTTPServerStatus(void) {
    NSMutableDictionary<NSString *, id> *status =
        [NSMutableDictionary dictionary];
    if (!gStatusLock) {
        status[@"started"] = @NO;
        status[@"port"] = @0;
        return status;
    }
    [gStatusLock lock];
    status[@"started"] = @(gListenFD >= 0 ? YES : NO);
    status[@"port"] = @(gPort);
    status[@"ready_count"] = @(gReadyCount);
    status[@"tick_count"] = @(gTickCount);
    status[@"hide_count"] = @(gHideCount);
    status[@"request_count"] = @(gRequestCount);
    status[@"last_route"] = gLastRoute ?: @"";
    status[@"last_ready"] = gLastReady ?: @"";
    status[@"last_tick"] = gLastTick ?: @"";
    status[@"last_hide"] = gLastHide ?: @"";
    status[@"last_tick_time"] = gLastTickTimestamp ?: @"";
    [gStatusLock unlock];
    return status;
}

NSString *KREHUDHTTPServerStatusText(void) {
    NSDictionary<NSString *, id> *status = KREHUDHTTPServerStatus();
    if (![status[@"started"] boolValue]) {
        return @"not started";
    }
    return [NSString stringWithFormat:
        @"port=%u ready=%@ ticks=%@ hides=%@ last_tick=%@ (last @%@)",
        (unsigned)[status[@"port"] unsignedIntValue],
        status[@"ready_count"], status[@"tick_count"], status[@"hide_count"],
        [status[@"last_tick"] length] ? status[@"last_tick"] : @"-",
        [status[@"last_tick_time"] length] ? status[@"last_tick_time"] : @"-" ];
}
