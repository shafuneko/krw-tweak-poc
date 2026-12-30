#import "krw_hud_http_server.h"
#import "cyanide_minimal.h"
#import "h5gg_engine.h"
#import "h5gg_ui.h"

#import <arpa/inet.h>
#import <dispatch/dispatch.h>
#import <errno.h>
#import <netinet/in.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <time.h>
#import <unistd.h>

static const size_t kKREHUDMaxHeaderBytes = 64 * 1024;
static const size_t kKREHUDMaxBodyBytes = 4 * 1024 * 1024;

static int gListenFD = -1;
static volatile unsigned short gPort = 0;
static dispatch_queue_t gServerQueue = nil;
static NSLock *gStatusLock = nil;
static unsigned long long gReadyCount = 0;
static unsigned long long gTickCount = 0;
static unsigned long long gHideCount = 0;
static unsigned long long gResizeCount = 0;
static unsigned long long gRequestCount = 0;
static unsigned long long gUICount = 0;
static unsigned long long gH5GGCount = 0;
static unsigned long long gH5GGErrorCount = 0;
static unsigned long long gSelftestCount = 0;
static unsigned long long gSelftestOKCount = 0;
static unsigned long long gSelftestFailCount = 0;
static NSString *gLastReady = @"";
static NSString *gLastTick = @"";
static NSString *gLastHide = @"";
static NSString *gLastResize = @"";
static NSString *gLastResizeTime = @"";
static NSString *gLastRoute = @"";
static NSString *gLastTickTimestamp = @"";
static NSString *gLastH5GGCommand = @"";
static BOOL gLastH5GGOK = YES;
static NSString *gLastH5GGError = @"";
static NSString *gLastH5GGTime = @"";
static NSString *gLastSelftestStep = @"";
static NSString *gLastSelftestQuery = @"";
static BOOL gLastSelftestOK = NO;
static NSString *gLastSelftestTime = @"";

static NSString *KREHUDTrim(NSString *value, NSUInteger maxLen) {
    if (!value) return @"";
    if (value.length <= maxLen) return value;
    return [[value substringToIndex:maxLen] stringByAppendingString:@"..."];
}

static NSString *KREHUDTimestamp(void) {
    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"HH:mm:ss";
    return [formatter stringFromDate:[NSDate date]] ?: @"";
}

static NSString *KREHUDDecodeComponent(NSString *value) {
    if (![value isKindOfClass:NSString.class]) return @"";
    NSString *plus = [value stringByReplacingOccurrencesOfString:@"+"
                                                      withString:@" "];
    return [plus stringByRemovingPercentEncoding] ?: plus;
}

static NSString *KREHUDQueryValue(NSString *query, NSString *key) {
    if (!query.length || !key.length) return @"";
    for (NSString *pair in [query componentsSeparatedByString:@"&"]) {
        NSRange eq = [pair rangeOfString:@"="];
        NSString *rawKey = eq.location == NSNotFound ? pair :
            [pair substringToIndex:eq.location];
        NSString *rawValue = eq.location == NSNotFound ? @"" :
            [pair substringFromIndex:eq.location + 1];
        if ([KREHUDDecodeComponent(rawKey) isEqualToString:key]) {
            return KREHUDDecodeComponent(rawValue);
        }
    }
    return @"";
}

static NSDictionary<NSString *, NSString *> *KREHUDParseForm(NSString *body) {
    NSMutableDictionary<NSString *, NSString *> *fields =
        [NSMutableDictionary dictionary];
    if (!body.length) return fields;
    for (NSString *pair in [body componentsSeparatedByString:@"&"]) {
        if (!pair.length) continue;
        NSRange eq = [pair rangeOfString:@"="];
        NSString *rawKey = eq.location == NSNotFound ? pair :
            [pair substringToIndex:eq.location];
        NSString *rawValue = eq.location == NSNotFound ? @"" :
            [pair substringFromIndex:eq.location + 1];
        NSString *key = KREHUDDecodeComponent(rawKey);
        NSString *value = KREHUDDecodeComponent(rawValue);
        if (key.length) fields[key] = value ?: @"";
    }
    return fields;
}

static NSString *KREHUDBriefObject(id object, NSUInteger maxLen) {
    if (!object || object == NSNull.null) return @"null";
    if ([object isKindOfClass:NSString.class]) {
        return KREHUDTrim(object, maxLen);
    }
    if ([object isKindOfClass:NSNumber.class]) {
        return [object stringValue];
    }
    if ([object isKindOfClass:NSArray.class]) {
        return [NSString stringWithFormat:@"array[%lu]",
            (unsigned long)[object count]];
    }
    if ([object isKindOfClass:NSDictionary.class]) {
        return [NSString stringWithFormat:@"object{%lu keys}",
            (unsigned long)[object count]];
    }
    return [NSString stringWithFormat:@"<%@>",
        NSStringFromClass([object class])];
}

static NSString *KREHUDBriefArgs(NSArray *args, NSUInteger maxLen) {
    if (!args.count) return @"[]";
    NSMutableArray<NSString *> *parts =
        [NSMutableArray arrayWithCapacity:args.count];
    for (id arg in args) {
        if ([arg isKindOfClass:NSString.class]) {
            [parts addObject:KREHUDTrim(arg, 80)];
        } else if ([arg isKindOfClass:NSNumber.class]) {
            [parts addObject:[arg stringValue]];
        } else {
            [parts addObject:[NSString stringWithFormat:@"<%@>",
                NSStringFromClass([arg class])]];
        }
    }
    return KREHUDTrim([NSString stringWithFormat:@"[%@]",
        [parts componentsJoinedByString:@", "]], maxLen);
}

static void KREHUDHandleBeacon(const char *method, NSString *route,
                               NSString *query, NSString *timestamp) {
    NSString *trimmedQuery = KREHUDTrim(query, 320);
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

static void KREHUDHandleSelftest(NSString *query, NSString *timestamp) {
    NSString *step = KREHUDQueryValue(query, @"step");
    NSString *okText = KREHUDQueryValue(query, @"ok");
    BOOL ok = [okText isEqualToString:@"1"] ||
              [okText caseInsensitiveCompare:@"true"] == NSOrderedSame;
    NSString *trimmed = KREHUDTrim(query, 720);
    [gStatusLock lock];
    gSelftestCount++;
    if (ok) gSelftestOKCount++; else gSelftestFailCount++;
    gLastSelftestStep = step ?: @"";
    gLastSelftestQuery = trimmed;
    gLastSelftestOK = ok;
    gLastSelftestTime = timestamp ?: @"";
    [gStatusLock unlock];
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[selftest] STEP %@ ok=%d query=%@",
        step.length ? step : @"(none)", ok ? 1 : 0, trimmed]);
}

static NSString *KREHUDDispatchH5GGRequest(NSString *method, NSString *query,
                                           NSData *bodyData,
                                           NSString *timestamp) {
    NSString *cmd = nil;
    id args = nil;
    NSString *parseError = nil;

    if ([method isEqualToString:@"GET"]) {
        cmd = KREHUDQueryValue(query, @"cmd");
        NSString *argsText = KREHUDQueryValue(query, @"args");
        if (argsText.length) {
            NSData *data = [argsText dataUsingEncoding:NSUTF8StringEncoding];
            id parsed = data ? [NSJSONSerialization JSONObjectWithData:data
                                                               options:0
                                                                 error:NULL]
                             : nil;
            args = parsed ?: argsText;
        }
    } else {
        NSString *body = [[NSString alloc] initWithData:bodyData
                                               encoding:NSUTF8StringEncoding];
        NSData *raw = [body dataUsingEncoding:NSUTF8StringEncoding];
        id object = raw.length ? [NSJSONSerialization JSONObjectWithData:raw
                                                                 options:0
                                                                   error:NULL]
                               : nil;
        if ([object isKindOfClass:NSDictionary.class]) {
            NSDictionary *request = object;
            cmd = [request[@"cmd"] isKindOfClass:NSString.class] ?
                request[@"cmd"] : nil;
            args = request[@"args"];
            if (!args) {
                NSMutableDictionary *rest = [request mutableCopy];
                [rest removeObjectForKey:@"cmd"];
                [rest removeObjectForKey:@"args"];
                args = rest.count ? rest : nil;
            }
        } else {
            // Form-encoded fallback: cmd=...&args=%5B...%5D (or named fields)
            NSDictionary<NSString *, NSString *> *fields =
                KREHUDParseForm(body ?: @"");
            cmd = fields[@"cmd"];
            NSString *argsField = fields[@"args"];
            if (argsField.length) {
                NSData *data = [argsField dataUsingEncoding:NSUTF8StringEncoding];
                id parsed = data ? [NSJSONSerialization JSONObjectWithData:data
                                                                   options:0
                                                                     error:NULL]
                                 : nil;
                args = parsed ?: argsField;
            } else if (fields.count) {
                NSMutableDictionary *rest = [fields mutableCopy];
                [rest removeObjectForKey:@"cmd"];
                [rest removeObjectForKey:@"args"];
                args = rest.count ? rest : nil;
            }
            if (!cmd.length) parseError = @"invalid request body (JSON object or form with cmd required)";
        }
    }

    if (!cmd.length) {
        NSString *message = parseError ?: @"missing cmd";
        [gStatusLock lock];
        gH5GGCount++;
        gH5GGErrorCount++;
        gLastH5GGCommand = @"";
        gLastH5GGOK = NO;
        gLastH5GGError = message;
        gLastH5GGTime = timestamp ?: @"";
        [gStatusLock unlock];
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] http error=%@", message]);
        return [NSString stringWithFormat:
            @"{\"error\":\"%@\"}",
            KREHUDTrim(message, 160)];
    }

    uint64_t startNs = (uint64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    id result = NSNull.null;
    NSString *exceptionText = nil;
    @try {
        result = KREH5GGCall(cmd, args) ?: NSNull.null;
    } @catch (NSException *ex) {
        exceptionText = [NSString stringWithFormat:@"%@: %@", ex.name,
            ex.reason ?: @""];
        result = NSNull.null;
    }
    double elapsedMs =
        (double)((uint64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - startNs) /
        1e6;
    NSString *lastError = KREH5GGLatestError() ?: @"";
    if (!lastError.length && exceptionText.length) lastError = exceptionText;
    BOOL ok = (lastError.length == 0);
    [gStatusLock lock];
    gH5GGCount++;
    if (!ok) gH5GGErrorCount++;
    gLastH5GGCommand = KREHUDTrim(cmd, 80);
    gLastH5GGOK = ok;
    gLastH5GGError = KREHUDTrim(lastError, 240);
    gLastH5GGTime = timestamp ?: @"";
    [gStatusLock unlock];

    NSArray *argsArray = [args isKindOfClass:NSArray.class] ? args : nil;
    NSString *argsSummary = argsArray ? KREHUDBriefArgs(argsArray, 180) :
        ([args isKindOfClass:NSDictionary.class] ?
            [NSString stringWithFormat:@"{%lu named keys}",
                (unsigned long)[(NSDictionary *)args count]] : @"[]");
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] http cmd=%@ args=%@ -> ok=%d ms=%.1f result=%@ lastError=%@",
        cmd, argsSummary, ok ? 1 : 0, elapsedMs,
        KREHUDBriefObject(result, 140),
        lastError.length ? KREHUDTrim(lastError, 200) : @"none"]);

    NSError *jsonError = nil;
    NSData *output = [NSJSONSerialization dataWithJSONObject:result
                                                     options:NSJSONWritingFragmentsAllowed
                                                       error:&jsonError];
    if (!output) return @"null";
    return [[NSString alloc] initWithData:output
                                 encoding:NSUTF8StringEncoding] ?: @"null";
}

static void KREHUDWriteAll(int fd, const void *buffer, size_t length) {
    const uint8_t *bytes = buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t written = send(fd, bytes + done, length - done, 0);
        if (written < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (written == 0) break;
        done += (size_t)written;
    }
}

static void KREHUDSendResponse(int client, int status, NSString *reason,
                               NSString *contentType, NSData *body,
                               NSString *extraHeaders) {
    NSMutableString *headers = [NSMutableString stringWithFormat:
        @"HTTP/1.1 %d %@\r\n"
        @"Content-Length: %lu\r\n"
        @"Connection: close\r\n"
        @"Access-Control-Allow-Origin: *\r\n"
        @"Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        @"Access-Control-Allow-Headers: Content-Type, X-API-Key, Authorization\r\n"
        @"Cache-Control: no-store\r\n",
        status, reason ?: @"OK", (unsigned long)body.length];
    if (contentType.length) {
        [headers appendFormat:@"Content-Type: %@\r\n", contentType];
    }
    if (extraHeaders.length) [headers appendString:extraHeaders];
    [headers appendString:@"\r\n"];
    NSData *headerData = [headers dataUsingEncoding:NSUTF8StringEncoding];
    KREHUDWriteAll(client, headerData.bytes, headerData.length);
    if (body.length) KREHUDWriteAll(client, body.bytes, body.length);
}

static void KREHUDSendText(int client, int status, NSString *reason,
                           NSString *contentType, NSString *text,
                           NSString *extraHeaders) {
    NSData *body = [text dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    KREHUDSendResponse(client, status, reason, contentType, body, extraHeaders);
}

static void KREHUDHandleClient(int client) {
    @autoreleasepool {
        struct timeval timeout = {.tv_sec = 10, .tv_usec = 0};
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        int noSigPipe = 1;
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe,
                   sizeof(noSigPipe));

        NSMutableData *requestData = [NSMutableData data];
        NSData *terminator = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
        NSRange headerRange = NSMakeRange(NSNotFound, 0);
        uint8_t buffer[4096];
        while (requestData.length <= kKREHUDMaxHeaderBytes) {
            ssize_t received = recv(client, buffer, sizeof(buffer), 0);
            if (received <= 0) break;
            [requestData appendBytes:buffer length:(NSUInteger)received];
            headerRange = [requestData rangeOfData:terminator
                                           options:0
                                             range:NSMakeRange(0, requestData.length)];
            if (headerRange.location != NSNotFound) break;
        }
        if (headerRange.location == NSNotFound) {
            KREHUDSendText(client, 400, @"Bad Request", @"application/json; charset=utf-8",
                           @"{\"error\":\"bad request\"}", nil);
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
            KREHUDSendText(client, 400, @"Bad Request", @"application/json; charset=utf-8",
                           @"{\"error\":\"bad request\"}", nil);
            return;
        }
        NSArray<NSString *> *requestLine = [lines[0] componentsSeparatedByString:@" "];
        if (requestLine.count < 2) {
            KREHUDSendText(client, 400, @"Bad Request", @"application/json; charset=utf-8",
                           @"{\"error\":\"bad request\"}", nil);
            return;
        }
        NSString *method = requestLine[0];
        NSString *target = requestLine[1];
        NSString *path = target;
        NSString *query = @"";
        NSRange question = [target rangeOfString:@"?"];
        if (question.location != NSNotFound) {
            path = [target substringToIndex:question.location];
            query = [target substringFromIndex:question.location + 1];
        }
        NSUInteger contentLength = 0;
        for (NSUInteger i = 1; i < lines.count; ++i) {
            NSRange colon = [lines[i] rangeOfString:@":"];
            if (colon.location == NSNotFound) continue;
            NSString *key = [[lines[i] substringToIndex:colon.location]
                stringByTrimmingCharactersInSet:
                    [NSCharacterSet whitespaceCharacterSet]].lowercaseString;
            NSString *value = [[lines[i] substringFromIndex:colon.location + 1]
                stringByTrimmingCharactersInSet:
                    [NSCharacterSet whitespaceCharacterSet]];
            if ([key isEqualToString:@"content-length"]) {
                contentLength = (NSUInteger)[value integerValue];
            } else if ([key isEqualToString:@"expect"] &&
                       [value caseInsensitiveCompare:@"100-continue"] == NSOrderedSame) {
                KREHUDWriteAll(client, "HTTP/1.1 100 Continue\r\n\r\n", 25);
            }
        }
        if (contentLength > kKREHUDMaxBodyBytes) {
            KREHUDSendText(client, 413, @"Payload Too Large",
                           @"application/json; charset=utf-8",
                           @"{\"error\":\"payload too large\"}", nil);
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
        if (bodyData.length > contentLength) [bodyData setLength:contentLength];

        if ([method isEqualToString:@"OPTIONS"]) {
            KREHUDSendResponse(client, 204, @"No Content", nil, [NSData data], nil);
            return;
        }

        NSString *timestamp = KREHUDTimestamp();
        const char *methodC = method.UTF8String ?: "?";

        if ([path isEqualToString:@"/ready"] ||
            [path isEqualToString:@"/tick"] ||
            [path isEqualToString:@"/hide"]) {
            KREHUDHandleBeacon(methodC, path, query, timestamp);
            KREHUDSendText(client, 200, @"OK", @"text/plain; charset=utf-8",
                           @"OK", nil);
            return;
        }

        if ([path isEqualToString:@"/resize"]) {
            NSString *trimmedQuery = KREHUDTrim(query, 400);
            unsigned long long resizeNow = 0;
            [gStatusLock lock];
            gRequestCount++;
            gResizeCount++;
            resizeNow = gResizeCount;
            gLastRoute = path;
            gLastResize = trimmedQuery;
            gLastResizeTime = timestamp;
            [gStatusLock unlock];
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hudhttp] RESIZE #%llu raw_query=%@ (WebContent viewport after create/resize/orientationchange)",
                resizeNow, trimmedQuery]);
            KREHUDSendText(client, 200, @"OK", @"text/plain; charset=utf-8",
                           @"OK", nil);
            return;
        }

        if ([path isEqualToString:@"/selftest"]) {
            [gStatusLock lock];
            gRequestCount++;
            gLastRoute = path;
            [gStatusLock unlock];
            KREHUDHandleSelftest(query, timestamp);
            KREHUDSendText(client, 200, @"OK", @"text/plain; charset=utf-8",
                           @"OK", nil);
            return;
        }

        if ([path isEqualToString:@"/h5gg"] ||
            [path isEqualToString:@"/h5gg/toggleMenu"]) {
            [gStatusLock lock];
            gRequestCount++;
            gLastRoute = path;
            [gStatusLock unlock];
            if ([path isEqualToString:@"/h5gg/toggleMenu"]) {
                KREHUDSendText(client, 501, @"Not Implemented",
                               @"application/json; charset=utf-8",
                               @"{\"error\":\"toggleMenu is handled by the overlay page in this stage\"}",
                               nil);
                return;
            }
            if (![method isEqualToString:@"POST"] &&
                ![method isEqualToString:@"GET"]) {
                KREHUDSendText(client, 405, @"Method Not Allowed",
                               @"application/json; charset=utf-8",
                               @"{\"error\":\"POST required\"}", nil);
                return;
            }
            NSString *json = KREHUDDispatchH5GGRequest(method, query, bodyData,
                                                       timestamp);
            KREHUDSendText(client, 200, @"OK",
                           @"application/json; charset=utf-8", json ?: @"null",
                           nil);
            return;
        }

        if ([path isEqualToString:@"/ui"] || [path hasPrefix:@"/ui/"]) {
            [gStatusLock lock];
            gRequestCount++;
            gUICount++;
            gLastRoute = path;
            [gStatusLock unlock];
            // External script upload: PUT /ui/script?name=<file> with the raw
            // file body stores it in Documents/scripts (same catalog as
            // MCP h5gg_script_put).
            if ([path isEqualToString:@"/ui/script"] &&
                [method isEqualToString:@"PUT"]) {
                NSString *name = KREHUDQueryValue(query, @"name");
                NSString *text = [[NSString alloc] initWithData:bodyData
                                                       encoding:NSUTF8StringEncoding];
                if (!name.length || !text) {
                    KREHUDSendText(client, 400, @"Bad Request",
                        @"application/json; charset=utf-8",
                        @"{\"error\":\"PUT /ui/script?name=<file> with UTF-8 body required\"}",
                        nil);
                    return;
                }
                NSString *error = nil;
                NSDictionary<NSString *, id> *info =
                    KREH5GGUIPutScript(name, text, &error);
                if (!info) {
                    NSString *message = [NSString stringWithFormat:
                        @"{\"error\":\"%@\"}",
                        KREHUDTrim(error ?: @"write failed", 160)];
                    KREHUDSendText(client, 400, @"Bad Request",
                        @"application/json; charset=utf-8", message, nil);
                    return;
                }
                NSMutableDictionary *out = [info mutableCopy];
                out[@"ok"] = @YES;
                NSString *base = KREHUDHTTPServerBaseURL();
                NSString *urlPath = out[@"url_path"] ?: @"";
                out[@"url"] = base.length ?
                    [base stringByAppendingString:urlPath] : urlPath;
                NSData *json = [NSJSONSerialization dataWithJSONObject:out
                                                               options:0
                                                                 error:NULL];
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[h5gg] http PUT /ui/script?name=%@ -> 200 bytes=%lu",
                    KREHUDTrim(name, 120),
                    (unsigned long)bodyData.length]);
                KREHUDSendResponse(client, 200, @"OK",
                    @"application/json; charset=utf-8",
                    json ?: [NSData data], nil);
                return;
            }
            if (![method isEqualToString:@"GET"] &&
                ![method isEqualToString:@"HEAD"]) {
                KREHUDSendText(client, 405, @"Method Not Allowed",
                               @"application/json; charset=utf-8",
                               @"{\"error\":\"GET required\"}", nil);
                return;
            }
            if (KREHUDHTTPServerPort() == 0) {
                KREHUDSendText(client, 503, @"Service Unavailable",
                               @"application/json; charset=utf-8",
                               @"{\"error\":\"loopback server not ready\"}",
                               nil);
                return;
            }
            NSString *contentType = nil;
            int statusCode = 200;
            NSString *error = nil;
            NSData *body = KREH5GGUIHandleGET(path, query,
                                              KREHUDHTTPServerPort(),
                                              &contentType, &statusCode, &error);
            if (!body) {
                NSString *message = [NSString stringWithFormat:
                    @"{\"error\":\"%@\"}",
                    KREHUDTrim(error ?: @"not found", 160)];
                body = [message dataUsingEncoding:NSUTF8StringEncoding];
                contentType = @"application/json; charset=utf-8";
            }
            NSString *reason = statusCode == 200 ? @"OK" :
                (statusCode == 404 ? @"Not Found" :
                 (statusCode == 400 ? @"Bad Request" :
                  (statusCode == 405 ? @"Method Not Allowed" :
                   (statusCode == 413 ? @"Payload Too Large" :
                    (statusCode == 502 ? @"Bad Gateway" :
                     (statusCode == 504 ? @"Gateway Timeout" : @"Error"))))));
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[h5gg] ui GET %@ -> %d bytes=%lu",
                KREHUDTrim(target, 200), statusCode,
                (unsigned long)body.length]);
            if ([method isEqualToString:@"HEAD"]) {
                KREHUDSendResponse(client, statusCode, reason, contentType,
                                   [NSData data], nil);
            } else {
                KREHUDSendResponse(client, statusCode, reason, contentType,
                                   body, nil);
            }
            return;
        }

        // Unknown route (kept for compatibility with the original HUD server).
        KREHUDHandleBeacon(methodC, path, query, timestamp);
        KREHUDSendText(client, 404, @"Not Found", @"application/json; charset=utf-8",
                       @"{\"error\":\"not found\"}", nil);
    }
}

static void KREHUDAcceptLoop(void) {
    while (gListenFD >= 0) {
        int clientFD = accept(gListenFD, NULL, NULL);
        if (clientFD < 0) {
            if (errno == EINTR) continue;
            break;
        }
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            KREHUDHandleClient(clientFD);
            close(clientFD);
        });
    }
}

void KREHUDHTTPServerStart(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gStatusLock = [[NSLock alloc] init];
        gServerQueue = dispatch_queue_create("krw.hud.http",
                                             DISPATCH_QUEUE_SERIAL);
        int chosenFD = -1;
        unsigned short chosen = 0;
        for (unsigned short candidate = 18765; candidate < 18785; candidate++) {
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
            addr.sin_port = htons(candidate);
            if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                chosenFD = fd;
                chosen = candidate;
                break;
            }
            close(fd);
        }
        if (chosenFD < 0 || chosen == 0) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hudhttp] bind 127.0.0.1:18765..18784 failed errno=%d",
                errno]);
            return;
        }
        if (listen(chosenFD, 32) != 0) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hudhttp] listen failed errno=%d", errno]);
            close(chosenFD);
            return;
        }
        struct sockaddr_in bound;
        memset(&bound, 0, sizeof(bound));
        socklen_t len = sizeof(bound);
        if (getsockname(chosenFD, (struct sockaddr *)&bound, &len) == 0) {
            chosen = ntohs(bound.sin_port);
        }
        gListenFD = chosenFD;
        gPort = chosen;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hudhttp] listening 127.0.0.1:%u (HUD beacons + /h5gg bridge + /ui/* H5GG pages + /selftest)",
            (unsigned)gPort]);
        dispatch_async(gServerQueue, ^{
            KREHUDAcceptLoop();
        });
    });
}

unsigned short KREHUDHTTPServerPort(void) {
    return gPort;
}

NSString *KREHUDHTTPServerBaseURL(void) {
    unsigned short port = gPort;
    if (!port) return @"";
    return [NSString stringWithFormat:@"http://127.0.0.1:%u",
        (unsigned)port];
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
    status[@"base_url"] = KREHUDHTTPServerBaseURL();
    status[@"ready_count"] = @(gReadyCount);
    status[@"tick_count"] = @(gTickCount);
    status[@"hide_count"] = @(gHideCount);
    status[@"resize_count"] = @(gResizeCount);
    status[@"request_count"] = @(gRequestCount);
    status[@"ui_count"] = @(gUICount);
    status[@"last_route"] = gLastRoute ?: @"";
    status[@"last_ready"] = gLastReady ?: @"";
    status[@"last_tick"] = gLastTick ?: @"";
    status[@"last_hide"] = gLastHide ?: @"";
    status[@"last_resize"] = gLastResize ?: @"";
    status[@"last_resize_time"] = gLastResizeTime ?: @"";
    status[@"last_tick_time"] = gLastTickTimestamp ?: @"";
    status[@"h5gg_count"] = @(gH5GGCount);
    status[@"h5gg_error_count"] = @(gH5GGErrorCount);
    status[@"h5gg_last_cmd"] = gLastH5GGCommand ?: @"";
    status[@"h5gg_last_ok"] = @(gLastH5GGOK);
    status[@"h5gg_last_error"] = gLastH5GGError ?: @"";
    status[@"h5gg_last_time"] = gLastH5GGTime ?: @"";
    status[@"selftest_count"] = @(gSelftestCount);
    status[@"selftest_ok_count"] = @(gSelftestOKCount);
    status[@"selftest_fail_count"] = @(gSelftestFailCount);
    status[@"selftest_last_step"] = gLastSelftestStep ?: @"";
    status[@"selftest_last_ok"] = @(gLastSelftestOK);
    status[@"selftest_last_query"] = gLastSelftestQuery ?: @"";
    status[@"selftest_last_time"] = gLastSelftestTime ?: @"";
    [gStatusLock unlock];
    return status;
}

NSString *KREHUDHTTPServerStatusText(void) {
    NSDictionary<NSString *, id> *status = KREHUDHTTPServerStatus();
    if (![status[@"started"] boolValue]) {
        return @"not started";
    }
    return [NSString stringWithFormat:
        @"port=%u ready=%@ ticks=%@ hides=%@ resizes=%@ h5gg=%@ selftest=%@(ok=%@ fail=%@) last_tick=%@ (last @%@)",
        (unsigned)[status[@"port"] unsignedIntValue],
        status[@"ready_count"], status[@"tick_count"], status[@"hide_count"],
        status[@"resize_count"],
        status[@"h5gg_count"], status[@"selftest_count"],
        status[@"selftest_ok_count"], status[@"selftest_fail_count"],
        [status[@"last_tick"] length] ? status[@"last_tick"] : @"-",
        [status[@"last_tick_time"] length] ? status[@"last_tick_time"] : @"-"];
}
