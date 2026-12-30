#import "engine_script.h"

#import "engine_bridge.h"
#import "engine_mem.h"
#import "krw.h"

#import <JavaScriptCore/JavaScriptCore.h>

static NSString *const kKREScriptPrelude =
    @"(function() {\n"
     "  var nativeLog = __log;\n"
     "  log = function() {\n"
     "    var parts = [];\n"
     "    for (var i = 0; i < arguments.length; i++) {\n"
     "      parts.push(String(arguments[i]));\n"
     "    }\n"
     "    nativeLog(parts.join(' '));\n"
     "  };\n"
     "  var mem = {};\n"
     "  mem.readHex = function(addr, size) {\n"
     "    var hex = __readHex(String(addr), size === undefined ? 16 : Number(size));\n"
     "    if (hex === null || hex === undefined) throw new Error(__lastError());\n"
     "    return hex;\n"
     "  };\n"
     "  mem.read = function(addr, size) {\n"
     "    var hex = mem.readHex(addr, size);\n"
     "    var out = [];\n"
     "    for (var i = 0; i < hex.length; i += 2) {\n"
     "      out.push(parseInt(hex.substr(i, 2), 16));\n"
     "    }\n"
     "    return out;\n"
     "  };\n"
     "  mem.write = function(addr, bytes) {\n"
     "    var hex = '';\n"
     "    if (typeof bytes === 'string') {\n"
     "      hex = bytes.replace(/[^0-9a-fA-F]/g, '');\n"
     "    } else if (bytes && bytes.length !== undefined) {\n"
     "      for (var i = 0; i < bytes.length; i++) {\n"
     "        var b = Number(bytes[i]) & 255;\n"
     "        hex += (b < 16 ? '0' : '') + b.toString(16);\n"
     "      }\n"
     "    } else {\n"
     "      throw new Error('mem.write expects a hex string or an array of bytes');\n"
     "    }\n"
     "    if (hex.length === 0 || (hex.length % 2) !== 0) {\n"
     "      throw new Error('mem.write expects whole bytes');\n"
     "    }\n"
     "    if (!__writeHex(String(addr), hex)) throw new Error(__lastError());\n"
     "    return true;\n"
     "  };\n"
     "  mem.regions = function() {\n"
     "    var rows = __regions();\n"
     "    if (rows === null || rows === undefined) throw new Error(__lastError());\n"
     "    return rows;\n"
     "  };\n"
     "  mem.scan = function(value, type, options) {\n"
     "    var rows = __scan(String(value), String(type === undefined ? 'i32' : type),\n"
     "                      options === undefined ? {} : options);\n"
     "    if (rows === null || rows === undefined) throw new Error(__lastError());\n"
     "    return rows;\n"
     "  };\n"
     "  this.mem = mem;\n"
     "})();\n";

static BOOL KRETypeFromString(NSString *text, KREValueType *type) {
    NSString *lower = [text lowercaseString];
    if ([lower isEqualToString:@"i32"] || [lower isEqualToString:@"int32"] ||
        [lower isEqualToString:@"int"]) {
        *type = KREValueTypeI32;
        return YES;
    }
    if ([lower isEqualToString:@"i64"] || [lower isEqualToString:@"int64"]) {
        *type = KREValueTypeI64;
        return YES;
    }
    if ([lower isEqualToString:@"f32"] || [lower isEqualToString:@"float"]) {
        *type = KREValueTypeF32;
        return YES;
    }
    if ([lower isEqualToString:@"f64"] || [lower isEqualToString:@"double"]) {
        *type = KREValueTypeF64;
        return YES;
    }
    if ([lower isEqualToString:@"u8"] || [lower isEqualToString:@"byte"] ||
        [lower isEqualToString:@"uint8"]) {
        *type = KREValueTypeU8;
        return YES;
    }
    return NO;
}

static NSString *KREScriptExceptionText(JSContext *context) {
    JSValue *exception = context.exception;
    if (!exception || exception.isUndefined || exception.isNull) return nil;
    NSString *text = [exception toString];
    return text.length ? text : @"JavaScript exception";
}

BOOL KRERunScript(NSString *source, pid_t pid, NSString *processName,
                  BOOL writeAllowed, void (^log)(NSString *line),
                  NSString **result, NSString **error) {
    if (result) *result = nil;
    if (error) *error = nil;
    if (!log) log = ^(NSString *line) {};
    if (!source) {
        if (error) *error = @"missing script source";
        return NO;
    }
    if (source.length > 64 * 1024) {
        if (error) *error = @"script source exceeds 64 KiB";
        return NO;
    }
    if (!krw_is_ready()) {
        if (error) *error = @"KRW is not initialized";
        return NO;
    }

    __block NSString *lastError = nil;
    __block BOOL finished = NO;
    __block NSString *scriptResult = nil;
    __block NSString *exceptionText = nil;

    @autoreleasepool {
        JSContext *context = [[JSContext alloc] init];
        if (!context) {
            if (error) *error = @"could not create JavaScript context";
            return NO;
        }
        context.name = @"KRW Engine";
        context.exceptionHandler = ^(JSContext *ctx, JSValue *exception) {
            (void)ctx;
            NSString *text = [exception toString];
            exceptionText = text.length ? text : @"JavaScript exception";
        };

        // Native primitives. The JS prelude below wraps them into the public
        // mem.* API and converts failures into JavaScript exceptions.
        context[@"__log"] = ^(NSString *message) {
            log(message ?: @"");
        };
        context[@"__lastError"] = ^NSString *{
            return lastError ?: @"unknown error";
        };
        context[@"__readHex"] = ^NSString *(NSString *addressText,
                                            double sizeValue) {
            uint64_t address = 0;
            if (!addressText ||
                !KREParseHexUInt64(addressText, &address)) {
                lastError = [NSString stringWithFormat:
                    @"invalid address: %@", addressText ?: @"(null)"];
                return nil;
            }
            if (!(sizeValue >= 1.0) || sizeValue > 65536.0) {
                lastError = @"read size must be 1..65536 bytes";
                return nil;
            }
            NSData *data = nil;
            NSString *reason = nil;
            if (!KREPMRead(pid, address, (NSUInteger)sizeValue, &data,
                           &reason)) {
                lastError = reason ?: @"memory read failed";
                return nil;
            }
            const uint8_t *bytes = data.bytes;
            NSMutableString *hex = [NSMutableString
                stringWithCapacity:data.length * 2];
            for (NSUInteger i = 0; i < data.length; ++i) {
                [hex appendFormat:@"%02x", bytes[i]];
            }
            lastError = nil;
            return hex;
        };
        context[@"__writeHex"] = ^BOOL(NSString *addressText,
                                       NSString *hexText) {
            if (!writeAllowed || !KREWriteAccessEnabled()) {
                lastError = @"read-only mode: writes are disabled";
                return NO;
            }
            uint64_t address = 0;
            if (!addressText ||
                !KREParseHexUInt64(addressText, &address)) {
                lastError = [NSString stringWithFormat:
                    @"invalid address: %@", addressText ?: @"(null)"];
                return NO;
            }
            NSData *bytes = KREParseHexBytes(hexText);
            if (!bytes || bytes.length == 0) {
                lastError = @"invalid hex bytes";
                return NO;
            }
            NSString *reason = nil;
            if (!KREPMWrite(pid, address, bytes, &reason)) {
                lastError = reason ?: @"memory write failed";
                return NO;
            }
            lastError = nil;
            return YES;
        };
        context[@"__regions"] = ^NSArray *{
            NSString *reason = nil;
            NSArray<NSDictionary<NSString *, id> *> *regions =
                KRERegions(pid, &reason);
            if (!regions) {
                lastError = reason ?: @"region listing failed";
                return nil;
            }
            NSMutableArray *rows = [NSMutableArray
                arrayWithCapacity:regions.count];
            for (NSDictionary<NSString *, id> *region in regions) {
                uint64_t start = [region[@"start"] unsignedLongLongValue];
                uint64_t end = [region[@"end"] unsignedLongLongValue];
                [rows addObject:@{
                    @"start": [NSString stringWithFormat:@"0x%llx", start],
                    @"end": [NSString stringWithFormat:@"0x%llx", end],
                    @"size": region[@"size"] ?: @(end - start),
                    @"prot": region[@"protString"] ?: @"---",
                }];
            }
            lastError = nil;
            return rows;
        };
        context[@"__scan"] = ^NSArray *(NSString *valueText,
                                        NSString *typeText,
                                        NSDictionary *options) {
            KREValueType type = KREValueTypeI32;
            if (!typeText || !KRETypeFromString(typeText, &type)) {
                lastError = [NSString stringWithFormat:
                    @"unsupported scan type: %@", typeText ?: @"(null)"];
                return nil;
            }
            uint64_t maxBytes = 0;
            if ([options isKindOfClass:NSDictionary.class]) {
                id rawBudget = options[@"maxBytes"];
                if ([rawBudget isKindOfClass:NSNumber.class]) {
                    double budget = [rawBudget doubleValue];
                    if (budget > 0) maxBytes = (uint64_t)budget;
                }
            }
            NSString *reason = nil;
            NSArray<NSDictionary<NSString *, id> *> *matches =
                KREScriptScan(pid, type, valueText ?: @"0", maxBytes, &reason);
            if (!matches) {
                lastError = reason ?: @"scan failed";
                return nil;
            }
            NSMutableArray *rows = [NSMutableArray
                arrayWithCapacity:matches.count];
            for (NSDictionary<NSString *, id> *match in matches) {
                [rows addObject:@{
                    @"address": match[@"address"] ?: @0,
                    @"addressHex": match[@"addressHex"] ?: @"0x0",
                    @"value": match[@"value"] ?: @"?",
                }];
            }
            lastError = nil;
            return rows;
        };

        context[@"pid"] = @((int)pid);
        context[@"name"] = processName ?: @"?";
        context[@"readOnly"] = @(!writeAllowed);

        [context evaluateScript:kKREScriptPrelude];
        if (!exceptionText) exceptionText = KREScriptExceptionText(context);
        if (exceptionText) {
            if (error) *error = [NSString stringWithFormat:
                @"script runtime initialization failed: %@", exceptionText];
            return NO;
        }

        JSValue *value = [context evaluateScript:source];
        if (!exceptionText) exceptionText = KREScriptExceptionText(context);
        if (exceptionText) {
            if (error) *error = exceptionText;
            log([NSString stringWithFormat:@"[script] error: %@",
                 exceptionText]);
            return NO;
        }
        if (value && !value.isUndefined && !value.isNull) {
            NSString *text = [value toString];
            if (text.length) scriptResult = text;
        }
        finished = YES;
    }

    if (result) *result = scriptResult;
    if (!finished) {
        if (error) *error = @"script did not complete";
        return NO;
    }
    return YES;
}
