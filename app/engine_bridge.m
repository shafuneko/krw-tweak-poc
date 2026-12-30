// engine_bridge.m
//
// Shared attached-process state + small helpers for the H5GG bridge ported
// from krw-engine-v2. Unlike v2 this file does not own the kernel exploit:
// the Cyanide kernel session (kernel_session_start / terminus_backend) is
// started by run_exploit and KREExploitReady() simply reports that state.

#import "engine_bridge.h"

#import "engine_log.h"
#import "engine_mem.h"
#import "engine_process.h"
#import "h5gg_engine.h"

#import "../vendor/cyanide/Cyanide/kexploit/kernel_session.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_backend.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw.h"

#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <mach-o/loader.h>
#import <unistd.h>

static pid_t gKREAttachedPID = 0;
static NSString *gKREAttachedName = @"";
static uint32_t gKREAttachedUID = 0;
static uint32_t gKREAttachedGID = 0;
static uint64_t gKREAttachedKaddr = 0;

NSNotificationName const KREAttachDidChangeNotification =
    @"KREAttachDidChangeNotification";

static NSObject *KREBridgeLock(void) {
    static NSObject *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        lock = [NSObject new];
    });
    return lock;
}

NSString *KREEngineVersion(void) {
    return @"h5gg-bridge-1";
}

void KRESetAttachedProcess(pid_t pid, NSString *name) {
    KRESetAttachedProcessInfo(pid, name, 0, 0, 0);
}

void KRESetAttachedProcessInfo(pid_t pid, NSString *name, uint32_t uid,
                               uint32_t gid, uint64_t kaddr) {
    @synchronized(KREBridgeLock()) {
        gKREAttachedPID = pid > 0 ? pid : 0;
        gKREAttachedName = pid > 0 ? ([name copy] ?: @"") : @"";
        gKREAttachedUID = pid > 0 ? uid : 0;
        gKREAttachedGID = pid > 0 ? gid : 0;
        gKREAttachedKaddr = pid > 0 ? kaddr : 0;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter]
            postNotificationName:KREAttachDidChangeNotification
                          object:nil];
    });
    if (pid > 0) {
        KRELogFormat(@"[attach] pid=%d name=%@ uid=%u gid=%u kaddr=0x%llx",
            pid, name ?: @"", uid, gid, kaddr);
    } else {
        KRELogWrite(@"[attach] target cleared");
    }
}

pid_t KREAttachedPID(void) {
    @synchronized(KREBridgeLock()) {
        return gKREAttachedPID;
    }
}

NSString *KREAttachedName(void) {
    @synchronized(KREBridgeLock()) {
        return gKREAttachedName ?: @"";
    }
}

uint32_t KREAttachedUID(void) {
    @synchronized(KREBridgeLock()) {
        return gKREAttachedUID;
    }
}

uint32_t KREAttachedGID(void) {
    @synchronized(KREBridgeLock()) {
        return gKREAttachedGID;
    }
}

uint64_t KREAttachedKaddr(void) {
    @synchronized(KREBridgeLock()) {
        return gKREAttachedKaddr;
    }
}

BOOL KREExploitReady(void) {
    if (!terminus_backend_is_active()) return NO;
    if (g_kernel_base == 0) return NO;
    return krw_is_ready() ? YES : NO;
}

NSArray<NSDictionary<NSString *, id> *> *
KREListProcesses(NSString **error) {
    return KREListProcessesMatching(nil, error);
}

NSArray<NSDictionary<NSString *, id> *> *
KREListProcessesMatching(NSString *search, NSString **error) {
    if (!KREExploitReady()) {
        if (error) *error = @"KRW is not ready; run run_exploit first";
        return nil;
    }
    NSArray<NSDictionary<NSString *, id> *> *list =
        KRESnapshotProcessesMatching(search, error);
    if (list) {
        KRELogFormat(@"[process] listed %lu processes via %@",
            (unsigned long)list.count, KREProcessSnapshotSource());
    } else if (error && *error) {
        KRELogFormat(@"[process] list failed: %@", *error);
    }
    return list;
}

BOOL KREReadMemory(pid_t pid, uint64_t address, size_t length, NSData **output,
                   NSString **error) {
    if (!KREExploitReady()) {
        if (error) *error = @"KRW is not ready; run run_exploit first";
        return NO;
    }
    return KREPMRead(pid, address, length, output, error);
}

BOOL KREWriteMemory(pid_t pid, uint64_t address, NSData *data,
                    NSString **error) {
    if (!KREExploitReady()) {
        if (error) *error = @"KRW is not ready; run run_exploit first";
        return NO;
    }
    BOOL ok = KREPMWrite(pid, address, data, error);
    if (!ok) {
        KRELogFormat(@"[write] pid=%d addr=0x%llx len=%lu refused/failed: %@",
            pid, address, (unsigned long)data.length,
            (error && *error) ? *error : @"unknown error");
    }
    return ok;
}

NSArray<NSDictionary<NSString *, id> *> *
KREListRegions(pid_t pid, NSString **error) {
    if (!KREExploitReady()) {
        if (error) *error = @"KRW is not ready; run run_exploit first";
        return nil;
    }
    NSArray<NSDictionary<NSString *, id> *> *regions = KRERegions(pid, error);
    if (regions) {
        KRELogFormat(@"[regions] pid=%d listed %lu vm_map regions",
            pid, (unsigned long)regions.count);
    } else if (error && *error) {
        KRELogFormat(@"[regions] pid=%d failed: %@", pid, *error);
    }
    return regions;
}

NSString *KREHexDump(NSData *data, uint64_t baseAddress) {
    if (!data) return @"";
    NSMutableString *output = [NSMutableString string];
    const uint8_t *bytes = data.bytes;
    for (NSUInteger offset = 0; offset < data.length; offset += 16) {
        NSUInteger count = MIN((NSUInteger)16, data.length - offset);
        [output appendFormat:@"%016llx  ", baseAddress + offset];
        for (NSUInteger i = 0; i < 16; ++i) {
            if (i < count) {
                [output appendFormat:@"%02x ", bytes[offset + i]];
            } else {
                [output appendString:@"   "];
            }
            if (i == 7) [output appendString:@" "];
        }
        [output appendString:@" |"];
        for (NSUInteger i = 0; i < count; ++i) {
            uint8_t c = bytes[offset + i];
            [output appendFormat:@"%c",
                (c >= 0x20 && c <= 0x7e) ? (char)c : '.'];
        }
        [output appendString:@"|\n"];
    }
    return output;
}

BOOL KREParseHexUInt64(NSString *text, uint64_t *value) {
    if (!text || !value) return NO;
    NSString *trimmed = [[text stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([trimmed hasPrefix:@"0x"]) trimmed = [trimmed substringFromIndex:2];
    if (trimmed.length == 0 || trimmed.length > 16) return NO;
    uint64_t result = 0;
    for (NSUInteger i = 0; i < trimmed.length; ++i) {
        unichar c = [trimmed characterAtIndex:i];
        unsigned nibble = 0;
        if (c >= '0' && c <= '9') nibble = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') nibble = (unsigned)(c - 'a' + 10);
        else return NO;
        result = (result << 4) | nibble;
    }
    *value = result;
    return YES;
}

static BOOL KREHexNibble(unichar c, unsigned *nibble) {
    if (c >= '0' && c <= '9') {
        *nibble = (unsigned)(c - '0');
        return YES;
    }
    if (c >= 'a' && c <= 'f') {
        *nibble = (unsigned)(c - 'a' + 10);
        return YES;
    }
    if (c >= 'A' && c <= 'F') {
        *nibble = (unsigned)(c - 'A' + 10);
        return YES;
    }
    return NO;
}

NSData *KREParseHexBytes(NSString *text) {
    if (!text) return nil;
    NSString *stripped = [text stringByReplacingOccurrencesOfString:@"0x"
                                                         withString:@""];
    stripped = [stripped stringByReplacingOccurrencesOfString:@"0X"
                                                   withString:@""];
    NSCharacterSet *separators = [NSCharacterSet
        characterSetWithCharactersInString:@" \t\r\n,"];
    NSArray<NSString *> *tokens =
        [stripped componentsSeparatedByCharactersInSet:separators];
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *token in tokens) {
        if (token.length) [parts addObject:token];
    }
    if (parts.count == 0) return nil;

    NSMutableData *data = [NSMutableData data];
    if (parts.count == 1 && parts[0].length > 2) {
        NSString *token = parts[0];
        if ((token.length % 2) != 0) return nil;
        for (NSUInteger i = 0; i < token.length; i += 2) {
            unsigned high = 0, low = 0;
            if (!KREHexNibble([token characterAtIndex:i], &high) ||
                !KREHexNibble([token characterAtIndex:i + 1], &low)) {
                return nil;
            }
            uint8_t byte = (uint8_t)((high << 4) | low);
            [data appendBytes:&byte length:1];
        }
        return data.length ? data : nil;
    }
    for (NSString *token in parts) {
        if (token.length != 2) return nil;
        unsigned high = 0, low = 0;
        if (!KREHexNibble([token characterAtIndex:0], &high) ||
            !KREHexNibble([token characterAtIndex:1], &low)) {
            return nil;
        }
        uint8_t byte = (uint8_t)((high << 4) | low);
        [data appendBytes:&byte length:1];
    }
    return data.length ? data : nil;
}
