#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^KRELogBlock)(NSString *line);

FOUNDATION_EXPORT NSNotificationName const KREAttachDidChangeNotification;

/// Shared attached-process state (used by the H5GG bridge and MCP).
FOUNDATION_EXPORT void KRESetAttachedProcess(pid_t pid,
                                             NSString * _Nullable name);
/// Extended attach setter used by process selection: records uid, gid and the
/// kernel proc address alongside pid/name for status/log display.
FOUNDATION_EXPORT void KRESetAttachedProcessInfo(pid_t pid,
                                                 NSString * _Nullable name,
                                                 uint32_t uid,
                                                 uint32_t gid,
                                                 uint64_t kaddr);
FOUNDATION_EXPORT pid_t KREAttachedPID(void);
FOUNDATION_EXPORT NSString *KREAttachedName(void);
FOUNDATION_EXPORT uint32_t KREAttachedUID(void);
FOUNDATION_EXPORT uint32_t KREAttachedGID(void);
FOUNDATION_EXPORT uint64_t KREAttachedKaddr(void);
FOUNDATION_EXPORT NSString *KREEngineVersion(void);

/// True when the Cyanide Terminus kernel session (kernel_session_start) is
/// active/ready and Cyanide's KRW primitive is initialized. This is the gate
/// used by the H5GG engine; it never starts the exploit itself.
FOUNDATION_EXPORT BOOL KREExploitReady(void);

/// Kernel R/W process enumeration (allproc walk, sysctl fallback).
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KREListProcesses(NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KREListProcessesMatching(NSString * _Nullable search,
                         NSString * _Nullable * _Nullable error);

/// Process memory read/write through the target task's page tables and the
/// 42-bit physical aperture. Writes are refused while the write gate is closed.
FOUNDATION_EXPORT BOOL KREReadMemory(pid_t pid, uint64_t address, size_t length,
                                     NSData * _Nullable * _Nullable output,
                                     NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL KREWriteMemory(pid_t pid, uint64_t address,
                                      NSData *data,
                                      NSString * _Nullable * _Nullable error);

/// vm_map region listing for a process.
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KREListRegions(pid_t pid, NSString * _Nullable * _Nullable error);

/// Formats bytes as a classic hex dump.
FOUNDATION_EXPORT NSString *KREHexDump(NSData *data, uint64_t baseAddress);

/// Parses "0x1234", "1234", or "ff" into an unsigned 64-bit value.
FOUNDATION_EXPORT BOOL KREParseHexUInt64(NSString *text,
                                         uint64_t * _Nonnull value);

/// Parses "de ad be ef", "0xde 0xad 0xbe 0xef", or "deadbeef" into bytes.
FOUNDATION_EXPORT NSData * _Nullable KREParseHexBytes(NSString *text);

NS_ASSUME_NONNULL_END
