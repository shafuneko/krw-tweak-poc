#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

/// Enumerates live processes through Cyanide kernel R/W (allproc walk via
/// terminus_backend_allproc() + kutils pointer decoding, p_comm/p_name name
/// fields). Falls back to sysctl(KERN_PROC_ALL) only if the allproc walk
/// yields nothing (pid/name still usable; setTargetProc attaches by pid via
/// kutils proc_find). Each dictionary contains:
///   @"pid"        NSNumber (uint32)
///   @"name"       NSString (p_comm primary, validated p_name fallback)
///   @"uid"        NSNumber (uint32, 0 when not read)
///   @"gid"        NSNumber (uint32, 0 when not read)
///   @"proc"       NSString (kernel proc address, 0x-prefixed hex; "0x0" for
///                  the sysctl fallback)
///   @"nameSource" NSString (@"p_comm", @"p_name", or @"sysctl")
/// kernel_task (pid 0), invalid/empty names, and duplicate PIDs are excluded.
/// Results are capped at 2048 entries and sorted by pid.
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KRESnapshotProcesses(NSString * _Nullable * _Nullable error);

/// Same as KRESnapshotProcesses with an optional case-insensitive substring
/// filter over name, pid, kaddr (with or without 0x), and nameSource.
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KRESnapshotProcessesMatching(NSString * _Nullable search,
                             NSString * _Nullable * _Nullable error);

/// One-line description of where the last successful snapshot came from
/// (@"allproc", @"sysctl", or @"none").
FOUNDATION_EXPORT NSString *KREProcessSnapshotSource(void);

NS_ASSUME_NONNULL_END
