#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

/// Executes `source` in an embedded JavaScriptCore context on the calling
/// thread. The script sees:
///   log(...)                 -> log block
///   mem.read(addr, size)     -> array of byte values
///   mem.readHex(addr, size)  -> hex string
///   mem.write(addr, bytes)   -> hex string or array of bytes (needs write access)
///   mem.scan(value, type, options) -> array of {address, addressHex, value}
///   mem.regions()            -> array of {start, end, size, prot}
///   pid, name, readOnly
/// Writes are refused while the global write gate is closed (read-only mode).
FOUNDATION_EXPORT BOOL KRERunScript(NSString *source,
                                    pid_t pid,
                                    NSString *processName,
                                    BOOL writeAllowed,
                                    void (^log)(NSString *line),
                                    NSString * _Nullable * _Nullable result,
                                    NSString * _Nullable * _Nullable error);

NS_ASSUME_NONNULL_END
