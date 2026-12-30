#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, KREValueType) {
    KREValueTypeI32 = 0,
    KREValueTypeI64 = 1,
    KREValueTypeF32 = 2,
    KREValueTypeF64 = 3,
    KREValueTypeU8 = 4,
};

typedef NS_ENUM(NSInteger, KREScanScope) {
    KREScanScopeReadWrite = 0,   // regions with VM_PROT_READ | VM_PROT_WRITE, no exec
    KREScanScopeAllReadable = 1, // any region with VM_PROT_READ
    KREScanScopeRange = 2,       // explicit [rangeStart, rangeEnd)
};

/// Global write gate. Defaults to NO (read-only mode). While NO, KREPMWrite
/// refuses every write. Only an explicit user opt-in may enable it.
FOUNDATION_EXPORT void KRESetWriteAccess(BOOL enabled);
FOUNDATION_EXPORT BOOL KREWriteAccessEnabled(void);

/// Reads `length` bytes from user virtual address `address` in process `pid`
/// using kernel R/W: target task -> vm_map -> pmap -> page-table walk, then the
/// 42-bit physical aperture for the data page. Fails closed on any invalid
/// descriptor. Also accepts a canonical kernel address for direct kernel reads.
FOUNDATION_EXPORT BOOL KREPMRead(pid_t pid,
                                 uint64_t address,
                                 size_t length,
                                 NSData * _Nullable * _Nullable output,
                                 NSString * _Nullable * _Nullable error);

/// Writes `data` to user virtual address `address` in process `pid` through
/// the same page-table walk and physical aperture, then reads the bytes back
/// and verifies them. Refused while the write gate is closed (read-only mode).
FOUNDATION_EXPORT BOOL KREPMWrite(pid_t pid,
                                  uint64_t address,
                                  NSData *data,
                                  NSString * _Nullable * _Nullable error);

/// Batch read of small (1..8 byte) values at `count` user addresses using one
/// resolved task/pmap context. `output8` has a stride of 8 bytes per entry and
/// `ok` receives 1 for each address that read successfully, 0 otherwise.
FOUNDATION_EXPORT void KREPMReadBatch(pid_t pid,
                                      const uint64_t *addresses,
                                      size_t count,
                                      size_t size,
                                      uint8_t * _Nullable output8,
                                      uint8_t * _Nullable ok);

/// Reads and (when write access is enabled) writes a private marker in this
/// app through the pm path to prove the live task/pmap/aperture chain.
FOUNDATION_EXPORT BOOL KREPMSelfTest(NSString * _Nullable * _Nullable error);

/// Runs only the write/readback self-test on this app's own marker. Callers
/// must have enabled write access first.
FOUNDATION_EXPORT BOOL KREPMWriteSelfTest(NSString * _Nullable * _Nullable error);

/// Translates one user virtual address in `pid` through its page tables and
/// returns both the physical address and the kernel physical-aperture alias
/// for that byte (a kernel VA the kernel itself can dereference directly).
/// Used to place attacker-controlled entitlements blobs in kernel-readable
/// memory without kernel allocator control.
FOUNDATION_EXPORT BOOL KREPMApertureAliasForUserAddress(
    pid_t pid, uint64_t userAddress, uint64_t * _Nonnull alias,
    uint64_t * _Nullable physical, NSString * _Nullable * _Nullable error);

/// Lists vm_map regions of `pid`. Each dictionary contains:
///   @"start" NSNumber (uint64), @"end" NSNumber (uint64), @"size" NSNumber
///   @"prot" NSNumber (vm_prot bits), @"protString" NSString ("rw-", "r-x", ...)
///   @"isSubMap" NSNumber (BOOL)
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KRERegions(pid_t pid, NSString * _Nullable * _Nullable error);

/// Parses a textual value for `type` into little-endian bytes and formats raw
/// bytes back to text (used by the scanner UI and the scripting bridge).
FOUNDATION_EXPORT NSData * _Nullable KREEncodeValue(KREValueType type,
                                                    NSString *valueText,
                                                    NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSString *KREFormatValue(KREValueType type, NSData *bytes);

/// Starts a fresh exact scan over `pid`. `maxBytes` bounds successfully read
/// bytes (0 selects 8 MiB, capped at 256 MiB). `rangeStart`/`rangeEnd` are only
/// used with KREScanScopeRange. Returns a stats dictionary on success:
///   @"count" NSNumber, @"truncated" NSNumber (BOOL), @"bytesScanned" NSNumber,
///   @"pagesRead" NSNumber, @"pagesSkipped" NSNumber, @"regions" NSNumber,
///   @"type" NSNumber, @"value" NSString
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREScanStart(pid_t pid, KREValueType type, NSString *valueText,
             KREScanScope scope, uint64_t rangeStart, uint64_t rangeEnd,
             uint64_t maxBytes, NSString * _Nullable * _Nullable error);

/// Filters the current candidate list by reading each candidate again and
/// comparing against `valueText`.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREScanNext(pid_t pid, KREValueType type, NSString *valueText,
            NSString * _Nullable * _Nullable error);

/// Snapshot of current scanner candidates. Each dictionary contains:
///   @"address" NSNumber (uint64), @"addressHex" NSString
///   @"value" NSString, @"bytes" NSData, @"type" NSNumber
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> *
KREScanCandidates(NSUInteger limit, BOOL * _Nullable truncated);

FOUNDATION_EXPORT NSInteger KREScanCandidateCount(void);
FOUNDATION_EXPORT void KREScanReset(void);

/// Fresh exact scan (rw- regions only, bounded by maxBytes) that does not
/// modify the UI scanner state. Used by the JavaScript bridge.
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KREScriptScan(pid_t pid, KREValueType type, NSString *valueText,
              uint64_t maxBytes, NSString * _Nullable * _Nullable error);

NS_ASSUME_NONNULL_END
