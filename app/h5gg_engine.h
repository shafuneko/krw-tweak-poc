#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

/// H5GG engine version exposed to scripts via h5gg.require() / version banner.
FOUNDATION_EXPORT double KREH5GGVersion(void);

/// Executes one h5gg.* prompt command. `payload` is the JSON string
/// {"cmd":"h5gg.searchNumber","args":[...]}; the return value is a JSON
/// fragment (or "null"). Called from the WKWebView prompt delegate.
FOUNDATION_EXPORT NSString *KREH5GGHandlePrompt(NSString * _Nullable payload);

/// H5GG-compatible engine entry points shared with the MCP server. Unless a
/// pid argument is present they operate on the attached process.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREH5GGSearchNumber(NSString *value, NSString *type, NSString *memoryFrom,
                    NSString *memoryTo, uint64_t maxBytes,
                    NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable
KREH5GGSearchNearby(NSString *value, NSString *type, NSString *rangeHex,
                    NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSInteger KREH5GGResultsCount(void);
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> *
KREH5GGGetResults(NSInteger maxCount, NSInteger skipCount);
FOUNDATION_EXPORT void KREH5GGClearResults(void);
FOUNDATION_EXPORT NSString *KREH5GGGetValue(pid_t pid, NSString *address,
                                            NSString *type,
                                            NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL KREH5GGSetValue(pid_t pid, NSString *address,
                                       NSString *value, NSString *type,
                                       NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSInteger KREH5GGEditAll(NSString *value, NSString *type,
                                           NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> * _Nullable
KREH5GGRangesList(pid_t pid, NSString * _Nullable filter,
                  NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT void KREH5GGSetScanBudget(uint64_t maxBytes);
FOUNDATION_EXPORT uint64_t KREH5GGScanBudget(void);
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> *
KREH5GGLocalScripts(void);

NS_ASSUME_NONNULL_END
