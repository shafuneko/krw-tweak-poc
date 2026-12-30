#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>

NS_ASSUME_NONNULL_BEGIN

/// Lightweight LAN MCP (JSON-RPC 2.0 over HTTP) server for the Cyanide
/// minimal PoC. POSIX sockets only; requires a per-launch Bearer / X-API-Key
/// token. Auto-started from CyanideMinimalModel.init() on 0.0.0.0:8765
/// (falls back to an ephemeral port when 8765 is busy).
@interface KREMCPServer : NSObject

+ (instancetype)sharedServer;
+ (instancetype)shared;

@property (nonatomic, readonly, getter=isRunning) BOOL running;
@property (nonatomic, readonly) uint16_t port;
@property (nonatomic, copy, readonly) NSString *token;
@property (nonatomic, copy, readonly) NSString *endpointURL;

- (BOOL)startOnPort:(uint16_t)port
              error:(NSString * _Nullable * _Nullable)error;
- (void)stop;
+ (NSString *)localIPv4Address;

@end

/// C accessor (unambiguous from Swift; imports as KREMCPSharedServer()).
FOUNDATION_EXPORT KREMCPServer *KREMCPSharedServer(void);

/// Lets MCP tools run on the Swift model's serial workQueue so they never
/// race with UI button actions (run_exploit, hosted window, etc.).
FOUNDATION_EXPORT void KREMCPBridgeSetWorkQueue(dispatch_queue_t _Nullable queue);

/// Starts the server on 8765 (or a fallback port) and logs URL + token to
/// Documents/krw-engine.log as `[mcp] ...` lines.
FOUNDATION_EXPORT BOOL KREMCPServerAutoStart(void);

FOUNDATION_EXPORT NSString *KREMCPEndpointURLForPort(uint16_t port);

/// Handles one JSON-RPC request body. Returns the JSON response body, or nil
/// for notifications (HTTP 204). Exposed for clarity and testing.
FOUNDATION_EXPORT NSString * _Nullable KREHandleMCPJSONRPC(NSString *body);

/// Executes one MCP tool. Returns the standard tools/call result dictionary
/// (content/isError) and sets *isErrorOut. Logs a `[mcp] tools/call ...` line
/// (fsync) with the argument/result preview.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREMCPHandleTool(
    NSString *toolName, NSDictionary<NSString *, id> * _Nullable arguments,
    BOOL * _Nullable isErrorOut);

NS_ASSUME_NONNULL_END
