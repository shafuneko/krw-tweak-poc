#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Tiny loopback-only HTTP notification server for the SpringBoard WKWebView
// HUD. Binds 127.0.0.1:18765..18784 (first free port), accepts GET requests:
//   /ready?l=<0|1>   - HTML/WebContent executed JS and started sending beacons
//   /tick?n=<N>&up=<seconds> - periodic JS heartbeat (1 s counter / RAF loop)
//   /hide?n=<N>      - HTML auto-clear timer fired (body cleared/transparent)
// Every request is logged as [hudhttp] ... to Documents/krw-engine.log via
// KRECyanideMinimalLogLine, so the owner log proves whether WebContent started
// and kept running (including no-hold Test C2 after the Duo session stops,
// while this app process and its background audio keep-alive stay alive).
FOUNDATION_EXPORT void KREHUDHTTPServerStart(void);
FOUNDATION_EXPORT unsigned short KREHUDHTTPServerPort(void);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREHUDHTTPServerStatus(void);
FOUNDATION_EXPORT NSString *KREHUDHTTPServerStatusText(void);

NS_ASSUME_NONNULL_END
