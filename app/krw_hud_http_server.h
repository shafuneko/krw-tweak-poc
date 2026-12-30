#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Loopback-only HTTP server for the SpringBoard WKWebView HUD and the H5GG
// frontend/bridge. Binds 127.0.0.1:18765..18784 (first free port).
//
// Existing HUD beacon routes (fsync-logged as [hudhttp]):
//   GET /ready?l=<0|1>             - HTML/WebContent JS executed
//   GET /tick?n=<N>&up=<seconds>   - periodic JS heartbeat
//   GET /hide?n=<N>                - HTML auto-clear timer fired
//   GET /resize?w=..&h=..&ow=..&oh=..&dpr=..&page=..
//                                  - WebContent viewport size report after
//                                    create / resize / orientationchange
//                                    (fsync log `[hudhttp] RESIZE #N query=...`)
//
// G1/G2 routes:
//   GET  /ui/index.html            - Index-ja.html + inline jQuery + h5gg shim
//   GET  /ui/assets/<file>         - bundled JS/CSS assets
//   GET  /ui/scripts               - JSON catalog (Documents/scripts + bundled
//                                    default_scripts; same as MCP script_list)
//   GET  /ui/menu?name=<file>      - saved/bundled HTML menu (shim injected)
//   GET  /ui/script?name=<file>    - saved/bundled .js / .html
//   PUT  /ui/script?name=<file>    - upload a .html/.htm/.js into Documents/scripts
//   GET  /ui/selftest.html         - G2 demo page (beacons /selftest)
//   GET  /ui/hud.html              - transparent light/heavy HUD page
//   GET  /ui/icon.html             - tiny transparent H5GG icon page
//   GET  /ui/fetch?url=<http(s)>   - external JS/HTML via app fetch (+shim HTML)
//   POST /h5gg                     - {"cmd":"...","args":[...]} -> JSON result
//                                    (JSON body, form fields, or GET ?cmd=...)
//   GET  /selftest?step=...&ok=... - G2 selftest beacon (fsync [selftest] log)
//
// Every /h5gg call is logged as `[h5gg] http ...` and every /selftest beacon
// as `[selftest] STEP ...` via KRECyanideMinimalLogLine (fsync per line).
FOUNDATION_EXPORT void KREHUDHTTPServerStart(void);
FOUNDATION_EXPORT unsigned short KREHUDHTTPServerPort(void);
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREHUDHTTPServerStatus(void);
FOUNDATION_EXPORT NSString *KREHUDHTTPServerStatusText(void);

/// "http://127.0.0.1:<port>" when started, otherwise "".
FOUNDATION_EXPORT NSString *KREHUDHTTPServerBaseURL(void);

NS_ASSUME_NONNULL_END
