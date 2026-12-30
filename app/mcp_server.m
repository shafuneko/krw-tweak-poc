#import "mcp_server.h"

#import "engine_bridge.h"
#import "engine_log.h"
#import "engine_mem.h"
#import "engine_process.h"
#import "hud_engine.h"
#import "h5gg_engine.h"
#import "hosted_overlay.h"
#import "cyanide_bridge.h"
#import "inject_engine.h"
#import "krw.h"
#import "krw_runtime_diag.h"
#import "web_shell.h"

#import <arpa/inet.h>
#import <errno.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <netinet/in.h>
#import <netdb.h>
#import <pthread.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <unistd.h>

static const size_t kKREMCPMaxHeaderBytes = 64 * 1024;
static const size_t kKREMCPMaxBodyBytes = 8 * 1024 * 1024;
static const NSUInteger kKREMCPMaxReadLength = 65536;

@interface KREMCPServer ()
@property (nonatomic, readwrite, getter=isRunning) BOOL running;
@property (nonatomic, readwrite) uint16_t port;
@property (nonatomic, copy, readwrite) NSString *token;
@property (nonatomic, assign) int listenFD;
@property (nonatomic, assign) pthread_t thread;
@property (nonatomic, strong) NSLock *stateLock;
- (void)acceptLoop;
- (void)handleClient:(int)client;
- (void)handleOverlayRequest:(int)client method:(NSString *)method path:(NSString *)path query:(NSString *)query bodyData:(NSData *)bodyData;
@end

static int KREWriteAll(int fd, const void *buffer, size_t length) {
    const uint8_t *bytes = buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t written = send(fd, bytes + done, length - done, 0);
        if (written < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (written == 0) return -1;
        done += (size_t)written;
    }
    return 0;
}


static BOOL KREMCPPeerIsLoopback(int client) {
    struct sockaddr_storage storage;
    socklen_t length = sizeof(storage);
    if (getpeername(client, (struct sockaddr *)&storage, &length) != 0) return NO;
    if (storage.ss_family == AF_INET) {
        struct sockaddr_in *address = (struct sockaddr_in *)&storage;
        return (ntohl(address->sin_addr.s_addr) >> 24) == 127;
    }
    if (storage.ss_family == AF_INET6) {
        struct sockaddr_in6 *address = (struct sockaddr_in6 *)&storage;
        if (IN6_IS_ADDR_LOOPBACK(&address->sin6_addr)) return YES;
        const uint8_t *bytes = address->sin6_addr.s6_addr;
        static const uint8_t mapped[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (memcmp(bytes, mapped, 12) == 0 && bytes[12] == 127) return YES;
    }
    return NO;
}

static void KREMCPOverlayLogOnce(NSString *key, NSString *message, BOOL always) {
    static NSMutableDictionary<NSString *, NSNumber *> *counts;
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        counts = [NSMutableDictionary dictionary];
        lock = [NSLock new];
    });
    [lock lock];
    NSUInteger count = counts[key].unsignedIntegerValue + 1;
    counts[key] = @(count);
    [lock unlock];
    if (always || count <= 2 || count % 100 == 0) {
        KRELogFormat(@"[overlay-http] %@ (count=%lu)", message,
                     (unsigned long)count);
    }
}

static NSString *KREMCPReadResourceFile(NSString *name) {
    if (!name.length || [name containsString:@"/"] ||
        [name containsString:@".."]) return nil;
    NSString *www = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/www"];
    NSString *path = [www stringByAppendingPathComponent:name];
    NSString *text = [NSString stringWithContentsOfFile:path
                                              encoding:NSUTF8StringEncoding
                                                 error:nil];
    if (text.length) return text;
    NSString *bundlePath = [[NSBundle mainBundle]
        pathForResource:name.stringByDeletingPathExtension
                 ofType:name.pathExtension];
    if (!bundlePath.length) return nil;
    return [NSString stringWithContentsOfFile:bundlePath
                                    encoding:NSUTF8StringEncoding
                                       error:nil];
}

static NSString *KREMCPQueryValue(NSString *query, NSString *key) {
    for (NSString *pair in [query componentsSeparatedByString:@"&"]) {
        NSRange equals = [pair rangeOfString:@"="];
        if (equals.location == NSNotFound) continue;
        NSString *name = [pair substringToIndex:equals.location];
        if (![name isEqualToString:key]) continue;
        NSString *value = [pair substringFromIndex:equals.location + 1];
        value = [value stringByReplacingOccurrencesOfString:@"+"
                                                 withString:@" "];
        return [value stringByRemovingPercentEncoding] ?: value;
    }
    return nil;
}

static BOOL KREMCPOverlayScriptNameOK(NSString *name) {
    if (![name isKindOfClass:NSString.class]) return NO;
    if (name.length == 0 || name.length > 128) return NO;
    if ([name containsString:@"/"] || [name containsString:@"\\"] ||
        [name hasPrefix:@"."]) return NO;
    if (!([name hasSuffix:@".js"] || [name hasSuffix:@".html"])) return NO;
    NSCharacterSet *allowed = [NSCharacterSet
        characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    return [name rangeOfCharacterFromSet:[allowed invertedSet]].location == NSNotFound;
}

static NSData *KREMCPReadOverlayScript(NSString *name) {
    if (!KREMCPOverlayScriptNameOK(name)) return nil;
    NSString *documents = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents"];
    NSArray<NSString *> *candidates = @[
        [[documents stringByAppendingPathComponent:@"scripts"]
            stringByAppendingPathComponent:name],
        [[documents stringByAppendingPathComponent:@"www"]
            stringByAppendingPathComponent:name],
        [documents stringByAppendingPathComponent:name],
    ];
    for (NSString *path in candidates) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (data.length) return data;
    }
    return nil;
}

static NSString *const kKREOverlayShimScript =
    @"(function() {\n"
    @"  if (window.__krwOverlayShim) return;\n"
    @"  window.__krwOverlayShim = true;\n"
    @"  window.h5gg_internel_version = 7.9;\n"
    @"  function s(v) { return v === undefined || v === null ? '' : String(v); }\n"
    @"  function xhr(cmd, args) {\n"
    @"    try {\n"
    @"      var x = new XMLHttpRequest();\n"
    @"      x.open('POST', '/h5gg', false);\n"
    @"      x.setRequestHeader('Content-Type', 'application/json');\n"
    @"      x.send(JSON.stringify({cmd: cmd, args: args || []}));\n"
    @"      if (x.status < 200 || x.status >= 300) return null;\n"
    @"      return JSON.parse(x.responseText);\n"
    @"    } catch (e) { return null; }\n"
    @"  }\n"
    @"  function h5(cmd, args) { return xhr('h5gg.' + cmd, args); }\n"
    @"  function log(msg) { try { xhr('h5gg.overlayLog', [String(msg)]); } catch (e) {} }\n"
    @"  window.alert = function(msg) { log('alert: ' + msg); };\n"
    @"  window.confirm = function(msg) { log('confirm: ' + msg); return false; };\n"
    @"  window.prompt = function(msg, def) { log('prompt: ' + msg); return def || ''; };\n"
    @"  var h5gg = {\n"
    @"    require: function(minver) { return !!h5('require', [Number(minver)]); },\n"
    @"    setFloatTolerance: function(v) { h5('setFloatTolerance', [s(v)]); },\n"
    @"    searchNumber: function(value, type, from, to) { h5('searchNumber', [s(value), s(type), s(from), s(to)]); },\n"
    @"    searchNearby: function(value, type, range) { h5('searchNearby', [s(value), s(type), s(range)]); },\n"
    @"    getValue: function(address, type) { var r = h5('getValue', [s(address), s(type)]); return r === null || r === undefined ? '' : String(r); },\n"
    @"    setValue: function(address, value, type) { return !!h5('setValue', [s(address), s(value), s(type)]); },\n"
    @"    editAll: function(value, type) { return Number(h5('editAll', [s(value), s(type)])) || 0; },\n"
    @"    getResults: function(maxCount, skipCount) { var r = h5('getResults', [Number(maxCount) || 0, Number(skipCount) || 0]); return r || []; },\n"
    @"    getResultsCount: function() { return Number(h5('getResultsCount', [])) || 0; },\n"
    @"    clearResults: function() { h5('clearResults', []); },\n"
    @"    getRangesList: function(filter) { var r = h5('getRangesList', [s(filter)]); return r || []; },\n"
    @"    getProcList: function(filter) { return h5('getProcList', [s(filter)]); },\n"
    @"    setTargetProc: function(pid) { return !!h5('setTargetProc', [s(pid)]); },\n"
    @"    getLocalScripts: function() {\n"
    @"      var r = h5('getLocalScripts', []) || [];\n"
    @"      var out = [];\n"
    @"      for (var i = 0; i < r.length; i++) {\n"
    @"        out.push({name: r[i].name, path: location.origin + '/ui/script?name=' + encodeURIComponent(r[i].name)});\n"
    @"      }\n"
    @"      return out;\n"
    @"    },\n"
    @"    pickScriptFile: function(cb) { if (typeof cb === 'function') cb(''); },\n"
    @"    loadPlugin: function() { log('loadPlugin is unsupported in overlay mode'); return null; },\n"
    @"    makeTweak: function() { return 'overlay mode: save scripts with MCP save_script or Files app'; },\n"
    @"    setWindowVisible: function(visible) { h5('overlay.setMenuVisible', [!!visible]); },\n"
    @"    setWindowRect: function(x, y, w, h) { log('setWindowRect(' + x + ',' + y + ',' + w + ',' + h + ') ignored'); },\n"
    @"    setWindowDrag: function() {},\n"
    @"    setWindowTouch: function() {},\n"
    @"    getWindowVisible: function() { var st = h5('overlay.status', []) || {}; return !st.menuHidden; },\n"
    @"    setButtonImage: function() { return false; },\n"
    @"    setButtonAction: function(fn) { window.__krwButtonAction = fn; },\n"
    @"    setLayoutAction: function(cb) { if (typeof cb === 'function') { try { cb(window.innerWidth, window.innerHeight); } catch (e) {} } },\n"
    @"    hud: {\n"
    @"      enable: function(enabled) { return !!h5('hud.enable', [!!enabled]); },\n"
    @"      ready: function() { return !!h5('hud.ready', []); },\n"
    @"      clear: function() { h5('hud.clear', []); },\n"
    @"      box: function(x, y, w, h, color, thickness) {\n"
    @"        var a = [Number(x), Number(y), Number(w), Number(h), s(color)];\n"
    @"        if (thickness !== undefined && thickness !== null) a.push(Number(thickness));\n"
    @"        h5('hud.box', a);\n"
    @"      },\n"
    @"      text: function(x, y, text, color, size) {\n"
    @"        var a = [Number(x), Number(y), s(text), s(color)];\n"
    @"        if (size !== undefined && size !== null) a.push(Number(size));\n"
    @"        h5('hud.text', a);\n"
    @"      },\n"
    @"      line: function(x1, y1, x2, y2, color, thickness) {\n"
    @"        var a = [Number(x1), Number(y1), Number(x2), Number(y2), s(color)];\n"
    @"        if (thickness !== undefined && thickness !== null) a.push(Number(thickness));\n"
    @"        h5('hud.line', a);\n"
    @"      },\n"
    @"      commit: function() { return !!h5('hud.commit', []); },\n"
    @"      startLoop: function(fn, ms) { return null; },\n"
    @"      stopLoop: function(id) { return false; },\n"
    @"      getSize: function() { return {width: window.innerWidth, height: window.innerHeight}; }\n"
    @"    },\n"
    @"    overlay: {\n"
    @"      toggleMenu: function() { return !!h5('overlay.toggleMenu', []); },\n"
    @"      setMenuVisible: function(v) { return !!h5('overlay.setMenuVisible', [!!v]); },\n"
    @"      setIconVisible: function(v) { return !!h5('overlay.setIconVisible', [!!v]); },\n"
    @"      status: function() { return h5('overlay.status', []) || {}; }\n"
    @"    }\n"
    @"  };\n"
    @"  window.h5gg = h5gg;\n"
    @"  window.krw = {\n"
    @"    status: function() { return h5('status', []) || {}; },\n"
    @"    call: xhr,\n"
    @"    log: log\n"
    @"  };\n"
    @"  window.setWindowVisible = function(visible) { h5gg.overlay.setMenuVisible(!!visible); };\n"
    @"  window.setWindowDrag = function() {};\n"
    @"  window.setWindowRect = function(x, y, w, h) { h5gg.setWindowRect(x, y, w, h); };\n"
    @"  window.setWindowTouch = function() {};\n"
    @"  window.setButtonImage = function() { return false; };\n"
    @"  window.setButtonAction = function(fn) { window.__krwButtonAction = fn; };\n"
    @"  window.setLayoutAction = function(cb) { if (typeof cb === 'function') { try { cb(window.innerWidth, window.innerHeight); } catch (e) {} } };\n"
    @"  window.setFloatButton = function() {};\n"
    @"  window.setFloatWindow = function() {};\n"
    @"  window.closeMenu = function() { h5gg.overlay.setMenuVisible(false); };\n"
    @"  window.onerror = function(msg, src, line) { log('js error: ' + msg + ' @' + (src || '') + ':' + (line || 0)); };\n"
    @"  log('overlay H5GG UI shim loaded: ' + location.href);\n"
    @"})();";

static NSString *const kKREIconHTMLString =
    @"<!DOCTYPE html>\n"
    @"<html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1.0,user-scalable=no\">\n"
    @"<style>\n"
    @"html,body{margin:0;padding:0;width:100%;height:100%;background:transparent;overflow:hidden;\n"
    @"-webkit-user-select:none;user-select:none;-webkit-tap-highlight-color:transparent;}\n"
    @"#wrap{position:relative;width:56px;height:56px;}\n"
    @"#b{position:absolute;left:5px;top:5px;width:46px;height:46px;box-sizing:border-box;border-radius:13px;\n"
    @"background:rgba(28,28,30,0.94);border:1.5px solid rgba(255,255,255,0.88);display:flex;align-items:center;\n"
    @"justify-content:center;font:700 15px -apple-system,\"Helvetica Neue\",Arial,sans-serif;color:#fff;\n"
    @"text-shadow:0 1px 2px #000;box-shadow:0 3px 10px rgba(0,0,0,0.45);transition:background 0.12s, transform 0.12s;}\n"
    @"#b.tap{background:rgba(0,122,255,0.96);transform:scale(0.94);}\n"
    @"#ring{position:absolute;left:0;top:0;width:56px;height:56px;transform:rotate(-90deg);pointer-events:none;}\n"
    @"#ring circle{fill:none;stroke:rgba(0,122,255,0.0);stroke-width:3;stroke-linecap:round;\n"
    @"stroke-dasharray:157.08;stroke-dashoffset:157.08;}\n"
    @"#ring.armed circle{stroke:rgba(0,122,255,0.95);}\n"
    @"#ring.done circle{stroke:rgba(255,159,10,0.98);}\n"
    @"</style></head><body><div id=\"wrap\">\n"
    @"<svg id=\"ring\" viewBox=\"0 0 56 56\"><circle cx=\"28\" cy=\"28\" r=\"25\"/></svg>\n"
    @"<div id=\"b\">H5</div></div>\n"
    @"<script>\n"
    @"(function(){\n"
    @"  function post(cmd,args){\n"
    @"    try{\n"
    @"      var x=new XMLHttpRequest(); x.open('POST','/h5gg',false);\n"
    @"      x.setRequestHeader('Content-Type','application/json');\n"
    @"      x.send(JSON.stringify({cmd:cmd,args:args||[]}));\n"
    @"      return x.status>=200&&x.status<300?x.responseText:'';\n"
    @"    }catch(e){return '';}\n"
    @"  }\n"
    @"  var b=document.getElementById('b');\n"
    @"  var ring=document.getElementById('ring');\n"
    @"  var circle=ring.querySelector('circle');\n"
    @"  var pressStart=0, startX=0, startY=0, longTimer=null, longFired=false, pressing=false;\n"
    @"  var RING=157.08;\n"
    @"  function resetRing(){\n"
    @"    ring.classList.remove('armed','done');\n"
    @"    circle.style.transition='none';\n"
    @"    circle.style.strokeDashoffset=RING;\n"
    @"  }\n"
    @"  function startPress(x,y){\n"
    @"    pressing=true; longFired=false; pressStart=Date.now(); startX=x; startY=y;\n"
    @"    b.classList.add('tap'); ring.classList.add('armed');\n"
    @"    circle.style.transition='none'; circle.style.strokeDashoffset=RING;\n"
    @"    void circle.getBoundingClientRect();\n"
    @"    circle.style.transition='stroke-dashoffset 800ms linear';\n"
    @"    circle.style.strokeDashoffset='0';\n"
    @"    longTimer=setTimeout(function(){\n"
    @"      if(!pressing) return;\n"
    @"      longFired=true; pressing=false; b.classList.remove('tap');\n"
    @"      ring.classList.remove('armed'); ring.classList.add('done');\n"
    @"      if(navigator.vibrate){ try{ navigator.vibrate(15); }catch(e){} }\n"
    @"      post('h5gg.overlay.showConfirm',[]);\n"
    @"    }, 800);\n"
    @"  }\n"
    @"  function cancelPress(){\n"
    @"    if(longTimer){ clearTimeout(longTimer); longTimer=null; }\n"
    @"    pressing=false; b.classList.remove('tap'); resetRing();\n"
    @"  }\n"
    @"  function endPress(){\n"
    @"    if(!pressing) return;\n"
    @"    var held=Date.now()-pressStart;\n"
    @"    if(longTimer){ clearTimeout(longTimer); longTimer=null; }\n"
    @"    pressing=false; b.classList.remove('tap'); resetRing();\n"
    @"    if(longFired || held>=800) return;\n"
    @"    b.classList.add('tap');\n"
    @"    setTimeout(function(){ b.classList.remove('tap'); },140);\n"
    @"    post('h5gg.overlay.toggleMenu',[]);\n"
    @"  }\n"
    @"  function point(e){ return (e.touches&&e.touches[0])||(e.changedTouches&&e.changedTouches[0])||e; }\n"
    @"  function down(e){ if(e){e.preventDefault();e.stopPropagation();} var t=point(e); startPress(t.clientX||0,t.clientY||0); }\n"
    @"  function move(e){\n"
    @"    if(!pressing) return;\n"
    @"    var t=point(e);\n"
    @"    var dx=(t.clientX||0)-startX, dy=(t.clientY||0)-startY;\n"
    @"    if(dx*dx+dy*dy>144) cancelPress();\n"
    @"  }\n"
    @"  function up(e){ if(e){e.preventDefault();e.stopPropagation();} endPress(); }\n"
    @"  function cancel(e){ if(e){e.preventDefault();e.stopPropagation();} cancelPress(); }\n"
    @"  b.addEventListener('touchstart',down,{passive:false});\n"
    @"  b.addEventListener('touchmove',move,{passive:false});\n"
    @"  b.addEventListener('touchend',up,{passive:false});\n"
    @"  b.addEventListener('touchcancel',cancel,{passive:false});\n"
    @"  b.addEventListener('mousedown',down,false);\n"
    @"  b.addEventListener('mousemove',move,false);\n"
    @"  b.addEventListener('mouseup',up,false);\n"
    @"  b.addEventListener('mouseleave',cancel,false);\n"
    @"  document.addEventListener('contextmenu',function(e){e.preventDefault();},false);\n"
    @"  post('h5gg.overlayLog',['icon UI loaded (tap=menu toggle, long-press 0.8s=confirm)']);\n"
    @"})();\n"
    @"</script></body></html>";

static NSString *const kKREConfirmHTMLString =
    @"<!DOCTYPE html>\n"
    @"<html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1.0,user-scalable=no\">\n"
    @"<style>\n"
    @"html,body{margin:0;padding:0;width:100%;height:100%;background:transparent;overflow:hidden;\n"
    @"-webkit-user-select:none;user-select:none;-webkit-tap-highlight-color:transparent;\n"
    @"font-family:-apple-system,\"Helvetica Neue\",Arial,sans-serif;}\n"
    @"#panel{box-sizing:border-box;width:100%;height:100%;padding:14px 14px 10px;border-radius:16px;\n"
    @"background:rgba(24,24,28,0.97);border:1.5px solid rgba(255,255,255,0.22);\n"
    @"box-shadow:0 10px 34px rgba(0,0,0,0.55);display:flex;flex-direction:column;}\n"
    @"#title{color:#fff;font-weight:700;font-size:16px;text-align:center;margin:2px 0 3px;}\n"
    @"#sub{color:#9a9aa4;font-size:11px;text-align:center;margin-bottom:10px;}\n"
    @"button{appearance:none;border:none;border-radius:11px;height:44px;margin:5px 0;font-size:15px;\n"
    @"font-weight:600;color:#fff;width:100%;}\n"
    @"#respring{background:rgba(255,59,48,0.92);}\n"
    @"#exit{background:rgba(255,159,10,0.94);color:#1c1c1e;}\n"
    @"#cancel{background:rgba(120,120,128,0.45);color:#fff;}\n"
    @"button:active{transform:scale(0.97);filter:brightness(1.08);}\n"
    @"#hint{color:#8e8e93;font-size:10px;text-align:center;margin-top:auto;}\n"
    @"</style></head><body><div id=\"panel\">\n"
    @"<div id=\"title\">KRW Engine</div><div id=\"sub\">Overlay control</div>\n"
    @"<button id=\"respring\" onclick=\"act('respring')\">Respring</button>\n"
    @"<button id=\"exit\" onclick=\"act('exit')\">オーバーレイ終了</button>\n"
    @"<button id=\"cancel\" onclick=\"act('cancel')\">キャンセル</button>\n"
    @"<div id=\"hint\">長押しからのみ表示されます</div>\n"
    @"</div>\n"
    @"<script>\n"
    @"function post(cmd,args){\n"
    @"  try{ var x=new XMLHttpRequest(); x.open('POST','/h5gg',false);\n"
    @"    x.setRequestHeader('Content-Type','application/json');\n"
    @"    x.send(JSON.stringify({cmd:cmd,args:args||[]})); }catch(e){}\n"
    @"}\n"
    @"function act(a){ post('h5gg.overlay.confirm',[a]); }\n"
    @"post('h5gg.overlayLog',['confirm UI loaded']);\n"
    @"</script></body></html>";

static NSString *KREMCPOverlayIndexHTML(void) {
    NSString *html = KREMCPReadResourceFile(@"Index.html");
    NSString *jquery = KREMCPReadResourceFile(@"jquery.min.js");
    if (!html.length) {
        return @"<html><body style='background:#111;color:#eee;font-family:-apple-system'>"
               @"<h2>KRW Engine</h2><p>H5GG Index.html is missing.</p></body></html>";
    }
    if (jquery.length) {
        html = [html stringByReplacingOccurrencesOfString:@"var h5gg_jquery_stub;"
                                               withString:jquery];
    }
    NSString *inject = [NSString stringWithFormat:
        @"<script id=\"krw-overlay-shim\">\n%@\n</script>\n",
        kKREOverlayShimScript];
    NSRange headEnd = [html rangeOfString:@"</head>"];
    if (headEnd.location != NSNotFound) {
        html = [html stringByReplacingCharactersInRange:headEnd
                                             withString:[inject stringByAppendingString:@"</head>"]];
    } else {
        html = [inject stringByAppendingString:html];
    }
    NSString *startup = [NSUserDefaults.standardUserDefaults
        stringForKey:@"KRWStartupScript"];
    if (KREMCPOverlayScriptNameOK(startup)) {
        NSString *encoded = [startup
            stringByAddingPercentEncodingWithAllowedCharacters:
                NSCharacterSet.URLQueryAllowedCharacterSet] ?: startup;
        NSString *tag = [NSString stringWithFormat:
            @"<script src=\"/ui/script?name=%@\"></script>\n", encoded];
        NSRange bodyEnd = [html rangeOfString:@"</body>"
                                      options:NSBackwardsSearch];
        if (bodyEnd.location != NSNotFound) {
            html = [html stringByReplacingCharactersInRange:bodyEnd
                                                 withString:[tag stringByAppendingString:@"</body>"]];
        } else {
            html = [html stringByAppendingString:tag];
        }
        KREMCPOverlayLogOnce(@"ui:startup",
            [NSString stringWithFormat:@"GET /ui/index.html includes startup script %@",
                startup], NO);
    }
    return html;
}



static NSString *KREMCPJSONString(id object) {
    if (!object) return nil;
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:object
                                                   options:NSJSONWritingFragmentsAllowed
                                                     error:&error];
    if (!data) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSString *KREMCPJSONStringPretty(id object) {
    if (!object) return nil;
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:object
                                                   options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys
                                                     error:&error];
    if (!data) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSString *KREMCPStringArg(NSDictionary *arguments, NSString *key) {
    id value = arguments[key];
    if ([value isKindOfClass:NSString.class]) return value;
    if ([value isKindOfClass:NSNumber.class]) return [value stringValue];
    return nil;
}

static NSInteger KREMCPIntegerArg(NSDictionary *arguments, NSString *key,
                                  NSInteger fallback) {
    id value = arguments[key];
    if ([value isKindOfClass:NSNumber.class]) return [value integerValue];
    if ([value isKindOfClass:NSString.class]) return [value integerValue];
    return fallback;
}

static uint64_t KREMCPUInt64Arg(NSDictionary *arguments, NSString *key,
                                uint64_t fallback) {
    id value = arguments[key];
    if ([value isKindOfClass:NSNumber.class]) {
        return [value unsignedLongLongValue];
    }
    if ([value isKindOfClass:NSString.class]) {
        uint64_t parsed = 0;
        if (KREParseHexUInt64(value, &parsed)) return parsed;
        return strtoull([value UTF8String], NULL, 10);
    }
    return fallback;
}

static NSString *KREMCPSanitizeScriptName(NSString *raw, BOOL appendJS) {
    if (![raw isKindOfClass:NSString.class]) return nil;
    NSString *name = [raw stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (name.length == 0 || name.length > 128) return nil;
    if ([name containsString:@"/"] || [name containsString:@"\\"] ||
        [name hasPrefix:@"."]) return nil;
    NSCharacterSet *allowed = [NSCharacterSet
        characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    if ([name rangeOfCharacterFromSet:[allowed invertedSet]].location != NSNotFound) {
        return nil;
    }
    NSString *lower = name.lowercaseString;
    if (![lower hasSuffix:@".js"] && ![lower hasSuffix:@".html"]) {
        if (!appendJS) return nil;
        name = [name stringByAppendingString:@".js"];
    }
    return name;
}

static NSString *KREMCPFetchURLString(NSURL *url, NSString **error) {
    if (!url) {
        if (error) *error = @"invalid URL";
        return nil;
    }
    if ([url isFileURL]) {
        NSError *readError = nil;
        NSString *text = [NSString stringWithContentsOfURL:url
                                                 encoding:NSUTF8StringEncoding
                                                    error:&readError];
        if (!text) {
            if (error) *error = readError.localizedDescription ?: @"file read failed";
        }
        return text;
    }
    NSString *scheme = url.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) {
        if (error) *error = @"URL must be http(s) or file";
        return nil;
    }
    __block NSData *data = nil;
    __block NSError *taskError = nil;
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task = [[NSURLSession sharedSession]
        dataTaskWithURL:url completionHandler:^(NSData *body, NSURLResponse *response,
                                               NSError *requestError) {
            data = body;
            taskError = requestError;
            dispatch_semaphore_signal(semaphore);
        }];
    [task resume];
    if (dispatch_semaphore_wait(semaphore,
            dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC)) != 0) {
        [task cancel];
        if (error) *error = @"URL fetch timed out";
        return nil;
    }
    if (taskError || !data) {
        if (error) *error = taskError.localizedDescription ?: @"URL fetch failed";
        return nil;
    }
    NSString *text = [[NSString alloc] initWithData:data
                                           encoding:NSUTF8StringEncoding];
    if (!text && error) *error = @"URL content is not valid UTF-8 text";
    return text;
}

static void KREMCPWaitForWebIdle(KREWebViewController *web, NSTimeInterval timeout) {
    if (!web) return;
    usleep(150000);
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    while ([deadline timeIntervalSinceNow] > 0) {
        __block BOOL loading = NO;
        if ([NSThread isMainThread]) {
            loading = web.webView.isLoading;
        } else {
            dispatch_sync(dispatch_get_main_queue(), ^{
                loading = web.webView.isLoading;
            });
        }
        if (!loading) break;
        usleep(100000);
    }
    usleep(100000);
}

static NSString *KREMCPResultToString(id result) {
    if (!result || result == NSNull.null) return @"null";
    if ([result isKindOfClass:NSString.class]) return result;
    if ([result isKindOfClass:NSNumber.class]) return [result stringValue];
    if ([result isKindOfClass:NSArray.class] ||
        [result isKindOfClass:NSDictionary.class]) {
        NSString *json = KREMCPJSONString(result);
        return json ?: [result description];
    }
    return [result description];
}

static BOOL KREMCPEvaluateJS(NSString *code, NSString **outText,
                             NSString **outError) {
    if (outText) *outText = nil;
    if (outError) *outError = nil;
    KREWebViewController *web = KREGetWebViewController();
    if (!web) {
        if (outError) *outError = @"web view is not ready";
        return NO;
    }
    __block id result = nil;
    __block NSError *error = nil;
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    [web evaluateJavaScript:code completion:^(id value, NSError *evalError) {
        result = value;
        error = evalError;
        dispatch_semaphore_signal(semaphore);
    }];
    if (dispatch_semaphore_wait(semaphore,
            dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_SEC)) != 0) {
        if (outError) *outError = @"JavaScript evaluation timed out";
        return NO;
    }
    if (error) {
        if (outError) {
            *outError = error.localizedDescription ?: @"JavaScript error";
        }
        return NO;
    }
    if (outText) *outText = KREMCPResultToString(result);
    return YES;
}

static NSString *KREMCPAsciiDump(NSData *data, NSUInteger maxBytes) {
    const uint8_t *bytes = data.bytes;
    NSUInteger length = MIN(data.length, maxBytes);
    NSMutableString *ascii = [NSMutableString string];
    for (NSUInteger offset = 0; offset < length; offset += 16) {
        NSUInteger count = MIN((NSUInteger)16, length - offset);
        [ascii appendFormat:@"%08lx  ", (unsigned long)offset];
        for (NSUInteger i = 0; i < count; ++i) {
            uint8_t c = bytes[offset + i];
            [ascii appendFormat:@"%c", (c >= 0x20 && c <= 0x7e) ? (char)c : '.'];
        }
        [ascii appendString:@"\n"];
    }
    if (data.length > maxBytes) {
        [ascii appendFormat:@"... (%lu more bytes)\n",
            (unsigned long)(data.length - maxBytes)];
    }
    return ascii;
}

static NSDictionary *KREMCPTool(NSString *name, NSString *description,
                                NSDictionary *properties,
                                NSArray<NSString *> *required) {
    NSMutableDictionary *schema = [NSMutableDictionary dictionaryWithDictionary:@{
        @"type": @"object",
        @"properties": properties ?: @{},
    }];
    if (required.count) schema[@"required"] = required;
    return @{@"name": name, @"description": description, @"inputSchema": schema};
}

static NSArray<NSDictionary *> *KREMCPToolDefinitions(void) {
    NSDictionary *pidProp = @{@"type": @"integer",
        @"description": @"Process id (defaults to the attached process)"};
    return @[
        KREMCPTool(@"engine_status",
            @"Exploit/KRW status, kernel base/slide, attached process, write mode, scan state.",
            @{}, @[]),
        KREMCPTool(@"list_processes",
            @"List running processes via kernel R/W allproc walk (pid and name).",
            @{}, @[]),
        KREMCPTool(@"attach",
            @"Attach to a process by pid or name. All memory/scan tools then default to it.",
            @{@"pid": @{@"type": @"integer"},
              @"name": @{@"type": @"string",
                  @"description": @"Process name, e.g. SpringBoard or the game name"}},
            @[]),
        KREMCPTool(@"list_regions",
            @"List target vm_map regions (start/end/size/prot) and detected Mach-O modules",
            @{@"pid": pidProp}, @[]),
        KREMCPTool(@"read_memory",
            @"Read process memory (max 65536 bytes). Returns hex followed by an ASCII dump.",
            @{@"addr": @{@"type": @"string",
                  @"description": @"User virtual address, hex (0x...) or decimal"},
              @"length": @{@"type": @"integer", @"description": @"1..65536 bytes"},
              @"pid": pidProp},
            @[@"addr", @"length"]),
        KREMCPTool(@"write_memory",
            @"Write hex bytes to process memory. Refused while read-only mode is active.",
            @{@"addr": @{@"type": @"string"},
              @"hexdata": @{@"type": @"string",
                  @"description": @"Hex bytes, e.g. 01 02 0a ff or 01020aff"},
              @"pid": pidProp},
            @[@"addr", @"hexdata"]),
        KREMCPTool(@"get_value",
            @"Read a typed value (I8/U8/I16/U16/I32/U32/I64/U64/F32/F64). H5GG-compatible.",
            @{@"addr": @{@"type": @"string"},
              @"type": @{@"type": @"string"},
              @"pid": pidProp},
            @[@"addr", @"type"]),
        KREMCPTool(@"set_value",
            @"Write a typed value. Refused while read-only mode is active.",
            @{@"addr": @{@"type": @"string"},
              @"type": @{@"type": @"string"},
              @"value": @{@"type": @"string"},
              @"pid": pidProp},
            @[@"addr", @"type", @"value"]),
        KREMCPTool(@"scan_number",
            @"H5GG searchNumber: first call scans writable regions in [start,end) (default 0x0..0x8000000000); later calls refine existing results. maxBytes bounds bytes read (default 16 MiB).",
            @{@"value": @{@"type": @"string",
                  @"description": @"Exact value or range a~b"},
              @"type": @{@"type": @"string"},
              @"start": @{@"type": @"string", @"description": @"Hex start (0x...)"},
              @"end": @{@"type": @"string", @"description": @"Hex end (0x...)"},
              @"maxBytes": @{@"type": @"integer",
                  @"description": @"Optional scan budget in bytes (max 256 MiB)"}},
            @[@"value", @"type"]),
        KREMCPTool(@"get_results",
            @"Return current scan candidates (address, current value, type).",
            @{@"count": @{@"type": @"integer",
                  @"description": @"Max results to return (default 100, max 10000)"},
              @"offset": @{@"type": @"integer", @"description": @"Skip count (default 0)"}},
            @[]),
        KREMCPTool(@"clear_results",
            @"Clear scan results and start a fresh search next time.", @{}, @[]),
        KREMCPTool(@"eval_js",
            @"Evaluate JavaScript in the H5GG WebView page (h5gg.* and krw.* available) and return the result as text/JSON.",
            @{@"code": @{@"type": @"string"}}, @[@"code"]),
        KREMCPTool(@"load_html",
            @"Load HTML into the app WebView UI (inline html or http/https/file url). h5gg API stays injected.",
            @{@"html": @{@"type": @"string"},
              @"url": @{@"type": @"string"},
              @"name": @{@"type": @"string"}},
            @[]),
        KREMCPTool(@"load_js",
            @"Fetch/run JavaScript in the H5GG WebView (code or url). If name is given the script is saved to Documents/scripts.",
            @{@"code": @{@"type": @"string"},
              @"url": @{@"type": @"string"},
              @"name": @{@"type": @"string"}},
            @[]),
        KREMCPTool(@"save_script",
            @"Save a script (.js/.html) to Documents/scripts so it persists across launches.",
            @{@"name": @{@"type": @"string"},
              @"code": @{@"type": @"string"}},
            @[@"name", @"code"]),
        KREMCPTool(@"list_scripts",
            @"List saved scripts in Documents/scripts.", @{}, @[]),
        KREMCPTool(@"read_script",
            @"Return the contents of a saved script.",
            @{@"name": @{@"type": @"string"}}, @[@"name"]),
        KREMCPTool(@"delete_script",
            @"Delete a saved script.",
            @{@"name": @{@"type": @"string"}}, @[@"name"]),
        KREMCPTool(@"get_ui_html",
            @"Return the HTML currently loaded in the app WebView (debug).", @{}, @[]),
        KREMCPTool(@"get_logs",
            @"Return recent KRW Engine log lines.",
            @{@"tail": @{@"type": @"integer",
                  @"description": @"Number of trailing lines (default 200)"}},
            @[]),
        KREMCPTool(@"hud_enable",
            @"Create/show the SpringBoard AXUIPassiveWindow HUD overlay and its 80x80 EXIT respring button (h5gg.hud.enable(true)).",
            @{}, @[]),
        KREMCPTool(@"hud_disable",
            @"Hide the HUD overlay and stop HUD loops (h5gg.hud.enable(false)).",
            @{}, @[]),
        KREMCPTool(@"hud_ready",
            @"Return local HUD readiness state (cheap; no RemoteCall).",
            @{}, @[]),
        KREMCPTool(@"hud_clear",
            @"Clear the staged HUD primitives (does not clear the committed frame until the next hud_commit).",
            @{}, @[]),
        KREMCPTool(@"hud_box",
            @"Stage a rectangle outline in screen points (x,y,w,h, color #RRGGBB/#RRGGBBAA, thickness default 1.5). Call hud_commit to publish.",
            @{@"x": @{@"type": @"number"}, @"y": @{@"type": @"number"},
              @"w": @{@"type": @"number"}, @"h": @{@"type": @"number"},
              @"color": @{@"type": @"string", @"description": @"#RRGGBB or #RRGGBBAA (default #FFFFFF)"},
              @"thickness": @{@"type": @"number", @"description": @"Line width in pt (default 1.5)"}},
            @[@"x", @"y", @"w", @"h"]),
        KREMCPTool(@"hud_text",
            @"Stage text with top-left at (x,y) in screen points (color default #FFFFFF, size default 12). Call hud_commit to publish.",
            @{@"x": @{@"type": @"number"}, @"y": @{@"type": @"number"},
              @"text": @{@"type": @"string"},
              @"color": @{@"type": @"string", @"description": @"#RRGGBB or #RRGGBBAA (default #FFFFFF)"},
              @"size": @{@"type": @"number", @"description": @"Font size in pt (default 12)"}},
            @[@"x", @"y", @"text"]),
        KREMCPTool(@"hud_line",
            @"Stage a line segment (x1,y1)-(x2,y2) in screen points (color default #FFFFFF, thickness default 1.5). Call hud_commit to publish.",
            @{@"x1": @{@"type": @"number"}, @"y1": @{@"type": @"number"},
              @"x2": @{@"type": @"number"}, @"y2": @{@"type": @"number"},
              @"color": @{@"type": @"string", @"description": @"#RRGGBB or #RRGGBBAA (default #FFFFFF)"},
              @"thickness": @{@"type": @"number", @"description": @"Line width in pt (default 1.5)"}},
            @[@"x1", @"y1", @"x2", @"y2"]),
        KREMCPTool(@"hud_commit",
            @"Publish the staged primitives as one HUD frame to the SpringBoard overlay (one Duo RemoteCall session, pooled views, only changed properties sent). Read-only with respect to game memory.",
            @{}, @[]),
        KREMCPTool(@"hud_status",
            @"Return HUD state: ready/enabled, windowClass/windowLevel, staged counts, commit stats, active loops, last error.",
            @{}, @[]),
        KREMCPTool(@"hud_start_loop",
            @"Start a native-timer HUD test pattern loop (crosshair, moving box, HP bar, text, diagonal line) that commits every ms. Requires hud_enable first.",
            @{@"ms": @{@"type": @"number",
                  @"description": @"Interval in ms (8..10000, default 500)"}},
            @[]),
        KREMCPTool(@"hud_stop_loop",
            @"Stop a HUD loop by id, or all HUD loops when id is omitted.",
            @{@"id": @{@"type": @"string"}}, @[]),
        KREMCPTool(@"inject_tweak",
            @"Inject the bundled Krwtweak-<variant>.dylib into SpringBoard via a Duo general RemoteCall session (malloc -> write path -> dlopen(RTLD_NOW)); returns the dlopen handle, full dlerror text and classification. Targets SpringBoard only, never a game process.",
            @{@"variant": @{@"type": @"string",
                  @"description": @"adhoc (default), entitled, or unsigned"},
              @"sandbox_escape": @{@"type": @"boolean",
                  @"description": @"Attempt Vesper zero-length sandbox extension escape when /private/var/tmp is not writable (default true)"},
              @"grant_platform": @{@"type": @"boolean",
                  @"description": @"Grant P_PLATFORM (p_flag |= 0x80000000) to this app first (experimental, default false)"}},
            @[]),
        KREMCPTool(@"inject_status",
            @"Return the last inject_tweak result (attempts, dlopen ret, dlerror, sandbox/P_PLATFORM state).",
            @{}, @[]),
        KREMCPTool(@"entitlement_probe",
            @"Read-only kernel inspection of this process's code-signing chain (proc->p_textvp->vnode->ubc_info->cs_blob->OSEntitlements H/R), signature XML/DER, csops XML, and donor processes that carry com.apple.springboard.accessibility-window-hosting.",
            @{}, @[]),
        KREMCPTool(@"hosted_overlay_test",
            @"ZContainer/non-PAC alternative overlay: optionally borrow a donor's OSEntitlementsReadOnly via an aperture-mapped copy (H+0x10 redirect), then create an in-process UIWindow (level 10000010) and register its _contextId with SBSAccessibilityWindowHostingController registerWindowWithContextID:atLevel: on the main thread.",
            @{@"borrow_entitlements": @{@"type": @"boolean",
                  @"description": @"Borrow donor entitlements first (default true)"},
              @"donor": @{@"type": @"string",
                  @"description": @"Optional donor process name (default: auto-probe assistivetouchd, AccessibilityUIServer, SpringBoard, backboardd)"},
              @"grant_platform": @{@"type": @"boolean",
                  @"description": @"Grant P_PLATFORM to this app first (experimental, default false)"}},
            @[]),
        KREMCPTool(@"hosted_overlay_stop",
            @"Hide/stop the hosted overlay window (entitlement patch stays until restore/cleanup).",
            @{}, @[]),
        KREMCPTool(@"hosted_overlay_status",
            @"Return entitlement patch and hosted overlay state (patched, donor, contextId, csops XML).",
            @{}, @[]),
        KREMCPTool(@"cyanide_status",
            @"Cyanide beta-7 TaskRop RemoteCall + QuickLoader v11 overlay status (connected, target pid, last call ok, overlay state).",
            @{}, @[]),
        KREMCPTool(@"cyanide_connect",
            @"Initialize the vendored Cyanide beta-7 TaskRop RemoteCall session against SpringBoard (same path as Cyanide QuickLoader). Requires the exploit READY.",
            @{}, @[]),
        KREMCPTool(@"cyanide_disconnect",
            @"Tear down the Cyanide TaskRop session (destroy_remote_call) and hide the overlay window.",
            @{}, @[]),
        KREMCPTool(@"cyanide_call",
            @"Call a function in SpringBoard through Cyanide TaskRop RemoteCall (dlsym + up to 8 uint64 args). Examples: getpid, malloc, free, dlopen, dlerror, objc_msgSend.",
            @{@"name": @{@"type": @"string", @"description": @"Function name"},
              @"args": @{@"type": @"array", @"description": @"Up to 8 integer/hex-string arguments"},
              @"timeout": @{@"type": @"integer", @"description": @"Timeout seconds (default 5)"}},
            @[@"name"]),
        KREMCPTool(@"cyanide_read",
            @"Read remote memory from SpringBoard through the Cyanide TaskRop session (address + length, returns hex).",
            @{@"address": @{@"type": @"string", @"description": @"Remote address (hex or decimal)"},
              @"length": @{@"type": @"integer", @"description": @"Bytes to read (max 1MB)"}},
            @[@"address", @"length"]),
        KREMCPTool(@"cyanide_write",
            @"Write remote memory in SpringBoard through the Cyanide TaskRop session (address + hex bytes).",
            @{@"address": @{@"type": @"string", @"description": @"Remote address (hex or decimal)"},
              @"hex": @{@"type": @"string", @"description": @"Hex bytes to write"}},
            @[@"address", @"hex"]),
        KREMCPTool(@"cyanide_objc",
            @"Objective-C bridge over Cyanide TaskRop: op=class|sel|nsstr|responds|msg|msg_main. Args: class/selector/string/object/retained/a0..a3; returns pointer/boolean as hex.",
            @{@"op": @{@"type": @"string", @"description": @"class|sel|nsstr|responds|msg|msg_main"},
              @"class": @{@"type": @"string"},
              @"selector": @{@"type": @"string"},
              @"string": @{@"type": @"string"},
              @"object": @{@"type": @"string"},
              @"retained": @{@"type": @"boolean"},
              @"a0": @{@"type": @"string"}, @"a1": @{@"type": @"string"},
              @"a2": @{@"type": @"string"}, @"a3": @{@"type": @"string"}},
            @[@"op"]),
        KREMCPTool(@"cyanide_overlay_test",
            @"Native equivalent of Cyanide QuickLoader overlay-poc.js v11: AXUIPassiveWindow full-screen pass-through tint + labels + corner EXIT button wired to UIApplication terminateWithSuccess, driven through TaskRop remote_objc.",
            @{}, @[]),
        KREMCPTool(@"cyanide_overlay_stop",
            @"Hide the Cyanide TaskRop overlay (v11 window + corner EXIT window).",
            @{}, @[]),
        KREMCPTool(@"cyanide_overlay_status",
            @"Return the Cyanide TaskRop overlay state (active, window pointers, ticks, summary).",
            @{}, @[]),
    ];
}

#pragma mark - Tools

static NSDictionary *KREMCPText(NSString *text, BOOL isError) {
    return @{
        @"content": @[@{@"type": @"text", @"text": text ?: @""}],
        @"isError": @(isError),
    };
}

static BOOL KREMCPHasArg(NSDictionary *arguments, NSString *key) {
    id value = arguments[key];
    return value != nil && ![value isKindOfClass:NSNull.class];
}

static uint64_t KREMCPAddressArg(NSDictionary *arguments, NSString *key,
                                 BOOL *presentOut) {
    id value = arguments[key];
    if (presentOut) *presentOut = NO;
    if (!value || [value isKindOfClass:NSNull.class]) return 0;
    if ([value isKindOfClass:NSNumber.class]) {
        if (presentOut) *presentOut = YES;
        return [value unsignedLongLongValue];
    }
    if (![value isKindOfClass:NSString.class] || ![(NSString *)value length])
        return 0;
    const char *text = [(NSString *)value UTF8String];
    if (!text) return 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(text, &end, 0);
    if (end == text || (end && *end != '\0')) {
        parsed = strtoull(text, NULL, 16);
    }
    if (presentOut) *presentOut = YES;
    return (uint64_t)parsed;
}

static NSString *KREMCPSHA256Hex(NSData *data) {
    if (!data.length) return @"";
    NSMutableString *hex = [NSMutableString stringWithCapacity:
        data.length * 2];
    const uint8_t *bytes = data.bytes;
    for (NSUInteger i = 0; i < data.length; ++i) {
        [hex appendFormat:@"%02x", bytes[i]];
    }
    return hex;
}

static NSData *KREMCPHexData(NSString *hex) {
    if (![hex isKindOfClass:NSString.class]) return nil;
    NSMutableString *clean = [hex mutableCopy];
    [clean replaceOccurrencesOfString:@" " withString:@""
                           options:0 range:NSMakeRange(0, clean.length)];
    [clean replaceOccurrencesOfString:@"0x" withString:@""
                           options:NSCaseInsensitiveSearch
                             range:NSMakeRange(0, clean.length)];
    if (clean.length == 0 || (clean.length % 2) != 0) return nil;
    NSMutableData *data = [NSMutableData dataWithCapacity:clean.length / 2];
    const char *bytes = clean.UTF8String;
    for (NSUInteger i = 0; i < clean.length; i += 2) {
        char pair[3] = {bytes[i], bytes[i + 1], 0};
        char *end = NULL;
        unsigned long value = strtoul(pair, &end, 16);
        if (end == pair || *end != '\0') return nil;
        uint8_t byte = (uint8_t)value;
        [data appendBytes:&byte length:1];
    }
    return [data copy];
}

static double KREMCPDoubleArg(NSDictionary *arguments, NSString *key,
                              double fallback) {
    id value = arguments[key];
    if ([value isKindOfClass:NSNumber.class]) return [value doubleValue];
    if ([value isKindOfClass:NSString.class]) {
        NSScanner *scanner = [NSScanner scannerWithString:value];
        double result = 0;
        if ([scanner scanDouble:&result] && scanner.isAtEnd) return result;
        return NAN;
    }
    return fallback;
}

static NSDictionary *KREMCPToolResult(NSString *toolName,
                                      NSDictionary *arguments,
                                      BOOL *isErrorOut) {
    *isErrorOut = NO;
    if ([toolName isEqualToString:@"engine_status"]) {
        KRWInfo info = krw_info();
        KREMCPServer *server = [KREMCPServer sharedServer];
        NSDictionary *status = @{
            @"version": KREEngineVersion(),
            @"exploitReady": @(KREExploitReady()),
            @"krwActive": @(krw_is_ready()),
            @"kernelBase": [NSString stringWithFormat:@"0x%llx", info.kernelBase],
            @"kernelSlide": [NSString stringWithFormat:@"0x%llx", info.kernelSlide],
            @"attachedPid": @(KREAttachedPID()),
            @"attachedName": KREAttachedName() ?: @"",
            @"writeEnabled": @(KREWriteAccessEnabled()),
            @"scanBudget": @(KREH5GGScanBudget()),
            @"resultCount": @(KREH5GGResultsCount()),
            @"mcpRunning": @(server.isRunning),
            @"mcpPort": @(server.port),
            @"mcpEndpoint": server.endpointURL ?: @"",
            @"hud": KREHudStatus(),
            @"runtime": KRERuntimeDiagnostics(),
        };
        return KREMCPText(KREMCPJSONStringPretty(status), NO);
    }
    if ([toolName isEqualToString:@"list_processes"]) {
        if (!KREExploitReady()) {
            *isErrorOut = YES;
            return KREMCPText(@"KRW is not ready; run Run Exploit first.", YES);
        }
        NSString *error = nil;
        NSArray<NSDictionary<NSString *, id> *> *list =
            KRESnapshotProcesses(&error);
        if (!list) {
            *isErrorOut = YES;
            return KREMCPText(error ?: @"process listing failed", YES);
        }
        NSMutableArray *rows = [NSMutableArray arrayWithCapacity:list.count];
        for (NSDictionary<NSString *, id> *process in list) {
            [rows addObject:@{@"pid": process[@"pid"] ?: @0,
                              @"name": process[@"name"] ?: @"?"}];
        }
        return KREMCPText(KREMCPJSONString(rows) ?: @"[]", NO);
    }
    if ([toolName isEqualToString:@"attach"]) {
        if (!KREExploitReady()) {
            *isErrorOut = YES;
            return KREMCPText(@"KRW is not ready; run Run Exploit first.", YES);
        }
        NSString *error = nil;
        NSArray<NSDictionary<NSString *, id> *> *list =
            KRESnapshotProcesses(&error);
        if (!list) {
            *isErrorOut = YES;
            return KREMCPText(error ?: @"process listing failed", YES);
        }
        NSNumber *pidNumber = [arguments[@"pid"] isKindOfClass:NSNumber.class] ?
            arguments[@"pid"] : nil;
        NSString *name = KREMCPStringArg(arguments, @"name");
        NSDictionary *match = nil;
        if (pidNumber) {
            int wanted = [pidNumber intValue];
            for (NSDictionary *process in list) {
                if ([process[@"pid"] intValue] == wanted) {
                    match = process;
                    break;
                }
            }
        } else if (name.length) {
            for (NSDictionary *process in list) {
                if ([process[@"name"] isEqualToString:name]) {
                    match = process;
                    break;
                }
            }
            if (!match) {
                for (NSDictionary *process in list) {
                    if ([[process[@"name"] lowercaseString]
                            isEqualToString:name.lowercaseString]) {
                        match = process;
                        break;
                    }
                }
            }
        } else {
            *isErrorOut = YES;
            return KREMCPText(@"attach requires pid or name", YES);
        }
        if (!match) {
            *isErrorOut = YES;
            return KREMCPText(@"process not found", YES);
        }
        int pid = [match[@"pid"] intValue];
        NSString *foundName = match[@"name"] ?: @"?";
        if (pid <= 0) {
            *isErrorOut = YES;
            return KREMCPText(@"kernel_task (pid 0) is not supported; attach an app process such as SpringBoard or the game", YES);
        }
        KREH5GGClearResults();
        KRESetAttachedProcess((pid_t)pid, foundName);
        return KREMCPText(KREMCPJSONString(@{@"pid": @(pid),
                                             @"name": foundName}) ?: @"", NO);
    }
    if ([toolName isEqualToString:@"read_memory"]) {
        if (!KREExploitReady()) {
            *isErrorOut = YES;
            return KREMCPText(@"KRW is not ready; run Run Exploit first.", YES);
        }
        int pid = (int)KREMCPIntegerArg(arguments, @"pid", KREAttachedPID());
        if (pid <= 0) {
            *isErrorOut = YES;
            return KREMCPText(@"no process attached (pass pid or call attach)", YES);
        }
        NSString *addressText = KREMCPStringArg(arguments, @"addr");
        uint64_t address = 0;
        if (!addressText || !KREParseHexUInt64(addressText, &address)) {
            *isErrorOut = YES;
            return KREMCPText(@"addr must be a hex address (0x...)", YES);
        }
        NSInteger length = KREMCPIntegerArg(arguments, @"length", 0);
        if (length <= 0 || (NSUInteger)length > kKREMCPMaxReadLength) {
            *isErrorOut = YES;
            return KREMCPText(@"length must be 1..65536", YES);
        }
        NSData *data = nil;
        NSString *error = nil;
        if (!KREReadMemory((pid_t)pid, address, (size_t)length, &data, &error)) {
            *isErrorOut = YES;
            return KREMCPText(error ?: @"memory read failed", YES);
        }
        const uint8_t *bytes = data.bytes;
        NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 2];
        for (NSUInteger i = 0; i < data.length; ++i) {
            [hex appendFormat:@"%02x", bytes[i]];
        }
        NSString *ascii = KREMCPAsciiDump(data, 4096);
        NSString *text = [NSString stringWithFormat:@"%@\n\nASCII:\n%@", hex, ascii];
        return KREMCPText(text, NO);
    }
    if ([toolName isEqualToString:@"write_memory"]) {
        if (!KREWriteAccessEnabled()) {
            *isErrorOut = YES;
            return KREMCPText(@"read-only mode: enable Memory writes (opt-in) in KRW Engine first.", YES);
        }
        int pid = (int)KREMCPIntegerArg(arguments, @"pid", KREAttachedPID());
        if (pid <= 0) {
            *isErrorOut = YES;
            return KREMCPText(@"no process attached (pass pid or call attach)", YES);
        }
        NSString *addressText = KREMCPStringArg(arguments, @"addr");
        uint64_t address = 0;
        if (!addressText || !KREParseHexUInt64(addressText, &address)) {
            *isErrorOut = YES;
            return KREMCPText(@"addr must be a hex address (0x...)", YES);
        }
        NSString *hexData = KREMCPStringArg(arguments, @"hexdata");
        NSData *data = KREParseHexBytes(hexData);
        if (!data || data.length == 0) {
            *isErrorOut = YES;
            return KREMCPText(@"hexdata must contain whole hex bytes (e.g. 01 02 ff)", YES);
        }
        NSString *error = nil;
        if (!KREWriteMemory((pid_t)pid, address, data, &error)) {
            *isErrorOut = YES;
            return KREMCPText(error ?: @"memory write failed", YES);
        }
        return KREMCPText([NSString stringWithFormat:@"wrote %lu byte(s) to 0x%llx",
            (unsigned long)data.length, address], NO);
    }
    if ([toolName isEqualToString:@"get_value"]) {
        int pid = (int)KREMCPIntegerArg(arguments, @"pid", KREAttachedPID());
        if (pid <= 0) {
            *isErrorOut = YES;
            return KREMCPText(@"no process attached (pass pid or call attach)", YES);
        }
        NSString *address = KREMCPStringArg(arguments, @"addr");
        NSString *type = KREMCPStringArg(arguments, @"type");
        NSString *error = nil;
        NSString *value = KREH5GGGetValue((pid_t)pid, address ?: @"", type ?: @"", &error);
        if (error) {
            *isErrorOut = YES;
            return KREMCPText(error, YES);
        }
        return KREMCPText(value ?: @"", NO);
    }
    if ([toolName isEqualToString:@"set_value"]) {
        if (!KREWriteAccessEnabled()) {
            *isErrorOut = YES;
            return KREMCPText(@"read-only mode: enable Memory writes (opt-in) in KRW Engine first.", YES);
        }
        int pid = (int)KREMCPIntegerArg(arguments, @"pid", KREAttachedPID());
        if (pid <= 0) {
            *isErrorOut = YES;
            return KREMCPText(@"no process attached (pass pid or call attach)", YES);
        }
        NSString *address = KREMCPStringArg(arguments, @"addr");
        NSString *type = KREMCPStringArg(arguments, @"type");
        NSString *value = KREMCPStringArg(arguments, @"value");
        NSString *error = nil;
        if (!KREH5GGSetValue((pid_t)pid, address ?: @"", value ?: @"",
                             type ?: @"", &error)) {
            *isErrorOut = YES;
            return KREMCPText(error ?: @"set_value failed", YES);
        }
        return KREMCPText(@"ok", NO);
    }
    if ([toolName isEqualToString:@"scan_number"]) {
        NSString *value = KREMCPStringArg(arguments, @"value");
        NSString *type = KREMCPStringArg(arguments, @"type");
        if (!value.length || !type.length) {
            *isErrorOut = YES;
            return KREMCPText(@"scan_number requires value and type", YES);
        }
        NSString *start = KREMCPStringArg(arguments, @"start") ?: @"0x0";
        NSString *end = KREMCPStringArg(arguments, @"end") ?: @"0x8000000000";
        uint64_t maxBytes = KREMCPUInt64Arg(arguments, @"maxBytes", 0);
        NSString *error = nil;
        NSDictionary *stats = KREH5GGSearchNumber(value, type, start, end,
                                                  maxBytes, &error);
        if (!stats) {
            *isErrorOut = YES;
            return KREMCPText(error ?: @"scan failed", YES);
        }
        return KREMCPText(KREMCPJSONString(stats) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"get_results"]) {
        NSInteger count = KREMCPIntegerArg(arguments, @"count", 100);
        if (count <= 0) count = 100;
        if (count > 10000) count = 10000;
        NSInteger offset = KREMCPIntegerArg(arguments, @"offset", 0);
        if (offset < 0) offset = 0;
        NSArray<NSDictionary<NSString *, id> *> *rows =
            KREH5GGGetResults(count, offset);
        return KREMCPText(KREMCPJSONString(rows ?: @[]) ?: @"[]", NO);
    }
    if ([toolName isEqualToString:@"clear_results"]) {
        KREH5GGClearResults();
        return KREMCPText(@"cleared", NO);
    }
    if ([toolName isEqualToString:@"eval_js"]) {
        NSString *code = KREMCPStringArg(arguments, @"code");
        if (!code.length) {
            *isErrorOut = YES;
            return KREMCPText(@"eval_js requires code", YES);
        }
        NSString *text = nil, *error = nil;
        if (!KREMCPEvaluateJS(code, &text, &error)) {
            *isErrorOut = YES;
            return KREMCPText(error ?: @"JavaScript evaluation failed", YES);
        }
        return KREMCPText(text ?: @"null", NO);
    }
    if ([toolName isEqualToString:@"load_html"]) {
        KREWebViewController *web = KREGetWebViewController();
        if (!web) {
            *isErrorOut = YES;
            return KREMCPText(@"web view is not ready", YES);
        }
        NSString *html = KREMCPStringArg(arguments, @"html");
        NSString *urlText = KREMCPStringArg(arguments, @"url");
        NSString *name = KREMCPStringArg(arguments, @"name");
        if (html.length) {
            [web loadHTMLSource:html name:name];
            KREMCPWaitForWebIdle(web, 10.0);
            return KREMCPText([NSString stringWithFormat:@"loaded inline HTML (%lu bytes)",
                (unsigned long)html.length], NO);
        }
        if (urlText.length) {
            NSURL *url = [NSURL URLWithString:urlText];
            if (!url) {
                *isErrorOut = YES;
                return KREMCPText(@"invalid URL", YES);
            }
            [web loadURL:url];
            KREMCPWaitForWebIdle(web, 15.0);
            return KREMCPText([NSString stringWithFormat:@"loaded URL %@", url.absoluteString], NO);
        }
        *isErrorOut = YES;
        return KREMCPText(@"load_html requires html or url", YES);
    }
    if ([toolName isEqualToString:@"load_js"]) {
        NSString *code = KREMCPStringArg(arguments, @"code");
        NSString *urlText = KREMCPStringArg(arguments, @"url");
        NSString *name = KREMCPStringArg(arguments, @"name");
        NSString *error = nil;
        if (!code.length && urlText.length) {
            NSURL *url = [NSURL URLWithString:urlText];
            code = KREMCPFetchURLString(url, &error);
            if (!code) {
                *isErrorOut = YES;
                return KREMCPText(error ?: @"script fetch failed", YES);
            }
        }
        if (!code.length) {
            *isErrorOut = YES;
            return KREMCPText(@"load_js requires code or url", YES);
        }
        NSString *savedPath = nil;
        if (name.length) {
            NSString *scriptName = KREMCPSanitizeScriptName(name, YES);
            if (!scriptName) {
                *isErrorOut = YES;
                return KREMCPText(@"invalid script name", YES);
            }
            NSString *directory = [[NSHomeDirectory()
                stringByAppendingPathComponent:@"Documents"]
                stringByAppendingPathComponent:@"scripts"];
            [[NSFileManager defaultManager] createDirectoryAtPath:directory
                withIntermediateDirectories:YES attributes:nil error:nil];
            savedPath = [directory stringByAppendingPathComponent:scriptName];
            [code writeToFile:savedPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
        NSString *text = nil;
        if (!KREMCPEvaluateJS(code, &text, &error)) {
            *isErrorOut = YES;
            return KREMCPText(error ?: @"JavaScript evaluation failed", YES);
        }
        if (savedPath) {
            return KREMCPText([NSString stringWithFormat:@"%@\n(saved: %@)",
                text ?: @"null", savedPath], NO);
        }
        return KREMCPText(text ?: @"null", NO);
    }
    if ([toolName isEqualToString:@"save_script"] || [toolName isEqualToString:@"read_script"] ||
        [toolName isEqualToString:@"delete_script"]) {
        NSString *rawName = KREMCPStringArg(arguments, @"name");
        NSString *scriptName = KREMCPSanitizeScriptName(rawName, NO);
        if (!scriptName) {
            *isErrorOut = YES;
            return KREMCPText(@"invalid script name (use letters, digits, ._- and .js/.html suffix)", YES);
        }
        NSString *directory = [[NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents"]
            stringByAppendingPathComponent:@"scripts"];
        [[NSFileManager defaultManager] createDirectoryAtPath:directory
            withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *path = [directory stringByAppendingPathComponent:scriptName];
        if ([toolName isEqualToString:@"save_script"]) {
            NSString *code = KREMCPStringArg(arguments, @"code");
            if (code == nil) {
                *isErrorOut = YES;
                return KREMCPText(@"save_script requires code", YES);
            }
            NSError *writeError = nil;
            if (![code writeToFile:path atomically:YES encoding:NSUTF8StringEncoding
                             error:&writeError]) {
                *isErrorOut = YES;
                return KREMCPText(writeError.localizedDescription ?: @"save failed", YES);
            }
            return KREMCPText(path, NO);
        }
        if ([toolName isEqualToString:@"read_script"]) {
            NSError *readError = nil;
            NSString *code = [NSString stringWithContentsOfFile:path
                                                       encoding:NSUTF8StringEncoding
                                                          error:&readError];
            if (!code) {
                *isErrorOut = YES;
                return KREMCPText(readError.localizedDescription ?: @"script not found", YES);
            }
            return KREMCPText(code, NO);
        }
        NSError *removeError = nil;
        if (![[NSFileManager defaultManager] removeItemAtPath:path error:&removeError]) {
            *isErrorOut = YES;
            return KREMCPText(removeError.localizedDescription ?: @"delete failed", YES);
        }
        return KREMCPText(@"deleted", NO);
    }
    if ([toolName isEqualToString:@"list_scripts"]) {
        NSString *directory = [[NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents"]
            stringByAppendingPathComponent:@"scripts"];
        [[NSFileManager defaultManager] createDirectoryAtPath:directory
            withIntermediateDirectories:YES attributes:nil error:nil];
        NSArray<NSString *> *files =
            [[NSFileManager defaultManager] contentsOfDirectoryAtPath:directory error:nil];
        NSMutableArray *rows = [NSMutableArray array];
        for (NSString *file in [files sortedArrayUsingSelector:@selector(compare:)]) {
            if ([file hasPrefix:@"."]) continue;
            NSString *path = [directory stringByAppendingPathComponent:file];
            NSDictionary *attributes = [[NSFileManager defaultManager]
                attributesOfItemAtPath:path error:nil];
            [rows addObject:@{
                @"name": file,
                @"size": attributes[NSFileSize] ?: @0,
                @"modified": [attributes[NSFileModificationDate] description] ?: @"",
            }];
        }
        return KREMCPText(KREMCPJSONString(rows) ?: @"[]", NO);
    }
    if ([toolName isEqualToString:@"get_ui_html"]) {
        KREWebViewController *web = KREGetWebViewController();
        if (!web) {
            *isErrorOut = YES;
            return KREMCPText(@"web view is not ready", YES);
        }
        return KREMCPText([web currentHTML] ?: @"", NO);
    }
    if ([toolName isEqualToString:@"get_logs"]) {
        NSInteger tail = KREMCPIntegerArg(arguments, @"tail", 200);
        if (tail <= 0) tail = 200;
        if (tail > 2000) tail = 2000;
        NSArray<NSString *> *lines = KRELogRecentLines();
        NSUInteger start = lines.count > (NSUInteger)tail ?
            lines.count - (NSUInteger)tail : 0;
        NSArray<NSString *> *slice = [lines subarrayWithRange:
            NSMakeRange(start, lines.count - start)];
        return KREMCPText([slice componentsJoinedByString:@"\n"], NO);
    }
    if ([toolName isEqualToString:@"hud_enable"] ||
        [toolName isEqualToString:@"hud_disable"]) {
        BOOL enable = [toolName isEqualToString:@"hud_enable"];
        NSString *error = nil;
        BOOL ok = KREHudEnable(enable, &error);
        NSMutableDictionary *reply = [@{
            @"ok": @(ok),
            @"enabled": @(KREHudEnabled()),
            @"ready": @(KREHudReady()),
            @"status": KREHudStatus(),
        } mutableCopy];
        if (error) reply[@"error"] = error;
        if (!ok) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", !ok);
    }
    if ([toolName isEqualToString:@"hud_ready"]) {
        NSDictionary *reply = @{
            @"ready": @(KREHudReady()),
            @"enabled": @(KREHudEnabled()),
        };
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"hud_clear"]) {
        KREHudClearStaging();
        NSDictionary *reply = @{@"ok": @YES, @"status": KREHudStatus()};
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"hud_box"]) {
        double x = KREMCPDoubleArg(arguments, @"x", NAN);
        double y = KREMCPDoubleArg(arguments, @"y", NAN);
        double w = KREMCPDoubleArg(arguments, @"w", NAN);
        double h = KREMCPDoubleArg(arguments, @"h", NAN);
        NSString *color = KREMCPHasArg(arguments, @"color") ?
            KREMCPStringArg(arguments, @"color") : @"#FFFFFF";
        BOOL hasThickness = KREMCPHasArg(arguments, @"thickness");
        double thickness = hasThickness ?
            KREMCPDoubleArg(arguments, @"thickness", NAN) : 0;
        BOOL accepted = KREHudStageBox(x, y, w, h, color, thickness,
                                       hasThickness);
        NSDictionary *reply = @{
            @"ok": @(accepted),
            @"accepted": @(accepted),
            @"status": KREHudStatus(),
        };
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"hud_text"]) {
        double x = KREMCPDoubleArg(arguments, @"x", NAN);
        double y = KREMCPDoubleArg(arguments, @"y", NAN);
        NSString *text = KREMCPStringArg(arguments, @"text");
        NSString *color = KREMCPHasArg(arguments, @"color") ?
            KREMCPStringArg(arguments, @"color") : @"#FFFFFF";
        BOOL hasSize = KREMCPHasArg(arguments, @"size");
        double size = hasSize ? KREMCPDoubleArg(arguments, @"size", NAN) : 0;
        BOOL accepted = KREHudStageText(x, y, text, color, size, hasSize);
        NSDictionary *reply = @{
            @"ok": @(accepted),
            @"accepted": @(accepted),
            @"status": KREHudStatus(),
        };
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"hud_line"]) {
        double x1 = KREMCPDoubleArg(arguments, @"x1", NAN);
        double y1 = KREMCPDoubleArg(arguments, @"y1", NAN);
        double x2 = KREMCPDoubleArg(arguments, @"x2", NAN);
        double y2 = KREMCPDoubleArg(arguments, @"y2", NAN);
        NSString *color = KREMCPHasArg(arguments, @"color") ?
            KREMCPStringArg(arguments, @"color") : @"#FFFFFF";
        BOOL hasThickness = KREMCPHasArg(arguments, @"thickness");
        double thickness = hasThickness ?
            KREMCPDoubleArg(arguments, @"thickness", NAN) : 0;
        BOOL accepted = KREHudStageLine(x1, y1, x2, y2, color, thickness,
                                        hasThickness);
        NSDictionary *reply = @{
            @"ok": @(accepted),
            @"accepted": @(accepted),
            @"status": KREHudStatus(),
        };
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"hud_commit"]) {
        NSString *error = nil;
        BOOL ok = KREHudCommit(&error);
        NSMutableDictionary *reply = [@{
            @"ok": @(ok),
            @"status": KREHudStatus(),
        } mutableCopy];
        if (error) reply[@"error"] = error;
        if (!ok) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", !ok);
    }
    if ([toolName isEqualToString:@"hud_status"]) {
        return KREMCPText(KREMCPJSONStringPretty(KREHudStatus()) ?: @"{}",
                          NO);
    }
    if ([toolName isEqualToString:@"hud_start_loop"]) {
        double ms = KREMCPHasArg(arguments, @"ms") ?
            KREMCPDoubleArg(arguments, @"ms", NAN) : 500.0;
        NSString *error = nil;
        BOOL ok = KREHudStartTestLoop(ms, &error);
        NSMutableDictionary *reply = [@{
            @"ok": @(ok),
            @"status": KREHudStatus(),
        } mutableCopy];
        if (error) reply[@"error"] = error;
        if (!ok) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", !ok);
    }
    if ([toolName isEqualToString:@"hud_stop_loop"]) {
        NSString *loopId = KREMCPHasArg(arguments, @"id") ?
            KREMCPStringArg(arguments, @"id") : nil;
        BOOL stopped = KREHudStopLoop(loopId);
        NSDictionary *reply = @{
            @"ok": @YES,
            @"stopped": @(stopped),
            @"status": KREHudStatus(),
        };
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"inject_tweak"]) {
        NSString *variant = KREMCPHasArg(arguments, @"variant") ?
            KREMCPStringArg(arguments, @"variant") : @"adhoc";
        BOOL sandboxEscape = YES;
        if (KREMCPHasArg(arguments, @"sandbox_escape") &&
            [arguments[@"sandbox_escape"] isKindOfClass:NSNumber.class]) {
            sandboxEscape = [arguments[@"sandbox_escape"] boolValue];
        }
        BOOL grantPlatform = NO;
        if (KREMCPHasArg(arguments, @"grant_platform") &&
            [arguments[@"grant_platform"] isKindOfClass:NSNumber.class]) {
            grantPlatform = [arguments[@"grant_platform"] boolValue];
        }
        NSString *error = nil;
        NSDictionary *result = KREInjectTweak(variant, sandboxEscape,
            grantPlatform, ^(NSString *line) { (void)line; }, &error);
        if (!result) {
            NSDictionary *reply = @{
                @"ok": @NO,
                @"error": error ?: @"injection failed",
            };
            *isErrorOut = YES;
            return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", YES);
        }
        BOOL ok = [result[@"success"] boolValue];
        NSMutableDictionary *reply = [result mutableCopy];
        reply[@"ok"] = @(ok);
        if (error) reply[@"error"] = error;
        if (!ok) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", !ok);
    }
    if ([toolName isEqualToString:@"inject_status"]) {
        return KREMCPText(KREMCPJSONStringPretty(KREInjectStatus()) ?: @"{}",
                          NO);
    }
    if ([toolName isEqualToString:@"entitlement_probe"]) {
        NSString *error = nil;
        NSDictionary *result = KREEntitlementProbe(^(NSString *line) {
            (void)line;
        }, &error);
        if (!result) {
            NSDictionary *reply = @{@"ok": @NO,
                @"error": error ?: @"entitlement probe failed"};
            *isErrorOut = YES;
            return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", YES);
        }
        return KREMCPText(KREMCPJSONStringPretty(result) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"hosted_overlay_test"]) {
        BOOL borrow = YES;
        if (KREMCPHasArg(arguments, @"borrow_entitlements") &&
            [arguments[@"borrow_entitlements"] isKindOfClass:NSNumber.class]) {
            borrow = [arguments[@"borrow_entitlements"] boolValue];
        }
        NSString *donor = KREMCPHasArg(arguments, @"donor") ?
            KREMCPStringArg(arguments, @"donor") : nil;
        BOOL platform = NO;
        if (KREMCPHasArg(arguments, @"grant_platform") &&
            [arguments[@"grant_platform"] isKindOfClass:NSNumber.class]) {
            platform = [arguments[@"grant_platform"] boolValue];
        }
        NSString *error = nil;
        NSDictionary *result = KREHostedOverlayTest(borrow, donor, platform,
            ^(NSString *line) { (void)line; }, &error);
        if (!result) {
            NSDictionary *reply = @{@"ok": @NO,
                @"error": error ?: @"hosted overlay test failed"};
            *isErrorOut = YES;
            return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", YES);
        }
        BOOL ok = [result[@"success"] boolValue];
        NSMutableDictionary *reply = [result mutableCopy];
        reply[@"ok"] = @(ok);
        if (error) reply[@"error"] = error;
        if (!ok) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", !ok);
    }
    if ([toolName isEqualToString:@"hosted_overlay_stop"]) {
        KREHostedOverlayStop();
        return KREMCPText(KREMCPJSONStringPretty(KREHostedOverlayStatus())
                              ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"hosted_overlay_status"]) {
        return KREMCPText(KREMCPJSONStringPretty(KREHostedOverlayStatus())
                              ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"cyanide_status"]) {
        NSDictionary *reply = @{
            @"status": KRECyanideStatus(),
            @"overlay": KRECyanideOverlayStatus(),
        };
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"cyanide_connect"]) {
        NSString *error = nil;
        BOOL ok = KRECyanideEnsureRemoteCall(nil, &error);
        NSMutableDictionary *reply = [KRECyanideStatus() mutableCopy];
        reply[@"ok"] = @(ok);
        if (error) reply[@"error"] = error;
        if (!ok) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", !ok);
    }
    if ([toolName isEqualToString:@"cyanide_disconnect"]) {
        KRECyanideDisconnect(nil);
        return KREMCPText(KREMCPJSONStringPretty(KRECyanideStatus())
                              ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"cyanide_call"]) {
        NSString *name = KREMCPStringArg(arguments, @"name");
        NSMutableArray<NSNumber *> *args = [NSMutableArray array];
        id rawArgs = arguments[@"args"];
        if ([rawArgs isKindOfClass:NSArray.class]) {
            for (id item in (NSArray *)rawArgs) {
                if ([item isKindOfClass:NSNumber.class]) {
                    [args addObject:item];
                } else if ([item isKindOfClass:NSString.class]) {
                    [args addObject:@(KREMCPAddressArg(
                        @{@"v": item}, @"v", NULL))];
                }
            }
        }
        int timeout = KREMCPHasArg(arguments, @"timeout") ?
            (int)KREMCPDoubleArg(arguments, @"timeout", 5.0) : 5;
        BOOL callOK = NO;
        NSString *error = nil;
        uint64_t result = KRECyanideCallNameTimeout(name, args, timeout,
                                                    &callOK, &error);
        NSMutableDictionary *reply = [@{
            @"ok": @(callOK),
            @"name": name ?: @"",
            @"return": [NSString stringWithFormat:@"0x%016llx", result],
        } mutableCopy];
        if (error) reply[@"error"] = error;
        if (!callOK) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", !callOK);
    }
    if ([toolName isEqualToString:@"cyanide_read"]) {
        BOOL haveAddress = NO;
        uint64_t address = KREMCPAddressArg(arguments, @"address",
                                            &haveAddress);
        NSInteger length = (NSInteger)KREMCPDoubleArg(arguments, @"length", 0);
        if (!haveAddress || length <= 0 || length > (1 << 20)) {
            *isErrorOut = YES;
            return KREMCPText(KREMCPJSONStringPretty(@{@"ok": @NO,
                @"error": @"address and 1...1MB length are required"}), YES);
        }
        NSString *error = nil;
        NSData *data = KRECyanideReadMemory(address, (size_t)length, &error);
        if (!data) {
            NSDictionary *reply = @{@"ok": @NO, @"error": error ?: @"read failed"};
            *isErrorOut = YES;
            return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", YES);
        }
        NSDictionary *reply = @{@"ok": @YES,
            @"address": [NSString stringWithFormat:@"0x%016llx", address],
            @"length": @(data.length), @"hex": KREMCPSHA256Hex(data)};
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"cyanide_write"]) {
        BOOL haveAddress = NO;
        uint64_t address = KREMCPAddressArg(arguments, @"address",
                                            &haveAddress);
        NSData *data = KREMCPHexData(KREMCPStringArg(arguments, @"hex"));
        if (!haveAddress || !data.length) {
            *isErrorOut = YES;
            return KREMCPText(KREMCPJSONStringPretty(@{@"ok": @NO,
                @"error": @"valid address and hex bytes are required"}), YES);
        }
        NSString *error = nil;
        BOOL ok = KRECyanideWriteMemory(address, data, &error);
        NSDictionary *reply = @{@"ok": @(ok),
            @"address": [NSString stringWithFormat:@"0x%016llx", address],
            @"length": @(data.length),
            @"error": error ?: @""};
        if (!ok) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", !ok);
    }
    if ([toolName isEqualToString:@"cyanide_objc"]) {
        NSString *op = KREMCPStringArg(arguments, @"op");
        id reply = nil;
        BOOL failed = NO;
        if ([op isEqualToString:@"class"]) {
            uint64_t value = KRECyanideClass(KREMCPStringArg(arguments, @"class"));
            reply = @{@"value": [NSString stringWithFormat:@"0x%016llx", value]};
        } else if ([op isEqualToString:@"sel"]) {
            uint64_t value = KRECyanideSelector(KREMCPStringArg(arguments, @"selector"));
            reply = @{@"value": [NSString stringWithFormat:@"0x%016llx", value]};
        } else if ([op isEqualToString:@"nsstr"]) {
            BOOL retained = KREMCPHasArg(arguments, @"retained") ?
                [arguments[@"retained"] boolValue] : YES;
            uint64_t value = KRECyanideNSString(
                KREMCPStringArg(arguments, @"string"), retained);
            reply = @{@"value": [NSString stringWithFormat:@"0x%016llx", value]};
        } else if ([op isEqualToString:@"responds"]) {
            BOOL haveObject = NO;
            uint64_t object = KREMCPAddressArg(arguments, @"object",
                                               &haveObject);
            BOOL responds = KRECyanideResponds(object,
                KREMCPStringArg(arguments, @"selector"));
            reply = @{@"value": @(responds), @"responds": @(responds)};
            failed = !haveObject;
        } else if ([op isEqualToString:@"msg"] || [op isEqualToString:@"msg_main"]) {
            BOOL haveObject = NO;
            uint64_t object = KREMCPAddressArg(arguments, @"object",
                                               &haveObject);
            NSString *selector = KREMCPStringArg(arguments, @"selector");
            BOOL a0p = NO, a1p = NO, a2p = NO, a3p = NO;
            uint64_t a0 = KREMCPAddressArg(arguments, @"a0", &a0p);
            uint64_t a1 = KREMCPAddressArg(arguments, @"a1", &a1p);
            uint64_t a2 = KREMCPAddressArg(arguments, @"a2", &a2p);
            uint64_t a3 = KREMCPAddressArg(arguments, @"a3", &a3p);
            (void)a1p; (void)a2p; (void)a3p;
            uint64_t value = [op isEqualToString:@"msg_main"] ?
                KRECyanideMsgSendMain(object, selector, a0, a1, a2, a3) :
                KRECyanideMsgSend(object, selector, a0, a1, a2, a3);
            reply = @{@"value": [NSString stringWithFormat:@"0x%016llx", value]};
            failed = !haveObject || !selector.length;
        } else {
            reply = @{@"error": @"unknown op (use class|sel|nsstr|responds|msg|msg_main)"};
            failed = YES;
        }
        NSMutableDictionary *dict = [reply isKindOfClass:NSDictionary.class] ?
            [reply mutableCopy] : [NSMutableDictionary dictionary];
        dict[@"ok"] = @(!failed);
        if (failed) *isErrorOut = YES;
        return KREMCPText(KREMCPJSONStringPretty(dict) ?: @"{}", failed);
    }
    if ([toolName isEqualToString:@"cyanide_overlay_test"]) {
        NSString *error = nil;
        NSDictionary *result = KRECyanideOverlayTest(nil, &error);
        if (!result) {
            NSDictionary *reply = @{@"ok": @NO,
                @"error": error ?: @"overlay test failed"};
            *isErrorOut = YES;
            return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", YES);
        }
        NSMutableDictionary *reply = [result mutableCopy];
        reply[@"ok"] = @YES;
        return KREMCPText(KREMCPJSONStringPretty(reply) ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"cyanide_overlay_stop"]) {
        KRECyanideOverlayStop(nil);
        return KREMCPText(KREMCPJSONStringPretty(KRECyanideOverlayStatus())
                              ?: @"{}", NO);
    }
    if ([toolName isEqualToString:@"cyanide_overlay_status"]) {
        return KREMCPText(KREMCPJSONStringPretty(KRECyanideOverlayStatus())
                              ?: @"{}", NO);
    }
    *isErrorOut = YES;
    return KREMCPText([NSString stringWithFormat:@"unknown tool: %@", toolName], YES);
}

NSString *KREHandleMCPJSONRPC(NSString *body) {
    NSData *data = [body dataUsingEncoding:NSUTF8StringEncoding];
    NSError *parseError = nil;
    id object = data ? [NSJSONSerialization JSONObjectWithData:data
                                                       options:0
                                                         error:&parseError] : nil;
    if (!object) {
        return KREMCPJSONString(@{@"jsonrpc": @"2.0", @"id": NSNull.null,
            @"error": @{@"code": @-32700, @"message": @"Parse error"}});
    }
    if (![object isKindOfClass:NSDictionary.class]) {
        return KREMCPJSONString(@{@"jsonrpc": @"2.0", @"id": NSNull.null,
            @"error": @{@"code": @-32600, @"message": @"Invalid Request"}});
    }
    NSDictionary *request = object;
    BOOL hasID = request[@"id"] != nil;
    id requestID = hasID ? request[@"id"] : NSNull.null;
    NSString *method = [request[@"method"] isKindOfClass:NSString.class] ?
        request[@"method"] : nil;
    id params = request[@"params"];
    if (!method || ![request[@"jsonrpc"] isEqual:@"2.0"]) {
        if (!hasID) return nil;
        return KREMCPJSONString(@{@"jsonrpc": @"2.0", @"id": requestID,
            @"error": @{@"code": @-32600, @"message": @"Invalid Request"}});
    }
    if ([method hasPrefix:@"notifications/"]) {
        return nil;
    }
    if (!hasID) {
        return nil;
    }
    id result = nil;
    NSDictionary *errorObject = nil;
    if ([method isEqualToString:@"initialize"]) {
        NSString *protocol = @"2025-06-18";
        if ([params isKindOfClass:NSDictionary.class] &&
            [params[@"protocolVersion"] isKindOfClass:NSString.class]) {
            protocol = params[@"protocolVersion"];
        }
        result = @{
            @"protocolVersion": protocol,
            @"capabilities": @{@"tools": @{}},
            @"serverInfo": @{@"name": @"krw-engine",
                             @"version": KREEngineVersion()},
        };
    } else if ([method isEqualToString:@"ping"]) {
        result = @{};
    } else if ([method isEqualToString:@"tools/list"]) {
        result = @{@"tools": KREMCPToolDefinitions()};
    } else if ([method isEqualToString:@"tools/call"]) {
        if (![params isKindOfClass:NSDictionary.class] ||
            ![params[@"name"] isKindOfClass:NSString.class]) {
            errorObject = @{@"code": @-32602, @"message": @"Invalid params"};
        } else {
            NSString *toolName = params[@"name"];
            NSDictionary *arguments = [params[@"arguments"] isKindOfClass:NSDictionary.class] ?
                params[@"arguments"] : @{};
            BOOL isError = NO;
            NSDictionary *toolResult = nil;
            (void)isError;
            if ([toolName isEqualToString:@"list_regions"]) {
                if (!KREExploitReady()) {
                    toolResult = KREMCPText(@"KRW is not ready; run Run Exploit first.", YES);
                } else {
                    int pid = (int)KREMCPIntegerArg(arguments, @"pid", KREAttachedPID());
                    if (pid <= 0) {
                        toolResult = KREMCPText(@"no process attached (pass pid or call attach)", YES);
                    } else {
                        NSString *regionError = nil;
                        NSArray<NSDictionary<NSString *, id> *> *regions =
                            KREListRegions((pid_t)pid, &regionError);
                        if (!regions) {
                            toolResult = KREMCPText(regionError ?: @"region listing failed", YES);
                        } else {
                            NSMutableArray *regionRows = [NSMutableArray arrayWithCapacity:regions.count];
                            for (NSDictionary<NSString *, id> *region in regions) {
                                uint64_t start = [region[@"start"] unsignedLongLongValue];
                                uint64_t end = [region[@"end"] unsignedLongLongValue];
                                [regionRows addObject:@{
                                    @"start": [NSString stringWithFormat:@"0x%llx", start],
                                    @"end": [NSString stringWithFormat:@"0x%llx", end],
                                    @"size": @(end - start),
                                    @"prot": region[@"prot"] ?: @0,
                                    @"protString": region[@"protString"] ?: @"---",
                                    @"isSubMap": region[@"isSubMap"] ?: @NO,
                                }];
                            }
                            NSArray<NSDictionary<NSString *, id> *> *modules =
                                KREH5GGRangesList((pid_t)pid, @"", NULL);
                            NSDictionary *payload = @{@"pid": @(pid),
                                @"regions": regionRows,
                                @"modules": modules ?: @[]};
                            toolResult = KREMCPText(KREMCPJSONStringPretty(payload) ?: @"{}", NO);
                        }
                    }
                }
            } else {
                toolResult = KREMCPToolResult(toolName, arguments, &isError);
            }
            result = toolResult;
        }
    } else {
        errorObject = @{@"code": @-32601,
            @"message": [NSString stringWithFormat:@"Method not found: %@", method]};
    }
    if (errorObject) {
        return KREMCPJSONString(@{@"jsonrpc": @"2.0", @"id": requestID,
                                  @"error": errorObject});
    }
    return KREMCPJSONString(@{@"jsonrpc": @"2.0", @"id": requestID,
                              @"result": result ?: @{}});
}

#pragma mark - HTTP server

static void *KREMCPAcceptThread(void *arg) {
    @autoreleasepool {
        KREMCPServer *server = (__bridge KREMCPServer *)arg;
        [server acceptLoop];
    }
    return NULL;
}

@implementation KREMCPServer

+ (instancetype)sharedServer {
    static KREMCPServer *server;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        server = [[KREMCPServer alloc] init];
    });
    return server;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _stateLock = [NSLock new];
        _listenFD = -1;
        _port = 8765;
        uint8_t randomBytes[16] = {0};
        arc4random_buf(randomBytes, sizeof(randomBytes));
        NSMutableString *token = [NSMutableString stringWithCapacity:32];
        for (int i = 0; i < 16; ++i) {
            [token appendFormat:@"%02x", randomBytes[i]];
        }
        _token = [token copy];
    }
    return self;
}

+ (NSString *)localIPv4Address {
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) != 0 || !interfaces) return @"127.0.0.1";
    NSString *fallback = nil;
    NSString *preferred = nil;
    for (struct ifaddrs *entry = interfaces; entry; entry = entry->ifa_next) {
        if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET) continue;
        if ((entry->ifa_flags & IFF_LOOPBACK) != 0) continue;
        if ((entry->ifa_flags & IFF_UP) == 0) continue;
        char address[INET_ADDRSTRLEN] = {0};
        struct sockaddr_in *socketAddress =
            (struct sockaddr_in *)entry->ifa_addr;
        if (!inet_ntop(AF_INET, &socketAddress->sin_addr, address,
                       sizeof(address))) continue;
        NSString *text = [NSString stringWithUTF8String:address];
        if (!text.length) continue;
        if (strcmp(entry->ifa_name, "en0") == 0) {
            preferred = text;
            break;
        }
        if (!fallback) fallback = text;
    }
    freeifaddrs(interfaces);
    return preferred ?: fallback ?: @"127.0.0.1";
}

- (NSString *)endpointURL {
    uint16_t port = self.port ? self.port : 8765;
    return [NSString stringWithFormat:@"http://%@:%u/mcp",
        [KREMCPServer localIPv4Address], (unsigned)port];
}

- (NSString *)loopbackBaseURL {
    uint16_t port = self.port ? self.port : 8765;
    return [NSString stringWithFormat:@"http://127.0.0.1:%u",
        (unsigned)port];
}

- (BOOL)startOnPort:(uint16_t)port error:(NSString **)error {
    if (error) *error = nil;
    [self.stateLock lock];
    @try {
        if (self.running) {
            if (error) *error = @"MCP server is already running";
            return NO;
        }
        if (port == 0) port = 8765;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            if (error) *error = [NSString stringWithFormat:
                @"socket() failed: %s", strerror(errno)];
            return NO;
        }
        int reuse = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        struct sockaddr_in address = {0};
        address.sin_len = sizeof(address);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        address.sin_port = htons(port);
        if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
            if (error) *error = [NSString stringWithFormat:
                @"bind(%u) failed: %s", (unsigned)port, strerror(errno)];
            close(fd);
            return NO;
        }
        if (listen(fd, 8) != 0) {
            if (error) *error = [NSString stringWithFormat:
                @"listen() failed: %s", strerror(errno)];
            close(fd);
            return NO;
        }
        self.listenFD = fd;
        self.port = port;
        self.running = YES;
        pthread_attr_t attributes;
        pthread_attr_init(&attributes);
        pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
        int created = pthread_create(&_thread, &attributes,
                                     KREMCPAcceptThread,
                                     (__bridge void *)self);
        pthread_attr_destroy(&attributes);
        if (created != 0) {
            if (error) *error = [NSString stringWithFormat:
                @"pthread_create failed: %d", created];
            self.running = NO;
            close(fd);
            self.listenFD = -1;
            return NO;
        }
        KRELogFormat(@"[mcp] server listening on %@ (token=%@)",
            self.endpointURL, self.token);
        return YES;
    } @finally {
        [self.stateLock unlock];
    }
}

- (void)stop {
    [self.stateLock lock];
    BOOL wasRunning = self.running;
    self.running = NO;
    int fd = self.listenFD;
    self.listenFD = -1;
    [self.stateLock unlock];
    if (fd >= 0) {
        shutdown(fd, SHUT_RDWR);
        close(fd);
    }
    if (wasRunning) KRELogWrite(@"[mcp] server stopped");
}

- (void)acceptLoop {
    for (;;) {
        @autoreleasepool {
            if (!self.running) break;
            int listenFD = self.listenFD;
            if (listenFD < 0) break;
            struct sockaddr_in clientAddress = {0};
            socklen_t clientLength = sizeof(clientAddress);
            int client = accept(listenFD, (struct sockaddr *)&clientAddress,
                                &clientLength);
            if (client < 0) {
                if (errno == EINTR) continue;
                if (!self.running) break;
                usleep(50000);
                continue;
            }
            struct timeval receiveTimeout = {.tv_sec = 15, .tv_usec = 0};
            struct timeval sendTimeout = {.tv_sec = 300, .tv_usec = 0};
            int noSigPipe = 1;
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe,
                       sizeof(noSigPipe));
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &receiveTimeout,
                       sizeof(receiveTimeout));
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout,
                       sizeof(sendTimeout));
            [self handleClient:client];
            close(client);
        }
    }
}

- (void)sendResponse:(int)client status:(int)status reason:(NSString *)reason
         contentType:(NSString *)contentType body:(NSData *)body
      extraHeaders:(NSString *)extraHeaders {
    NSMutableString *headers = [NSMutableString stringWithFormat:
        @"HTTP/1.1 %d %@\r\nContent-Length: %lu\r\nConnection: close\r\n",
        status, reason, (unsigned long)body.length];
    if (contentType.length) {
        [headers appendFormat:@"Content-Type: %@\r\n", contentType];
    }
    if (extraHeaders.length) [headers appendString:extraHeaders];
    [headers appendString:@"\r\n"];
    NSData *headerData = [headers dataUsingEncoding:NSUTF8StringEncoding];
    KREWriteAll(client, headerData.bytes, headerData.length);
    if (body.length) KREWriteAll(client, body.bytes, body.length);
}

- (void)handleOverlayRequest:(int)client method:(NSString *)method
                         path:(NSString *)path query:(NSString *)query
                     bodyData:(NSData *)bodyData {
    if ([path isEqualToString:@"/h5gg/toggleMenu"]) {
        NSString *error = nil;
        BOOL ok = KREHudToggleMenu(&error);
        NSDictionary *reply = @{
            @"ok": @(ok),
            @"visible": @(KREHudMenuVisible()),
            @"menuHidden": @(!KREHudMenuVisible()),
            @"error": error ?: @"",
        };
        KRELogFormat(@"[overlay-http] /h5gg/toggleMenu ok=%d menuVisible=%d error=%@",
            ok ? 1 : 0, KREHudMenuVisible() ? 1 : 0, error ?: @"");
        NSData *body = [(KREMCPJSONString(reply) ?: @"{}")
            dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:200 reason:@"OK"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:@"Cache-Control: no-store\r\n"];
        return;
    }
    if ([path isEqualToString:@"/h5gg"]) {
        if (![method isEqualToString:@"POST"]) {
            NSData *body = [@"{\"error\":\"POST required\"}" dataUsingEncoding:NSUTF8StringEncoding];
            [self sendResponse:client status:405 reason:@"Method Not Allowed"
                   contentType:@"application/json" body:body extraHeaders:nil];
            return;
        }
        NSString *requestBody = [[NSString alloc] initWithData:bodyData
                                                      encoding:NSUTF8StringEncoding];
        NSString *command = nil;
        if (requestBody.length) {
            id object = [NSJSONSerialization JSONObjectWithData:bodyData
                                                        options:0 error:NULL];
            if ([object isKindOfClass:NSDictionary.class] &&
                [object[@"cmd"] isKindOfClass:NSString.class]) {
                command = object[@"cmd"];
            }
        }
        NSString *response = @"null";
        @try {
            if (requestBody.length) {
                response = KREH5GGHandlePrompt(requestBody) ?: @"null";
            }
        } @catch (NSException *exception) {
            KRELogFormat(@"[overlay-http] /h5gg exception cmd=%@: %@",
                command ?: @"?", exception);
            response = @"null";
        }
        NSString *commandKey = command ?: @"?";
        NSString *preview = response.length > 160 ?
            [[response substringToIndex:160] stringByAppendingString:@"..."] :
            response;
        KREMCPOverlayLogOnce([@"cmd:" stringByAppendingString:commandKey],
            [NSString stringWithFormat:@"POST /h5gg cmd=%@ -> %@",
                commandKey, preview],
            [commandKey isEqualToString:@"h5gg.overlayLog"]);
        NSData *body = [response dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:200 reason:@"OK"
               contentType:@"application/json; charset=utf-8" body:body
              extraHeaders:@"Cache-Control: no-store\r\n"];
        return;
    }
    if (![method isEqualToString:@"GET"]) {
        NSData *body = [@"{\"error\":\"method not allowed\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:405 reason:@"Method Not Allowed"
               contentType:@"application/json" body:body extraHeaders:nil];
        return;
    }
    if ([path isEqualToString:@"/ui/index.html"] ||
        [path isEqualToString:@"/ui/"] || [path isEqualToString:@"/ui"]) {
        NSString *html = KREMCPOverlayIndexHTML();
        NSData *body = [html dataUsingEncoding:NSUTF8StringEncoding];
        KREMCPOverlayLogOnce(@"ui:index.html",
            [NSString stringWithFormat:@"GET /ui/index.html -> %lu bytes (H5GG Index + overlay shim)",
                (unsigned long)body.length], NO);
        [self sendResponse:client status:200 reason:@"OK"
               contentType:@"text/html; charset=utf-8" body:body
              extraHeaders:@"Cache-Control: no-store\r\n"];
        return;
    }
    if ([path isEqualToString:@"/ui/icon.html"]) {
        NSData *body = [kKREIconHTMLString dataUsingEncoding:NSUTF8StringEncoding];
        KREMCPOverlayLogOnce(@"ui:icon.html",
            [NSString stringWithFormat:@"GET /ui/icon.html -> %lu bytes",
                (unsigned long)body.length], NO);
        [self sendResponse:client status:200 reason:@"OK"
               contentType:@"text/html; charset=utf-8" body:body
              extraHeaders:@"Cache-Control: no-store\r\n"];
        return;
    }
    if ([path isEqualToString:@"/ui/confirm.html"]) {
        NSData *body = [kKREConfirmHTMLString dataUsingEncoding:NSUTF8StringEncoding];
        KREMCPOverlayLogOnce(@"ui:confirm.html",
            [NSString stringWithFormat:@"GET /ui/confirm.html -> %lu bytes",
                (unsigned long)body.length], NO);
        [self sendResponse:client status:200 reason:@"OK"
               contentType:@"text/html; charset=utf-8" body:body
              extraHeaders:@"Cache-Control: no-store\r\n"];
        return;
    }
    if ([path hasPrefix:@"/ui/assets/"]) {
        NSString *name = [path substringFromIndex:[@"/ui/assets/" length]];
        name = [name stringByRemovingPercentEncoding] ?: name;
        NSString *text = KREMCPReadResourceFile(name);
        if (text.length) {
            NSData *body = [text dataUsingEncoding:NSUTF8StringEncoding];
            NSString *contentType = [name hasSuffix:@".js"] ?
                @"application/javascript; charset=utf-8" :
                ([name hasSuffix:@".html"] ? @"text/html; charset=utf-8" :
                 @"text/plain; charset=utf-8");
            KREMCPOverlayLogOnce([@"ui:asset:" stringByAppendingString:name],
                [NSString stringWithFormat:@"GET /ui/assets/%@ -> %lu bytes",
                    name, (unsigned long)body.length], NO);
            [self sendResponse:client status:200 reason:@"OK"
                   contentType:contentType body:body
                  extraHeaders:@"Cache-Control: no-store\r\n"];
            return;
        }
    }
    if ([path isEqualToString:@"/ui/script"]) {
        NSString *name = KREMCPQueryValue(query, @"name");
        NSData *body = name.length ? KREMCPReadOverlayScript(name) : nil;
        if (body.length) {
            NSString *contentType = [name hasSuffix:@".js"] ?
                @"application/javascript; charset=utf-8" :
                @"text/html; charset=utf-8";
            KREMCPOverlayLogOnce([@"ui:script:" stringByAppendingString:name],
                [NSString stringWithFormat:@"GET /ui/script name=%@ -> %lu bytes",
                    name, (unsigned long)body.length], NO);
            [self sendResponse:client status:200 reason:@"OK"
                   contentType:contentType body:body
                  extraHeaders:@"Cache-Control: no-store\r\n"];
            return;
        }
    }
    NSData *body = [@"{\"error\":\"not found\"}" dataUsingEncoding:NSUTF8StringEncoding];
    [self sendResponse:client status:404 reason:@"Not Found"
           contentType:@"application/json" body:body extraHeaders:nil];
}

- (void)handleClient:(int)client {
    NSMutableData *requestData = [NSMutableData data];
    uint8_t buffer[4096];
    NSData *headerTerminator = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
    NSRange headerRange = NSMakeRange(NSNotFound, 0);
    while (requestData.length <= kKREMCPMaxHeaderBytes) {
        ssize_t received = recv(client, buffer, sizeof(buffer), 0);
        if (received <= 0) return;
        [requestData appendBytes:buffer length:(NSUInteger)received];
        headerRange = [requestData rangeOfData:headerTerminator
                                       options:0
                                         range:NSMakeRange(0, requestData.length)];
        if (headerRange.location != NSNotFound) break;
    }
    if (headerRange.location == NSNotFound) {
        NSData *body = [@"{\"error\":\"bad request\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:400 reason:@"Bad Request"
               contentType:@"application/json" body:body extraHeaders:nil];
        return;
    }
    NSData *headerData = [requestData subdataWithRange:
        NSMakeRange(0, headerRange.location)];
    NSString *headerText = [[NSString alloc] initWithData:headerData
                                                 encoding:NSUTF8StringEncoding];
    if (!headerText) headerText = [[NSString alloc] initWithData:headerData
                                                        encoding:NSISOLatin1StringEncoding];
    NSArray<NSString *> *lines = [headerText componentsSeparatedByString:@"\r\n"];
    if (lines.count == 0) {
        NSData *body = [@"{\"error\":\"bad request\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:400 reason:@"Bad Request"
               contentType:@"application/json" body:body extraHeaders:nil];
        return;
    }
    NSArray<NSString *> *requestLine = [lines[0] componentsSeparatedByString:@" "];
    if (requestLine.count < 2) {
        NSData *body = [@"{\"error\":\"bad request\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:400 reason:@"Bad Request"
               contentType:@"application/json" body:body extraHeaders:nil];
        return;
    }
    NSString *method = requestLine[0];
    NSString *fullPath = requestLine[1];
    NSString *path = fullPath;
    NSString *queryString = @"";
    NSRange queryRange = [path rangeOfString:@"?"];
    if (queryRange.location != NSNotFound) {
        queryString = [path substringFromIndex:queryRange.location + 1];
        path = [path substringToIndex:queryRange.location];
    }
    NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
    for (NSUInteger i = 1; i < lines.count; ++i) {
        NSRange colon = [lines[i] rangeOfString:@":"];
        if (colon.location == NSNotFound) continue;
        NSString *key = [[lines[i] substringToIndex:colon.location]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]
            .lowercaseString;
        NSString *value = [[lines[i] substringFromIndex:colon.location + 1]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (key.length) headers[key] = value;
    }
    NSUInteger contentLength = (NSUInteger)[headers[@"content-length"] integerValue];
    if (contentLength > kKREMCPMaxBodyBytes) {
        NSData *body = [@"{\"error\":\"payload too large\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:413 reason:@"Payload Too Large"
               contentType:@"application/json" body:body extraHeaders:nil];
        return;
    }
    NSUInteger bodyStart = headerRange.location + headerRange.length;
    NSMutableData *bodyData = [NSMutableData data];
    if (requestData.length > bodyStart) {
        [bodyData appendData:[requestData subdataWithRange:
            NSMakeRange(bodyStart, requestData.length - bodyStart)]];
    }
    while (bodyData.length < contentLength) {
        ssize_t received = recv(client, buffer,
            MIN(sizeof(buffer), contentLength - bodyData.length), 0);
        if (received <= 0) break;
        [bodyData appendBytes:buffer length:(NSUInteger)received];
    }
    if (bodyData.length > contentLength) {
        [bodyData setLength:contentLength];
    }

    // Local overlay UI endpoints (only accepted from 127.0.0.1/::1):
    //   GET  /ui/index.html, /ui/icon.html, /ui/assets/<name>, /ui/script?name=
    //   POST /h5gg  (sync XHR from the SpringBoard WebView, h5gg.* commands)
    //   GET/POST /h5gg/toggleMenu
    BOOL loopbackPeer = KREMCPPeerIsLoopback(client);
    BOOL overlayUIPath = [path hasPrefix:@"/ui/"] || [path isEqualToString:@"/ui"];
    BOOL overlayAPIPath = [path isEqualToString:@"/h5gg"] ||
        [path isEqualToString:@"/h5gg/toggleMenu"];
    if (overlayUIPath || overlayAPIPath) {
        if (!loopbackPeer) {
            NSData *body = [@"{\"error\":\"overlay endpoints are loopback only\"}" dataUsingEncoding:NSUTF8StringEncoding];
            [self sendResponse:client status:403 reason:@"Forbidden"
                   contentType:@"application/json" body:body extraHeaders:nil];
            return;
        }
        [self handleOverlayRequest:client method:method path:path
                             query:queryString bodyData:bodyData];
        return;
    }

    // Authentication: Bearer token or X-API-Key.
    NSString *authorization = headers[@"authorization"];
    NSString *provided = nil;
    if ([authorization.lowercaseString hasPrefix:@"bearer "]) {
        provided = [authorization substringFromIndex:7];
        provided = [provided stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceCharacterSet]];
    }
    if (!provided.length) {
        provided = headers[@"x-api-key"];
        provided = [provided stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceCharacterSet]];
    }
    if (!provided.length || ![provided isEqualToString:self.token]) {
        NSData *body = [@"{\"error\":\"unauthorized\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:401 reason:@"Unauthorized"
               contentType:@"application/json" body:body
              extraHeaders:@"WWW-Authenticate: Bearer\r\n"];
        return;
    }

    if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/"]) {
        NSString *info = [NSString stringWithFormat:
            @"KRW Engine MCP server\nEndpoint: POST %@\nAuth: Authorization: Bearer <token> or X-API-Key: <token>\n",
            self.endpointURL ?: @"/mcp"];
        NSData *body = [info dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:200 reason:@"OK"
               contentType:@"text/plain; charset=utf-8" body:body extraHeaders:nil];
        return;
    }
    if ([method isEqualToString:@"OPTIONS"]) {
        [self sendResponse:client status:204 reason:@"No Content"
               contentType:nil body:[NSData data]
              extraHeaders:@"Allow: GET, POST, OPTIONS\r\n"];
        return;
    }
    if (![method isEqualToString:@"POST"] || ![path isEqualToString:@"/mcp"]) {
        NSData *body = [@"{\"error\":\"not found\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:404 reason:@"Not Found"
               contentType:@"application/json" body:body extraHeaders:nil];
        return;
    }
    NSString *requestBody = [[NSString alloc] initWithData:bodyData
                                                  encoding:NSUTF8StringEncoding];
    if (!requestBody) {
        NSData *body = [@"{\"error\":\"invalid utf-8\"}" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponse:client status:400 reason:@"Bad Request"
               contentType:@"application/json" body:body extraHeaders:nil];
        return;
    }
    NSString *responseBody = nil;
    @try {
        responseBody = KREHandleMCPJSONRPC(requestBody);
    } @catch (NSException *exception) {
        KRELogFormat(@"[mcp] handler exception: %@", exception);
        responseBody = @"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}";
    }
    if (!responseBody) {
        [self sendResponse:client status:204 reason:@"No Content"
               contentType:nil body:[NSData data] extraHeaders:nil];
        return;
    }
    NSData *body = [responseBody dataUsingEncoding:NSUTF8StringEncoding];
    [self sendResponse:client status:200 reason:@"OK"
           contentType:@"application/json; charset=utf-8" body:body
          extraHeaders:nil];
}

@end
