// h5gg_ui.m
//
// Bundled H5GG UI assets + injectable h5gg shim + script catalog for the
// loopback HTTP server (krw_hud_http_server.m) and the MCP tools.
//
// Routes served by KREH5GGUIHandleGET:
//   /ui/index.html        Index-ja.html (lang=ja|en|zh) with inlined jQuery,
//                         overlay panel CSS and the sync-XHR h5gg shim
//   /ui/assets/<file>     bundled assets (h5gg_shim.js, h5gg_hud.js,
//                         h5gg_selftest.js, jquery.min.js, docs, ...)
//   /ui/scripts           JSON catalog of Documents/scripts + bundled
//                         default_scripts (same object as MCP h5gg_script_list)
//   /ui/menu?name=...     saved/bundled HTML menu (shim injected; raw=1 skips)
//   /ui/script?name=...   saved/bundled .js (raw) or .html (shim injected)
//   /ui/selftest.html     G2 demo page (h5gg.* getProcList -> attach -> ranges
//                         -> getValue -> searchNumber -> getResults -> clear,
//                         beacons to /selftest)
//   /ui/hud.html          transparent light/heavy HUD (ready/tick/hide beacons)
//   /ui/icon.html         tiny transparent H5GG icon page
//   /ui/fetch?url=...     fetch an external http(s) JS/HTML through the app
//                         (HTML gets the shim injected; ATS handled app-side)

#import "h5gg_ui.h"

#import "cyanide_minimal.h"

#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <sys/stat.h>
#import <string.h>
#import <unistd.h>

static const NSUInteger kKRE5GGMaxScriptBytes = 8 * 1024 * 1024;
static const NSUInteger kKRE5GGMaxRemoteBytes = 4 * 1024 * 1024;

static NSString *KREH5GGUIPercentEncode(NSString *value) {
    if (![value isKindOfClass:NSString.class]) return @"";
    NSCharacterSet *allowed = [NSCharacterSet
        characterSetWithCharactersInString:
            @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"];
    return [value stringByAddingPercentEncodingWithAllowedCharacters:allowed]
        ?: @"";
}

static NSString *KREH5GGUIDecode(NSString *value) {
    if (![value isKindOfClass:NSString.class]) return @"";
    NSString *plus = [value stringByReplacingOccurrencesOfString:@"+"
                                                      withString:@" "];
    return [plus stringByRemovingPercentEncoding] ?: plus;
}

static NSString *KREH5GGUIQueryValue(NSString *query, NSString *key) {
    if (!query.length || !key.length) return @"";
    for (NSString *pair in [query componentsSeparatedByString:@"&"]) {
        NSRange eq = [pair rangeOfString:@"="];
        NSString *rawKey = eq.location == NSNotFound ? pair :
            [pair substringToIndex:eq.location];
        NSString *rawValue = eq.location == NSNotFound ? @"" :
            [pair substringFromIndex:eq.location + 1];
        if ([KREH5GGUIDecode(rawKey) isEqualToString:key]) {
            return KREH5GGUIDecode(rawValue);
        }
    }
    return @"";
}

static int KREH5GGUIAutoHideValue(NSString *query) {
    NSString *text = KREH5GGUIQueryValue(query, @"auto");
    if (!text.length) text = KREH5GGUIQueryValue(query, @"auto_hide_sec");
    int value = text.length ? [text intValue] : 0;
    if (value < 0) value = 0;
    if (value > 86400) value = 86400;
    return value;
}

static BOOL KREH5GGUISafeFileName(NSString *name) {
    if (![name isKindOfClass:NSString.class] || name.length == 0 ||
        name.length > 160) return NO;
    if ([name hasPrefix:@"."]) return NO;
    if ([name containsString:@"/"] || [name containsString:@"\\"] ||
        [name containsString:@".."]) return NO;
    NSCharacterSet *bad = [[NSCharacterSet
        characterSetWithCharactersInString:
            @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"]
        invertedSet];
    return [name rangeOfCharacterFromSet:bad].location == NSNotFound;
}

static BOOL KREH5GGUISafeScriptName(NSString *name) {
    if (!KREH5GGUISafeFileName(name)) return NO;
    NSString *lower = name.lowercaseString;
    return [lower hasSuffix:@".js"] || [lower hasSuffix:@".html"] ||
           [lower hasSuffix:@".htm"];
}

static BOOL KREH5GGUISafeAssetName(NSString *name) {
    if (!KREH5GGUISafeFileName(name)) return NO;
    NSString *lower = name.lowercaseString;
    return [lower hasSuffix:@".js"] || [lower hasSuffix:@".html"] ||
           [lower hasSuffix:@".htm"] || [lower hasSuffix:@".css"] ||
           [lower hasSuffix:@".json"] || [lower hasSuffix:@".png"] ||
           [lower hasSuffix:@".jpg"] || [lower hasSuffix:@".jpeg"] ||
           [lower hasSuffix:@".svg"] || [lower hasSuffix:@".gif"];
}

static NSString *KREH5GGUIDocumentsDirectory(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = paths.firstObject;
    return docs.length ? docs : NSHomeDirectory();
}

NSString *KREH5GGUIScriptsDirectory(void) {
    return [KREH5GGUIDocumentsDirectory()
        stringByAppendingPathComponent:@"scripts"];
}

NSString *KREH5GGUIDefaultScriptsDirectory(void) {
    NSString *resourcePath = [NSBundle mainBundle].resourcePath;
    if (!resourcePath.length) return nil;
    NSString *dir = [resourcePath stringByAppendingPathComponent:
        @"default_scripts"];
    BOOL isDir = NO;
    if ([[NSFileManager defaultManager] fileExistsAtPath:dir
                                            isDirectory:&isDir] && isDir) {
        return dir;
    }
    return nil;
}

static NSString *KREH5GGUIBundleResourcePath(NSString *name) {
    if (!name.length) return nil;
    NSString *ext = name.pathExtension;
    NSString *base = name.stringByDeletingPathExtension;
    if (ext.length) {
        return [[NSBundle mainBundle] pathForResource:base ofType:ext];
    }
    return [[NSBundle mainBundle] pathForResource:name ofType:nil];
}

static NSData *KREH5GGUIReadBundledData(NSString *name) {
    if (!KREH5GGUISafeAssetName(name)) return nil;
    NSString *www = [[KREH5GGUIDocumentsDirectory()
        stringByAppendingPathComponent:@"www"]
        stringByAppendingPathComponent:name];
    if ([[NSFileManager defaultManager] fileExistsAtPath:www]) {
        NSData *data = [NSData dataWithContentsOfFile:www];
        if (data) return data;
    }
    NSString *path = KREH5GGUIBundleResourcePath(name);
    if (!path.length) return nil;
    return [NSData dataWithContentsOfFile:path];
}

static NSString *KREH5GGUIReadBundledString(NSString *name) {
    NSData *data = KREH5GGUIReadBundledData(name);
    if (!data.length) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSString *KREH5GGUIContentTypeForName(NSString *name) {
    NSString *lower = name.lowercaseString;
    if ([lower hasSuffix:@".js"]) return @"application/javascript; charset=utf-8";
    if ([lower hasSuffix:@".html"] || [lower hasSuffix:@".htm"]) {
        return @"text/html; charset=utf-8";
    }
    if ([lower hasSuffix:@".css"]) return @"text/css; charset=utf-8";
    if ([lower hasSuffix:@".json"]) return @"application/json; charset=utf-8";
    if ([lower hasSuffix:@".png"]) return @"image/png";
    if ([lower hasSuffix:@".jpg"] || [lower hasSuffix:@".jpeg"]) {
        return @"image/jpeg";
    }
    if ([lower hasSuffix:@".svg"]) return @"image/svg+xml";
    if ([lower hasSuffix:@".gif"]) return @"image/gif";
    return @"text/plain; charset=utf-8";
}

// ---------------------------------------------------------------------------
// Script reading / listing / writing
// ---------------------------------------------------------------------------

static NSData *KREH5GGUIReadScriptData(NSString *name) {
    if (!KREH5GGUISafeScriptName(name)) return nil;
    NSString *docs = KREH5GGUIDocumentsDirectory();
    NSMutableArray<NSString *> *candidates = [NSMutableArray arrayWithObjects:
        [[docs stringByAppendingPathComponent:@"scripts"]
            stringByAppendingPathComponent:name],
        [[docs stringByAppendingPathComponent:@"www"]
            stringByAppendingPathComponent:name],
        [docs stringByAppendingPathComponent:name],
        nil];
    NSString *defaults = KREH5GGUIDefaultScriptsDirectory();
    if (defaults.length) {
        [candidates addObject:
            [defaults stringByAppendingPathComponent:name]];
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *path in candidates) {
        if ([fm fileExistsAtPath:path]) {
            NSData *data = [NSData dataWithContentsOfFile:path];
            if (data) return data;
        }
    }
    return nil;
}

static NSArray<NSString *> *KREH5GGUIListFiles(NSString *directory) {
    if (!directory.length) return @[];
    NSArray<NSString *> *files =
        [[NSFileManager defaultManager] contentsOfDirectoryAtPath:directory
                                                           error:nil];
    if (!files) return @[];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSString *file in [files sortedArrayUsingSelector:
                            @selector(compare:)]) {
        if ([file hasPrefix:@"_"]) continue;
        if (!KREH5GGUISafeScriptName(file)) continue;
        [out addObject:file];
    }
    return out;
}

static NSDictionary<NSString *, id> *KREH5GGUIScriptRow(
    NSString *name, NSString *directory, BOOL isDefault, NSString *source) {
    NSString *path = [directory stringByAppendingPathComponent:name];
    NSDictionary *attrs = [[NSFileManager defaultManager]
        attributesOfItemAtPath:path error:nil];
    unsigned long long size = [attrs[NSFileSize] unsignedLongLongValue];
    NSString *lower = name.lowercaseString;
    BOOL isJS = [lower hasSuffix:@".js"];
    NSString *kind = isJS ? @"js" : @"html";
    NSString *urlPath = isJS ?
        [NSString stringWithFormat:@"/ui/script?name=%@",
            KREH5GGUIPercentEncode(name)] :
        [NSString stringWithFormat:@"/ui/menu?name=%@",
            KREH5GGUIPercentEncode(name)];
    return @{
        @"name": name,
        @"source": source,
        @"default": @(isDefault),
        @"kind": kind,
        @"size": @(size),
        @"url_path": urlPath,
    };
}

NSArray<NSDictionary<NSString *, id> *> *KREH5GGUIListScripts(void) {
    NSString *docs = KREH5GGUIDocumentsDirectory();
    NSMutableArray<NSDictionary<NSString *, id> *> *rows =
        [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];

    // Bundled defaults first (separate "デフォルト（同梱）" section in the UI).
    NSString *defaultsDir = KREH5GGUIDefaultScriptsDirectory();
    if (defaultsDir.length) {
        for (NSString *file in KREH5GGUIListFiles(defaultsDir)) {
            if ([seen containsObject:file]) continue;
            [seen addObject:file];
            [rows addObject:KREH5GGUIScriptRow(file, defaultsDir, YES,
                                               @"default")];
        }
    }
    // User / third-party scripts: Documents/scripts, Documents/www, Documents.
    NSArray<NSString *> *docDirs = @[
        [docs stringByAppendingPathComponent:@"scripts"],
        [docs stringByAppendingPathComponent:@"www"],
        docs,
    ];
    for (NSString *dir in docDirs) {
        for (NSString *file in KREH5GGUIListFiles(dir)) {
            if ([seen containsObject:file]) continue;
            [seen addObject:file];
            [rows addObject:KREH5GGUIScriptRow(file, dir, NO, @"documents")];
        }
    }
    return [rows copy];
}

NSDictionary<NSString *, id> *KREH5GGUIScriptCatalog(unsigned short port) {
    NSString *base = port ?
        [NSString stringWithFormat:@"http://127.0.0.1:%u", (unsigned)port] : @"";
    NSArray<NSDictionary<NSString *, id> *> *rows = KREH5GGUIListScripts();
    NSMutableArray<NSDictionary<NSString *, id> *> *scripts =
        [NSMutableArray arrayWithCapacity:rows.count];
    NSMutableArray<NSString *> *defaults = [NSMutableArray array];
    NSMutableArray<NSString *> *locals = [NSMutableArray array];
    for (NSDictionary<NSString *, id> *row in rows) {
        NSMutableDictionary<NSString *, id> *entry = [row mutableCopy];
        NSString *urlPath = row[@"url_path"] ?: @"";
        entry[@"url"] = base.length ? [base stringByAppendingString:urlPath]
                                    : urlPath;
        [scripts addObject:[entry copy]];
        if ([row[@"default"] boolValue]) {
            [defaults addObject:row[@"name"] ?: @""];
        } else {
            [locals addObject:row[@"name"] ?: @""];
        }
    }
    NSString *defaultsDir = KREH5GGUIDefaultScriptsDirectory() ?: @"";
    return @{
        @"ok": @YES,
        @"base_url": base,
        @"port": @(port),
        @"scripts": [scripts copy],
        @"count": @(scripts.count),
        @"default_scripts": [defaults copy],
        @"local_scripts": [locals copy],
        @"default_count": @(defaults.count),
        @"local_count": @(locals.count),
        @"scripts_dir": KREH5GGUIScriptsDirectory(),
        @"default_scripts_dir": defaultsDir,
    };
}

BOOL KREH5GGUIScriptExists(NSString *name) {
    return KREH5GGUIReadScriptData(name) != nil;
}

NSDictionary<NSString *, id> *KREH5GGUIPutScript(NSString *name,
                                                 NSString *content,
                                                 NSString **error) {
    if (error) *error = nil;
    if (!KREH5GGUISafeScriptName(name)) {
        if (error) *error = @"invalid script name (safe .html/.htm/.js basename required)";
        return nil;
    }
    if (![content isKindOfClass:NSString.class]) {
        if (error) *error = @"missing script content";
        return nil;
    }
    NSData *data = [content dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) {
        if (error) *error = @"content is not valid UTF-8";
        return nil;
    }
    if (data.length > kKRE5GGMaxScriptBytes) {
        if (error) *error = @"script exceeds the 8 MiB limit";
        return nil;
    }
    NSString *dir = KREH5GGUIScriptsDirectory();
    NSError *fmError = nil;
    if (![[NSFileManager defaultManager] createDirectoryAtPath:dir
                                   withIntermediateDirectories:YES
                                                    attributes:nil
                                                         error:&fmError]) {
        if (error) *error = fmError.localizedDescription ?: @"could not create Documents/scripts";
        return nil;
    }
    NSString *path = [dir stringByAppendingPathComponent:name];
    if (![data writeToFile:path options:NSDataWritingAtomic error:&fmError]) {
        if (error) *error = fmError.localizedDescription ?: @"could not write script";
        return nil;
    }
    NSString *lower = name.lowercaseString;
    BOOL isJS = [lower hasSuffix:@".js"];
    NSString *urlPath = isJS ?
        [NSString stringWithFormat:@"/ui/script?name=%@",
            KREH5GGUIPercentEncode(name)] :
        [NSString stringWithFormat:@"/ui/menu?name=%@",
            KREH5GGUIPercentEncode(name)];
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] script_put name=%@ bytes=%lu path=%@ source=documents",
        name, (unsigned long)data.length, path]);
    return @{
        @"name": name,
        @"path": path,
        @"bytes": @(data.length),
        @"kind": isJS ? @"js" : @"html",
        @"source": @"documents",
        @"url_path": urlPath,
    };
}

// ---------------------------------------------------------------------------
// Shim / HTML injection
// ---------------------------------------------------------------------------

NSString *KREH5GGUIShimScript(void) {
    NSString *shim = KREH5GGUIReadBundledString(@"h5gg_shim.js");
    if (shim.length) return shim;
    return @"(function(){window.h5gg_internel_version=7.9;"
           @"window.h5gg={require:function(){return true;}};"
           @"window.h5ggBridge={call:function(){return null;},base:'',log:function(){}};"
           @"})();";
}

static NSString *const kKREH5GGPanelCSS =
    @"<style id=\"h5gg-panel-css\">\n"
    @"html { background: transparent !important; }\n"
    @"body { position: fixed !important; left: 20px; top: 60px; width: 370px; height: 600px; margin: 0 !important; border-radius: 14px; overflow: hidden; background-color: rgba(242,242,244,0.94) !important; box-shadow: 0 10px 34px rgba(0,0,0,0.38); }\n"
    @"</style>\n";

static NSString *const kKREH5GGMenuModeCSS =
    @"<style id=\"h5gg-menu-mode-css\">\n"
    @"html { background: transparent !important; }\n"
    @"body { position: static !important; left: auto !important; top: auto !important; width: 100% !important; height: 100% !important; margin: 0 !important; border-radius: 0 !important; box-shadow: none !important; overflow: hidden; background-color: rgba(242,242,244,0.97) !important; }\n"
    @"</style>\n";

static NSString *KREH5GGUIInjectShim(NSString *html, unsigned short port,
                                     NSString *pageName, BOOL panelMode,
                                     BOOL menuMode, int autoHideSeconds) {
    if (!html.length) return @"";
    NSString *shim = KREH5GGUIShimScript();
    NSString *config = [NSString stringWithFormat:
        @"<script id=\"h5gg-config\">window.__H5GG_BASE__=\"http://127.0.0.1:%u\";window.__H5GG_PAGE__=\"%@\";%@%@window.__H5GG_AUTO_HIDE__=%d;</script>\n",
        (unsigned)port, KREH5GGUIPercentEncode(pageName ?: @"page"),
        panelMode ? @"window.__H5GG_PANEL__=true;" : @"",
        menuMode ? @"window.__H5GG_MENU_MODE__=true;" : @"",
        autoHideSeconds];
    NSString *shimTag = [NSString stringWithFormat:
        @"<script id=\"h5gg-shim\">\n%@\n</script>\n", shim];
    NSString *css = panelMode ? kKREH5GGPanelCSS :
        (menuMode ? kKREH5GGMenuModeCSS : @"");
    NSString *inject = [NSString stringWithFormat:@"%@%@%@", css, config, shimTag];
    NSRange headEnd = [html rangeOfString:@"</head>"
                                  options:NSCaseInsensitiveSearch];
    if (headEnd.location != NSNotFound) {
        return [html stringByReplacingCharactersInRange:headEnd
            withString:[inject stringByAppendingString:@"</head>"]];
    }
    return [inject stringByAppendingString:html];
}

static NSString *KREH5GGUIIndexHTML(NSString *language, unsigned short port,
                                    BOOL menuMode, int autoHideSeconds) {
    NSString *resourceName = @"Index-ja.html";
    if ([language isKindOfClass:NSString.class]) {
        if ([language caseInsensitiveCompare:@"en"] == NSOrderedSame) {
            resourceName = @"Index-en.html";
        } else if ([language caseInsensitiveCompare:@"zh"] == NSOrderedSame) {
            resourceName = @"Index.html";
        }
    }
    NSString *html = KREH5GGUIReadBundledString(resourceName);
    if (!html.length && ![resourceName isEqualToString:@"Index-ja.html"]) {
        html = KREH5GGUIReadBundledString(@"Index-ja.html");
    }
    if (!html.length) html = KREH5GGUIReadBundledString(@"Index-en.html");
    if (!html.length) html = KREH5GGUIReadBundledString(@"Index.html");
    if (!html.length) {
        return @"<html><body style='background:#111;color:#eee;font-family:-apple-system'>"
               @"<h2>H5GG</h2><p>Index-ja.html is missing from the app bundle.</p></body></html>";
    }
    NSString *jquery = KREH5GGUIReadBundledString(@"jquery.min.js");
    if (jquery.length) {
        html = [html stringByReplacingOccurrencesOfString:@"var h5gg_jquery_stub;"
                                               withString:jquery];
    }
    return KREH5GGUIInjectShim(html, port, @"index", !menuMode, menuMode,
                               autoHideSeconds);
}

NSString *KREH5GGUIHUDHTML(BOOL light, double autoHideSeconds,
                           unsigned short port, BOOL bare) {
    NSString *html = KREH5GGUIReadBundledString(@"h5gg_hud.html");
    if (!html.length) {
        html = @"<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head>"
               @"<body style=\"background:transparent\"><div id=\"h5gg-hud-box\">HUD</div>"
               @"<script src=\"/ui/assets/h5gg_hud.js\"></script></body></html>";
    }
    int autoInt = autoHideSeconds > 0.0 ? (int)(autoHideSeconds + 0.5) : 0;
    NSString *config = [NSString stringWithFormat:
        @"<script id=\"h5gg-hud-config\">window.__HUD_BASE__=\"http://127.0.0.1:%u/\";window.__HUD_AUTO__=%d;window.__HUD_LIGHT__=%d;window.__HUD_BARE__=%d;</script>\n",
        (unsigned)port, autoInt, light ? 1 : 0, bare ? 1 : 0];
    NSRange headEnd = [html rangeOfString:@"</head>"
                                  options:NSCaseInsensitiveSearch];
    if (headEnd.location != NSNotFound) {
        return [html stringByReplacingCharactersInRange:headEnd
            withString:[config stringByAppendingString:@"</head>"]];
    }
    return [config stringByAppendingString:html];
}

static NSString *KREH5GGUIIconHTML(unsigned short port, int autoHideSeconds) {
    return [NSString stringWithFormat:
        @"<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        @"<style>html,body{margin:0;position:fixed;left:0;top:0;width:100%%;height:100%%;background:transparent !important;overflow:hidden}"
        @"#icon{position:absolute;right:18px;top:120px;width:56px;height:56px;border-radius:28px;"
        @"background:rgba(24,28,34,.82);border:2px solid rgba(46,224,138,.9);color:#eafff2;"
        @"font:bold 12px -apple-system,Menlo,monospace;display:flex;align-items:center;justify-content:center;"
        @"box-shadow:0 4px 14px rgba(0,0,0,.35)}</style></head><body><div id=\"icon\">H5GG</div>"
        @"<script>(function(){var n=0,A=%d,B=\"http://127.0.0.1:%u/\";function ping(p,q){try{var i=new Image();i.src=B+p+(q?\"?\"+q:\"\");}catch(e){}}"
        @"ping(\"ready\",\"page=icon&shim=1\");setInterval(function(){n++;if(n%%5===0)ping(\"tick\",\"page=icon&n=\"+n);},1000);"
        @"if(A>0)setTimeout(function(){try{document.body.innerHTML='';document.documentElement.style.background='transparent';}catch(e){}ping(\"hide\",\"page=icon&reason=auto_hide&auto=\"+A);},A*1000);})();</script>"
        @"</body></html>", autoHideSeconds, (unsigned)port];
}

static NSDictionary<NSString *, id> *KREH5GGUIFailResponse(
    int status, NSString *message, NSString **contentTypeOut, int *statusOut,
    NSString **errorOut, NSData **dataOut) {
    if (contentTypeOut) *contentTypeOut = @"application/json; charset=utf-8";
    if (statusOut) *statusOut = status;
    if (errorOut) *errorOut = message;
    NSDictionary *body = @{@"error": message ?: @"error"};
    NSData *data = [NSJSONSerialization dataWithJSONObject:body
                                                   options:0
                                                     error:NULL];
    if (dataOut) *dataOut = data;
    return body;
}

static NSData *KREH5GGUIFetchRemote(NSString *urlString, NSString *type,
                                    unsigned short port, int autoHideSeconds,
                                    NSString **contentTypeOut, int *statusOut,
                                    NSString **errorOut) {
    NSURL *url = [NSURL URLWithString:urlString ?: @""];
    NSString *scheme = url.scheme.lowercaseString ?: @"";
    if (!url || !([scheme isEqualToString:@"http"] ||
                  [scheme isEqualToString:@"https"])) {
        NSData *body = nil;
        KREH5GGUIFailResponse(400, @"fetch: http(s) URL required",
                              contentTypeOut, statusOut, errorOut, &body);
        return body;
    }
    __block NSData *remoteData = nil;
    __block NSURLResponse *remoteResponse = nil;
    __block NSError *remoteError = nil;
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task = [[NSURLSession sharedSession]
        dataTaskWithURL:url
        completionHandler:^(NSData *data, NSURLResponse *response,
                            NSError *requestError) {
            remoteData = data;
            remoteResponse = response;
            remoteError = requestError;
            dispatch_semaphore_signal(semaphore);
        }];
    [task resume];
    if (dispatch_semaphore_wait(semaphore,
            dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC)) != 0) {
        [task cancel];
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] fetch url=%@ failed=timeout", urlString]);
        NSData *body = nil;
        KREH5GGUIFailResponse(504, @"fetch: remote URL timed out",
                              contentTypeOut, statusOut, errorOut, &body);
        return body;
    }
    if (remoteError || !remoteData) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] fetch url=%@ failed=%@", urlString,
            remoteError.localizedDescription ?: @"no data"]);
        NSData *body = nil;
        KREH5GGUIFailResponse(502, [NSString stringWithFormat:
            @"fetch failed: %@", remoteError.localizedDescription ?: @"no data"],
            contentTypeOut, statusOut, errorOut, &body);
        return body;
    }
    if ([remoteResponse isKindOfClass:NSHTTPURLResponse.class]) {
        NSInteger status = [(NSHTTPURLResponse *)remoteResponse statusCode];
        if (status < 200 || status >= 300) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[h5gg] fetch url=%@ failed=http_%ld", urlString, (long)status]);
            NSData *body = nil;
            KREH5GGUIFailResponse(502, [NSString stringWithFormat:
                @"fetch failed: HTTP %ld", (long)status],
                contentTypeOut, statusOut, errorOut, &body);
            return body;
        }
    }
    if (remoteData.length > kKRE5GGMaxRemoteBytes) {
        NSData *body = nil;
        KREH5GGUIFailResponse(413, @"fetch: remote content exceeds 4 MiB",
                              contentTypeOut, statusOut, errorOut, &body);
        return body;
    }
    NSString *mime = remoteResponse.MIMEType ?: @"";
    NSString *ext = url.pathExtension.lowercaseString ?: @"";
    BOOL isHTML = [type isEqualToString:@"h5"] ||
        [mime.lowercaseString containsString:@"html"] ||
        [ext isEqualToString:@"html"] || [ext isEqualToString:@"htm"];
    if (isHTML) {
        NSString *text = [[NSString alloc] initWithData:remoteData
                                               encoding:NSUTF8StringEncoding];
        if (!text) {
            NSData *body = nil;
            KREH5GGUIFailResponse(502, @"fetch: remote HTML is not valid UTF-8",
                                  contentTypeOut, statusOut, errorOut, &body);
            return body;
        }
        NSString *injected = KREH5GGUIInjectShim(text, port, @"remote", NO, NO,
                                                 autoHideSeconds);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[h5gg] fetch url=%@ ok=html bytes=%lu shim=1",
            urlString, (unsigned long)remoteData.length]);
        if (contentTypeOut) *contentTypeOut = @"text/html; charset=utf-8";
        if (statusOut) *statusOut = 200;
        return [injected dataUsingEncoding:NSUTF8StringEncoding];
    }
    BOOL isJS = [type isEqualToString:@"js"] || [ext isEqualToString:@"js"] ||
        [mime.lowercaseString containsString:@"javascript"] ||
        [mime.lowercaseString containsString:@"ecmascript"];
    if (contentTypeOut) {
        *contentTypeOut = isJS ? @"application/javascript; charset=utf-8" :
            (mime.length ? mime : @"application/octet-stream");
    }
    if (statusOut) *statusOut = 200;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[h5gg] fetch url=%@ ok=%@ bytes=%lu shim=0",
        urlString, isJS ? @"js" : @"data", (unsigned long)remoteData.length]);
    return remoteData;
}

NSData *KREH5GGUIHandleGET(NSString *path, NSString *query, unsigned short port,
                           NSString **contentTypeOut, int *statusOut,
                           NSString **errorOut) {
    if (contentTypeOut) *contentTypeOut = @"application/json; charset=utf-8";
    if (statusOut) *statusOut = 200;
    if (errorOut) *errorOut = nil;
    if (![path isKindOfClass:NSString.class]) path = @"";

    if ([path isEqualToString:@"/ui/scripts"]) {
        NSDictionary *catalog = KREH5GGUIScriptCatalog(port);
        NSData *data = [NSJSONSerialization dataWithJSONObject:catalog
                                                       options:0
                                                         error:NULL];
        if (!data) {
            NSData *body = nil;
            KREH5GGUIFailResponse(500, @"script catalog serialization failed",
                                  contentTypeOut, statusOut, errorOut, &body);
            return body;
        }
        return data;
    }

    if ([path isEqualToString:@"/ui/index.html"] ||
        [path isEqualToString:@"/ui/"] || [path isEqualToString:@"/ui"]) {
        NSString *language = KREH5GGUIQueryValue(query, @"lang");
        BOOL menuMode = [KREH5GGUIQueryValue(query, @"mode") isEqualToString:@"menu"];
        int autoHide = KREH5GGUIAutoHideValue(query);
        NSString *html = KREH5GGUIIndexHTML(language, port, menuMode, autoHide);
        if (contentTypeOut) *contentTypeOut = @"text/html; charset=utf-8";
        return [html dataUsingEncoding:NSUTF8StringEncoding];
    }

    if ([path hasPrefix:@"/ui/assets/"]) {
        NSString *name = [path substringFromIndex:
            [@"/ui/assets/" length]];
        name = KREH5GGUIDecode(name);
        if (!KREH5GGUISafeAssetName(name)) {
            NSData *body = nil;
            KREH5GGUIFailResponse(404, @"asset not found",
                                  contentTypeOut, statusOut, errorOut, &body);
            return body;
        }
        NSData *data = KREH5GGUIReadBundledData(name);
        if (!data) {
            NSData *body = nil;
            KREH5GGUIFailResponse(404, @"asset not found",
                                  contentTypeOut, statusOut, errorOut, &body);
            return body;
        }
        if (contentTypeOut) *contentTypeOut = KREH5GGUIContentTypeForName(name);
        return data;
    }

    if ([path isEqualToString:@"/ui/menu"] ||
        [path isEqualToString:@"/ui/script"]) {
        BOOL isMenu = [path isEqualToString:@"/ui/menu"];
        NSString *name = KREH5GGUIQueryValue(query, @"name");
        NSString *raw = KREH5GGUIQueryValue(query, @"raw");
        NSData *data = KREH5GGUIReadScriptData(name);
        if (!data) {
            NSData *body = nil;
            KREH5GGUIFailResponse(404, @"script not found",
                                  contentTypeOut, statusOut, errorOut, &body);
            return body;
        }
        NSString *lower = name.lowercaseString;
        BOOL isHTML = [lower hasSuffix:@".html"] || [lower hasSuffix:@".htm"];
        if (contentTypeOut) {
            *contentTypeOut = isHTML ? @"text/html; charset=utf-8" :
                @"application/javascript; charset=utf-8";
        }
        if (isHTML && ![raw isEqualToString:@"1"]) {
            NSString *text = [[NSString alloc] initWithData:data
                                                   encoding:NSUTF8StringEncoding];
            if (!text) {
                NSData *body = nil;
                KREH5GGUIFailResponse(500, @"script is not valid UTF-8",
                                      contentTypeOut, statusOut, errorOut, &body);
                return body;
            }
            int autoHide = KREH5GGUIAutoHideValue(query);
            NSString *injected = KREH5GGUIInjectShim(
                text, port, isMenu ? @"menu" : @"script", NO, NO, autoHide);
            return [injected dataUsingEncoding:NSUTF8StringEncoding];
        }
        return data;
    }

    if ([path isEqualToString:@"/ui/selftest.html"]) {
        NSString *html = KREH5GGUIReadBundledString(@"h5gg_selftest.html");
        if (!html.length) {
            NSData *body = nil;
            KREH5GGUIFailResponse(404, @"h5gg_selftest.html missing from bundle",
                                  contentTypeOut, statusOut, errorOut, &body);
            return body;
        }
        int autoHide = KREH5GGUIAutoHideValue(query);
        html = KREH5GGUIInjectShim(html, port, @"selftest", NO, NO, autoHide);
        if (contentTypeOut) *contentTypeOut = @"text/html; charset=utf-8";
        return [html dataUsingEncoding:NSUTF8StringEncoding];
    }

    if ([path isEqualToString:@"/ui/hud.html"]) {
        BOOL light = [KREH5GGUIQueryValue(query, @"light") isEqualToString:@"1"];
        NSString *autoText = KREH5GGUIQueryValue(query, @"auto");
        double autoHide = autoText.doubleValue;
        if (autoHide < 0) autoHide = 0;
        if (autoHide > 86400) autoHide = 86400;
        BOOL bare = [KREH5GGUIQueryValue(query, @"bare") isEqualToString:@"1"];
        NSString *html = KREH5GGUIHUDHTML(light, autoHide, port, bare);
        if (contentTypeOut) *contentTypeOut = @"text/html; charset=utf-8";
        return [html dataUsingEncoding:NSUTF8StringEncoding];
    }

    if ([path isEqualToString:@"/ui/icon.html"]) {
        int autoHide = KREH5GGUIAutoHideValue(query);
        NSString *html = KREH5GGUIIconHTML(port, autoHide);
        if (contentTypeOut) *contentTypeOut = @"text/html; charset=utf-8";
        return [html dataUsingEncoding:NSUTF8StringEncoding];
    }

    if ([path isEqualToString:@"/ui/fetch"]) {
        NSString *urlString = KREH5GGUIQueryValue(query, @"url");
        NSString *type = KREH5GGUIQueryValue(query, @"type");
        int autoHide = KREH5GGUIAutoHideValue(query);
        return KREH5GGUIFetchRemote(urlString, type, port, autoHide,
                                    contentTypeOut, statusOut, errorOut);
    }

    NSData *body = nil;
    KREH5GGUIFailResponse(404, @"not found", contentTypeOut, statusOut,
                          errorOut, &body);
    return body;
}

// ---------------------------------------------------------------------------
// Overlay path builder
// ---------------------------------------------------------------------------

static BOOL KREH5GGUILanguageAllowed(NSString *language) {
    NSString *lower = language.lowercaseString;
    return [lower isEqualToString:@"ja"] || [lower isEqualToString:@"en"] ||
           [lower isEqualToString:@"zh"];
}

NSString *KREH5GGUIOverlayPath(NSString *page, NSString *name, BOOL light,
                               double autoHideSeconds, NSString *language,
                               NSDictionary<NSString *, NSString *> *extraQuery,
                               NSString **error) {
    if (error) *error = nil;
    NSString *normalized = [page isKindOfClass:NSString.class] ?
        [page stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]].lowercaseString
        : @"";
    if (!normalized.length) normalized = @"index";
    NSString *path = nil;
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    int autoInt = autoHideSeconds > 0.0 ? (int)(autoHideSeconds + 0.5) : 0;
    if (autoInt > 86400) autoInt = 86400;

    if ([normalized isEqualToString:@"index"]) {
        path = @"/ui/index.html";
        if ([language isKindOfClass:NSString.class] &&
            KREH5GGUILanguageAllowed(language)) {
            [parts addObject:[@"lang=" stringByAppendingString:
                KREH5GGUIPercentEncode(language.lowercaseString)]];
        }
        if ([extraQuery isKindOfClass:NSDictionary.class] &&
            [extraQuery[@"mode"] isEqualToString:@"menu"]) {
            [parts addObject:@"mode=menu"];
        }
        [parts addObject:[NSString stringWithFormat:@"auto=%d", autoInt]];
    } else if ([normalized isEqualToString:@"hud"]) {
        path = @"/ui/hud.html";
        [parts addObject:[NSString stringWithFormat:@"light=%d",
            light ? 1 : 0]];
        [parts addObject:[NSString stringWithFormat:@"auto=%d", autoInt]];
    } else if ([normalized isEqualToString:@"menu"] ||
               [normalized isEqualToString:@"script"]) {
        NSString *scriptName = [name isKindOfClass:NSString.class] ?
            [name stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]] : @"";
        if (!KREH5GGUISafeScriptName(scriptName)) {
            if (error) *error = @"menu/script page requires a safe .html/.js 'name'";
            return nil;
        }
        if (!KREH5GGUIScriptExists(scriptName)) {
            if (error) *error = [NSString stringWithFormat:
                @"script not found: %@ (put it in Documents/scripts via MCP h5gg_script_put or use the bundled default_scripts)",
                scriptName];
            return nil;
        }
        path = [normalized isEqualToString:@"menu"] ? @"/ui/menu" :
                                                      @"/ui/script";
        [parts addObject:[@"name=" stringByAppendingString:
            KREH5GGUIPercentEncode(scriptName)]];
        [parts addObject:[NSString stringWithFormat:@"auto=%d", autoInt]];
    } else if ([normalized isEqualToString:@"selftest"]) {
        path = @"/ui/selftest.html";
        [parts addObject:[NSString stringWithFormat:@"auto=%d", autoInt]];
    } else if ([normalized isEqualToString:@"icon"]) {
        path = @"/ui/icon.html";
        [parts addObject:[NSString stringWithFormat:@"auto=%d", autoInt]];
    } else {
        if (error) *error = [NSString stringWithFormat:
            @"unknown page '%@' (use index, hud, menu, script, selftest or icon)",
            page ?: @""];
        return nil;
    }

    if ([extraQuery isKindOfClass:NSDictionary.class]) {
        NSArray<NSString *> *keys = [[extraQuery allKeys]
            sortedArrayUsingSelector:@selector(compare:)];
        NSCharacterSet *bad = [[NSCharacterSet
            characterSetWithCharactersInString:
                @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"]
            invertedSet];
        for (NSString *key in keys) {
            if (![key isKindOfClass:NSString.class] || !key.length ||
                [key rangeOfCharacterFromSet:bad].location != NSNotFound) {
                continue;
            }
            if ([normalized isEqualToString:@"index"] &&
                [key isEqualToString:@"mode"]) {
                continue;
            }
            if ([key isEqualToString:@"auto"] ||
                [key isEqualToString:@"auto_hide_sec"]) {
                continue;
            }
            id value = extraQuery[key];
            if (![value isKindOfClass:NSString.class] ||
                ![(NSString *)value length]) {
                continue;
            }
            [parts addObject:[NSString stringWithFormat:@"%@=%@", key,
                KREH5GGUIPercentEncode(value)]];
        }
    }
    if (!parts.count) return path;
    return [NSString stringWithFormat:@"%@?%@", path,
        [parts componentsJoinedByString:@"&"]];
}
