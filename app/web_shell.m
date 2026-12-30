#import "web_shell.h"

#import "engine_log.h"
#import "h5gg_engine.h"

static NSHashTable<KREWebViewController *> *gWebControllers = nil;

void KRESetWebViewController(KREWebViewController *controller) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gWebControllers = [NSHashTable weakObjectsHashTable];
    });
    @synchronized(gWebControllers) {
        if (controller) [gWebControllers addObject:controller];
    }
}

KREWebViewController *KREGetWebViewController(void) {
    @synchronized(gWebControllers) {
        return gWebControllers.anyObject;
    }
}

static NSString *const kKREH5GGStyleOverrides =
    @"<style id=\"krw-h5gg-overrides\">\n"
     "html {\n"
     "  zoom: 1 !important;\n"
     "  background: #0b0d12 !important;\n"
     "  height: 100% !important;\n"
     "  width: 100% !important;\n"
     "  display: flex !important;\n"
     "  align-items: center !important;\n"
     "  justify-content: center !important;\n"
     "  -webkit-text-size-adjust: 100% !important;\n"
     "}\n"
     "body {\n"
     "  width: 392px !important;\n"
     "  max-width: calc(100vw - 18px) !important;\n"
     "  height: 660px !important;\n"
     "  max-height: calc(100vh - 20px) !important;\n"
     "  margin: 0 !important;\n"
     "  position: relative !important;\n"
     "  overflow: hidden !important;\n"
     "  border-radius: 14px !important;\n"
     "  box-shadow: 0 10px 36px rgba(0,0,0,0.55), 0 0 0 1px rgba(255,255,255,0.12) !important;\n"
     "  background-color: #ECECEC !important;\n"
     "}\n"
     "body > #titleBar {\n"
     "  height: 16px !important;\n"
     "  padding: 6px 8px !important;\n"
     "  font-size: 12px !important;\n"
     "}\n"
     "#bodyView {\n"
     "  height: calc(100% - 28px) !important;\n"
     "}\n"
     "button {\n"
     "  height: 27px !important;\n"
     "  padding: 0 5px !important;\n"
     "  margin: 2px 1px !important;\n"
     "  font-size: 12px !important;\n"
     "}\n"
     "input {\n"
     "  height: 22px !important;\n"
     "  font-size: 12px !important;\n"
     "}\n"
     "</style>\n";

static NSString *const kKREBridgeScript =
    @"(function() {\n"
     "  if (window.__krwBridgeInstalled) return;\n"
     "  window.__krwBridgeInstalled = true;\n"
     "  var VERSION = 7.9;\n"
     "  window.h5gg_internel_version = VERSION;\n"
     "  function call(cmd, args) {\n"
     "    var payload = JSON.stringify({cmd: cmd, args: args || []});\n"
     "    var response = window.prompt('__h5gg__', payload);\n"
     "    if (response === null || response === undefined) return null;\n"
     "    try { return JSON.parse(response); } catch (e) { return null; }\n"
     "  }\n"
     "  function h5(cmd, args) { return call('h5gg.' + cmd, args); }\n"
     "  function s(v) { return v === undefined || v === null ? '' : String(v); }\n"
     "  var h5gg = {\n"
     "    require: function(minver) { return !!h5('require', [Number(minver)]); },\n"
     "    setFloatTolerance: function(value) { h5('setFloatTolerance', [s(value)]); },\n"
     "    searchNumber: function(value, type, from, to) { h5('searchNumber', [s(value), s(type), s(from), s(to)]); },\n"
     "    searchNearby: function(value, type, range) { h5('searchNearby', [s(value), s(type), s(range)]); },\n"
     "    getValue: function(address, type) { var r = h5('getValue', [s(address), s(type)]); return r === null || r === undefined ? '' : String(r); },\n"
     "    setValue: function(address, value, type) { return !!h5('setValue', [s(address), s(value), s(type)]); },\n"
     "    editAll: function(value, type) { return Number(h5('editAll', [s(value), s(type)])) || 0; },\n"
     "    getResults: function(maxCount, skipCount) { var r = h5('getResults', [Number(maxCount) || 0, Number(skipCount) || 0]); return r || []; },\n"
     "    getResultsCount: function() { return Number(h5('getResultsCount', [])) || 0; },\n"
     "    clearResults: function() { h5('clearResults', []); },\n"
     "    getRangesList: function(filter) { var r = h5('getRangesList', [s(filter)]); return r || []; },\n"
     "    getLocalScripts: function() { var r = h5('getLocalScripts', []); return r || []; },\n"
     "    pickScriptFile: function(callback, types) { h5('pickScriptFile', []); },\n"
     "    getProcList: function(filter) { return h5('getProcList', [s(filter)]); },\n"
     "    setTargetProc: function(pid) { return !!h5('setTargetProc', [s(pid)]); },\n"
     "    loadPlugin: function(className, dylib) { h5('loadPlugin', [s(className), s(dylib)]); return null; },\n"
     "    makeTweak: function(icon, html) { var r = h5('makeTweak', [s(icon), s(html)]); return r === null || r === undefined ? '' : String(r); },\n"
     "    setWindowVisible: function(visible) { h5('setWindowVisible', [!!visible]); },\n"
     "    hud: (function() {\n"
     "      var seq = 0;\n"
     "      var fns = {};\n"
     "      window.__krwHudLoopFns = fns;\n"
     "      function finite(v) { var n = Number(v); return isFinite(n) ? n : null; }\n"
     "      function pushOptional(args, value, fallback) {\n"
     "        if (value === undefined || value === null) return true;\n"
     "        var n = finite(value);\n"
     "        if (n === null) return false;\n"
     "        args.push(n);\n"
     "        return true;\n"
     "      }\n"
     "      var api = {\n"
     "        enable: function(enabled) { return !!h5('hud.enable', [!!enabled]); },\n"
     "        ready: function() { return !!h5('hud.ready', []); },\n"
     "        clear: function() { h5('hud.clear', []); },\n"
     "        box: function(x, y, w, h, color, thickness) {\n"
     "          var n = [finite(x), finite(y), finite(w), finite(h)];\n"
     "          if (n.indexOf(null) >= 0) return;\n"
     "          var args = n.concat([s(color)]);\n"
     "          if (!pushOptional(args, thickness, 1.5)) return;\n"
     "          h5('hud.box', args);\n"
     "        },\n"
     "        text: function(x, y, text, color, size) {\n"
     "          var nx = finite(x), ny = finite(y);\n"
     "          if (nx === null || ny === null) return;\n"
     "          var args = [nx, ny, s(text), s(color)];\n"
     "          if (!pushOptional(args, size, 12)) return;\n"
     "          h5('hud.text', args);\n"
     "        },\n"
     "        line: function(x1, y1, x2, y2, color, thickness) {\n"
     "          var n = [finite(x1), finite(y1), finite(x2), finite(y2)];\n"
     "          if (n.indexOf(null) >= 0) return;\n"
     "          var args = n.concat([s(color)]);\n"
     "          if (!pushOptional(args, thickness, 1.5)) return;\n"
     "          h5('hud.line', args);\n"
     "        },\n"
     "        commit: function() { return !!h5('hud.commit', []); },\n"
     "        startLoop: function(fn, ms) {\n"
     "          if (typeof fn !== 'function') throw new Error('h5gg.hud.startLoop requires a function');\n"
     "          var id = 'native-' + (++seq);\n"
     "          fns[id] = fn;\n"
     "          var interval = finite(ms);\n"
     "          if (interval === null || interval <= 0) interval = 33;\n"
     "          var ok = !!h5('hud.startLoop', [id, interval]);\n"
     "          if (!ok) { delete fns[id]; return null; }\n"
     "          return id;\n"
     "        },\n"
     "        stopLoop: function(id) {\n"
     "          if (id === undefined || id === null) return false;\n"
     "          var key = s(id);\n"
     "          var ok = !!h5('hud.stopLoop', [key]);\n"
     "          delete fns[key];\n"
     "          return ok;\n"
     "        }\n"
     "      };\n"
     "      return api;\n"
     "    })()\n"
     "  };\n"
     "  window.h5gg = h5gg;\n"
     "  window.krw = {\n"
     "    status: function() { return call('krw.status', []) || {}; },\n"
     "    setScanBudget: function(bytes) { return call('krw.setScanBudget', [Number(bytes) || 0]); },\n"
     "    call: call\n"
     "  };\n"
     "  window.setWindowDrag = function() {};\n"
     "  window.setWindowRect = function() {};\n"
     "  window.setWindowTouch = function() {};\n"
     "  window.setWindowVisible = function(visible) { h5gg.setWindowVisible(visible); };\n"
     "  window.setButtonImage = function() { return false; };\n"
     "  window.setButtonAction = function() {};\n"
     "  window.setLayoutAction = function(callback) {\n"
     "    if (typeof callback === 'function') {\n"
     "      try { callback(window.innerWidth, window.innerHeight); } catch (e) {}\n"
     "    }\n"
     "  };\n"
     "  window.setFloatButton = function() {};\n"
     "  window.setFloatWindow = function() {};\n"
     "  window.closeMenu = function() {};\n"
     "})();\n";

@interface KREWebViewController () <WKUIDelegate, WKNavigationDelegate>
@property (nonatomic, strong, readwrite) WKWebView *webView;
@property (nonatomic, copy) NSString *documentsPath;
@property (nonatomic, copy) NSString *wwwPath;
@property (nonatomic, copy) NSString *currentHTMLSource;
@property (nonatomic, assign) BOOL customPageLoaded;
@property (nonatomic, assign) BOOL assetsPrepared;
@end

@implementation KREWebViewController

- (void)dealloc {
    KRESetWebViewController(nil);
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor blackColor];
    [self prepareAssetsIfNeeded];

    WKWebViewConfiguration *configuration = [[WKWebViewConfiguration alloc] init];
    WKUserContentController *contentController = [[WKUserContentController alloc] init];
    [contentController addUserScript:[[WKUserScript alloc]
        initWithSource:kKREBridgeScript
         injectionTime:WKUserScriptInjectionTimeAtDocumentStart
      forMainFrameOnly:NO]];
    NSString *initial = [self readAsset:@"initial.js"];
    if (initial.length) {
        [contentController addUserScript:[[WKUserScript alloc]
            initWithSource:initial
             injectionTime:WKUserScriptInjectionTimeAtDocumentStart
          forMainFrameOnly:NO]];
    }
    configuration.userContentController = contentController;
    configuration.allowsInlineMediaPlayback = YES;
    configuration.defaultWebpagePreferences.allowsContentJavaScript = YES;

    self.webView = [[WKWebView alloc] initWithFrame:CGRectZero
                                      configuration:configuration];
    self.webView.translatesAutoresizingMaskIntoConstraints = NO;
    self.webView.UIDelegate = self;
    self.webView.navigationDelegate = self;
    self.webView.opaque = NO;
    UIColor *backdrop = [UIColor colorWithRed:0.043 green:0.051 blue:0.071 alpha:1.0];
    self.webView.backgroundColor = backdrop;
    self.webView.scrollView.backgroundColor = backdrop;
    self.webView.scrollView.bounces = NO;
    self.webView.scrollView.showsVerticalScrollIndicator = NO;
    self.webView.scrollView.contentInsetAdjustmentBehavior =
        UIScrollViewContentInsetAdjustmentNever;
    [self.view addSubview:self.webView];
    [NSLayoutConstraint activateConstraints:@[
        [self.webView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [self.webView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [self.webView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.webView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    ]];
    KRESetWebViewController(self);
    KRELogFormat(@"[web] shell ready (www=%@)", self.wwwPath);
    [self loadDefaultPage];
}

- (NSString *)documentsDirectory {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
}

- (void)prepareAssetsIfNeeded {
    if (self.assetsPrepared) return;
    self.documentsPath = [self documentsDirectory];
    self.wwwPath = [self.documentsPath stringByAppendingPathComponent:@"www"];
    NSFileManager *manager = [NSFileManager defaultManager];
    for (NSString *directory in @[self.wwwPath,
                                  [self.documentsPath stringByAppendingPathComponent:@"scripts"]]) {
        [manager createDirectoryAtPath:directory
           withIntermediateDirectories:YES
                            attributes:nil
                                 error:nil];
    }
    NSArray<NSString *> *assets = @[@"Index.html", @"Index-en.html",
        @"jquery.min.js", @"initial.js", @"h5gg-js-doc.js", @"h5gg-js-doc-en.js"];
    for (NSString *name in assets) {
        NSString *source = [[NSBundle mainBundle] pathForResource:
            name.stringByDeletingPathExtension ofType:name.pathExtension];
        if (!source.length) continue;
        NSString *destination = [self.wwwPath stringByAppendingPathComponent:name];
        [manager removeItemAtPath:destination error:nil];
        [manager copyItemAtPath:source toPath:destination error:nil];
    }
    self.assetsPrepared = YES;
}

- (NSString *)readAsset:(NSString *)name {
    NSString *path = [self.wwwPath stringByAppendingPathComponent:name];
    if (!path.length) return nil;
    return [NSString stringWithContentsOfFile:path
                                    encoding:NSUTF8StringEncoding
                                       error:nil];
}

- (void)loadDefaultPage {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self loadDefaultPage];
        });
        return;
    }
    [self prepareAssetsIfNeeded];
    if (!self.webView) return;
    NSString *html = [self readAsset:@"Index.html"];
    NSString *jquery = [self readAsset:@"jquery.min.js"];
    if (html.length && jquery.length) {
        html = [html stringByReplacingOccurrencesOfString:@"var h5gg_jquery_stub;"
                                               withString:jquery];
    }
    if (html.length) {
        // The stock H5GG Index.html is authored for a ~370x600 floating
        // window (with html{zoom:1.2}). Present it as a centered phone-sized
        // panel instead of a zoomed full-screen page.
        html = [html stringByReplacingOccurrencesOfString:@"zoom:1.2;"
                                               withString:@"zoom:1;"];
        NSRange headEnd = [html rangeOfString:@"</head>"];
        if (headEnd.location != NSNotFound) {
            html = [html stringByReplacingCharactersInRange:headEnd
                                                 withString:[kKREH5GGStyleOverrides
                                                     stringByAppendingString:@"</head>"]];
        } else {
            html = [html stringByAppendingString:kKREH5GGStyleOverrides];
        }
    }
    if (html.length == 0) {
        html = @"<html><body style='background:#111;color:#eee;font-family:-apple-system'>"
                "<h2>KRW Engine</h2><p>H5GG Index.html is missing from the app bundle.</p>"
                "</body></html>";
    }
    NSString *runPath = [self.wwwPath stringByAppendingPathComponent:@"_index_run.html"];
    [html writeToFile:runPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    self.currentHTMLSource = html;
    self.customPageLoaded = NO;
    NSURL *fileURL = [NSURL fileURLWithPath:runPath];
    NSURL *readAccess = [NSURL fileURLWithPath:self.documentsPath isDirectory:YES];
    self.webView.pageZoom = 0.88;
    [self.webView loadFileURL:fileURL allowingReadAccessToURL:readAccess];
    KRELogWrite(@"[web] loaded bundled H5GG Index.html (panel style: zoom 1.2 removed, centered 392x660 panel, pageZoom=0.88)");
}

- (void)loadHTMLSource:(NSString *)html name:(NSString *)name {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self loadHTMLSource:html name:name];
        });
        return;
    }
    [self prepareAssetsIfNeeded];
    if (!self.webView) return;
    if (!html) html = @"";
    NSString *runPath = [self.wwwPath stringByAppendingPathComponent:@"_loaded.html"];
    [html writeToFile:runPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    self.currentHTMLSource = html;
    self.customPageLoaded = YES;
    self.webView.pageZoom = 1.0;
    NSURL *fileURL = [NSURL fileURLWithPath:runPath];
    NSURL *readAccess = [NSURL fileURLWithPath:self.documentsPath isDirectory:YES];
    [self.webView loadFileURL:fileURL allowingReadAccessToURL:readAccess];
    KRELogFormat(@"[web] loaded HTML %@ (%lu bytes)",
        name.length ? name : @"(inline)", (unsigned long)html.length);
}

- (void)loadURL:(NSURL *)url {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self loadURL:url];
        });
        return;
    }
    if (!self.webView || !url) return;
    self.currentHTMLSource = [NSString stringWithFormat:@"<!-- external URL: %@ -->",
                              url.absoluteString];
    self.customPageLoaded = YES;
    self.webView.pageZoom = 1.0;
    NSURLRequest *request = [NSURLRequest requestWithURL:url
                                             cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                         timeoutInterval:60];
    [self.webView loadRequest:request];
    KRELogFormat(@"[web] loading URL %@", url.absoluteString);
}

- (void)evaluateJavaScript:(NSString *)code
                completion:(void (^)(id, NSError *))completion {
    if (!code) code = @"";
    void (^run)(void) = ^{
        if (!self.webView) {
            if (completion) {
                completion(nil, [NSError errorWithDomain:@"KRWEngineWeb"
                    code:1 userInfo:@{NSLocalizedDescriptionKey:
                        @"web view is not ready"}]);
            }
            return;
        }
        [self.webView evaluateJavaScript:code completionHandler:^(id result,
                                                                 NSError *error) {
            if (completion) completion(result, error);
        }];
    };
    if ([NSThread isMainThread]) {
        run();
    } else {
        dispatch_async(dispatch_get_main_queue(), run);
    }
}

- (void)handleExploitReady {
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self handleExploitReady];
        });
        return;
    }
    if (self.customPageLoaded) {
        [self evaluateJavaScript:@"if (typeof checkprocs === 'function') { checkprocs(); }"
                      completion:nil];
    } else {
        [self loadDefaultPage];
    }
}

- (void)reloadDefaultPageIfNeeded {
    [self handleExploitReady];
}

- (NSString *)currentHTML {
    return self.currentHTMLSource ?: @"";
}

#pragma mark - WKUIDelegate

- (void)webView:(WKWebView *)webView
    runJavaScriptTextInputPanelWithPrompt:(NSString *)prompt
                              defaultText:(NSString *)defaultText
                         initiatedByFrame:(WKFrameInfo *)frame
                        completionHandler:(void (^)(NSString * _Nullable))completionHandler {
    if ([prompt isEqualToString:@"__h5gg__"]) {
        NSString *result = @"null";
        @try {
            result = KREH5GGHandlePrompt(defaultText ?: @"");
        } @catch (NSException *exception) {
            KRELogFormat(@"[h5gg] prompt bridge exception: %@", exception);
            result = @"null";
        }
        completionHandler(result ?: @"null");
        return;
    }
    completionHandler(nil);
}

- (UIViewController *)topPresenter {
    if (!self.view.window) return nil;
    UIViewController *presenter = self;
    while (presenter.presentedViewController) {
        presenter = presenter.presentedViewController;
    }
    return presenter;
}

- (void)webView:(WKWebView *)webView
    runJavaScriptAlertPanelWithMessage:(NSString *)message
                      initiatedByFrame:(WKFrameInfo *)frame
                     completionHandler:(void (^)(void))completionHandler {
    KRELogFormat(@"[h5gg:alert] %@", message ?: @"");
    UIViewController *presenter = [self topPresenter];
    if (!presenter) {
        completionHandler();
        return;
    }
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"KRW Engine" message:message
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK"
        style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            completionHandler();
        }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)webView:(WKWebView *)webView
    runJavaScriptConfirmPanelWithMessage:(NSString *)message
                        initiatedByFrame:(WKFrameInfo *)frame
                       completionHandler:(void (^)(BOOL))completionHandler {
    KRELogFormat(@"[h5gg:confirm] %@", message ?: @"");
    UIViewController *presenter = [self topPresenter];
    if (!presenter) {
        completionHandler(NO);
        return;
    }
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"KRW Engine" message:message
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel"
        style:UIAlertActionStyleCancel handler:^(UIAlertAction *action) {
            completionHandler(NO);
        }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK"
        style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
            completionHandler(YES);
        }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

#pragma mark - WKNavigationDelegate

- (void)webView:(WKWebView *)webView
    didFinishNavigation:(WKNavigation *)navigation {
    [webView evaluateJavaScript:@"document.documentElement.outerHTML"
              completionHandler:^(id result, NSError *error) {
        if ([result isKindOfClass:NSString.class] && [result length]) {
            self.currentHTMLSource = result;
        }
    }];
}

- (void)webView:(WKWebView *)webView
    didFailNavigation:(WKNavigation *)navigation
            withError:(NSError *)error {
    KRELogFormat(@"[web] navigation failed: %@",
        error.localizedDescription ?: @"unknown");
}

- (void)webView:(WKWebView *)webView
    didFailProvisionalNavigation:(WKNavigation *)navigation
                       withError:(NSError *)error {
    KRELogFormat(@"[web] provisional navigation failed: %@",
        error.localizedDescription ?: @"unknown");
}

@end
