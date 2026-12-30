#import <UIKit/UIKit.h>
#import <WebKit/WebKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Minimal WKWebView shell that hosts the H5GG HTML5 UI and exposes the
/// synchronous h5gg.* API through WKUIDelegate's prompt bridge.
@interface KREWebViewController : UIViewController
@property (nonatomic, strong, readonly) WKWebView *webView;

- (void)loadDefaultPage;
- (void)loadHTMLSource:(NSString *)html name:(nullable NSString *)name;
- (void)loadURL:(NSURL *)url;
- (void)evaluateJavaScript:(NSString *)code
                completion:(void (^ _Nullable)(id _Nullable result,
                                               NSError * _Nullable error))completion;
- (void)handleExploitReady;
- (void)reloadDefaultPageIfNeeded;
- (NSString *)currentHTML;
@end

FOUNDATION_EXPORT void KRESetWebViewController(KREWebViewController *controller);
FOUNDATION_EXPORT KREWebViewController * _Nullable KREGetWebViewController(void);

NS_ASSUME_NONNULL_END
