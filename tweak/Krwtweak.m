// Krwtweak.dylib — SpringBoard injection PoC payload.
//
// Loaded into SpringBoard by krw-tweak-poc through Terminus kernel R/W +
// Duo RemoteCall (`malloc` a path, write it, call `dlopen(path, RTLD_NOW)`).
// The constructor below proves code execution inside SpringBoard by:
//   1. Persisting a marker line to the first writable candidate log path
//      (/private/var/tmp/krw-tweak.log, /var/mobile/krw-tweak.log,
//      /var/mobile/Media/krw-tweak.log, or SpringBoard's own tmp dir) and
//      NSLog/os_log.
//   2. Creating a small 56x56 UIWindow at the right edge (y=130) with a
//      translucent green background, a centered "KRW-TWEAK" label and
//      windowLevel 1000002, attached to SpringBoard's foreground UIWindowScene.
//   3. Updating the label with a 1-second NSTimer (run-loop proof).
//
// Never loaded into any game process: the injector only targets SpringBoard.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <limits.h>
#import <stdarg.h>
#import <stdio.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <time.h>
#import <unistd.h>

static UIWindow *gKRWTweakWindow = nil;
static UILabel *gKRWTweakLabel = nil;
static NSTimer *gKRWTweakTimer = nil;
static int gKRWTweakTicks = 0;
static int gKRWTweakSceneRetries = 0;
static char gKRWTweakLogPath[PATH_MAX] = {0};
static BOOL gKRWTweakLogTried = NO;

static NSString *const kKRWTweakWindowID = @"KrwtweakWindow";

static const char *const kKRWTweakLogCandidates[] = {
    "/private/var/tmp/krw-tweak.log",
    "/var/mobile/krw-tweak.log",
    "/var/mobile/Media/krw-tweak.log",
};

static NSString *KRWTweakNowString(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm;
    localtime_r(&tv.tv_sec, &tm);
    char buffer[64];
    snprintf(buffer, sizeof(buffer), "%04d-%02d-%02d %02d:%02d:%02d.%03d",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
             tm.tm_min, tm.tm_sec, (int)(tv.tv_usec / 1000));
    return [NSString stringWithUTF8String:buffer] ?: @"?";
}

static void KRWTweakAppendLine(NSString *message) {
    if (!message.length) return;
    NSString *line = [NSString stringWithFormat:@"[%@ pid=%d] %@\n",
        KRWTweakNowString(), getpid(), message];
    const char *utf8 = line.UTF8String;
    if (!utf8) return;

    if (!gKRWTweakLogTried) {
        gKRWTweakLogTried = YES;
        for (size_t i = 0;
             i < sizeof(kKRWTweakLogCandidates) / sizeof(kKRWTweakLogCandidates[0]);
             ++i) {
            const char *path = kKRWTweakLogCandidates[i];
            int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (fd >= 0) {
                close(fd);
                snprintf(gKRWTweakLogPath, sizeof(gKRWTweakLogPath), "%s",
                         path);
                break;
            }
        }
        if (!gKRWTweakLogPath[0]) {
            NSString *fallback = [NSTemporaryDirectory()
                stringByAppendingPathComponent:@"krw-tweak.log"];
            const char *tmpPath = fallback.fileSystemRepresentation;
            if (tmpPath) {
                int fd = open(tmpPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
                if (fd >= 0) {
                    close(fd);
                    snprintf(gKRWTweakLogPath, sizeof(gKRWTweakLogPath),
                             "%s", tmpPath);
                }
            }
        }
        NSString *chosen = gKRWTweakLogPath[0] ?
            [NSString stringWithUTF8String:gKRWTweakLogPath] : @"(none)";
        NSLog(@"[Krwtweak] log path = %@", chosen);
        NSString *pathLine = [NSString stringWithFormat:
            @"[%@ pid=%d] log path = %@\n", KRWTweakNowString(), getpid(),
            chosen];
        if (gKRWTweakLogPath[0]) {
            int fd = open(gKRWTweakLogPath, O_WRONLY | O_CREAT | O_APPEND,
                          0644);
            if (fd >= 0) {
                const char *bytes = pathLine.UTF8String;
                if (bytes) write(fd, bytes, strlen(bytes));
                close(fd);
            }
        }
    }
    if (!gKRWTweakLogPath[0]) return;
    int fd = open(gKRWTweakLogPath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, utf8, strlen(utf8));
    close(fd);
}

static UIWindowScene *KRWTweakFindScene(void) {
    UIApplication *app = UIApplication.sharedApplication;
    if (!app) return nil;
    UIWindowScene *fallback = nil;
    for (UIScene *scene in app.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        if (windowScene.activationState ==
            UISceneActivationStateForegroundActive) {
            return windowScene;
        }
        if (!fallback) fallback = windowScene;
    }
    return fallback;
}

static void KRWTweakAppendLineFromTick(NSString *message);

static void KRWTweakTick(NSTimer *timer) {
    (void)timer;
    gKRWTweakTicks++;
    if (gKRWTweakLabel) {
        gKRWTweakLabel.text = [NSString stringWithFormat:@"KRW-TWEAK\n#%d",
            gKRWTweakTicks];
    }
    if (gKRWTweakTicks <= 5 || (gKRWTweakTicks % 10) == 0) {
        NSString *line = [NSString stringWithFormat:
            @"tick #%d label=%@ window=%p hidden=%d scene=%p", gKRWTweakTicks,
            gKRWTweakLabel.text ?: @"(nil)", gKRWTweakWindow,
            gKRWTweakWindow ? (int)gKRWTweakWindow.hidden : -1,
            gKRWTweakWindow.windowScene];
        KRWTweakAppendLineFromTick(line);
        NSLog(@"[Krwtweak] %@", line);
    }
}

static void KRWTweakAppendLineFromTick(NSString *message) {
    KRWTweakAppendLine(message);
}

static void KRWTweakSetupUI(void);

static void KRWTweakScheduleSetupRetry(void) {
    if (gKRWTweakSceneRetries >= 30) {
        KRWTweakAppendLine(@"giving up: no UIWindowScene after 30 retries");
        return;
    }
    gKRWTweakSceneRetries++;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                 (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        KRWTweakSetupUI();
    });
}

static void KRWTweakSetupUI(void) {
    UIWindowScene *scene = KRWTweakFindScene();
    if (!scene) {
        if (gKRWTweakSceneRetries == 0 || (gKRWTweakSceneRetries % 6) == 0) {
            KRWTweakAppendLine([NSString stringWithFormat:
                @"waiting for UIWindowScene (retry %d, connectedScenes=%lu)",
                gKRWTweakSceneRetries,
                (unsigned long)UIApplication.sharedApplication.connectedScenes.count]);
        }
        KRWTweakScheduleSetupRetry();
        return;
    }

    CGRect screen = scene.screen.bounds;
    if (screen.size.width <= 0.0 || screen.size.height <= 0.0) {
        screen = UIScreen.mainScreen.bounds;
    }
    const CGFloat width = 56.0;
    const CGFloat height = 56.0;
    const CGFloat margin = 8.0;
    const CGFloat top = 130.0;
    const CGFloat windowLevel = 1000002.0;
    CGRect frame = CGRectMake(MAX(margin, screen.size.width - width - margin),
                              top, width, height);

    if (gKRWTweakWindow && gKRWTweakWindow.windowScene == scene) {
        gKRWTweakWindow.frame = frame;
        gKRWTweakWindow.hidden = NO;
    } else {
        UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
        window.frame = frame;
        window.windowLevel = windowLevel;
        window.backgroundColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.25
                                               alpha:0.62];
        window.rootViewController = nil;
        window.userInteractionEnabled = NO;
        window.multipleTouchEnabled = NO;
        window.exclusiveTouch = NO;
        window.accessibilityIdentifier = kKRWTweakWindowID;
        window.hidden = NO;

        UILabel *label = [[UILabel alloc] initWithFrame:window.bounds];
        label.autoresizingMask = UIViewAutoresizingFlexibleWidth |
            UIViewAutoresizingFlexibleHeight;
        label.textAlignment = NSTextAlignmentCenter;
        label.numberOfLines = 2;
        label.lineBreakMode = NSLineBreakByWordWrapping;
        label.font = [UIFont systemFontOfSize:8.0 weight:UIFontWeightBold];
        label.adjustsFontSizeToFitWidth = YES;
        label.minimumScaleFactor = 0.5;
        label.textColor = [UIColor whiteColor];
        label.backgroundColor = [UIColor clearColor];
        label.text = [NSString stringWithFormat:@"KRW-TWEAK\n#%d", gKRWTweakTicks];
        [window addSubview:label];

        gKRWTweakWindow = window;
        gKRWTweakLabel = label;
        KRWTweakAppendLine([NSString stringWithFormat:
            @"UIWindow created=0x%p label=0x%p scene=0x%p screen=%.0fx%.0f frame={{%.0f,%.0f},{%.0f,%.0f}} level=%.0f (StatusBar+%.0f) hidden=%d thread=main:%d",
            window, label, scene, screen.size.width, screen.size.height,
            frame.origin.x, frame.origin.y, frame.size.width, frame.size.height,
            window.windowLevel,
            window.windowLevel - UIWindowLevelStatusBar,
            (int)window.hidden, (int)NSThread.isMainThread]);
    }

    if (!gKRWTweakTimer) {
        gKRWTweakTimer = [NSTimer timerWithTimeInterval:1.0 repeats:YES
                                                   block:^(NSTimer *timer) {
            KRWTweakTick(timer);
        }];
        [[NSRunLoop mainRunLoop] addTimer:gKRWTweakTimer
                                   forMode:NSRunLoopCommonModes];
        KRWTweakAppendLine([NSString stringWithFormat:
            @"NSTimer scheduled (1.0s, common modes) window=0x%p hidden=%d",
            gKRWTweakWindow, (int)gKRWTweakWindow.hidden]);
    }
}

__attribute__((constructor)) static void KRWTweakConstructor(void) {
    @autoreleasepool {
        Dl_info info = {0};
        dladdr((const void *)&KRWTweakConstructor, &info);
        NSString *image = (info.dli_fname && info.dli_fname[0]) ?
            [NSString stringWithUTF8String:info.dli_fname] : @"?";
        KRWTweakAppendLine([NSString stringWithFormat:
            @"=== Krwtweak constructor running: image=%@ process=%@ uid=%u main=%d ===",
            image, NSProcessInfo.processInfo.processName, getuid(),
            (int)NSThread.isMainThread]);
        NSLog(@"[Krwtweak] constructor running image=%@ process=%@ pid=%d",
              image, NSProcessInfo.processInfo.processName, getpid());
        if (NSThread.isMainThread) {
            KRWTweakSetupUI();
        } else {
            dispatch_async(dispatch_get_main_queue(), ^{
                KRWTweakSetupUI();
            });
        }
    }
}

// Exported marker so the injector can confirm the loaded image with dlsym().
int krwtweak_probe(void) {
    return 0x4B525754; // "KRWT"
}

const char *krwtweak_identifier(void) {
    return "Krwtweak.dylib";
}
