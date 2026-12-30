import SwiftUI
import UIKit

@main
struct KRWEngineApp: App {
    @UIApplicationDelegateAdaptor(KRWEngineAppDelegate.self)
    private var appDelegate
    @StateObject private var model = EngineModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .onChange(of: scenePhase) { phase in
                    model.handleScenePhase(phase)
                }
        }
    }
}

final class KRWEngineAppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions:
            [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        KREInstallCrashExceptionHandler()
        return true
    }

    func applicationWillTerminate(_ application: UIApplication) {
        // Best-effort synchronous cleanup. The normal path restores kernel
        // state when the scene moves to the background.
        KREHostedOverlayShutdown()
        if KREExploitReady() {
            _ = KREStopExploit { line in
                KRELogWrite(line)
            }
        }
    }
}
