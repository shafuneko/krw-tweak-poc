import SwiftUI
import UIKit
import AVFoundation

@main
struct CyanideMinimalApp: App {
    @StateObject private var model = CyanideMinimalModel()

    var body: some Scene {
        WindowGroup {
            CyanideMinimalView(model: model)
        }
    }
}

final class CyanideMinimalModel: ObservableObject {
    @Published var logs: String = ""
    @Published var status: String = "Idle. Step 1: Run Exploit. Then pick ONE one-shot test (Init → op → stop)."
    @Published var busy: Bool = false
    @Published var exploitReady: Bool = false
    @Published var exploitStopped: Bool = false
    @Published var sessionConsumed: Bool = false
    @Published var logPath: String = ""
    // Hosted Window Test state
    @Published var hostedKeepSession: Bool = false
    @Published var hostedSecureOverrides: Bool = false
    @Published var hostedWindowVisible: Bool = false
    @Published var hostedSessionHeld: Bool = false
    @Published var hostedContextId: UInt32 = 0
    @Published var keepAliveActive: Bool = false
    @Published var keepAliveStatus: String = "off (starts with Hosted Window Test)"
    @Published var hostedVariant: UInt = 0
    @Published var selfCallBusy: Bool = false
    @Published var donorName: String = ""
    @Published var entitlementsBorrowed: Bool = false
    @Published var entitlementsStatus: String = "Entitlements not probed (Borrow requires Step 1 READY; in-memory only for this app process)."
    // LAN MCP server state (shown prominently in the UI).
    @Published var mcpRunning: Bool = false
    @Published var mcpEndpoint: String = ""
    @Published var mcpToken: String = ""
    @Published var hostedWebViewLightHTML: Bool = false
    @Published var hudHTTPStatus: String = "not started"

    private var timer: Timer?
    private var audioPlayer: AVAudioPlayer?
    private var heldHeartbeatCount: Int = 0
    private var lastHeldHeartbeat: Date = .distantPast
    private let workQueue = DispatchQueue(label: "cyanide.minimal.work", qos: .userInitiated)

    init() {
        logPath = KRECyanideMinimalLogPath()
        KREHUDHTTPServerStart()
        hudHTTPStatus = KREHUDHTTPServerStatusText()
        KRECyanideMinimalLogLine("[app] Cyanide minimal M1.5 build launched (one-shot Init->op->Stop tests + Hosted Window Test)")
        gCyanideMinimalModelForMCP = self
        KRECyanideMinimalLogLine("[app] MCP: work queue bridge installed; starting silent-audio keep-alive and LAN MCP server")
        KREMCPBridgeSetWorkQueue(workQueue)
        startAudioKeepAlive()
        _ = KREMCPServerAutoStart()
        refreshMCPState()
        refreshLogs()
        timer = Timer.scheduledTimer(withTimeInterval: 0.6, repeats: true) { [weak self] _ in
            self?.refreshLogs()
            self?.logHeldHeartbeatIfNeeded()
            self?.hudHTTPStatus = KREHUDHTTPServerStatusText()
        }
    }

    deinit {
        timer?.invalidate()
    }

    func refreshLogs() {
        let text = KRECyanideMinimalReadLog(48 * 1024)
        if text != logs {
            logs = text
        }
        refreshMCPState()
        if !busy {
            syncRuntimeState()
        }
    }

    private func refreshMCPState() {
        let server = KREMCPSharedServer()
        if mcpRunning != server.isRunning { mcpRunning = server.isRunning }
        if mcpEndpoint != server.endpointURL { mcpEndpoint = server.endpointURL }
        if mcpToken != server.token { mcpToken = server.token }
    }

    // Reflect operations started from MCP (run_exploit / stop_exploit /
    // duo_init_hold / hosted_window_start / test_a / ...) in the SwiftUI state
    // so the screen and button enablement stay in sync.
    private func syncRuntimeState() {
        guard Thread.isMainThread else { return }
        let state = KRECyanideMinimalRuntimeState()
        let ready = (state["kernel_ready"] as? NSNumber)?.boolValue ?? false
        if exploitReady != ready { exploitReady = ready }
        let usedUp = (state["used_up"] as? NSNumber)?.boolValue ?? false
        if sessionConsumed != usedUp { sessionConsumed = usedUp }
        let held = (state["session_held"] as? NSNumber)?.boolValue ?? false
        if hostedSessionHeld != held { hostedSessionHeld = held }
        let stopped = (state["kernel_stopped"] as? NSNumber)?.boolValue ?? false
        if exploitStopped != stopped { exploitStopped = stopped }
        let visible = KRWHostedWindowIsVisible()
        if hostedWindowVisible != visible { hostedWindowVisible = visible }
        let ctx = (state["hosted_context_id"] as? NSNumber)?.uint32Value ?? 0
        if ctx != 0 && hostedContextId != ctx { hostedContextId = ctx }
    }

    private func logHeldHeartbeatIfNeeded() {
        guard hostedSessionHeld else { return }
        let now = Date()
        if now.timeIntervalSince(lastHeldHeartbeat) < 2.0 { return }
        lastHeldHeartbeat = now
        heldHeartbeatCount += 1
        let app = UIApplication.shared
        let playing = (audioPlayer?.isPlaying ?? false) ? 1 : 0
        let remaining = app.backgroundTimeRemaining
        let remText = remaining.isFinite && remaining < 1e9
            ? String(format: "%.1f", remaining) : "inf"
        KRECyanideMinimalLogLine("[hosted] held heartbeat #\(heldHeartbeatCount) app_state=\(app.applicationState.rawValue) bg_time_remaining=\(remText) audio_playing=\(playing) session_held=1 (Test A/C held live pump 25 ms; compare with Test C2 no-hold) window=\(KRWHostedWindowSummary())")
    }

    func log(_ line: String) {
        KRECyanideMinimalLogLine(line)
        refreshLogs()
    }

    func runExploit() {
        guard !busy else { return }
        busy = true
        status = "Step 1: running kernel_session_start() (Cyanide Terminus, may take a while)…"
        KRECyanideMinimalLogLine("[ui] Step 1 button pressed: kernel_session_start()")
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalKernelStart()
            let ok = (Self.value("ok", in: result) as? NSNumber)?.boolValue ?? false
            let rc = (Self.value("rc", in: result) as? NSNumber)?.intValue ?? -999
            let base = Self.value("kernel_base", in: result) as? String ?? "?"
            let slide = Self.value("kernel_slide", in: result) as? String ?? "?"
            let profile = Self.value("profile", in: result) as? String ?? "?"
            let ready = (Self.value("kernel_ready", in: result) as? NSNumber)?.boolValue ?? false
            let statusText: String
            if ok {
                statusText = "Step 1 OK — READY: kernel_session_start rc=\(rc), kernel_base=\(base), slide=\(slide), profile=\(profile). Choose ONE one-shot test below (one session per app launch)."
            } else {
                statusText = "Step 1 FAILED: kernel_session_start rc=\(rc), kernel_ready=\(ready). See log."
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.exploitReady = ok
                if ok {
                    self.exploitStopped = false
                    self.hostedSessionHeld = false
                    self.hostedWindowVisible = KRWHostedWindowIsVisible()
                }
                self.status = statusText
                self.refreshLogs()
            }
        }
    }

    // MARK: - One-shot tests (Init -> op -> immediate Stop)

    func runInitStop() {
        runOneShot(label: "Init → Stop (no remote call)", step: "init-stop") {
            KRECyanideMinimalOneShotInitStop()
        }
    }

    func runGetpid() {
        runOneShot(label: "Init → getpid (1x) → Stop", step: "getpid") {
            KRECyanideMinimalOneShotGetpid()
        }
    }

    func runMemory() {
        runOneShot(label: "Init → malloc/write/read/free → Stop", step: "memory") {
            KRECyanideMinimalOneShotMemory()
        }
    }

    func runAppWindows() {
        runOneShot(label: "Init → sharedApplication/windows → Stop", step: "app-windows") {
            KRECyanideMinimalOneShotAppWindows()
        }
    }

    func runViewSetTag() {
        runOneShot(label: "Init → UIView setTag:1337 → Stop", step: "uiview-settag") {
            KRECyanideMinimalOneShotViewSetTag()
        }
    }

    func runProcessInfo() {
        runOneShot(label: "Init → NSProcessInfo processIdentifier → Stop", step: "nsprocessinfo") {
            KRECyanideMinimalOneShotProcessInfo()
        }
    }

    func runHoldPump() {
        runOneShot(label: "Init → live pump hold 20s → Stop", step: "hold-20s-live-pump") {
            KRECyanideMinimalOneShotHoldPump()
        }
    }

    func runBatch2c2f() {
        runOneShot(label: "2c–2f batch (one session): getpid → memory → UIApplication/windows → UIView setTag/release → NSProcessInfo → Stop", step: "batch-2c-2f") {
            KRECyanideMinimalOneShotBatch2c2f()
        }
    }

    func runInjectTweakAllVariants() {
        runOneShot(label: "M2 Inject Tweak (one session): sandbox placement → dlopen adhoc/codesign-adhoc/entitled/unsigned → Stop", step: "inject-tweak-all-variants") {
            KRECyanideMinimalInjectTweakAllVariants()
        }
    }

    // MARK: - Hosted Window Test (local UIWindow + SpringBoard SBSAccessibilityWindowHostingController)

    func runHostedWindowTest() {
        guard !busy else { return }
        guard exploitReady else {
            status = "Run Step 1 (kernel_session_start) first."
            return
        }
        guard !sessionConsumed else {
            status = "Duo session already consumed in this app launch (usedUp=1). Force-quit and reopen the app, run Step 1 again, then press Hosted Window Test."
            return
        }
        guard !hostedSessionHeld else {
            status = "The Duo session is currently held by the Hosted Window Test (keep-session mode). Press Stop Hosted Window first."
            return
        }
        guard !hostedWindowVisible else {
            status = "Hosted window already exists. Press Stop Hosted Window first (or force-quit & reopen for a fresh Duo session)."
            return
        }
        busy = true
        let keep = hostedKeepSession
        status = "Hosted Window Test: creating local UIWindow + reading _contextId on the main thread…"
        KRECyanideMinimalLogLine("[ui] Hosted Window Test pressed: keep_session=\(keep ? 1 : 0) (local window -> _contextId -> Duo init -> register from SpringBoard)")
        refreshLogs()

        // UIKit work must be on the main thread; button actions already are.
        startAudioKeepAlive()
        KRWHostedWindowSetVariant(hostedSecureOverrides ? 1 : 0)
        hostedVariant = hostedSecureOverrides ? 1 : 0
        let ctx = KRWHostedWindowShow()
        let ctxText = String(format: "0x%08x", ctx)
        KRECyanideMinimalLogLine("[ui] Hosted Window Test local window: contextId=\(ctxText) audio_keepalive=\(keepAliveActive ? 1 : 0) summary=\(KRWHostedWindowSummary())")
        refreshLogs()
        if ctx == 0 {
            busy = false
            hostedWindowVisible = KRWHostedWindowIsVisible()
            status = "HOSTED FAILED: local UIWindow/_contextId creation failed (contextId=0). audio=\(keepAliveStatus). See [hosted] local log lines."
            KRECyanideMinimalLogLine("[ui] Hosted Window Test aborted: local _contextId=0; Duo session was NOT opened")
            return
        }
        hostedContextId = ctx
        hostedWindowVisible = true
        KRWHostedWindowSetStatus("ctx \(ctxText)\nregistering…")
        status = "Hosted Window Test: contextId=\(ctxText); opening Duo session (pump ON 25 ms) and registering from SpringBoard…"
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalHostedWindowRegister(ctx, keep)
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.finishHostedRegister(result: result, ctx: ctx, keepRequested: keep)
            }
        }
    }

    private func finishHostedRegister(result: Any, ctx: UInt32, keepRequested: Bool) {
        let initOK = (Self.value("init_ok", in: result) as? NSNumber)?.boolValue ?? false
        let opOK = (Self.value("op_ok", in: result) as? NSNumber)?.boolValue ?? false
        let stopOK = (Self.value("stop_ok", in: result) as? NSNumber)?.boolValue ?? false
        let sessionHeld = (Self.value("session_held", in: result) as? NSNumber)?.boolValue ?? false
        let path = Self.value("path", in: result) as? String ?? "?"
        let detail = Self.value("op_detail", in: result) as? String ?? ""
        let errorText = Self.value("error", in: result) as? String ?? ""
        let holdMs = (Self.value("hold_ms", in: result) as? NSNumber)?.doubleValue ?? -1
        let stopMs = (Self.value("stop_ms", in: result) as? NSNumber)?.doubleValue ?? -1
        let sessionPID = (Self.value("session_pid", in: result) as? NSNumber)?.intValue ?? -1
        let alive = (Self.value("springboard_alive_after_stop", in: result) as? NSNumber)?.boolValue ?? false
        let usedUp = (Self.value("used_up", in: result) as? NSNumber)?.boolValue ?? true
        let requiresReboot = (Self.value("requires_reboot", in: result) as? NSNumber)?.boolValue ?? false
        let reinitAttempted = (Self.value("reinit_attempted", in: result) as? NSNumber)?.boolValue ?? false
        let reinitStarted = (Self.value("reinit_started", in: result) as? NSNumber)?.boolValue ?? false
        let reinitError = Self.value("reinit_error", in: result) as? String ?? ""
        let invokeMode = Self.value("hosted_invoke_mode", in: result) as? String ?? "?"
        let unregisterSupported = (Self.value("hosted_unregister_supported", in: result) as? NSNumber)?.boolValue ?? false
        let ctrl = (Self.value("hosted_ctrl", in: result) as? NSNumber)?.uint64Value ?? 0
        let backend = detail.contains("direct_server=1") ? "direct-server" : "client-controller"

        let ctxText = String(format: "0x%08x", ctx)
        let holdText = String(format: "%.1f", holdMs)
        let stopText = String(format: "%.1f", stopMs)
        self.hostedWindowVisible = KRWHostedWindowIsVisible()
        self.hostedSessionHeld = sessionHeld
        if usedUp { self.sessionConsumed = true }

        if opOK {
            let modeLine = sessionHeld ? "session HELD (pump ON)" : "session stopped"
            KRWHostedWindowSetStatus("ctx \(ctxText)\nREG OK (\(invokeMode))\n\(modeLine)")
        } else if initOK {
            KRWHostedWindowSetStatus("ctx \(ctxText)\nREG FAILED\nsee log")
        } else {
            KRWHostedWindowSetStatus("ctx \(ctxText)\nINIT FAILED\nsee log")
        }

        var summary: String
        if !initOK {
            summary = "HOSTED INIT FAILED (ctx=\(ctxText), path=\(path)): \(errorText.isEmpty ? "see log" : errorText). Local window: \(KRWHostedWindowSummary())."
        } else if !opOK {
            summary = "INIT PASS, HOSTED REGISTER FAILED (ctx=\(ctxText)): \(detail). Session STOPPED (hold \(holdText) ms, alive=\(alive ? 1 : 0)). See [hosted] log lines."
        } else if sessionHeld {
            summary = "HOSTED REGISTERED (ctx=\(ctxText), backend=\(backend), invoke=\(invokeMode), ctrl=0x\(String(ctrl, radix: 16)), unregister_supported=\(unregisterSupported ? 1 : 0)) — SESSION HELD: pump stays ON 25 ms and the Duo session is kept ACTIVE (keep_requested=\(keepRequested ? 1 : 0)). Look for the green KRW HOSTED #N panel over this app / Home / other apps; press Stop Hosted Window to unregister + pump OFF + stop."
        } else if stopOK {
            summary = "HOSTED REGISTERED (ctx=\(ctxText), backend=\(backend), invoke=\(invokeMode), ctrl=0x\(String(ctrl, radix: 16)), unregister_supported=\(unregisterSupported ? 1 : 0)) — Duo session stopped immediately (pump OFF; hold \(holdText) ms, stop \(stopText) ms, springboard_pid=\(sessionPID) alive=\(alive ? 1 : 0)). Look for the green KRW HOSTED #N panel; press Home/other app to test background rendering; press Stop Hosted Window to hide it locally."
        } else {
            summary = "HOSTED REGISTERED but STOP/CLEANUP ISSUE (ctx=\(ctxText)): stop_ok=0 stop=\(stopText) ms requiresReboot=\(requiresReboot ? 1 : 0) alive=\(alive ? 1 : 0)."
        }
        if reinitAttempted && !reinitStarted {
            summary += " Same-process re-init refused as expected (\(reinitError.isEmpty ? "usedUp" : reinitError))."
        } else if reinitAttempted && reinitStarted {
            summary += " Unexpected same-process re-init succeeded; stopped again."
        }
        if usedUp {
            summary += " Duo session consumed (1 per app launch) — force-quit & reopen for the next test."
        }
        if requiresReboot {
            summary += " cleanup requires reboot before another attempt."
        }
        status = summary
        KRECyanideMinimalLogLine("[ui] Hosted Window Test result: \(summary)")
        refreshLogs()
    }

    func stopHostedWindow() {
        guard !busy else { return }
        let wasVisible = hostedWindowVisible || KRWHostedWindowIsVisible()
        let wasHeld = hostedSessionHeld
        let ctxText = String(format: "0x%08x", hostedContextId)
        KRECyanideMinimalLogLine("[ui] Stop Hosted Window pressed: window_visible=\(wasVisible ? 1 : 0) session_held=\(wasHeld ? 1 : 0) ctx=\(ctxText) ticks=\(KRWHostedWindowTickCount())")
        KRWHostedWindowHide()
        hostedWindowVisible = KRWHostedWindowIsVisible()
        if wasHeld {
            busy = true
            status = "Stop Hosted Window: local window hidden; unregistering + stopping the held Duo session (pump OFF → TerminusDuoGeneralSessionStop)…"
            refreshLogs()
            workQueue.async { [weak self] in
                let result = KRECyanideMinimalHostedWindowStopSession()
                let stopOK = (Self.value("stop_ok", in: result) as? NSNumber)?.boolValue ?? false
                let wasActive = (Self.value("session_was_active", in: result) as? NSNumber)?.boolValue ?? false
                let unregAttempted = (Self.value("unregister_attempted", in: result) as? NSNumber)?.boolValue ?? false
                let unregOK = (Self.value("unregister_ok", in: result) as? NSNumber)?.boolValue ?? false
                let stopMs = (Self.value("stop_ms", in: result) as? NSNumber)?.doubleValue ?? -1
                let pid = (Self.value("springboard_pid", in: result) as? NSNumber)?.intValue ?? -1
                let alive = (Self.value("springboard_alive_after_stop", in: result) as? NSNumber)?.boolValue ?? false
                let requiresReboot = (Self.value("requires_reboot", in: result) as? NSNumber)?.boolValue ?? false
                let reinitAttempted = (Self.value("reinit_attempted", in: result) as? NSNumber)?.boolValue ?? false
                let reinitStarted = (Self.value("reinit_started", in: result) as? NSNumber)?.boolValue ?? false
                let reinitError = Self.value("reinit_error", in: result) as? String ?? ""
                let errorText = Self.value("error", in: result) as? String ?? ""
                let ticks = KRWHostedWindowTickCount()
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.busy = false
                    self.hostedSessionHeld = false
                    if wasActive { self.sessionConsumed = true }
                    var summary: String
                    if stopOK {
                        summary = "STOP OK — local window hidden (hidden=YES, timer off, ticks=\(ticks)). Held Duo session: was_active=\(wasActive ? 1 : 0), unregister attempted=\(unregAttempted ? 1 : 0) ok=\(unregOK ? 1 : 0), pump OFF + stop \(String(format: "%.1f", stopMs)) ms, springboard_pid=\(pid) alive=\(alive ? 1 : 0)."
                    } else {
                        summary = "STOP ISSUE — local window hidden; held Duo session stop_ok=0 stop=\(String(format: "%.1f", stopMs)) ms requiresReboot=\(requiresReboot ? 1 : 0) error=\(errorText.isEmpty ? "see log" : errorText)."
                    }
                    if reinitAttempted && !reinitStarted {
                        summary += " Same-process re-init refused as expected (\(reinitError.isEmpty ? "usedUp" : reinitError))."
                    } else if reinitAttempted && reinitStarted {
                        summary += " Unexpected same-process re-init succeeded; stopped again."
                    }
                    if wasActive {
                        summary += " Duo session consumed — force-quit & reopen to rerun."
                    }
                    if requiresReboot {
                        summary += " cleanup requires reboot."
                    }
                    self.status = summary
                    KRECyanideMinimalLogLine("[ui] Stop Hosted Window done: \(summary)")
                    self.refreshLogs()
                }
            }
        } else {
            hostedSessionHeld = false
            status = "STOP — local window hidden (hidden=YES, tick timer off, ticks=\(KRWHostedWindowTickCount())). No Duo session was held, so SpringBoard-side unregister was not attempted (the one-shot session already stopped). Force-quit & reopen the app to rerun."
            KRECyanideMinimalLogLine("[ui] Stop Hosted Window done (local hide only; no held Duo session): ctx=\(ctxText) ticks=\(KRWHostedWindowTickCount()) summary=\(KRWHostedWindowSummary())")
            refreshLogs()
        }
    }

    // MARK: - Test A: SpringBoard-owned UIWindow(s) registered via the same path

    func stopExploitAndCleanup() {
        guard !busy else { return }
        KRECyanideMinimalLogLine("[ui] Stop / Cleanup Exploit pressed (hide local window, stop audio keep-alive, stop held Duo session if any, kernel_session_shutdown → terminus_backend_shutdown → krw_deinit)")
        busy = true
        status = "Stop / Cleanup Exploit: stopping held session (if any), kernel_session_shutdown → terminus_backend_shutdown → krw_deinit…"
        KRWHostedWindowHide()
        hostedWindowVisible = false
        stopAudioKeepAlive()
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalStopExploit()
            let ok = (Self.value("ok", in: result) as? NSNumber)?.boolValue ?? false
            let stopOK = (Self.value("stop_ok", in: result) as? NSNumber)?.boolValue ?? false
            let shutdownRC = (Self.value("shutdown_rc", in: result) as? NSNumber)?.intValue ?? -999
            let readyAfter = (Self.value("ready_after", in: result) as? NSNumber)?.boolValue ?? true
            let activeAfter = (Self.value("active_after", in: result) as? NSNumber)?.boolValue ?? true
            let krwReadyAfter = (Self.value("krw_ready_after", in: result) as? NSNumber)?.boolValue ?? true
            let needsRestart = (Self.value("needs_restart", in: result) as? NSNumber)?.boolValue ?? true
            let needsReopen = (Self.value("needs_reopen", in: result) as? NSNumber)?.boolValue ?? false
            let requiresReboot = (Self.value("requires_reboot", in: result) as? NSNumber)?.boolValue ?? false
            let reopenSuffices = (Self.value("reopen_suffices", in: result) as? NSNumber)?.boolValue ?? false
            let duoUsedUp = (Self.value("duo_used_up", in: result) as? NSNumber)?.boolValue ?? true
            let heldStopped = (Self.value("held_session_stopped", in: result) as? NSNumber)?.boolValue ?? false
            let canSame = (Self.value("can_reexploit_same_process", in: result) as? NSNumber)?.boolValue ?? false
            let entWerePatched = (Self.value("entitlements_were_patched", in: result) as? NSNumber)?.boolValue ?? false
            let entRestoreOK = (Self.value("entitlement_restore_ok", in: result) as? NSNumber)?.boolValue ?? true
            let errorText = Self.value("error", in: result) as? String ?? ""
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.exploitReady = false
                self.exploitStopped = true
                self.hostedSessionHeld = false
                self.hostedWindowVisible = false
                self.sessionConsumed = duoUsedUp
                if entWerePatched && entRestoreOK {
                    self.entitlementsBorrowed = false
                    self.entitlementsStatus = "Restored by Stop / Cleanup Exploit."
                }
                var summary: String
                if stopOK && !needsRestart {
                    summary = "EXPLOIT STOPPED — kernel_session_shutdown ok=1 (krw_deinit / carrier restore), ready_after=\(readyAfter ? 1 : 0) active_after=\(activeAfter ? 1 : 0) krw_ready_after=\(krwReadyAfter ? 1 : 0), needs_restart=0, requiresReboot=\(requiresReboot ? 1 : 0). Safe to force-quit / relaunch the app without a device reboot."
                    if duoUsedUp {
                        summary += " Duo worker usedUp=1 → force-quit & reopen the app for another Duo session (device reboot NOT needed; needs_reopen=\(needsReopen ? 1 : 0) reopen_suffices=\(reopenSuffices ? 1 : 0))."
                    } else if canSame {
                        summary += " Duo worker unused → you can press Run Exploit again in this same process, or force-quit & reopen."
                    } else {
                        summary += " You can press Run Exploit again in this same process (kernel only)."
                    }
                } else if needsRestart {
                    summary = "STOP WARNING — kernel_session_shutdown ok=\(ok ? 1 : 0) rc=\(shutdownRC) but needs_restart=1 (krw_error=\(errorText.isEmpty ? "none" : errorText)). Cleanup incomplete: reboot the device before the next exploit attempt."
                } else {
                    summary = "STOP ISSUE — kernel_session_shutdown rc=\(shutdownRC) ok=\(ok ? 1 : 0) stop_ok=\(stopOK ? 1 : 0) ready_after=\(readyAfter ? 1 : 0) active_after=\(activeAfter ? 1 : 0) krw_ready_after=\(krwReadyAfter ? 1 : 0) needs_restart=\(needsRestart ? 1 : 0) krw_error=\(errorText.isEmpty ? "none" : errorText). See [stop] log lines."
                }
                if heldStopped {
                    summary += " Held Duo session was stopped and cleaned up first."
                }
                if entWerePatched {
                    summary += entRestoreOK ?
                        " Borrowed entitlements restored (H+0x10 back to original)." :
                        " WARNING: borrowed entitlements restore FAILED — press Restore Entitlements or reboot before next launch."
                }
                self.status = summary
                KRECyanideMinimalLogLine("[ui] Stop / Cleanup Exploit result: \(summary)")
                self.refreshLogs()
            }
        }
    }

    func runSpringBoardWindowTest() {
        guard !busy else { return }
        guard exploitReady else {
            status = "Run Step 1 (kernel_session_start) first."
            return
        }
        guard !sessionConsumed else {
            status = "Duo session already consumed in this app launch (usedUp=1). Force-quit and reopen the app, run Step 1 again, then press Test A."
            return
        }
        guard !hostedSessionHeld else {
            status = "The Duo session is currently held. Press Stop / Cleanup first."
            return
        }
        busy = true
        status = "Test A: creating SpringBoard green/cyan test windows and registering both contexts from SpringBoard (session stays HELD with live pump; press Stop to clean up)…"
        KRECyanideMinimalLogLine("[ui] Test A SpringBoard window pressed: A1=AXUIPassiveWindow/UIWindow green 140x140@(170,140) scene-attached; A2=plain UIWindow cyan 140x140@(170,300) sceneless; register both from SpringBoard; session held until Stop")
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalSpringBoardWindowTest()
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.finishSpringBoardTest(result: result)
            }
        }
    }

    private func finishSpringBoardTest(result: Any) {
        let initOK = (Self.value("init_ok", in: result) as? NSNumber)?.boolValue ?? false
        let opOK = (Self.value("op_ok", in: result) as? NSNumber)?.boolValue ?? false
        let sessionHeld = (Self.value("session_held", in: result) as? NSNumber)?.boolValue ?? false
        let stopOK = (Self.value("stop_ok", in: result) as? NSNumber)?.boolValue ?? false
        let path = Self.value("path", in: result) as? String ?? "?"
        let detail = Self.value("op_detail", in: result) as? String ?? ""
        let errorText = Self.value("error", in: result) as? String ?? ""
        let holdMs = (Self.value("hold_ms", in: result) as? NSNumber)?.doubleValue ?? -1
        let sessionPID = (Self.value("session_pid", in: result) as? NSNumber)?.intValue ?? -1
        let alive = (Self.value("springboard_alive_after_stop", in: result) as? NSNumber)?.boolValue ?? false
        let usedUp = (Self.value("used_up", in: result) as? NSNumber)?.boolValue ?? false
        let requiresReboot = (Self.value("requires_reboot", in: result) as? NSNumber)?.boolValue ?? false
        let reinitAttempted = (Self.value("reinit_attempted", in: result) as? NSNumber)?.boolValue ?? false
        let reinitStarted = (Self.value("reinit_started", in: result) as? NSNumber)?.boolValue ?? false
        let reinitError = Self.value("reinit_error", in: result) as? String ?? ""
        let ctx1 = (Self.value("sb_ctx1", in: result) as? NSNumber)?.uint32Value ?? 0
        let ctx2 = (Self.value("sb_ctx2", in: result) as? NSNumber)?.uint32Value ?? 0
        let win1Shown = (Self.value("sb_win1_shown", in: result) as? NSNumber)?.boolValue ?? false
        let win2Shown = (Self.value("sb_win2_shown", in: result) as? NSNumber)?.boolValue ?? false
        let reg1 = (Self.value("sb_reg1_ok", in: result) as? NSNumber)?.boolValue ?? false
        let reg2 = (Self.value("sb_reg2_ok", in: result) as? NSNumber)?.boolValue ?? false
        let client1Has = (Self.value("sb_client1_has_ctx", in: result) as? NSNumber)?.boolValue ?? false
        let client1Count = (Self.value("sb_client1_count", in: result) as? NSNumber)?.intValue ?? -1
        let server1Has = (Self.value("sb_server1_has_ctx", in: result) as? NSNumber)?.boolValue ?? false
        let scene1Count = (Self.value("sb_scene1_count", in: result) as? NSNumber)?.intValue ?? -1
        let scene1Ptr = (Self.value("sb_scene1_ptr", in: result) as? NSNumber)?.uint64Value ?? 0
        let scene1Active = (Self.value("sb_scene1_active", in: result) as? NSNumber)?.boolValue ?? false
        let scene1Valid = (Self.value("sb_scene1_valid", in: result) as? NSNumber)?.boolValue ?? false
        let client2Has = (Self.value("sb_client2_has_ctx", in: result) as? NSNumber)?.boolValue ?? false
        let client2Count = (Self.value("sb_client2_count", in: result) as? NSNumber)?.intValue ?? -1
        let server2Has = (Self.value("sb_server2_has_ctx", in: result) as? NSNumber)?.boolValue ?? false
        let scene2Count = (Self.value("sb_scene2_count", in: result) as? NSNumber)?.intValue ?? -1
        let scene2Ptr = (Self.value("sb_scene2_ptr", in: result) as? NSNumber)?.uint64Value ?? 0
        let scene2Active = (Self.value("sb_scene2_active", in: result) as? NSNumber)?.boolValue ?? false
        let scene2Valid = (Self.value("sb_scene2_valid", in: result) as? NSNumber)?.boolValue ?? false

        self.hostedSessionHeld = sessionHeld
        if usedUp { self.sessionConsumed = true }
        self.hostedWindowVisible = KRWHostedWindowIsVisible()

        let c1 = String(format: "0x%08x", ctx1)
        let c2 = String(format: "0x%08x", ctx2)
        let a1 = "A1(full-screen AXUIPassiveWindow) win_shown=\(win1Shown ? 1 : 0) ctx=\(c1) reg=\(reg1 ? 1 : 0) client_has=\(client1Has ? 1 : 0)/count=\(client1Count) server_has=\(server1Has ? 1 : 0) scenes=\(scene1Count) scene=0x\(String(scene1Ptr, radix: 16))(active=\(scene1Active ? 1 : 0),valid=\(scene1Valid ? 1 : 0))"
        let a2 = "A2(cyan@170,300 sceneless UIWindow) win_shown=\(win2Shown ? 1 : 0) ctx=\(c2) reg=\(reg2 ? 1 : 0) client_has=\(client2Has ? 1 : 0)/count=\(client2Count) server_has=\(server2Has ? 1 : 0) scenes=\(scene2Count) scene=0x\(String(scene2Ptr, radix: 16))(active=\(scene2Active ? 1 : 0),valid=\(scene2Valid ? 1 : 0))"
        var summary: String
        if !initOK {
            summary = "TEST A INIT FAILED (path=\(path)): \(errorText.isEmpty ? "see log" : errorText). Local hosted window: \(KRWHostedWindowSummary())."
        } else if !opOK {
            summary = "TEST A INIT PASS, OP FAILED: \(detail). Test windows were hidden/released on failure; session STOPPED (alive=\(alive ? 1 : 0))."
        } else if sessionHeld {
            summary = "TEST A DONE — SESSION HELD (live pump ON; press Stop / Cleanup to hide/release the window and stop the session). \(a1); \(a2). Look over Home/other apps: the full-screen translucent-green SpringBoard AXUIPassiveWindow with the 'KRW TEST A' label should now be visible above Home/apps (it stays visible even if registration failed; see [apiscan] api scan and [hosted] VERIFY for hosting API results)."
        } else if stopOK {
            summary = "TEST A DONE — \(a1); \(a2). Session stopped (hold \(String(format: "%.1f", holdMs)) ms, springboard_pid=\(sessionPID) alive=\(alive ? 1 : 0))."
        } else {
            summary = "TEST A DONE but STOP/CLEANUP ISSUE: stop_ok=0 requiresReboot=\(requiresReboot ? 1 : 0) alive=\(alive ? 1 : 0). \(a1); \(a2)."
        }
        if reinitAttempted && !reinitStarted {
            summary += " Same-process re-init refused as expected (\(reinitError.isEmpty ? "usedUp" : reinitError))."
        } else if reinitAttempted && reinitStarted {
            summary += " Unexpected same-process re-init succeeded; stopped again."
        }
        if usedUp {
            summary += " Duo session consumed — press Stop / Cleanup Exploit (krw_deinit; no Duo session held) before force-quitting, then relaunch for the next test."
        }
        if requiresReboot {
            summary += " cleanup requires reboot."
        }
        status = summary
        KRECyanideMinimalLogLine("[ui] Test A result: \(summary)")
        refreshLogs()
    }

    // MARK: - Test B: app-process self-call + entitlement/CAContext probe (no Duo)

    func runSpringBoardWebViewTest() {
        runWebViewTest(hold: true)
    }

    func runSpringBoardWebViewTestC2() {
        runWebViewTest(hold: false)
    }

    private func runWebViewTest(hold: Bool) {
        guard !busy else { return }
        guard exploitReady else {
            status = "Run Step 1 (kernel_session_start) first."
            return
        }
        guard !sessionConsumed else {
            status = "Duo session already consumed in this app launch (usedUp=1). Force-quit and reopen the app, run Step 1 again, then press Test C\(hold ? "" : "2")."
            return
        }
        guard !hostedSessionHeld else {
            status = "The Duo session is currently held. Press Stop / Cleanup first."
            return
        }
        busy = true
        let light = hostedWebViewLightHTML
        let autoHide: Double = hold ? 0.0 : 300.0
        if !keepAliveActive {
            startAudioKeepAlive()
        }
        if hold {
            status = "Test C: SpringBoard AXUIPassiveWindow + WKWebView HTML HUD (light_html=\(light ? 1 : 0)); session stays HELD until Stop cleans up…"
            KRECyanideMinimalLogLine("[ui] Test C pressed: hold=1 light_html=\(light ? 1 : 0) (WKWebView HTML HUD; session held until Stop)")
        } else {
            status = "Test C2: SpringBoard AXUIPassiveWindow + WKWebView HTML HUD (light_html=\(light ? 1 : 0)); Duo session will STOP immediately (no hold); HUD intentionally left in SpringBoard (auto-clear \(Int(autoHide))s)…"
            KRECyanideMinimalLogLine("[ui] Test C2 pressed: hold=0 light_html=\(light ? 1 : 0) auto_hide=\(Int(autoHide))s (WKWebView HTML HUD; session stops immediately, no hold)")
        }
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalSpringBoardWebViewTestEx(light, hold, autoHide)
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.finishSpringBoardWebViewTest(result: result, holdRequested: hold)
            }
        }
    }

    private func finishSpringBoardWebViewTest(result: Any, holdRequested: Bool) {
        let initOK = (Self.value("init_ok", in: result) as? NSNumber)?.boolValue ?? false
        let opOK = (Self.value("op_ok", in: result) as? NSNumber)?.boolValue ?? false
        let sessionHeld = (Self.value("session_held", in: result) as? NSNumber)?.boolValue ?? false
        let stopOK = (Self.value("stop_ok", in: result) as? NSNumber)?.boolValue ?? false
        let path = Self.value("path", in: result) as? String ?? "?"
        let detail = Self.value("op_detail", in: result) as? String ?? ""
        let errorText = Self.value("error", in: result) as? String ?? ""
        let holdMs = (Self.value("hold_ms", in: result) as? NSNumber)?.doubleValue ?? -1
        let stopMs = (Self.value("stop_ms", in: result) as? NSNumber)?.doubleValue ?? -1
        let sessionPID = (Self.value("session_pid", in: result) as? NSNumber)?.intValue ?? -1
        let alive = (Self.value("springboard_alive_after_stop", in: result) as? NSNumber)?.boolValue ?? false
        let usedUp = (Self.value("used_up", in: result) as? NSNumber)?.boolValue ?? false
        let requiresReboot = (Self.value("requires_reboot", in: result) as? NSNumber)?.boolValue ?? false
        let reinitAttempted = (Self.value("reinit_attempted", in: result) as? NSNumber)?.boolValue ?? false
        let reinitStarted = (Self.value("reinit_started", in: result) as? NSNumber)?.boolValue ?? false
        let reinitError = Self.value("reinit_error", in: result) as? String ?? ""
        let webviewShown = (Self.value("sb_c_webview_shown", in: result) as? NSNumber)?.boolValue ?? false
        let webview = (Self.value("sb_c_webview", in: result) as? NSNumber)?.uint64Value ?? 0
        let window = (Self.value("sb_c_window", in: result) as? NSNumber)?.uint64Value ?? 0
        let light = (Self.value("sb_c_light", in: result) as? NSNumber)?.boolValue ?? false
        let autoHide = (Self.value("sb_c_auto_hide_sec", in: result) as? NSNumber)?.doubleValue ?? 0
        let noHold = (Self.value("sb_c_no_hold", in: result) as? NSNumber)?.boolValue ?? !holdRequested

        self.hostedSessionHeld = sessionHeld
        if usedUp { self.sessionConsumed = true }
        self.hostedWindowVisible = KRWHostedWindowIsVisible()

        var summary: String
        if !initOK {
            summary = "TEST C\(noHold ? "2" : "") INIT FAILED (path=\(path)): \(errorText.isEmpty ? "see log" : errorText)."
        } else if !opOK {
            summary = "TEST C\(noHold ? "2" : "") INIT PASS, WEBVIEW FALLBACK FAILED: \(detail). Window/webview cleaned up; session STOPPED."
        } else if sessionHeld {
            let mode = light ? "light (1 s counter, no canvas)" : "heavy (canvas+RAF)"
            summary = "TEST C DONE — SESSION HELD (live pump ON; press Stop / Cleanup to release). SpringBoard AXUIPassiveWindow win=0x\(String(window, radix: 16)) + transparent WKWebView shown=\(webviewShown ? 1 : 0) webview=0x\(String(webview, radix: 16)); HTML=\(mode); HUD HTTP: \(hudHTTPStatus). Look over Home/other apps for a small semi-transparent HUD box ('KRW LIGHT #N' or 'KRW HUD #N'); underlying app must remain visible and touch pass-through. Watch [hudhttp] READY/TICK and held heartbeat logs; press Stop / Cleanup to release. Detail: \(detail)"
        } else if stopOK {
            if noHold {
                let mode = light ? "light (1 s setInterval, no canvas)" : "heavy (canvas+RAF)"
                summary = "TEST C2 DONE — Duo session STOPPED immediately (no hold; pump OFF + stop \(String(format: "%.1f", stopMs)) ms, springboard_pid=\(sessionPID) alive=\(alive ? 1 : 0), usedUp=\(usedUp ? 1 : 0)); app audio keep-alive stays ON for the loopback HUD HTTP server. SpringBoard AXUIPassiveWindow win=0x\(String(window, radix: 16)) + transparent WKWebView shown=\(webviewShown ? 1 : 0) webview=0x\(String(webview, radix: 16)); HTML=\(mode); auto-clear=\(Int(autoHide))s; HUD HTTP: \(hudHTTPStatus). HUD intentionally left alive in SpringBoard with NO held Duo session: check Home/other apps for the small semi-transparent HUD box (underlying app visible, touch pass-through), background behavior and device lightness; look for [hudhttp] READY/TICK/HIDE. To remove sooner: relaunch app -> Cleanup Old HUD Windows (fresh Duo session), or respring/reboot; HTML clears its content after the auto-clear countdown. Detail: \(detail)"
            } else {
                summary = "TEST C DONE — detail=\(detail). Session stopped (hold \(String(format: "%.1f", holdMs)) ms)."
            }
        } else {
            summary = "TEST C\(noHold ? "2" : "") DONE but STOP/CLEANUP ISSUE: stop_ok=0 requiresReboot=\(requiresReboot ? 1 : 0). detail=\(detail)"
        }
        if reinitAttempted && !reinitStarted {
            summary += " Same-process re-init refused as expected (\(reinitError.isEmpty ? "usedUp" : reinitError))."
        } else if reinitAttempted && reinitStarted {
            summary += " Unexpected same-process re-init succeeded; stopped again."
        }
        if usedUp {
            summary += " Duo session consumed — force-quit & reopen for the next test."
        }
        if requiresReboot {
            summary += " cleanup requires reboot."
        }
        status = summary
        KRECyanideMinimalLogLine("[ui] Test C\(noHold ? "2" : "") result: \(summary)")
        refreshLogs()
    }

    func runCleanupSpringBoardHUD() {
        guard !busy else { return }
        guard exploitReady else {
            status = "Run Step 1 (kernel_session_start) first."
            return
        }
        guard !sessionConsumed else {
            status = "Duo session already consumed in this app launch (usedUp=1). Force-quit and reopen the app, run Step 1 again, then press Cleanup Old HUD Windows."
            return
        }
        guard !hostedSessionHeld else {
            status = "The Duo session is currently held. Press Stop / Cleanup first."
            return
        }
        busy = true
        status = "Cleanup Old HUD Windows: opening one Duo session, hiding KRW-tagged SpringBoard HUD windows + subviews, then stopping immediately…"
        KRECyanideMinimalLogLine("[ui] Cleanup Old HUD Windows pressed (one Duo session; hides KRW-tagged SpringBoard HUD windows + subviews; no release; immediate stop)")
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalSpringBoardHUDCleanup()
            let initOK = (Self.value("init_ok", in: result) as? NSNumber)?.boolValue ?? false
            let opOK = (Self.value("op_ok", in: result) as? NSNumber)?.boolValue ?? false
            let stopOK = (Self.value("stop_ok", in: result) as? NSNumber)?.boolValue ?? false
            let hidden = (Self.value("sb_hud_cleanup_hidden", in: result) as? NSNumber)?.uint32Value ?? 0
            let alive = (Self.value("springboard_alive_after_stop", in: result) as? NSNumber)?.boolValue ?? false
            let usedUp = (Self.value("used_up", in: result) as? NSNumber)?.boolValue ?? false
            let requiresReboot = (Self.value("requires_reboot", in: result) as? NSNumber)?.boolValue ?? false
            let errorText = Self.value("error", in: result) as? String ?? ""
            let detail = Self.value("op_detail", in: result) as? String ?? ""
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                if usedUp { self.sessionConsumed = true }
                self.hostedWindowVisible = KRWHostedWindowIsVisible()
                var summary: String
                if initOK && opOK && stopOK {
                    summary = "HUD CLEANUP DONE — \(detail). hidden_stale_hud_windows=\(hidden); Duo session stopped immediately (alive=\(alive ? 1 : 0), requiresReboot=\(requiresReboot ? 1 : 0)). Only KRW-tagged/identifier windows were hidden (subviews hidden, no release); if an untagged HUD from an older build remains, respring/reboot clears it. Relaunch app (Run Exploit) for another test."
                } else if !initOK {
                    summary = "HUD CLEANUP INIT FAILED: \(errorText.isEmpty ? "see log" : errorText)."
                } else if !opOK {
                    summary = "HUD CLEANUP OP FAILED: \(detail)."
                } else {
                    summary = "HUD CLEANUP DONE but stop issue: stop_ok=0 requiresReboot=\(requiresReboot ? 1 : 0). \(detail)"
                }
                self.status = summary
                KRECyanideMinimalLogLine("[ui] Cleanup Old HUD Windows result: \(summary)")
                self.refreshLogs()
            }
        }
    }

    // MARK: - Test B: app-process self-call + entitlement/CAContext probe (no Duo)

    func runSelfCallDiagnostics() {
        guard !busy else { return }
        guard !hostedSessionHeld else {
            status = "A Duo session is currently held (Test A or keep-session). Press Stop / Cleanup first; Test B itself does not use Duo."
            return
        }
        busy = true
        status = "Test B: app-side SBSAccessibilityWindowHostingController self-call + entitlement/CAContext probe (no Duo session)…"
        KRECyanideMinimalLogLine("[ui] Test B self-call diagnostics pressed (no Duo session; entitlements + CAContext displayable probe + app-side controller call)")
        refreshLogs()
        if !KRWHostedWindowIsVisible() {
            startAudioKeepAlive()
            KRWHostedWindowSetVariant(hostedSecureOverrides ? 1 : 0)
            let ctx = KRWHostedWindowShow()
            hostedContextId = ctx
            hostedWindowVisible = KRWHostedWindowIsVisible()
            KRECyanideMinimalLogLine("[ui] Test B local window ready: contextId=\(String(format: "0x%08x", ctx)) visible=\(hostedWindowVisible ? 1 : 0)")
        }
        let ctx = hostedContextId
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRWHostedSelfCallDiagnostics(ctx)
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.finishSelfCallDiagnostics(result: result, ctx: ctx)
            }
        }
    }

    private func finishSelfCallDiagnostics(result: Any, ctx: UInt32) {
        let entitlementSummary = Self.value("entitlement_summary", in: result) as? String ?? "?"
        let hostingEnt = Self.value("hosting_entitlement", in: result) as? String ?? "?"
        let displayableEnt = Self.value("displayable_entitlement", in: result) as? String ?? "?"
        let caProbeAny: Any = Self.value("ca_probe", in: result) ?? [String: Any]()
        let caCreated = (Self.value("created", in: caProbeAny) as? NSNumber)?.boolValue ?? false
        let caValid = (Self.value("valid", in: caProbeAny) as? NSNumber)?.intValue ?? -1
        let caContextId = (Self.value("context_id", in: caProbeAny) as? NSNumber)?.uint32Value ?? 0
        let caDisplayId = (Self.value("display_id", in: caProbeAny) as? NSNumber)?.intValue ?? -1
        let caException = Self.value("exception", in: caProbeAny) as? String ?? ""
        let classFound = (Self.value("class_found", in: result) as? NSNumber)?.boolValue ?? false
        let invoked = (Self.value("invoked", in: result) as? NSNumber)?.boolValue ?? false
        let exceptionText = Self.value("exception", in: result) as? String ?? ""
        let connectionCleared = (Self.value("connection_cleared", in: result) as? NSNumber)?.boolValue ?? false
        let dictInvokeCount = (Self.value("client_dict_after_invoke_count", in: result) as? NSNumber)?.intValue ?? -1
        let dictWaitCount = (Self.value("client_dict_after_wait_count", in: result) as? NSNumber)?.intValue ?? -1
        let dictInvokeDesc = Self.value("client_dict_after_invoke_desc", in: result) as? String ?? ""
        let sigArgs = Self.value("signature_args", in: result) as? String ?? "?"
        let classScan = Self.value("class_scan", in: result) as? String ?? ""

        let ctxText = String(format: "0x%08x", ctx)
        let summary = "TEST B DONE (ctx=\(ctxText), no Duo session). Entitlements: hosting=\(hostingEnt) displayable-context=\(displayableEnt) [\(entitlementSummary)]. CAContext remoteContextWithOptions(displayable): created=\(caCreated ? 1 : 0) valid=\(caValid) contextId=0x\(String(caContextId, radix: 16)) displayId=\(caDisplayId)\(caException.isEmpty ? "" : " exception=\(caException)"). App-side SBSAccessibilityWindowHostingController: class_found=\(classFound ? 1 : 0) invoked=\(invoked ? 1 : 0) exception=\(exceptionText.isEmpty ? "none" : exceptionText) connection_cleared_after_1.2s=\(connectionCleared ? 1 : 0) client_dict_count after_invoke=\(dictInvokeCount) after_wait=\(dictWaitCount) dict=\(dictInvokeDesc) sig_args=[\(sigArgs)]. App hosting-class scan: [\(classScan)]. Local window remains \(KRWHostedWindowSummary())."
        status = summary
        KRECyanideMinimalLogLine("[ui] Test B result: \(summary)")
        refreshLogs()
    }

    // MARK: - Entitlements (Cyanide KRW port of cetacean hosted_overlay borrow)

    func probeEntitlements() {
        guard !busy else { return }
        busy = true
        status = "Entitlement Probe: resolving self cs_blob → OSEntitlements H/R → ReadOnly keys (Cyanide KRW)…"
        KRECyanideMinimalLogLine("[ui] Probe Entitlements pressed")
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalEntitlementProbe()
            let ok = (Self.value("ok", in: result) as? NSNumber)?.boolValue ?? false
            let errorText = Self.value("error", in: result) as? String ?? ""
            let xmlLen = (Self.value("csops_xml_length", in: result) as? NSNumber)?.intValue ?? 0
            let xmlHosting = (Self.value("csops_xml_has_hosting", in: result) as? NSNumber)?.boolValue ?? false
            let xmlDisp = (Self.value("csops_xml_has_displayable", in: result) as? NSNumber)?.boolValue ?? false
            let xmlSecure = (Self.value("csops_xml_has_secure_mode", in: result) as? NSNumber)?.boolValue ?? false
            let H = Self.value("H", in: result) as? String ?? "-"
            let R = Self.value("R", in: result) as? String ?? "-"
            let hasHosting = (Self.value("has_hosting_key", in: result) as? NSNumber)?.boolValue ?? false
            let hasDisp = (Self.value("has_displayable_key", in: result) as? NSNumber)?.boolValue ?? false
            let hasSecure = (Self.value("has_secure_mode_key", in: result) as? NSNumber)?.boolValue ?? false
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                let summary: String
                if ok {
                    summary = "ENTITLEMENT PROBE OK — self H=\(H) R=\(R); ReadOnly keys: displayable=\(hasDisp ? 1 : 0) secure_mode=\(hasSecure ? 1 : 0) hosting=\(hasHosting ? 1 : 0); csops xml_len=\(xmlLen) hosting=\(xmlHosting ? 1 : 0) displayable=\(xmlDisp ? 1 : 0) secure_mode=\(xmlSecure ? 1 : 0)."
                } else {
                    summary = "ENTITLEMENT PROBE FAILED — \(errorText.isEmpty ? "see [ent] log" : errorText) (csops xml_len=\(xmlLen) displayable=\(xmlDisp ? 1 : 0))"
                }
                self.entitlementsStatus = summary
                self.status = summary
                KRECyanideMinimalLogLine("[ui] Entitlement probe result: \(summary)")
                self.refreshLogs()
            }
        }
    }

    func borrowEntitlements() {
        guard !busy else { return }
        guard exploitReady else {
            status = "Run Step 1 (kernel_session_start) first."
            return
        }
        guard !hostedSessionHeld else {
            status = "A Duo session is currently held (Test A or keep-session). Press Stop / Cleanup first; borrow uses Cyanide KRW."
            return
        }
        busy = true
        let donor = donorName.trimmingCharacters(in: .whitespacesAndNewlines)
        status = "Borrow Entitlements: donor=\(donor.isEmpty ? "auto" : donor) → self OSEntitlements H/R → aperture-mapped fake OSEntitlementsReadOnly → patch H+0x10 → verify csops…"
        KRECyanideMinimalLogLine("[ui] Borrow Entitlements pressed: donor=\(donor.isEmpty ? "(auto)" : donor)")
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalBorrowEntitlements(donor.isEmpty ? nil : donor)
            let ok = (Self.value("ok", in: result) as? NSNumber)?.boolValue ?? false
            let already = (Self.value("already_borrowed", in: result) as? NSNumber)?.boolValue ?? false
            let donorUsed = Self.value("donor", in: result) as? String ?? "?"
            let donorPID = (Self.value("donor_pid", in: result) as? NSNumber)?.intValue ?? 0
            let donorHosting = (Self.value("donor_has_hosting", in: result) as? NSNumber)?.boolValue ?? false
            let afterHosting = (Self.value("csops_after_has_hosting", in: result) as? NSNumber)?.boolValue ?? false
            let afterDisp = (Self.value("csops_after_has_displayable", in: result) as? NSNumber)?.boolValue ?? false
            let afterSecure = (Self.value("csops_after_has_secure_mode", in: result) as? NSNumber)?.boolValue ?? false
            let alias = Self.value("fake_readonly_alias", in: result) as? String ?? "-"
            let xmlLen = (Self.value("csops_after_length", in: result) as? NSNumber)?.intValue ?? 0
            let errorText = Self.value("error", in: result) as? String ?? ""
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                if ok { self.entitlementsBorrowed = true }
                let summary: String
                if ok {
                    let reuse = already ? " (existing patch reused)" : ""
                    summary = "ENTITLEMENTS BORROWED\(reuse) — donor=\(donorUsed) pid=\(donorPID) donor_has_hosting=\(donorHosting ? 1 : 0); fake ReadOnly alias=\(alias); csops after: hosting=\(afterHosting ? 1 : 0) displayable=\(afterDisp ? 1 : 0) secure_mode=\(afterSecure ? 1 : 0) xml_len=\(xmlLen). Next: Test B (no Duo) to check CAContext displayId, or Hosted Window Test (one Duo session) then Home/other apps. In-memory only: press Restore or Stop / Cleanup before quitting."
                } else {
                    summary = "ENTITLEMENTS BORROW FAILED — \(errorText.isEmpty ? "see [ent] log" : errorText). Self entitlements unchanged/rolled back; borrowed_state=\(self.entitlementsBorrowed ? 1 : 0)."
                }
                self.entitlementsStatus = summary
                self.status = summary
                KRECyanideMinimalLogLine("[ui] Borrow entitlements result: \(summary)")
                self.refreshLogs()
            }
        }
    }

    func restoreEntitlements() {
        guard !busy else { return }
        guard !hostedSessionHeld else {
            status = "Stop the held Duo session first; Restore uses Cyanide KRW."
            return
        }
        busy = true
        status = "Restore Entitlements: writing back self OSEntitlements H+0x10 and unmapping the aperture-backed fake ReadOnly page…"
        KRECyanideMinimalLogLine("[ui] Restore Entitlements pressed")
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalRestoreEntitlements()
            let ok = (Self.value("ok", in: result) as? NSNumber)?.boolValue ?? false
            let wasPatched = (Self.value("was_patched", in: result) as? NSNumber)?.boolValue ?? false
            let restoredRaw = Self.value("restored_raw", in: result) as? String ?? "-"
            let afterDisp = (Self.value("csops_after_has_displayable", in: result) as? NSNumber)?.boolValue ?? false
            let errorText = Self.value("error", in: result) as? String ?? ""
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                if ok { self.entitlementsBorrowed = false }
                let summary: String
                if ok {
                    summary = "ENTITLEMENTS RESTORED — was_patched=\(wasPatched ? 1 : 0) restored_raw=\(restoredRaw) csops_after_displayable=\(afterDisp ? 1 : 0)."
                } else {
                    summary = "ENTITLEMENTS RESTORE FAILED — \(errorText.isEmpty ? "see [ent] log" : errorText). Fake ReadOnly page kept mapped; retry Restore before quitting."
                }
                self.entitlementsStatus = summary
                self.status = summary
                KRECyanideMinimalLogLine("[ui] Restore entitlements result: \(summary)")
                self.refreshLogs()
            }
        }
    }

    // MARK: - Background keep-alive (silent audio, UIBackgroundModes audio)

    func handleScenePhase(_ phase: ScenePhase) {
        let phaseName: String
        switch phase {
        case .active: phaseName = "active"
        case .inactive: phaseName = "inactive"
        case .background: phaseName = "background"
        @unknown default: phaseName = "unknown"
        }
        let app = UIApplication.shared
        let remaining = app.backgroundTimeRemaining
        let remainingText = remaining.isFinite && remaining < 1e9
            ? String(format: "%.1f", remaining) : "inf"
        let playing = (audioPlayer?.isPlaying ?? false) ? 1 : 0
        KRECyanideMinimalLogLine("[hosted] scene_phase=\(phaseName) app_state=\(app.applicationState.rawValue) bg_time_remaining=\(remainingText) audio_keepalive=\(keepAliveActive ? 1 : 0) audio_playing=\(playing) session_held=\(hostedSessionHeld ? 1 : 0) window=\(KRWHostedWindowSummary())")
        if (phase == .active || phase == .background), keepAliveActive,
           let player = audioPlayer, !player.isPlaying {
            let resumed = player.play()
            KRECyanideMinimalLogLine("[keepalive] \(phaseName): resumed audio play=\(resumed ? 1 : 0)")
        }
        refreshLogs()
    }

    func startAudioKeepAlive() {
        if keepAliveActive, let player = audioPlayer, player.isPlaying {
            KRECyanideMinimalLogLine("[keepalive] already active (audio_playing=1)")
            return
        }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            let data = CyanideMinimalModel.silentWAVData(sampleRate: 44_100, seconds: 1)
            let player = try AVAudioPlayer(data: data)
            player.numberOfLoops = -1
            player.volume = 0.0
            player.prepareToPlay()
            if !player.play() {
                throw NSError(domain: "KRWEngine", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "AVAudioPlayer.play() failed",
                ])
            }
            audioPlayer = player
            keepAliveActive = true
            keepAliveStatus = "ON (silent background audio active)"
            let sessionState = AVAudioSession.sharedInstance()
            KRECyanideMinimalLogLine("[keepalive] enabled: UIBackgroundModes audio, category=\(sessionState.category.rawValue) options=mixWithOthers sampleRate=\(sessionState.sampleRate) otherAudio=\(sessionState.isOtherAudioPlaying ? 1 : 0) playing=\(player.isPlaying ? 1 : 0)")
        } catch {
            audioPlayer?.stop()
            audioPlayer = nil
            keepAliveActive = false
            keepAliveStatus = "FAILED: \(error.localizedDescription)"
            KRECyanideMinimalLogLine("[keepalive] enable failed: \(error.localizedDescription)")
        }
        refreshLogs()
    }

    func stopAudioKeepAlive() {
        let wasActive = keepAliveActive
        audioPlayer?.stop()
        audioPlayer = nil
        if wasActive {
            try? AVAudioSession.sharedInstance().setActive(
                false, options: [.notifyOthersOnDeactivation])
        }
        keepAliveActive = false
        keepAliveStatus = "off (stopped by Stop / Cleanup)"
        KRECyanideMinimalLogLine("[keepalive] stopped by Stop / Cleanup (was_active=\(wasActive ? 1 : 0))")
    }

    private static func silentWAVData(sampleRate: UInt32, seconds: UInt32) -> Data {
        let channels: UInt16 = 1
        let bitsPerSample: UInt16 = 16
        let byteRate = sampleRate * UInt32(channels) * UInt32(bitsPerSample / 8)
        let blockAlign = channels * (bitsPerSample / 8)
        let dataSize = byteRate * seconds
        var data = Data()
        func appendString(_ value: String) {
            data.append(contentsOf: Array(value.utf8))
        }
        func appendLE16(_ value: UInt16) {
            var little = value.littleEndian
            withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
        }
        func appendLE32(_ value: UInt32) {
            var little = value.littleEndian
            withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
        }
        data.reserveCapacity(Int(44 + dataSize))
        appendString("RIFF")
        appendLE32(36 + dataSize)
        appendString("WAVE")
        appendString("fmt ")
        appendLE32(16)
        appendLE16(1)
        appendLE16(channels)
        appendLE32(sampleRate)
        appendLE32(byteRate)
        appendLE16(blockAlign)
        appendLE16(bitsPerSample)
        appendString("data")
        appendLE32(dataSize)
        data.append(Data(count: Int(dataSize)))
        return data
    }

    private func runOneShot(label: String, step: String, call: @escaping () -> Any) {
        guard !busy else { return }
        guard exploitReady else {
            status = "Run Step 1 (kernel_session_start) first."
            return
        }
        guard !hostedSessionHeld else {
            status = "The Duo session is currently held by the Hosted Window Test (keep-session mode). Press Stop Hosted Window first."
            return
        }
        guard !sessionConsumed else {
            status = "Duo session already consumed in this app launch (usedUp=1). Force-quit and reopen the app, run Step 1 again, then choose the next one-shot test."
            return
        }
        busy = true
        status = "\(label): opening session, running op, then stopping immediately (no hold)…"
        KRECyanideMinimalLogLine("[ui] one-shot button pressed: step=\(step) (Init -> op -> immediate Stop; never held)")
        refreshLogs()
        workQueue.async { [weak self] in
            let result = call()
            let initOK = (Self.value("init_ok", in: result) as? NSNumber)?.boolValue ?? false
            let opRan = (Self.value("op_ran", in: result) as? NSNumber)?.boolValue ?? false
            let opOK = (Self.value("op_ok", in: result) as? NSNumber)?.boolValue ?? false
            let stopOK = (Self.value("stop_ok", in: result) as? NSNumber)?.boolValue ?? false
            let path = Self.value("path", in: result) as? String ?? "?"
            let detail = Self.value("op_detail", in: result) as? String ?? ""
            let errorText = Self.value("error", in: result) as? String ?? ""
            let holdMs = (Self.value("hold_ms", in: result) as? NSNumber)?.doubleValue ?? -1
            let stopMs = (Self.value("stop_ms", in: result) as? NSNumber)?.doubleValue ?? -1
            let sessionPID = (Self.value("session_pid", in: result) as? NSNumber)?.intValue ?? -1
            let alive = (Self.value("springboard_alive_after_stop", in: result) as? NSNumber)?.boolValue ?? false
            let usedUp = (Self.value("used_up", in: result) as? NSNumber)?.boolValue ?? true
            let requiresReboot = (Self.value("requires_reboot", in: result) as? NSNumber)?.boolValue ?? false
            let reinitAttempted = (Self.value("reinit_attempted", in: result) as? NSNumber)?.boolValue ?? false
            let reinitStarted = (Self.value("reinit_started", in: result) as? NSNumber)?.boolValue ?? false
            let reinitError = Self.value("reinit_error", in: result) as? String ?? ""
            let livePump = (Self.value("live_pump", in: result) as? NSNumber)?.boolValue ?? false

            let holdText = String(format: "%.1f", holdMs)
            let stopText = String(format: "%.1f", stopMs)
            let pumpText = livePump ? "pump ON 25 ms → OFF before stop" : "pump n/a"
            var summary: String
            if initOK && opOK && stopOK {
                let opText = opRan ? detail : "no remote call"
                summary = "INIT PASS — \(label): \(opText) — STOPPED (\(pumpText); hold \(holdText) ms, no hold kept; stop \(stopText) ms, springboard_pid=\(sessionPID) alive=\(alive ? 1 : 0))."
            } else if !initOK {
                summary = "INIT FAILED: \(label) (path=\(path)): \(errorText.isEmpty ? "see log" : errorText)"
            } else if !opOK {
                summary = "INIT PASS, OP FAILED: \(label): \(detail). STOPPED (hold \(holdText) ms, alive=\(alive ? 1 : 0))."
            } else {
                summary = "INIT+OP PASS, STOP/CLEANUP ISSUE: \(label): stop_ok=0 stop=\(stopText) ms requiresReboot=\(requiresReboot ? 1 : 0)."
            }
            if reinitAttempted && !reinitStarted {
                summary += " Same-process re-init refused as expected by Cyanide beta-7 (\(reinitError.isEmpty ? "usedUp" : reinitError))."
            } else if reinitAttempted && reinitStarted {
                summary += " Unexpected same-process re-init succeeded; stopped again."
            }
            if usedUp {
                summary += " Duo session consumed (1 per app launch) — force-quit & reopen the app for the next one-shot test."
            }
            if requiresReboot {
                summary += " cleanup requires reboot before another attempt."
            }
            let finalSummary = summary
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                if usedUp { self.sessionConsumed = true }
                self.status = finalSummary
                self.refreshLogs()
            }
        }
    }

    private static func value(_ key: String, in result: Any) -> Any? {
        if let dictionary = result as? [String: Any] {
            return dictionary[key]
        }
        if let dictionary = result as? NSDictionary {
            return dictionary[key]
        }
        return nil
    }
}

struct CyanideMinimalView: View {
    @ObservedObject var model: CyanideMinimalModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var showLegacyTests = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Cyanide beta-7 minimal — Hosted Window Test (SpringBoard window hosting)")
                .font(.headline)
            Text("Full vendored Cyanide beta-7 Terminus/KRW + TaskRop/RemoteCall stack (krw-engine not linked). Step 1 runs Cyanide's kernel_session_start(). Hosted Window Test creates a local UIWindow (bright green 140×140 \"KRW HOSTED #N\" panel + 1 s timer, silent-audio background keep-alive) and registers its _contextId from SpringBoard via one Duo session (live pump 25 ms) with SBSAccessibilityWindowHostingController registerWindowWithContextID:atLevel:10000010.0; Stop hides it locally (and in keep-session mode unregisters + stops the held session). Legacy one-shot tests are below (one session per app launch). Logs are write()+fsync()'d per line to Documents/krw-engine.log and Documents/krw-tweak-inject.log.")
                .font(.caption2)
                .foregroundColor(.secondary)
                .lineLimit(2)

            VStack(alignment: .leading, spacing: 3) {
                Text("LAN MCP SERVER — Streamable HTTP (JSON-RPC 2.0, POST /mcp)")
                    .font(.caption2.bold())
                    .foregroundColor(.cyan)
                Text(model.mcpRunning ? "POST \(model.mcpEndpoint)" : "not running (see [mcp] log lines)")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .textSelection(.enabled)
                    .foregroundColor(model.mcpRunning ? .primary : .red)
                Text("Token: \(model.mcpToken)   (Authorization: Bearer <token> or X-API-Key: <token>)")
                    .font(.system(size: 10, design: .monospaced))
                    .textSelection(.enabled)
                Text("Tools: engine_status, get_logs, run_exploit, stop_exploit, duo_init_hold, duo_stop, duo_status, hosted_window_start, hosted_window_stop, test_a, test_b, eval_js (sb.findClasses = fast candidate probe, sb.images = loaded images). URL/token are also logged to krw-engine.log ([mcp] server listening ... token=...). Silent-audio keep-alive auto-starts so MCP answers in foreground and background. Safety: always Stop/Cleanup (or stop_exploit) before closing; app.dlopen blocks SpringBoard.framework/SpringBoard etc. because an app crash with the kernel carrier active can panic/reboot the device.")
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundColor(.secondary)
                    .lineLimit(5)
            }
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.cyan.opacity(0.08))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.cyan.opacity(0.45), lineWidth: 1))

            Button {
                model.runExploit()
            } label: {
                Label("1. Run Exploit (Cyanide kernel_session_start)",
                      systemImage: "bolt.fill")
                    .frame(maxWidth: .infinity, minHeight: 38)
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.busy)

            Button {
                model.stopExploitAndCleanup()
            } label: {
                Label("Stop / Cleanup Exploit (krw_deinit; safe exit, no reboot)", systemImage: "power")
                    .font(.caption.bold())
                    .frame(maxWidth: .infinity, minHeight: 34)
            }
            .buttonStyle(.bordered)
            .tint(.red)
            .disabled(model.busy || !(model.exploitReady || model.hostedSessionHeld || model.hostedWindowVisible || model.keepAliveActive))

            HStack {
                Spacer()
                Text(model.busy ? "Busy…" : (model.exploitReady ? "READY — KRW active" : (model.exploitStopped ? "STOPPED — safe to close (no reboot)" : "Not READY")))
                    .font(.caption2.monospaced())
                    .foregroundColor(model.exploitReady ? .green : (model.exploitStopped ? .orange : .secondary))
            }
            Text("Press Stop / Cleanup before force-quitting: it stops any held Duo session, turns the pump OFF, calls Cyanide kernel_session_shutdown (krw_deinit) and logs needs_restart / requires_reboot / reopen_suffices. After a clean Stop (requiresReboot=0) app relaunch is enough for another Duo session; no device reboot needed.")
                .font(.system(size: 9, design: .monospaced))
                .foregroundColor(.secondary)
                .lineLimit(2)

            if model.exploitReady {
                VStack(alignment: .leading, spacing: 6) {
                    Text("ENTITLEMENTS — Cyanide KRW port of hosted_overlay (OSEntitlementsReadOnly redirect; in-memory only)")
                        .font(.caption2.bold())
                        .foregroundColor(.yellow)
                    TextField("Donor (blank = auto: assistivetouchd / AccessibilityUIServer / SpringBoard)", text: $model.donorName)
                        .font(.caption2.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(model.busy || model.hostedSessionHeld || model.entitlementsBorrowed)
                    HStack(spacing: 8) {
                        Button {
                            model.probeEntitlements()
                        } label: {
                            Label("Probe", systemImage: "magnifyingglass")
                                .font(.caption.bold())
                                .frame(maxWidth: .infinity, minHeight: 32)
                        }
                        .buttonStyle(.bordered)
                        .tint(.blue)
                        .disabled(model.busy || model.hostedSessionHeld)
                        Button {
                            model.borrowEntitlements()
                        } label: {
                            Label("Borrow Entitlements", systemImage: "key.fill")
                                .font(.caption.bold())
                                .frame(maxWidth: .infinity, minHeight: 32)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .disabled(model.busy || model.hostedSessionHeld || model.entitlementsBorrowed)
                        Button {
                            model.restoreEntitlements()
                        } label: {
                            Label("Restore", systemImage: "arrow.uturn.backward")
                                .font(.caption.bold())
                                .frame(maxWidth: .infinity, minHeight: 32)
                        }
                        .buttonStyle(.bordered)
                        .tint(.red)
                        .disabled(model.busy || model.hostedSessionHeld || !model.entitlementsBorrowed)
                    }
                    Text(model.entitlementsStatus)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundColor(.secondary)
                        .lineLimit(4)
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("HOSTED WINDOW TEST — local UIWindow (green KRW HOSTED #N panel, 1 s timer) registered in SpringBoard (one Duo session, level 10000010.0)")
                        .font(.caption2.bold())
                        .foregroundColor(.green)
                    Toggle(isOn: $model.hostedKeepSession) {
                        Text("Keep Duo session alive after register (pump ON 25 ms; Stop unregisters + stops)")
                            .font(.caption2)
                            .lineLimit(2)
                    }
                    .toggleStyle(SwitchToggleStyle(tint: .green))
                    .disabled(model.busy || model.sessionConsumed || model.hostedSessionHeld || model.hostedWindowVisible)
                    Toggle(isOn: $model.hostedSecureOverrides) {
                        Text("TrollSpeed secure overrides (_isSecure/_shouldCreateContextAsSecure=YES; needs secure-mode entitlement)")
                            .font(.caption2)
                            .lineLimit(2)
                    }
                    .toggleStyle(SwitchToggleStyle(tint: .green))
                    .disabled(model.busy || model.hostedSessionHeld || model.hostedWindowVisible)
                    HStack(spacing: 8) {
                        Button {
                            model.runHostedWindowTest()
                        } label: {
                            Label("Hosted Window Test", systemImage: "rectangle.on.rectangle")
                                .font(.caption.bold())
                                .frame(maxWidth: .infinity, minHeight: 36)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                        .disabled(model.busy || !model.exploitReady || model.sessionConsumed || model.hostedSessionHeld || model.hostedWindowVisible)
                        Button {
                            model.stopHostedWindow()
                        } label: {
                            Label("Stop", systemImage: "stop.fill")
                                .font(.caption.bold())
                                .frame(minWidth: 64, minHeight: 36)
                        }
                        .buttonStyle(.bordered)
                        .tint(.red)
                        .disabled(model.busy || !(model.hostedWindowVisible || model.hostedSessionHeld))
                    }
                    HStack(spacing: 8) {
                        Button {
                            model.runSpringBoardWindowTest()
                        } label: {
                            Label("Test A: SpringBoard window", systemImage: "square.on.square")
                                .font(.caption.bold())
                                .frame(maxWidth: .infinity, minHeight: 34)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.purple)
                        .disabled(model.busy || !model.exploitReady || model.sessionConsumed || model.hostedSessionHeld)
                        Button {
                            model.runSelfCallDiagnostics()
                        } label: {
                            Label("Test B: self-call + probe", systemImage: "wrench.and.screwdriver")
                                .font(.caption.bold())
                                .frame(maxWidth: .infinity, minHeight: 34)
                        }
                        .buttonStyle(.bordered)
                        .tint(.blue)
                        .disabled(model.busy || model.hostedSessionHeld)
                    }
                    Toggle(isOn: $model.hostedWebViewLightHTML) {
                        Text("Light HTML for Test C/C2 (no canvas/RAF; 1 s setInterval counter only — heavy/light isolation)")
                            .font(.caption2)
                            .lineLimit(2)
                    }
                    .toggleStyle(SwitchToggleStyle(tint: .teal))
                    .disabled(model.busy || model.hostedSessionHeld)
                    HStack(spacing: 8) {
                        Button {
                            model.runSpringBoardWebViewTest()
                        } label: {
                            Label("Test C (held)", systemImage: "globe")
                                .font(.caption.bold())
                                .frame(maxWidth: .infinity, minHeight: 34)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.teal)
                        .disabled(model.busy || !model.exploitReady || model.sessionConsumed || model.hostedSessionHeld)
                        Button {
                            model.runSpringBoardWebViewTestC2()
                        } label: {
                            Label("Test C2 (no hold)", systemImage: "globe")
                                .font(.caption.bold())
                                .frame(maxWidth: .infinity, minHeight: 34)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                        .disabled(model.busy || !model.exploitReady || model.sessionConsumed || model.hostedSessionHeld)
                    }
                    Button {
                        model.runCleanupSpringBoardHUD()
                    } label: {
                        Label("Cleanup Old HUD Windows (one Duo session; hides KRW-tagged SpringBoard HUDs + subviews; immediate stop)", systemImage: "trash")
                            .font(.caption.bold())
                            .frame(maxWidth: .infinity, minHeight: 32)
                    }
                    .buttonStyle(.bordered)
                    .tint(.orange)
                    .disabled(model.busy || !model.exploitReady || model.sessionConsumed || model.hostedSessionHeld)
                    Text("Test A: SpringBoard full-screen AXUIPassiveWindow (translucent green + label) + sceneless cyan UIWindow, hosting API scan/registration; session stays HELD → Stop cleans up. Test B: app-side entitlement/CAContext probe + app class scan (no Duo). Test C (held) / Test C2 (no hold): transparent SpringBoard AXUIPassiveWindow + clear/non-opaque WKWebView + tiny semi-transparent HTML HUD only (html/body transparent; underlying app visible; webView.userInteractionEnabled=NO + _ignoresHitTest → touch pass-through). C2 stops Duo immediately, leaves HUD in SpringBoard, app audio keep-alive + loopback HTTP server logs HTML ready/tick/hide; auto-clear 300 s; remove sooner via Cleanup Old HUD Windows / respring / reboot. Held heartbeat every 2 s.")
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundColor(.secondary)
                        .lineLimit(2)
                    Text("HUD HTTP (loopback): \(model.hudHTTPStatus)")
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundColor(.teal)
                        .lineLimit(2)
                    Text("ctx=\(String(format: "0x%08x", model.hostedContextId)) held=\(model.hostedSessionHeld ? 1 : 0) audio=\(model.keepAliveStatus) | \(KRWHostedWindowSummary())")
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundColor(.secondary)
                        .lineLimit(2)
                }

                DisclosureGroup(isExpanded: $showLegacyTests) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("One-shot tests (each press = Init → op → immediate Stop; use ONE per app launch)")
                            .font(.caption2.bold())
                            .foregroundColor(.orange)
                        oneShotButton("2a. Init → Stop (no remote call)") { model.runInitStop() }
                        oneShotButton("2b. Init → getpid (1x) → Stop") { model.runGetpid() }
                        oneShotButton("2c. Init → malloc/write/read/free → Stop") { model.runMemory() }
                        oneShotButton("2d. Init → sharedApplication/windows → Stop") { model.runAppWindows() }
                        oneShotButton("2e. Init → UIView setTag:1337 → Stop") { model.runViewSetTag() }
                        oneShotButton("2f. Init → NSProcessInfo processIdentifier → Stop") { model.runProcessInfo() }
                        Text("Optional responsiveness check (use after 2a/2b PASS): 2g holds the session 20 s with the live pump ON, then stops immediately.")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                        oneShotButton("2g. Init → live pump hold 20s → Stop") { model.runHoldPump() }
                        oneShotButton("2h. Run 2c–2f in ONE session → Stop") { model.runBatch2c2f() }
                        Text("M2 — Inject Tweak: places all 4 bundled Krwtweak-*.dylib variants via Cyanide terminus_sbx_escape before opening the session, then tries dlopen(path, RTLD_NOW) in order adhoc → codesign-adhoc → entitled → unsigned with full dlerror logging, and stops immediately. On success look for the 56×56 KRW-TWEAK window (1 s counter) over Home/apps.")
                            .font(.caption2)
                            .foregroundColor(.orange)
                        oneShotButton("M2. Inject Tweak (4 variants, one session)") { model.runInjectTweakAllVariants() }
                    }
                } label: {
                    Text("Legacy one-shot tests (2a–2h, M2) — tap to expand")
                        .font(.caption2.bold())
                        .foregroundColor(.orange)
                }
            }

            if model.sessionConsumed {
                Text("Duo session consumed (usedUp=1). Force-quit and reopen the app, then Run Exploit again before pressing another hosted/one-shot test. Same-process re-init is refused by Cyanide beta-7 by design.")
                    .font(.caption2)
                    .foregroundColor(.orange)
            }

            Text(model.status)
                .font(.caption.monospaced())
                .lineLimit(8)
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.secondary.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 8))

            Text("log: \(model.logPath)")
                .font(.system(size: 9, design: .monospaced))
                .foregroundColor(.secondary)
                .lineLimit(2)

            ScrollView {
                Text(model.logs.isEmpty ? "(no log yet)" : model.logs)
                    .font(.system(size: 9, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(6)
            .background(Color.black.opacity(0.06))
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .frame(maxHeight: .infinity)
        }
        .padding(14)
        .onAppear {
            UIApplication.shared.isIdleTimerDisabled = true
        }
        .onChange(of: scenePhase) { _, newPhase in
            model.handleScenePhase(newPhase)
        }
    }

    private func oneShotButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: "play.circle")
                Text(title)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                Spacer()
            }
            .font(.caption)
            .frame(maxWidth: .infinity, minHeight: 30)
        }
        .buttonStyle(.bordered)
        .tint(.orange)
        .disabled(model.busy || !model.exploitReady || model.sessionConsumed || model.hostedSessionHeld)
    }
}

// MARK: - C hooks for the MCP server (implemented in ObjC, declared in mcp_server.h)

fileprivate weak var gCyanideMinimalModelForMCP: CyanideMinimalModel?

@_cdecl("KREMinimalAudioKeepAliveStart")
public func KREMinimalAudioKeepAliveStart() -> Int32 {
    if Thread.isMainThread {
        guard let model = gCyanideMinimalModelForMCP else { return 0 }
        model.startAudioKeepAlive()
        return model.keepAliveActive ? 1 : 0
    }
    var active: Int32 = 0
    DispatchQueue.main.sync {
        if let model = gCyanideMinimalModelForMCP {
            model.startAudioKeepAlive()
            active = model.keepAliveActive ? 1 : 0
        }
    }
    return active
}

@_cdecl("KREMinimalAudioKeepAliveStop")
public func KREMinimalAudioKeepAliveStop() {
    if Thread.isMainThread {
        gCyanideMinimalModelForMCP?.stopAudioKeepAlive()
        return
    }
    DispatchQueue.main.sync {
        gCyanideMinimalModelForMCP?.stopAudioKeepAlive()
    }
}

@_cdecl("KREMinimalAudioKeepAliveActive")
public func KREMinimalAudioKeepAliveActive() -> Int32 {
    if Thread.isMainThread {
        return (gCyanideMinimalModelForMCP?.keepAliveActive ?? false) ? 1 : 0
    }
    var active: Int32 = 0
    DispatchQueue.main.sync {
        active = (gCyanideMinimalModelForMCP?.keepAliveActive ?? false) ? 1 : 0
    }
    return active
}
