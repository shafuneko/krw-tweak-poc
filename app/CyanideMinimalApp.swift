import SwiftUI
import UIKit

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
    @Published var sessionConsumed: Bool = false
    @Published var logPath: String = ""

    private var timer: Timer?
    private let workQueue = DispatchQueue(label: "cyanide.minimal.work", qos: .userInitiated)

    init() {
        logPath = KRECyanideMinimalLogPath()
        KRECyanideMinimalLogLine("[app] Cyanide minimal M1.5 build launched (one-shot Init->op->Stop tests; session is never held)")
        refreshLogs()
        timer = Timer.scheduledTimer(withTimeInterval: 0.6, repeats: true) { [weak self] _ in
            self?.refreshLogs()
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

    private func runOneShot(label: String, step: String, call: @escaping () -> Any) {
        guard !busy else { return }
        guard exploitReady else {
            status = "Run Step 1 (kernel_session_start) first."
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

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Cyanide beta-7 minimal — M1.5 one-shot RemoteCall tests")
                .font(.headline)
            Text("Full vendored Cyanide beta-7 Terminus/KRW + TaskRop/RemoteCall stack (krw-engine not linked). Step 1 runs Cyanide's kernel_session_start(). Every Step 2 button is ONE-SHOT: open Cyanide's SpringBoard RemoteCall session (Duo general session on this 42-bit target; TaskRop init_remote_call fallback otherwise), immediately enable remote_call_set_live_main_loop_pump(true,25) like Cyanide's SettingsViewController so SpringBoard's main run loop keeps running in 25 ms slices, run at most ONE operation, then turn the pump off and call TerminusDuoGeneralSessionStop() immediately. Cyanide's Duo worker accepts one session per app process, so one press consumes this app launch: force-quit and reopen before the next test. Logs are write()+fsync()'d per line to Documents/krw-engine.log and Documents/krw-tweak-inject.log.")
                .font(.caption2)
                .foregroundColor(.secondary)

            Button {
                model.runExploit()
            } label: {
                Label("1. Run Exploit (Cyanide kernel_session_start)",
                      systemImage: "bolt.fill")
                    .frame(maxWidth: .infinity, minHeight: 38)
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.busy)

            HStack {
                Spacer()
                Text(model.busy ? "Busy…" : (model.exploitReady ? "READY — KRW ready" : "Not READY"))
                    .font(.caption2.monospaced())
                    .foregroundColor(model.exploitReady ? .green : .secondary)
            }

            if model.exploitReady {
                Text("Step 2 — ONE-SHOT tests (each press = Init → op → immediate Stop; use ONE per app launch)")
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
                    .font(.caption2.bold())
                    .foregroundColor(.orange)
                oneShotButton("M2. Inject Tweak (4 variants, one session)") { model.runInjectTweakAllVariants() }
            }

            if model.sessionConsumed {
                Text("Duo session consumed (usedUp=1). Force-quit and reopen the app, then Run Exploit again before pressing another one-shot test. Same-process re-init is refused by Cyanide beta-7 by design.")
                    .font(.caption2)
                    .foregroundColor(.orange)
            }

            Text(model.status)
                .font(.caption.monospaced())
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
        .disabled(model.busy || !model.exploitReady || model.sessionConsumed)
    }
}
