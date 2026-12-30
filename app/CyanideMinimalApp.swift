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
    @Published var status: String = "Idle. Step 1: Run Exploit. Step 2: RemoteCall Init Test only."
    @Published var busy: Bool = false
    @Published var exploitReady: Bool = false
    @Published var remoteState: Bool = false
    @Published var logPath: String = ""

    private var timer: Timer?
    private let workQueue = DispatchQueue(label: "cyanide.minimal.work", qos: .userInitiated)

    init() {
        logPath = KRECyanideMinimalLogPath()
        KRECyanideMinimalLogLine("[app] Cyanide minimal M1 build launched (init-only RemoteCall test)")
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
            let ok = (result["ok"] as? NSNumber)?.boolValue ?? false
            let rc = (result["rc"] as? NSNumber)?.intValue ?? -999
            let base = result["kernel_base"] as? String ?? "?"
            let slide = result["kernel_slide"] as? String ?? "?"
            let profile = result["profile"] as? String ?? "?"
            let ready = (result["kernel_ready"] as? NSNumber)?.boolValue ?? false
            let statusText: String
            if ok {
                statusText = "Step 1 OK — READY: kernel_session_start rc=\(rc), kernel_base=\(base), slide=\(slide), profile=\(profile). Now press Step 2 (RemoteCall Init Test)."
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

    func runRemoteInitOnly() {
        guard !busy else { return }
        guard exploitReady else {
            status = "Run Step 1 (kernel_session_start) first."
            return
        }
        busy = true
        status = "Step 2: Cyanide RemoteCall session init only (Duo general session on this target; no getpid/objc)…"
        KRECyanideMinimalLogLine("[ui] Step 2 button pressed: Cyanide RemoteCall session init only")
        refreshLogs()
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalRemoteCallInitOnly()
            let ok = (result["ok"] as? NSNumber)?.boolValue ?? false
            let rc = (result["rc"] as? NSNumber)?.intValue ?? -999
            let path = result["path"] as? String ?? "?"
            let failure = result["failure"] as? NSNumber ?? 0
            let failureText = (result["failure_description"] as? String)
                ?? (result["error"] as? String) ?? ""
            let targetPID = (result["target_pid"] as? NSNumber)?.intValue ?? -1
            let duoPID = (result["duo_pid"] as? NSNumber)?.intValue ?? -1
            let localState = (result["has_local_state"] as? NSNumber)?.boolValue ?? false
            let statusText: String
            if ok {
                statusText = "Step 2 INIT PASS: path=\(path) rc=0, target_pid=\(targetPID), duo_pid=\(duoPID), local_state=\(localState). INIT ONLY — no getpid/malloc/objc was called."
            } else {
                statusText = "Step 2 INIT FAILED: path=\(path) rc=\(rc), failure=\(failure) (\(failureText)), target_pid=\(targetPID). See log."
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.remoteState = ok || localState
                self.status = statusText
                self.refreshLogs()
            }
        }
    }

    func runDestroy() {
        guard !busy else { return }
        busy = true
        status = "Calling destroy_remote_call()…"
        workQueue.async { [weak self] in
            let result = KRECyanideMinimalRemoteCallDestroy()
            let ok = (result["ok"] as? NSNumber)?.boolValue ?? false
            let rc = (result["rc"] as? NSNumber)?.intValue ?? -999
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                if ok {
                    self.remoteState = false
                    self.status = "destroy_remote_call OK (rc=\(rc))."
                } else {
                    self.status = "destroy_remote_call rc=\(rc). See log."
                }
                self.refreshLogs()
            }
        }
    }
}

struct CyanideMinimalView: View {
    @ObservedObject var model: CyanideMinimalModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Cyanide beta-7 minimal — M1 RemoteCall Init Test")
                .font(.headline)
            Text("Full vendored Cyanide beta-7 Terminus/KRW + TaskRop/RemoteCall stack (krw-engine not linked). Step 1 runs Cyanide's kernel_session_start(). Step 2 only opens Cyanide's RemoteCall session for SpringBoard: on iPhone18,3/24B156 (42-bit Duo) that is Cyanide's own TerminusDuoGeneralSessionStart path; TaskRop init_remote_call(\"SpringBoard\", false) is its non-Duo fallback. Step 2 does not call getpid, malloc or objc_msgSend. Logs are write()+fsync()'d per line to Documents/krw-engine.log and Documents/krw-tweak-inject.log.")
                .font(.caption2)
                .foregroundColor(.secondary)

            Button {
                model.runExploit()
            } label: {
                Label("1. Run Exploit (Cyanide kernel_session_start)",
                      systemImage: "bolt.fill")
                    .frame(maxWidth: .infinity, minHeight: 40)
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.busy)

            Button {
                model.runRemoteInitOnly()
            } label: {
                Label("2. RemoteCall Init Test (Cyanide path)",
                      systemImage: "link.circle.fill")
                    .frame(maxWidth: .infinity, minHeight: 40)
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .disabled(model.busy || !model.exploitReady)

            HStack {
                if model.remoteState {
                    Button(role: .destructive) {
                        model.runDestroy()
                    } label: {
                        Label("Stop RemoteCall Session (cleanup)", systemImage: "xmark.circle")
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.busy)
                }
                Spacer()
                Text(model.busy ? "Busy…" : (model.exploitReady ? "READY — KRW ready" : "Not READY"))
                    .font(.caption2.monospaced())
                    .foregroundColor(model.exploitReady ? .green : .secondary)
            }
            .font(.caption)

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
}
