import Foundation
import Combine
import SwiftUI
import UIKit
import AVFoundation

enum KRWExploitState: Equatable {
    case idle
    case running
    case ready
    case failed
}

struct KRWProcessRow: Identifiable, Equatable {
    let pid: Int32
    let name: String
    var id: Int32 { pid }
}

struct KRWScriptRow: Identifiable, Equatable {
    let name: String
    let size: UInt64
    let modified: Date
    var id: String { name }
}

final class EngineModel: ObservableObject {
    // Exploit state machine (Idle -> Running -> Ready / Failed)
    @Published var exploitState: KRWExploitState = .idle
    @Published var busy = false
    @Published var busyLabel = ""
    @Published var phaseText = ""
    @Published var failureStage = ""
    @Published var failureText = ""
    @Published var exploitSummary = ""
    @Published var deviceSummary = ""

    // Kernel / process status (shown on the Ready card)
    @Published var kernelSlide = "-"
    @Published var kernelBase = "-"
    @Published var carrier = "-"
    @Published var attachedLabel = "No process attached"

    // Target process auto-attach
    @Published var autoAttachEnabled = true
    @Published var processes: [KRWProcessRow] = []
    @Published var processError = ""

    // Read-only default + write opt-in
    @Published var writeEnabled = false
    @Published var writeStatus = "READ-ONLY (default)"

    // LAN MCP server
    @Published var mcpRunning = false
    @Published var mcpPortText = "8765"
    @Published var mcpEndpoint = ""
    @Published var mcpToken = ""
    @Published var mcpError = ""

    // Background keep-alive (preference defaults ON; audio armed at exploit start)
    @Published var keepAliveEnabled = true
    @Published var keepAliveActive = false
    @Published var keepAliveStatus = "ON (armed; starts with Run Exploit)"

    // SpringBoard overlay icon + H5GG HTML menu
    // Legacy Duo RemoteCall overlay: disabled by default for the C route.
    @Published var floatingIconEnabled = false
    @Published var floatingIconStatus = "Not started (run exploit first)"
    @Published var overlayIconPosition = "right-center"
    @Published var overlayMenuSize = "370x420"
    @Published var overlayMenuPosition = "center"

    // SpringBoard dylib injection PoC (Krwtweak.dylib via Duo RemoteCall)
    @Published var injectVariant = "adhoc"
    @Published var injectSandboxEscape = true
    @Published var injectGrantPlatform = false
    @Published var injectStatus = "Not run (run exploit first)"
    @Published var injectSummary = ""
    @Published var injectLogPath = ""
    @Published var runtimeSummary = ""
    @Published var runtimeIsLiveContainer = false

    // ZContainer / non-PAC alternative: SBS accessibility window hosting
    @Published var hostedBorrowEntitlements = true
    @Published var hostedGrantPlatform = false
    @Published var hostedInteractive = false
    @Published var hostedDonorName = ""
    @Published var hostedStatus = "Not run"
    @Published var hostedStateText = "Entitlements: original | Window: hidden"
    @Published var hostedSummary = ""
    @Published var hostedLogPath = ""
    @Published var hostedHomePath = ""
    @Published var hostedLogTail = ""

    // Scripts (Documents/scripts, served to the overlay WebView over HTTP)
    @Published var scripts: [KRWScriptRow] = []
    @Published var scriptError = ""
    @Published var startupScript = ""

    // Log
    @Published var logSaveEnabled = true
    @Published var logLevel = 0
    @Published var logExpanded = true
    @Published var logLines: [String] = []

    @Published var showSettings = false

    var ready: Bool { exploitState == .ready }
    var isRunning: Bool { exploitState == .running }

    private let workQueue = DispatchQueue(
        label: "com.shafuneko.krwengine.work", qos: .userInitiated)
    private var logObserver: NSObjectProtocol?
    private var attachObserver: NSObjectProtocol?
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid
    private var audioPlayer: AVAudioPlayer?
    private var pendingRestart = false

    init() {
        let defaults = UserDefaults.standard
        deviceSummary = KREDeviceSummary()
        exploitSummary = KREExploitSummary()
        refreshRuntimeDiagnostics()

        if defaults.object(forKey: "KRWKeepAlive") != nil {
            keepAliveEnabled = defaults.bool(forKey: "KRWKeepAlive")
        }
        // Force the legacy Duo RemoteCall overlay OFF on every launch; the C
        // route build only uses the in-process hosted window.
        floatingIconEnabled = false
        if defaults.object(forKey: "KRWAutoAttach") != nil {
            autoAttachEnabled = defaults.bool(forKey: "KRWAutoAttach")
        }
        overlayIconPosition =
            defaults.string(forKey: "KRWOverlayIconPosition") ?? "right-center"
        overlayMenuSize =
            defaults.string(forKey: "KRWOverlayMenuSize") ?? "370x420"
        overlayMenuPosition =
            defaults.string(forKey: "KRWOverlayMenuPosition") ?? "center"
        injectVariant =
            defaults.string(forKey: "KRWInjectVariant") ?? "adhoc"
        if defaults.object(forKey: "KRWInjectSandboxEscape") != nil {
            injectSandboxEscape =
                defaults.bool(forKey: "KRWInjectSandboxEscape")
        }
        if defaults.object(forKey: "KRWInjectGrantPlatform") != nil {
            injectGrantPlatform =
                defaults.bool(forKey: "KRWInjectGrantPlatform")
        }
        if defaults.object(forKey: "KRWHostedBorrowEntitlements") != nil {
            hostedBorrowEntitlements =
                defaults.bool(forKey: "KRWHostedBorrowEntitlements")
        }
        if defaults.object(forKey: "KRWHostedGrantPlatform") != nil {
            hostedGrantPlatform =
                defaults.bool(forKey: "KRWHostedGrantPlatform")
        }
        if defaults.object(forKey: "KRWHostedInteractive") != nil {
            hostedInteractive = defaults.bool(forKey: "KRWHostedInteractive")
        }
        hostedDonorName =
            defaults.string(forKey: "KRWHostedDonorName") ?? ""
        hostedLogPath = KREHostedLogPath()
        hostedHomePath = NSHomeDirectory()
        injectLogPath = KREInjectLogPath()
        startupScript = defaults.string(forKey: "KRWStartupScript") ?? ""
        if defaults.object(forKey: "KRWLogSaveEnabled") != nil {
            logSaveEnabled = defaults.bool(forKey: "KRWLogSaveEnabled")
        }
        logLevel = defaults.integer(forKey: "KRWLogLevel")
        KRELogSetLevel(logLevel)
        KRELogSetFileSaveEnabled(logSaveEnabled)
        keepAliveStatus = keepAliveEnabled
            ? "ON (armed; starts with Run Exploit)" : "OFF"

        let server = KREMCPServer.shared()
        mcpToken = server.token
        mcpEndpoint = server.endpointURL
        refreshLogs()
        refreshHostedStatus()
        refreshAttach()
        refreshScripts()

        logObserver = NotificationCenter.default.addObserver(
            forName: NSNotification.Name.KRELogDidChange, object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.refreshLogs()
        }
        attachObserver = NotificationCenter.default.addObserver(
            forName: NSNotification.Name.KREAttachDidChange, object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.refreshAttach()
        }
    }

    deinit {
        if let logObserver {
            NotificationCenter.default.removeObserver(logObserver)
        }
        if let attachObserver {
            NotificationCenter.default.removeObserver(attachObserver)
        }
        audioPlayer?.stop()
        audioPlayer = nil
    }

    // MARK: - Status refresh

    func refreshLogs() {
        let lines = KRELogRecentLines()
        logLines = lines
        let hosted = lines.filter { $0.contains("[hosted]") }
        if !hosted.isEmpty {
            hostedLogTail = hosted.suffix(24).joined(separator: "\n")
        }
    }

    func refreshAttach() {
        let pid = KREAttachedPID()
        if pid > 0 {
            let name = KREAttachedName()
            attachedLabel = "\(name.isEmpty ? "?" : name) (pid \(pid))"
        } else {
            attachedLabel = "No process attached"
        }
    }

    func refreshScripts() {
        let directory = EngineModel.scriptsDirectory()
        let keys: Set<URLResourceKey> = [.fileSizeKey, .contentModificationDateKey]
        let urls = (try? FileManager.default.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: Array(keys),
            options: [.skipsHiddenFiles])) ?? []
        var rows: [KRWScriptRow] = []
        for url in urls {
            let ext = url.pathExtension.lowercased()
            guard ext == "js" || ext == "html" else { continue }
            let values = try? url.resourceValues(forKeys: keys)
            rows.append(KRWScriptRow(
                name: url.lastPathComponent,
                size: UInt64(values?.fileSize ?? 0),
                modified: values?.contentModificationDate ?? Date.distantPast))
        }
        scripts = rows.sorted {
            $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    func clearLog() {
        KRELogClear()
        refreshLogs()
    }

    // MARK: - Exploit lifecycle

    func runExploit() {
        guard !busy, exploitState != .running, exploitState != .ready else {
            return
        }
        busy = true
        busyLabel = "exploit"
        exploitState = .running
        failureStage = ""
        failureText = ""
        phaseText = "準備中 (KASLR → ANE → carrier)…"
        UIApplication.shared.isIdleTimerDisabled = true
        if keepAliveEnabled {
            startAudioKeepAlive()
        }
        workQueue.async { [weak self] in
            var currentStage = "前処理"
            var lastFailure = ""
            let ok = KRERunExploit { line in
                KRELogWrite(line)
                if let stage = EngineModel.stageText(for: line) {
                    currentStage = stage
                    DispatchQueue.main.async {
                        if self?.exploitState == .running {
                            self?.phaseText = stage
                        }
                    }
                }
                let lower = line.lowercased()
                if lower.contains("fail") || lower.contains("error") ||
                    lower.contains("panic") || lower.contains("refused") {
                    lastFailure = line
                }
            }
            var attachedResult: String? = nil
            if ok {
                attachedResult = EngineModel.performAutoAttachIfEnabled()
            }
            let summary = KREExploitSummary()
            let device = KREDeviceSummary()
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.exploitSummary = summary
                self.deviceSummary = device
                UIApplication.shared.isIdleTimerDisabled = false
                if ok {
                    self.exploitState = .ready
                    self.phaseText = "Ready"
                    self.failureStage = ""
                    self.failureText = ""
                    self.kernelSlide = KREKernelSlideText()
                    self.kernelBase = KREKernelBaseText()
                    self.carrier = KRECarrierText()
                    self.writeEnabled = false
                    self.writeStatus = "READ-ONLY (default)"
                    if let attachedResult {
                        self.attachedLabel = attachedResult
                    }
                    self.refreshHostedStatus()
                } else {
                    self.exploitState = .failed
                    self.phaseText = ""
                    self.failureStage = currentStage
                    self.failureText = lastFailure.isEmpty
                        ? "Exploit failed. See log for details."
                        : lastFailure
                    self.stopAudioKeepAlive()
                }
                self.refreshAttach()
            }
        }
    }

    private static func stageText(for line: String) -> String? {
        let lower = line.lowercased()
        if lower.contains("kaslr") {
            return "KASLR slide 復旧中… (1/3)"
        }
        if lower.contains("ane") || lower.contains("grabkernel") ||
            lower.contains("kernelcache") {
            return "ANE exploit / kernelcache 実行中… (2/3)"
        }
        if lower.contains("carrier") || lower.contains("socket") {
            return "carrier 確立中… (3/3)"
        }
        if lower.contains("layout resolved") {
            return "layout 解決済み — pm セルフテスト中…"
        }
        if lower.contains("pm self-test") {
            return "process memory セルフテスト中…"
        }
        if lower.contains("exploit flow complete") {
            return "完了処理中…"
        }
        return nil
    }

    func stopExploit() {
        guard !busy else { return }
        busy = true
        busyLabel = "stop"
        UIApplication.shared.isIdleTimerDisabled = true
        if exploitState == .ready {
            phaseText = "クリーンアップ中…"
        }
        workQueue.async { [weak self] in
            let ok = KREStopExploit { line in
                KRELogWrite(line)
            }
            let stillActive = KREExploitReady()
            let summary = KREExploitSummary()
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.phaseText = ""
                UIApplication.shared.isIdleTimerDisabled = false
                self.exploitSummary = summary
                if stillActive {
                    self.exploitState = .ready
                } else {
                    self.exploitState = .idle
                    self.kernelSlide = "-"
                    self.kernelBase = "-"
                    self.carrier = "-"
                    self.writeEnabled = false
                    self.writeStatus = "READ-ONLY (default)"
                    self.floatingIconStatus = "Not started (run exploit first)"
                    self.mcpRunning = KREMCPServer.shared().isRunning
                    self.stopAudioKeepAlive()
                }
                self.refreshHostedStatus()
                self.hostedStatus = "Stopped: hosted window hidden / entitlements restored (if borrowed)"
                if !ok && !stillActive {
                    self.failureStage = "クリーンアップ"
                    self.failureText = "Stop / cleanup reported errors. See log."
                    self.exploitState = .failed
                }
                self.refreshAttach()
                if self.pendingRestart {
                    self.pendingRestart = false
                    self.runExploit()
                }
            }
        }
    }

    func restartExploit() {
        guard !busy else { return }
        if exploitState == .ready {
            pendingRestart = true
            stopExploit()
        } else {
            runExploit()
        }
    }

    // MARK: - Target process attach

    private static func performAutoAttachIfEnabled() -> String? {
        let defaults = UserDefaults.standard
        if defaults.object(forKey: "KRWAutoAttach") != nil,
           !defaults.bool(forKey: "KRWAutoAttach") {
            return nil
        }
        var error: NSString? = nil
        guard let list = KREListProcesses(&error) else {
            KRELogWrite("[auto-attach] process list failed: \(error.map { $0 as String } ?? "unknown")")
            return nil
        }
        let myPid = getpid()
        var rows: [(Int32, String)] = []
        for item in list {
            guard let pid = (item["pid"] as? NSNumber)?.int32Value,
                  let name = item["name"] as? String,
                  pid > 0, pid != myPid, !name.isEmpty else { continue }
            rows.append((pid, name))
        }
        let lastPid = Int32(defaults.integer(forKey: "KRWLastAttachPid"))
        let lastName = defaults.string(forKey: "KRWLastAttachName") ?? ""
        var chosen: (Int32, String)? = rows.first { $0.0 == lastPid }
        if chosen == nil && !lastName.isEmpty {
            chosen = rows.first { $0.1 == lastName }
        }
        if chosen == nil {
            let hints = ["knives", "荒野", "game", "genshin", "原神", "pubg",
                         "roblox", "minecraft", "peace", "王者", "fate",
                         "nikke", "umamusume", "ブルアカ", "arknights", "アークナイツ"]
            chosen = rows.first { row in
                let lower = row.1.lowercased()
                return hints.contains { lower.contains($0) }
            }
        }
        if chosen == nil {
            let blocked: Set<String> = [
                "kernel_task", "launchd", "SpringBoard", "backboardd",
                "runningboardd", "logd", "distnoted", "syslogd", "powerd",
                "lockdownd", "notificationd", "configd", "mediaserverd",
                "assertiond", "lsd", "tbmd", "fseventsd", "useractivityd",
                "biometrickitd", "bluetoothd", "wifid", "thermalmonitord",
                "apsd", "sharingd", "rapportd", "nsurlsessiond", "nsurlstoraged",
                "keybagd", "mobileassetd", "appstored", "installd", "pasteboardd",
                "imagent", "CommCenter", "symptomsd", "nehelper", "networkd",
                "nesessionmanager", "securityd", "trustd", "analyticsd",
                "coreservicesd", "watchdogd", "filecoordinationd", "metadata_d",
                "mDNSResponder", "locationd", "siriactionsd", "KRWEngine",
            ]
            let candidates = rows.filter { row in
                !blocked.contains(row.1) && !row.1.hasPrefix(".") &&
                    !row.1.lowercased().hasSuffix("d") && row.0 > 100
            }
            chosen = candidates.max { $0.0 < $1.0 }
        }
        guard let target = chosen else {
            KRELogWrite("[auto-attach] no candidate process found; select manually in Settings")
            return nil
        }
        KRESetAttachedProcess(target.0, target.1)
        defaults.set(Int(target.0), forKey: "KRWLastAttachPid")
        defaults.set(target.1, forKey: "KRWLastAttachName")
        KRELogWrite("[auto-attach] attached \(target.1) (pid \(target.0))")
        return "\(target.1) (pid \(target.0))"
    }

    func loadProcesses() {
        guard ready else {
            processes = []
            processError = "Run exploit first"
            return
        }
        processError = ""
        workQueue.async { [weak self] in
            var error: NSString? = nil
            let list = KREListProcesses(&error)
            var rows: [KRWProcessRow] = []
            if let list {
                for item in list {
                    if let pid = (item["pid"] as? NSNumber)?.int32Value,
                       let name = item["name"] as? String, pid > 0 {
                        rows.append(KRWProcessRow(pid: pid, name: name))
                    }
                }
            }
            rows.sort { $0.pid < $1.pid }
            let message = error.map { $0 as String }
            DispatchQueue.main.async {
                guard let self else { return }
                self.processes = rows
                if list == nil {
                    self.processError = message ?? "process list failed"
                }
            }
        }
    }

    func selectProcess(_ row: KRWProcessRow) {
        KRESetAttachedProcess(row.pid, row.name)
        let defaults = UserDefaults.standard
        defaults.set(Int(row.pid), forKey: "KRWLastAttachPid")
        defaults.set(row.name, forKey: "KRWLastAttachName")
        processError = ""
        refreshAttach()
        KRELogWrite("[attach] user selected \(row.name) (pid \(row.pid))")
    }

    func setAutoAttach(_ enabled: Bool) {
        autoAttachEnabled = enabled
        UserDefaults.standard.set(enabled, forKey: "KRWAutoAttach")
    }

    // MARK: - Write gate

    func setWriteAccess(_ enabled: Bool) {
        guard !busy else { return }
        if !enabled {
            KRESetWriteAccess(false)
            writeEnabled = false
            writeStatus = "READ-ONLY (default)"
            KRELogWrite("[policy] write access disabled (read-only mode)")
            return
        }
        guard ready else {
            writeStatus = "Run the exploit first"
            return
        }
        busy = true
        busyLabel = "write-opt-in"
        workQueue.async { [weak self] in
            KRESetWriteAccess(true)
            var error: NSString? = nil
            let ok = KREPMWriteSelfTest(&error)
            let message = error.map { $0 as String } ?? "unknown error"
            if !ok {
                KRESetWriteAccess(false)
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.writeEnabled = ok
                self.writeStatus = ok
                    ? "WRITE ACCESS ENABLED (opt-in, readback test PASS)"
                    : "Write self-test failed: \(message)"
                KRELogWrite(ok
                    ? "[policy] write access enabled (opt-in); write self-test PASS"
                    : "[policy] write opt-in failed: \(message)")
            }
        }
    }

    // MARK: - MCP server

    func setMCPEnabled(_ enabled: Bool) {
        guard !busy else { return }
        if enabled {
            let portText = mcpPortText.trimmingCharacters(
                in: .whitespacesAndNewlines)
            guard let port = UInt16(portText), port >= 1024 else {
                mcpError = "Invalid port (1024–65535)"
                return
            }
            busy = true
            busyLabel = "mcp"
            workQueue.async { [weak self] in
                var error: NSString? = nil
                let ok = KREMCPServer.shared().start(onPort: port, error: &error)
                let message = error.map { $0 as String } ?? ""
                let endpoint = KREMCPServer.shared().endpointURL
                let token = KREMCPServer.shared().token
                let running = KREMCPServer.shared().isRunning
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.busy = false
                    self.busyLabel = ""
                    self.mcpRunning = running
                    self.mcpEndpoint = endpoint
                    self.mcpToken = token
                    self.mcpError = ok ? "" : (message.isEmpty ? "MCP start failed" : message)
                }
            }
        } else {
            KREMCPServer.shared().stop()
            mcpRunning = KREMCPServer.shared().isRunning
            mcpError = ""
            refreshLogs()
        }
    }

    // MARK: - Background keep-alive

    func setKeepAlivePreference(_ enabled: Bool) {
        keepAliveEnabled = enabled
        UserDefaults.standard.set(enabled, forKey: "KRWKeepAlive")
        if enabled {
            if ready || exploitState == .running {
                startAudioKeepAlive()
            } else {
                keepAliveStatus = "ON (armed; starts with Run Exploit)"
            }
        } else {
            stopAudioKeepAlive()
            keepAliveStatus = "OFF"
            KRELogWrite("[keepalive] disabled by setting")
        }
    }

    private func startAudioKeepAlive() {
        if keepAliveActive, let player = audioPlayer, player.isPlaying {
            return
        }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(
                .playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            let data = EngineModel.silentWAVData(sampleRate: 44_100, seconds: 1)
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
            keepAliveStatus = "ON (background audio active)"
            let sessionState = AVAudioSession.sharedInstance()
            KRELogWrite(
                "[keepalive] enabled: audio background mode, category=\(sessionState.category.rawValue) options=mixWithOthers sampleRate=\(sessionState.sampleRate) otherAudio=\(sessionState.isOtherAudioPlaying ? 1 : 0) playerPlaying=\(player.isPlaying ? 1 : 0)")
        } catch {
            audioPlayer?.stop()
            audioPlayer = nil
            keepAliveActive = false
            keepAliveStatus = "Audio keep-alive failed: \(error.localizedDescription)"
            KRELogWrite("[keepalive] enable failed: \(error.localizedDescription)")
        }
    }

    private func stopAudioKeepAlive() {
        audioPlayer?.stop()
        audioPlayer = nil
        try? AVAudioSession.sharedInstance().setActive(
            false, options: [.notifyOthersOnDeactivation])
        keepAliveActive = false
        if keepAliveEnabled {
            keepAliveStatus = "ON (armed; starts with Run Exploit)"
        } else {
            keepAliveStatus = "OFF"
        }
        KRELogWrite("[keepalive] audio stopped (preference=\(keepAliveEnabled ? "ON" : "OFF"))")
    }

    private static func silentWAVData(sampleRate: UInt32, seconds: UInt32)
        -> Data {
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

    // MARK: - Overlay icon + H5GG menu

    func setFloatingIcon(_ enabled: Bool) {
        guard !busy else { return }
        if enabled && !ready {
            floatingIconStatus = "Run exploit first"
            floatingIconEnabled = false
            UserDefaults.standard.set(false, forKey: "KRWFloatingIcon")
            return
        }
        busy = true
        busyLabel = enabled ? "overlay" : "overlay-off"
        floatingIconStatus = enabled
            ? "Starting SpringBoard icon + H5GG menu WebView…"
            : "Hiding overlay icon + menu…"
        UserDefaults.standard.set(enabled, forKey: "KRWFloatingIcon")
        workQueue.async { [weak self] in
            var error: NSString? = nil
            let ok = KREHudShowLauncherIcon(enabled, &error)
            let message = error.map { $0 as String } ?? "unknown error"
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                if ok {
                    self.floatingIconEnabled = enabled
                    self.floatingIconStatus = enabled
                        ? "ON (tap = H5GG menu, long-press 0.8s = Respring / End overlay / Cancel)"
                        : "OFF"
                    if enabled {
                        let server = KREMCPServer.shared()
                        self.mcpRunning = server.isRunning
                        self.mcpEndpoint = server.endpointURL
                        self.mcpToken = server.token
                    }
                } else {
                    self.floatingIconStatus =
                        "Overlay \(enabled ? "start" : "hide") failed: \(message)"
                }
                self.refreshLogs()
            }
        }
    }

    func restartOverlay() {
        guard ready, !busy else { return }
        setFloatingIcon(true)
    }

    // MARK: - SpringBoard dylib injection PoC

    func refreshRuntimeDiagnostics() {
        let diagnostics = KRERuntimeDiagnostics()
        runtimeSummary = KRERuntimeDiagnosticsLines(diagnostics)
            .joined(separator: "\n")
        runtimeIsLiveContainer = KRERuntimeIsLiveContainer(diagnostics)
    }

    func setInjectVariant(_ value: String) {
        injectVariant = value
        UserDefaults.standard.set(value, forKey: "KRWInjectVariant")
    }

    func setInjectSandboxEscape(_ enabled: Bool) {
        injectSandboxEscape = enabled
        UserDefaults.standard.set(enabled, forKey: "KRWInjectSandboxEscape")
    }

    func setInjectGrantPlatform(_ enabled: Bool) {
        injectGrantPlatform = enabled
        UserDefaults.standard.set(enabled, forKey: "KRWInjectGrantPlatform")
    }

    func setHostedBorrowEntitlements(_ enabled: Bool) {
        hostedBorrowEntitlements = enabled
        UserDefaults.standard.set(enabled,
                                  forKey: "KRWHostedBorrowEntitlements")
    }

    func setHostedGrantPlatform(_ enabled: Bool) {
        hostedGrantPlatform = enabled
        UserDefaults.standard.set(enabled, forKey: "KRWHostedGrantPlatform")
    }

    func setHostedInteractive(_ enabled: Bool) {
        hostedInteractive = enabled
        UserDefaults.standard.set(enabled, forKey: "KRWHostedInteractive")
        KREHostedOverlaySetInteractive(enabled)
        KRELogWrite("[hosted] interactive=\(enabled ? "YES" : "NO") (set from UI)")
        refreshLogs()
    }

    func setHostedDonorName(_ value: String) {
        hostedDonorName = value
        UserDefaults.standard.set(value, forKey: "KRWHostedDonorName")
    }

    func refreshHostedStatus() {
        let status = KREHostedOverlayStatus()
        let patched =
            (status["entitlements_patched"] as? NSNumber)?.boolValue ?? false
        let donor = status["donor"] as? String ?? ""
        let donorPid = (status["donor_pid"] as? NSNumber)?.intValue ?? 0
        let alias = status["fake_readonly_alias"] as? String ?? ""
        let visible =
            (status["hosted_visible"] as? NSNumber)?.boolValue ?? false
        let context =
            (status["hosted_context_id"] as? NSNumber)?.uint32Value ?? 0
        let ticks = (status["hosted_ticks"] as? NSNumber)?.intValue ?? 0
        let taps = (status["hosted_taps"] as? NSNumber)?.intValue ?? 0
        let csopsKey =
            (status["csops_has_hosting_key"] as? NSNumber)?.boolValue ?? false
        let platform =
            (status["platform_granted"] as? NSNumber)?.boolValue ?? false
        var parts: [String] = []
        if patched {
            parts.append("Entitlements: BORROWED from \(donor) (pid \(donorPid))")
            if !alias.isEmpty { parts.append("R=\(alias)") }
        } else {
            parts.append("Entitlements: original")
        }
        parts.append("csops hostingKey=\(csopsKey ? "YES" : "NO")")
        if visible {
            parts.append(
                "Window: VISIBLE ctx=\(context) ticks=\(ticks) taps=\(taps)")
        } else {
            parts.append("Window: hidden")
        }
        parts.append("P_PLATFORM=\(platform ? "YES" : "NO")")
        parts.append("interactive=\(hostedInteractive ? "YES" : "NO")")
        hostedStateText = parts.joined(separator: " | ")
        hostedLogPath = KREHostedLogPath()
        hostedHomePath = NSHomeDirectory()
        if let data = FileManager.default.contents(atPath: hostedLogPath),
           let text = String(data: data, encoding: .utf8),
           !text.isEmpty {
            let lines = text.split(separator: "\n",
                                   omittingEmptySubsequences: true)
            hostedLogTail = lines.suffix(24).joined(separator: "\n")
        } else {
            hostedLogTail = "(krw-hosted.log はまだありません: \(hostedLogPath))"
        }
    }

    private static func prettyJSON(_ object: Any) -> String {
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(
                withJSONObject: object,
                options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else {
            return "\(object)"
        }
        return text
    }

    func entitlementProbe() {
        guard ready, !busy else { return }
        busy = true
        busyLabel = "entitlement probe"
        hostedStatus = "Probing cs_blob / OSEntitlements / donor processes…"
        workQueue.async { [weak self] in
            var probeError: NSString? = nil
            let result = KREEntitlementProbe(
                { _ in }, &probeError)
            var status = ""
            var summary = ""
            if let result {
                let selfProbe = result["self_probe"] as? [String: Any] ?? [:]
                let hasH =
                    (selfProbe["has_osentitlements"] as? NSNumber)?.boolValue
                    ?? false
                let csopsKey =
                    (result["csops_xml"] as? String)?.contains(
                        "accessibility-window-hosting") ?? false
                let blobKey =
                    (selfProbe["has_hosting_key"] as? NSNumber)?.boolValue
                    ?? false
                let selfH = selfProbe["H"] as? String ?? "-"
                let selfR = selfProbe["R"] as? String ?? "-"
                let resultError = result["error"] as? String ?? ""
                status = "PROBE (self only) done: OSEntitlements=\(hasH ? "YES" : "NO"), H=\(selfH), R=\(selfR), blobKey=\(blobKey ? "YES" : "NO"), csopsKey=\(csopsKey ? "YES" : "NO")\(resultError.isEmpty ? "" : " | error: \(resultError)")"
                summary = EngineModel.prettyJSON(result)
            } else {
                let message = probeError.map { $0 as String } ?? "unknown error"
                status = "PROBE failed: \(message)"
                summary = "error: \(message)"
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.hostedStatus = status
                self.hostedSummary = summary
                self.refreshRuntimeDiagnostics()
                self.refreshHostedStatus()
                self.refreshLogs()
            }
        }
    }

    func probeHostedDonors() {
        guard ready, !busy else { return }
        busy = true
        busyLabel = "donor probe"
        hostedStatus = "Probing donor processes (read-only)…"
        workQueue.async { [weak self] in
            var probeError: NSString? = nil
            let result = KREEntitlementProbeDonors({ _ in }, &probeError)
            var status = ""
            var summary = ""
            if let result {
                var donorParts: [String] = []
                if let donors = result["donor_probes"] as? [[String: Any]] {
                    for donor in donors {
                        guard let name = donor["name"] as? String else {
                            continue
                        }
                        let running =
                            (donor["running"] as? NSNumber)?.boolValue ?? false
                        if running {
                            let key =
                                (donor["has_hosting_key"] as? NSNumber)?.boolValue
                                ?? false
                            let csopsKey =
                                (donor["csops_has_hosting_key"] as? NSNumber)?.boolValue
                                ?? false
                            donorParts.append(
                                "\(name):blobKey=\(key ? "YES" : "NO")/csopsKey=\(csopsKey ? "YES" : "NO")")
                        } else {
                            donorParts.append("\(name):not-running")
                        }
                    }
                }
                let resultError = result["error"] as? String ?? ""
                if donorParts.isEmpty && !resultError.isEmpty {
                    status = "DONOR PROBE failed: \(resultError)"
                } else {
                    status = "DONOR PROBE: \(donorParts.joined(separator: ", "))\(resultError.isEmpty ? "" : " | error: \(resultError)")"
                }
                summary = EngineModel.prettyJSON(result)
            } else {
                let message = probeError.map { $0 as String } ?? "unknown error"
                status = "DONOR PROBE failed: \(message)"
                summary = "error: \(message)"
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.hostedStatus = status
                self.hostedSummary = summary
                self.refreshHostedStatus()
                self.refreshLogs()
            }
        }
    }

    func borrowHostedEntitlements() {
        guard ready, !busy else { return }
        busy = true
        busyLabel = "borrow entitlements"
        let donor = hostedDonorName.trimmingCharacters(
            in: .whitespacesAndNewlines)
        hostedStatus = "Borrowing entitlements from \(donor.isEmpty ? "auto donor" : donor)…"
        workQueue.async { [weak self] in
            var borrowError: NSString? = nil
            let donorArg: String? = donor.isEmpty ? nil : donor
            let result = KREBorrowEntitlements(
                donorArg, { _ in }, &borrowError)
            var status = ""
            var summary = ""
            if let result {
                let success =
                    (result["success"] as? NSNumber)?.boolValue ?? false
                let donorUsed = result["donor"] as? String ?? ""
                let donorPid =
                    (result["donor_pid"] as? NSNumber)?.intValue ?? 0
                let xmlKey =
                    (result["xml_has_hosting_key"] as? NSNumber)?.boolValue
                    ?? false
                let alias = result["fake_readonly_alias"] as? String ?? ""
                let donorKeys = result["donor_keys"] as? String ?? ""
                if success {
                    status = "BORROW OK: donor=\(donorUsed) pid=\(donorPid), H+0x10 -> \(alias), csops hostingKey=YES \(donorKeys)"
                } else {
                    let message = result["error"] as? String
                        ?? (borrowError.map { $0 as String }
                            ?? "unknown error")
                    let patched =
                        (result["entitlements_patched"] as? NSNumber)?.boolValue
                        ?? false
                    status = "BORROW: \(message) (patched=\(patched ? "YES" : "NO"), csops hostingKey=\(xmlKey ? "YES" : "NO"))"
                }
                summary = EngineModel.prettyJSON(result)
            } else {
                let message = borrowError.map { $0 as String } ?? "unknown error"
                status = "BORROW failed: \(message)"
                summary = "error: \(message)"
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.hostedStatus = status
                self.hostedSummary = summary
                self.refreshRuntimeDiagnostics()
                self.refreshHostedStatus()
                self.refreshLogs()
            }
        }
    }

    func testHostedOverlay() {
        guard ready, !busy else { return }
        busy = true
        busyLabel = "hosted overlay"
        hostedSummary = ""
        let donor = hostedDonorName.trimmingCharacters(
            in: .whitespacesAndNewlines)
        let platform = hostedGrantPlatform
        let interactive = hostedInteractive
        KREHostedOverlaySetInteractive(interactive)
        hostedStatus = "Hosting overlay (donor=\(donor.isEmpty ? "auto" : donor), P_PLATFORM=\(platform), interactive=\(interactive))…"
        workQueue.async { [weak self] in
            var testError: NSString? = nil
            let donorArg: String? = donor.isEmpty ? nil : donor
            let result = KREHostedOverlayTest(
                true, donorArg, platform,
                { _ in }, &testError)
            var status = ""
            var summary = ""
            if let result {
                let shown =
                    (result["window_shown"] as? NSNumber)?.boolValue ?? false
                let patched =
                    (result["entitlements_patched"] as? NSNumber)?.boolValue
                    ?? false
                let csopsKey =
                    (result["csops_has_hosting_key"] as? NSNumber)?.boolValue
                    ?? false
                let context =
                    (result["window_context_id"] as? NSNumber)?.uint32Value
                    ?? 0
                if shown {
                    status = "SUCCESS: hosted window registered ctx=\(context) (patched=\(patched ? "YES" : "NO"), csopsKey=\(csopsKey ? "YES" : "NO")) — Home に戻って 56×56 パネルを確認"
                } else {
                    let message = result["window_error"] as? String
                        ?? result["borrow_error"] as? String
                        ?? "unknown error"
                    status = "FAILED: \(message) (patched=\(patched ? "YES" : "NO"), csopsKey=\(csopsKey ? "YES" : "NO"))"
                }
                summary = EngineModel.prettyJSON(result)
            } else {
                let message = testError.map { $0 as String } ?? "unknown error"
                status = "FAILED: \(message)"
                summary = "error: \(message)"
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.hostedStatus = status
                self.hostedSummary = summary
                self.refreshRuntimeDiagnostics()
                self.refreshHostedStatus()
                self.refreshLogs()
            }
        }
    }

    func stopHostedOverlay() {
        KREHostedOverlayStop()
        hostedStatus = "STOP: hosted window hidden/unregistered (borrowed entitlements kept; use Restore Entitlements to revert)"
        KRELogWrite("[hosted] stop requested from UI")
        refreshHostedStatus()
        refreshLogs()
    }

    func restoreHostedEntitlements() {
        guard ready, !busy else { return }
        busy = true
        busyLabel = "restore entitlements"
        hostedStatus = "Restoring original OSEntitlements->readOnly (H+0x10)…"
        workQueue.async { [weak self] in
            var restoreError: NSString? = nil
            let ok = KRERestoreEntitlements({ _ in }, &restoreError)
            var status = ""
            if ok {
                status = "RESTORE OK: H+0x10 restored to original, fake ReadOnly page unmapped"
            } else {
                let message = restoreError.map { $0 as String }
                    ?? "unknown error"
                status = "RESTORE failed: \(message)"
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.hostedStatus = status
                self.hostedSummary = status
                self.refreshHostedStatus()
                self.refreshLogs()
            }
        }
    }

    func injectTweak() {
        guard ready, !busy else { return }
        busy = true
        busyLabel = "inject"
        injectSummary = ""
        injectStatus =
            "Injecting Krwtweak-\(injectVariant).dylib into SpringBoard…"
        let variant = injectVariant
        let allowEscape = injectSandboxEscape
        let grantPlatform = injectGrantPlatform
        workQueue.async { [weak self] in
            var injectError: NSString? = nil
            let result = KREInjectTweak(variant, allowEscape, grantPlatform,
                                        { line in KRELogWrite(line) },
                                        &injectError)
            var summary = ""
            var status = ""
            if let result {
                let success =
                    (result["success"] as? NSNumber)?.boolValue ?? false
                let pacFailure =
                    (result["pac_failure"] as? NSNumber)?.boolValue ?? false
                let message = result["message"] as? String ?? ""
                if pacFailure {
                    if message.contains("LiveContainer") {
                        status =
                            "FAILED: PACIA NOP — LiveContainer ではなく IPA を直接インストールして起動してください"
                    } else {
                        status =
                            "FAILED: PACIA NOP — このプロセスは arm64 (non-PAC) で動作しています"
                    }
                } else {
                    status = success
                        ? "SUCCESS: Krwtweak-\(variant).dylib loaded in SpringBoard"
                        : "FAILED: dlopen rejected (see dlerror below)"
                }
                var lines: [String] = []
                if pacFailure && !message.isEmpty {
                    lines.append("!! " + message)
                    lines.append("")
                }
                lines.append("variant: \(variant)")
                if let pid = result["springboard_pid"] as? NSNumber {
                    lines.append("SpringBoard pid: \(pid.int32Value)")
                }
                if let attempts = result["attempts"] as? [[String: Any]] {
                    for attempt in attempts {
                        let path = attempt["path"] as? String ?? "?"
                        let ret = attempt["dlopen_ret"] as? String ?? "?"
                        let dlerror = attempt["dlerror"] as? String ?? ""
                        let cls = attempt["classification"] as? String ?? ""
                        lines.append("path: \(path)")
                        lines.append("dlopen ret: \(ret)")
                        if !dlerror.isEmpty {
                            lines.append("dlerror[\(cls)]: \(dlerror)")
                        }
                    }
                }
                if let failures =
                    result["place_failures"] as? [[String: Any]],
                   !failures.isEmpty {
                    for failure in failures {
                        let label = failure["label"] as? String ?? "?"
                        let reason = failure["error"] as? String ?? "?"
                        lines.append("not placed [\(label)]: \(reason)")
                    }
                }
                let escape =
                    (result["sandbox_token_active"] as? NSNumber)?.boolValue
                    ?? false
                let platform =
                    (result["platform_granted"] as? NSNumber)?.boolValue
                    ?? false
                lines.append("sandbox token active: \(escape ? "YES" : "NO")")
                lines.append("P_PLATFORM granted: \(platform ? "YES" : "NO")")
                let pacFallback =
                    (result["pac_fallback"] as? NSNumber)?.boolValue ?? false
                if pacFallback {
                    lines.append("PACIA fallback: YES (NO_PTRAUTH conversion path / JOP disable on SpringBoard thread)")
                }
                if let runtimeLines =
                    result["runtime_lines"] as? [String],
                   !runtimeLines.isEmpty {
                    lines.append("")
                    lines.append(contentsOf: runtimeLines)
                }
                lines.append("log: \(KREInjectLogPath())")
                summary = lines.joined(separator: "\n")
            } else {
                let message =
                    injectError.map { $0 as String } ?? "unknown error"
                status = "FAILED: \(message)"
                summary = "error: \(message)\nlog: \(KREInjectLogPath())"
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                self.busyLabel = ""
                self.injectStatus = status
                self.injectSummary = summary
                self.injectLogPath = KREInjectLogPath()
                self.refreshRuntimeDiagnostics()
                self.refreshLogs()
            }
        }
    }

    func setOverlayIconPosition(_ value: String) {
        overlayIconPosition = value
        UserDefaults.standard.set(value, forKey: "KRWOverlayIconPosition")
        if ready && floatingIconEnabled && !busy { setFloatingIcon(true) }
    }

    func setOverlayMenuSize(_ value: String) {
        overlayMenuSize = value
        UserDefaults.standard.set(value, forKey: "KRWOverlayMenuSize")
        if ready && floatingIconEnabled && !busy { setFloatingIcon(true) }
    }

    func setOverlayMenuPosition(_ value: String) {
        overlayMenuPosition = value
        UserDefaults.standard.set(value, forKey: "KRWOverlayMenuPosition")
        if ready && floatingIconEnabled && !busy { setFloatingIcon(true) }
    }

    // MARK: - Scripts

    static func scriptsDirectory() -> URL {
        let documents = FileManager.default.urls(
            for: .documentDirectory, in: .userDomainMask)[0]
        let directory = documents.appendingPathComponent(
            "scripts", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true)
        return directory
    }

    func deleteScript(named name: String) {
        let url = EngineModel.scriptsDirectory()
            .appendingPathComponent(name)
        try? FileManager.default.removeItem(at: url)
        if startupScript == name {
            setStartupScript("")
        }
        scriptError = ""
        refreshScripts()
    }

    func importScript(url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer {
            if scoped { url.stopAccessingSecurityScopedResource() }
        }
        let name = url.lastPathComponent
        let ext = url.pathExtension.lowercased()
        guard ext == "js" || ext == "html" else {
            scriptError = "Only .js or .html files can be imported"
            return
        }
        guard !name.isEmpty, !name.hasPrefix("."), !name.contains("/") else {
            scriptError = "Invalid script name"
            return
        }
        do {
            let destination = EngineModel.scriptsDirectory()
                .appendingPathComponent(name)
            if FileManager.default.fileExists(atPath: destination.path) {
                try FileManager.default.removeItem(at: destination)
            }
            try FileManager.default.copyItem(at: url, to: destination)
            scriptError = ""
            refreshScripts()
            KRELogWrite("[scripts] imported \(name)")
        } catch {
            scriptError = "Import failed: \(error.localizedDescription)"
        }
    }

    func setStartupScript(_ name: String) {
        startupScript = name
        UserDefaults.standard.set(name, forKey: "KRWStartupScript")
        KRELogWrite("[scripts] startup script = \(name.isEmpty ? "(none)" : name)")
    }

    // MARK: - Log settings

    func setLogSaveEnabled(_ enabled: Bool) {
        logSaveEnabled = enabled
        KRELogSetFileSaveEnabled(enabled)
    }

    func setLogLevel(_ level: Int) {
        logLevel = level
        KRELogSetLevel(level)
    }

    // MARK: - Lifecycle

    func handleScenePhase(_ phase: ScenePhase) {
        if phase == .background {
            handleBackground()
        } else if phase == .active {
            refreshLogs()
            refreshAttach()
            refreshHostedStatus()
            exploitSummary = KREExploitSummary()
            deviceSummary = KREDeviceSummary()
            if ready {
                kernelSlide = KREKernelSlideText()
                kernelBase = KREKernelBaseText()
                carrier = KRECarrierText()
            }
            if keepAliveActive, let player = audioPlayer, !player.isPlaying {
                player.play()
            }
            let server = KREMCPServer.shared()
            if server.isRunning && !mcpRunning {
                mcpRunning = true
                mcpEndpoint = server.endpointURL
                mcpToken = server.token
            }
            if keepAliveActive {
                KRELogWrite(
                    "[keepalive] foreground: audioPlaying=\(audioPlayer?.isPlaying == true ? 1 : 0) overlayServer=\(server.isRunning ? 1 : 0) port=\(server.port) krw=\(KREExploitReady() ? 1 : 0) hudReady=\(KREHudReady() ? 1 : 0)")
            }
        }
    }

    private func handleBackground() {
        if keepAliveActive {
            if let player = audioPlayer, !player.isPlaying {
                player.play()
            }
            let server = KREMCPServer.shared()
            let hosted = KREHostedOverlayStatus()
            let hostedVisible =
                (hosted["hosted_visible"] as? NSNumber)?.boolValue ?? false
            let hostedContext =
                (hosted["hosted_context_id"] as? NSNumber)?.uint32Value ?? 0
            KRELogWrite(
                "[keepalive] background: keeping KRW/overlay server/WebView menu+icon alive; audioPlaying=\(audioPlayer?.isPlaying == true ? 1 : 0) category=\(AVAudioSession.sharedInstance().category.rawValue) server=\(server.isRunning ? 1 : 0) port=\(server.port) krw=\(KREExploitReady() ? 1 : 0) hostedVisible=\(hostedVisible ? 1 : 0) hostedCtx=\(hostedContext) hudReady=\(KREHudReady() ? 1 : 0) hudMenuVisible=\(KREHudMenuVisible() ? 1 : 0)")
            return
        }
        KRELogWrite(
            "[background] keep-alive inactive: stopping overlay HTTP server, HUD loops and KRW (SpringBoard overlay windows stay but become inert until re-enabled; enable keep-alive for overlay over game); serverWasRunning=\(KREMCPServer.shared().isRunning ? 1 : 0)")
        if mcpRunning {
            KREMCPServer.shared().stop()
            mcpRunning = false
        }
        guard exploitState == .ready else { return }
        guard backgroundTask == .invalid else { return }
        backgroundTask = UIApplication.shared.beginBackgroundTask(
            withName: "KRWEngine cleanup"
        ) { [weak self] in
            DispatchQueue.main.async { self?.endBackgroundTask() }
        }
        workQueue.async { [weak self] in
            if KREExploitReady() {
                _ = KREStopExploit { line in
                    KRELogWrite(line)
                }
            }
            let stillActive = KREExploitReady()
            let summary = KREExploitSummary()
            DispatchQueue.main.async {
                guard let self else { return }
                if !stillActive {
                    self.exploitState = .idle
                    self.kernelSlide = "-"
                    self.kernelBase = "-"
                    self.carrier = "-"
                    self.writeEnabled = false
                    self.writeStatus = "READ-ONLY (default)"
                    self.floatingIconStatus = "Not started (run exploit first)"
                }
                self.exploitSummary = summary
                self.endBackgroundTask()
            }
        }
    }

    private func endBackgroundTask() {
        if backgroundTask != .invalid {
            UIApplication.shared.endBackgroundTask(backgroundTask)
            backgroundTask = .invalid
        }
    }
}
