import SwiftUI
import UIKit
import UniformTypeIdentifiers
import CoreImage
import CoreImage.CIFilterBuiltins

private struct WebShellView: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> KREWebViewController {
        return KREWebViewController()
    }

    func updateUIViewController(_ uiViewController: KREWebViewController,
                                context: Context) {
    }
}

private struct HiddenWebShell: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> KREWebViewController {
        return KREWebViewController()
    }

    func updateUIViewController(_ uiViewController: KREWebViewController,
                                context: Context) {
    }
}

private let kBackground = Color(red: 0.043, green: 0.051, blue: 0.071)
private let kCard = Color(red: 0.10, green: 0.115, blue: 0.15)

struct ContentView: View {
    @EnvironmentObject private var model: EngineModel

    var body: some View {
        ZStack {
            NavigationStack {
                ScrollView {
                    VStack(spacing: 16) {
                        header
                        mainCard
                        logCard
                    }
                    .padding(16)
                }
                .background(kBackground.ignoresSafeArea())
                .navigationTitle("KRW Tweak PoC")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .navigationBarTrailing) {
                        Button {
                            model.showSettings = true
                        } label: {
                            Image(systemName: "gearshape.fill")
                        }
                        .accessibilityLabel("Settings")
                    }
                }
            }
            .sheet(isPresented: $model.showSettings) {
                SettingsView().environmentObject(model)
            }
            HiddenWebShell()
                .frame(width: 1, height: 1)
                .opacity(0.001)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
        }
        .preferredColorScheme(.dark)
    }

    private var versionText: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString")
            as? String) ?? ""
    }

    private var header: some View {
        VStack(spacing: 4) {
            HStack(spacing: 8) {
                Image(systemName: "scope").foregroundColor(.cyan)
                Text("KRW Tweak PoC").font(.title2.bold())
                Text("v\(versionText)").font(.caption)
                    .foregroundColor(.secondary)
            }
            Text(model.deviceSummary)
                .font(.caption2)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 4)
    }

    @ViewBuilder
    private var mainCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch model.exploitState {
            case .idle:
                idleView
            case .running:
                runningView
            case .ready:
                readyView
            case .failed:
                failedView
            }
            if model.busy {
                HStack(spacing: 8) {
                    ProgressView()
                    Text(model.busyLabel.isEmpty ? "busy…" : model.busyLabel)
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(kCard)
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    private var idleView: some View {
        VStack(spacing: 14) {
            Text("カーネル R/W をまだ開始していません")
                .font(.footnote)
                .foregroundColor(.secondary)
            Button {
                model.runExploit()
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: "bolt.fill")
                    Text("Run Exploit").font(.title2.bold())
                }
                .frame(maxWidth: .infinity, minHeight: 62)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(model.busy)
            Text("Exploit 開始時に keep-alive を自動で ON にします（Settings で OFF 可）")
                .font(.caption2)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
        }
    }

    private var runningView: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                ProgressView()
                Text("Running").font(.headline)
                Spacer()
                Text("KASLR → ANE → carrier").font(.caption2)
                    .foregroundColor(.secondary)
            }
            Text(model.phaseText.isEmpty ? "Exploit 実行中…" : model.phaseText)
                .font(.subheadline)
                .foregroundColor(.cyan)
            Text("完了までそのままお待ちください。失敗時は段階とエラーを表示します。")
                .font(.caption2)
                .foregroundColor(.secondary)
        }
    }

    private var readyView: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Circle().fill(Color.green).frame(width: 9, height: 9)
                Text("READY").font(.headline).foregroundColor(.green)
                Spacer()
                Text("KRW active").font(.caption2).foregroundColor(.secondary)
            }
            statusRow("Kernel slide", model.kernelSlide)
            statusRow("Kernel base", model.kernelBase)
            statusRow("Carrier", model.carrier)
            statusRow("Target process", model.attachedLabel)
            statusRow("Keep-alive",
                      model.keepAliveActive ? "ON (audio active)"
                        : (model.keepAliveEnabled ? "ON (armed)" : "OFF"))
            statusRow("MCP", model.mcpRunning ? model.mcpEndpoint : "OFF")
            Divider().padding(.vertical, 4)
            hostedSection
            Button(role: .destructive) {
                model.stopExploit()
            } label: {
                Label("Stop / クリーンアップ（KRW 解放前に window 非表示 + entitlements 復元）",
                      systemImage: "stop.circle")
                    .frame(maxWidth: .infinity, minHeight: 40)
            }
            .buttonStyle(.bordered)
            .font(.caption)
            .disabled(model.busy)
            DisclosureGroup(
                "Legacy: SpringBoard Tweak Injection (Duo RemoteCall — このビルドでは使用しない)"
            ) {
                injectSection
            }
            .font(.caption)
            Text("ホームに戻っても 56×56 の緑パネル（KRW / #N / T0）が残れば成功です。#N は 1 秒ごとに増加し、Interactive ON のときだけ T カウンタがタップで増えます。アプリは背景オーディオ keep-alive で生存させてください。")
                .font(.caption2)
                .foregroundColor(.secondary)
        }
    }

    private var hostedSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "window.on.rectangle")
                    .foregroundColor(.green)
                Text("C route: Hosted Overlay (SBS)")
                    .font(.headline)
            }
            Text("Run Exploit 成功後: 1) Entitlement Probe (self only, read-only) → 2) Borrow Entitlements → 3) Hosted Overlay Test。RemoteCall/PAC を使わず、自プロセス内の UIWindow (level 10000010, 56×56 パネル) を SBSAccessibilityWindowHostingController で Home/他アプリの上に表示します（OSEntitlements->readOnly を書換可能な自プロセス領域の複製へ差し替え）。")
                .font(.caption2)
                .foregroundColor(.secondary)
            Text("Prerequisite: 設定 > アクセシビリティ > タッチ > AssistiveTouch を ON にして assistivetouchd を常駐させる（Donor 空欄 = 自動選択）。")
                .font(.caption2)
                .foregroundColor(.orange)
            Text(model.hostedStateText)
                .font(.system(size: 10, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
                .background(Color.black.opacity(0.35))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            HStack(spacing: 8) {
                Text("Donor").font(.caption).foregroundColor(.secondary)
                TextField("auto (e.g. assistivetouchd)", text: Binding(
                    get: { model.hostedDonorName },
                    set: { model.setHostedDonorName($0) }
                ))
                .font(.system(.caption, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textFieldStyle(.roundedBorder)
                .disabled(model.busy)
            }
            Button {
                model.probeHostedDonors()
            } label: {
                Label("Probe Donors (read-only, optional)",
                      systemImage: "list.bullet.viewfinder")
                    .frame(maxWidth: .infinity, minHeight: 34)
            }
            .buttonStyle(.bordered)
            .font(.caption)
            .disabled(model.busy || !model.ready)
            Toggle("Grant P_PLATFORM to this app (experimental)",
                   isOn: Binding(
                    get: { model.hostedGrantPlatform },
                    set: { model.setHostedGrantPlatform($0) }
                   ))
                .font(.caption)
                .disabled(model.busy)
            Toggle("Interactive: receive taps on panel (_ignoresHitTest=NO; default OFF = pass-through)",
                   isOn: Binding(
                    get: { model.hostedInteractive },
                    set: { model.setHostedInteractive($0) }
                   ))
                .font(.caption)
                .disabled(model.busy)
            HStack(spacing: 8) {
                Button {
                    model.entitlementProbe()
                } label: {
                    Label("1. Entitlement Probe (self)",
                          systemImage: "magnifyingglass.circle")
                        .frame(maxWidth: .infinity, minHeight: 40)
                }
                .buttonStyle(.bordered)
                .disabled(model.busy || !model.ready)
                Button {
                    model.borrowHostedEntitlements()
                } label: {
                    Label("2. Borrow Entitlements",
                          systemImage: "key.horizontal.fill")
                        .frame(maxWidth: .infinity, minHeight: 40)
                }
                .buttonStyle(.bordered)
                .disabled(model.busy || !model.ready)
            }
            .font(.caption)
            Button {
                model.testHostedOverlay()
            } label: {
                Label("3. Hosted Overlay Test",
                      systemImage: "play.rectangle.fill")
                    .frame(maxWidth: .infinity, minHeight: 48)
            }
            .buttonStyle(.borderedProminent)
            .tint(.green)
            .disabled(model.busy || !model.ready)
            HStack(spacing: 8) {
                Button(role: .destructive) {
                    model.stopHostedOverlay()
                } label: {
                    Label("Stop (hide window)", systemImage: "stop.circle")
                        .frame(maxWidth: .infinity, minHeight: 40)
                }
                .buttonStyle(.bordered)
                .disabled(model.busy)
                Button(role: .destructive) {
                    model.restoreHostedEntitlements()
                } label: {
                    Label("Restore Entitlements",
                          systemImage: "arrow.uturn.backward.circle")
                        .frame(maxWidth: .infinity, minHeight: 40)
                }
                .buttonStyle(.bordered)
                .disabled(model.busy || !model.ready)
            }
            .font(.caption)
            statusRow("Hosted", model.hostedStatus)
            if !model.hostedSummary.isEmpty {
                ScrollView {
                    Text(model.hostedSummary)
                        .font(.system(size: 9, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 210)
                .padding(8)
                .background(Color.black.opacity(0.35))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            Text("ログ: \(model.hostedLogPath)（1 行ごとに fsync。画面下の Log にも表示）")
                .font(.caption2)
                .foregroundColor(.secondary)
                .textSelection(.enabled)
            Text("home: \(model.hostedHomePath)")
                .font(.system(size: 9, design: .monospaced))
                .foregroundColor(.secondary)
                .textSelection(.enabled)
            if !model.hostedLogTail.isEmpty {
                ScrollView {
                    Text(model.hostedLogTail)
                        .font(.system(size: 9, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 140)
                .padding(8)
                .background(Color.black.opacity(0.35))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            Text("⚠️ KRW 実行中（socket carrier active）にアプリを強制終了・スワイプ終了しないでください。必ず「Stop / クリーンアップ」を押して carrier を復元してから終了してください。")
                .font(.caption2)
                .foregroundColor(.orange)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.green.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.green.opacity(0.35), lineWidth: 1)
        )
    }

    private var injectSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "syringe").foregroundColor(.orange)
                Text("SpringBoard Tweak Injection (PoC)").font(.subheadline.bold())
            }
            Text("Krwtweak.dylib を SpringBoard に dlopen する検証（ゲームには注入しません）")
                .font(.caption2)
                .foregroundColor(.secondary)
            if model.runtimeIsLiveContainer {
                Text("LiveContainer (LiveProcess) 実行を検出: このプロセスは arm64 (non-PAC) のため PACIA は NOP ですが、Inject Tweak は NO_PTRAUTH conversion path（JOP 無効化 + raw pc/lr）にフォールバックして続行します。")
                    .font(.caption2)
                    .foregroundColor(.orange)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            HStack(spacing: 6) {
                Text("Runtime diagnostics").font(.caption).foregroundColor(.secondary)
                Spacer()
                if model.runtimeIsLiveContainer {
                    Text("LiveContainer detected")
                        .font(.caption2.bold())
                        .foregroundColor(.orange)
                }
            }
            if !model.runtimeSummary.isEmpty {
                ScrollView {
                    Text(model.runtimeSummary)
                        .font(.system(size: 9, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 150)
                .padding(8)
                .background(Color.black.opacity(0.35))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            Picker("Variant", selection: Binding(
                get: { model.injectVariant },
                set: { model.setInjectVariant($0) }
            )) {
                ForEach(KREInjectVariantNames(), id: \.self) { name in
                    Text(name).tag(name)
                }
            }
            .pickerStyle(.segmented)
            .disabled(model.busy)
            Toggle("Sandbox escape (zero-length extension) if write denied",
                   isOn: Binding(
                    get: { model.injectSandboxEscape },
                    set: { model.setInjectSandboxEscape($0) }
                   ))
                .font(.caption)
                .disabled(model.busy)
            Toggle("Grant P_PLATFORM to this app (experimental)",
                   isOn: Binding(
                    get: { model.injectGrantPlatform },
                    set: { model.setInjectGrantPlatform($0) }
                   ))
                .font(.caption)
                .disabled(model.busy)
            Button {
                model.injectTweak()
            } label: {
                Label("Inject Tweak", systemImage: "arrow.down.to.line.circle.fill")
                    .frame(maxWidth: .infinity, minHeight: 40)
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .disabled(model.busy || !model.ready)
            statusRow("Inject", model.injectStatus)
            if !model.injectSummary.isEmpty {
                ScrollView {
                    Text(model.injectSummary)
                        .font(.system(size: 10, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 170)
                .padding(8)
                .background(Color.black.opacity(0.35))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            Text("ログ: Documents/krw-tweak-inject.log（dylib 側は /private/var/tmp/krw-tweak.log 等）")
                .font(.caption2)
                .foregroundColor(.secondary)
        }
    }

    private var failedView: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "xmark.octagon.fill").foregroundColor(.red)
                Text("FAILED").font(.headline).foregroundColor(.red)
                Spacer()
                if !model.failureStage.isEmpty {
                    Text(model.failureStage).font(.caption2)
                        .foregroundColor(.secondary)
                }
            }
            ScrollView {
                Text(model.failureText)
                    .font(.system(size: 11, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 140)
            .padding(8)
            .background(Color.black.opacity(0.35))
            .clipShape(RoundedRectangle(cornerRadius: 8))
            HStack(spacing: 10) {
                Button {
                    UIPasteboard.general.string =
                        "Stage: \(model.failureStage)\n\(model.failureText)"
                } label: {
                    Label("エラーをコピー", systemImage: "doc.on.doc")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                Button {
                    model.runExploit()
                } label: {
                    Label("再試行", systemImage: "arrow.clockwise")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.busy)
            }
            .font(.caption)
        }
    }

    private func statusRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(label).foregroundColor(.secondary)
            Spacer(minLength: 8)
            Text(value)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .font(.footnote)
    }

    private var logText: String {
        let tail = model.logLines.suffix(100).joined(separator: "\n")
        return tail.isEmpty ? "(no log lines)" : tail
    }

    private var logCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Button {
                    withAnimation { model.logExpanded.toggle() }
                } label: {
                    Label("Log", systemImage: model.logExpanded
                        ? "chevron.down" : "chevron.right")
                        .font(.headline)
                }
                .buttonStyle(.plain)
                Spacer()
                Button("Copy") {
                    UIPasteboard.general.string = logText
                    KRELogWrite("[ui] log copied to clipboard")
                }
                .font(.caption)
                ShareLink(item: logText) {
                    Image(systemName: "square.and.arrow.up")
                }
                .font(.caption)
                Button("Clear") {
                    model.clearLog()
                }
                .font(.caption)
            }
            if model.logExpanded {
                ScrollView {
                    Text(logText)
                        .font(.system(size: 10, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 260)
                .padding(8)
                .background(Color.black.opacity(0.35))
                .clipShape(RoundedRectangle(cornerRadius: 10))
            }
            Text("最新 \(model.logLines.count) 行 / Documents/krw-engine.log（hosted は \(model.hostedLogPath)）")
                .font(.caption2)
                .foregroundColor(.secondary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(kCard)
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
}

private struct SettingsView: View {
    @EnvironmentObject private var model: EngineModel
    @Environment(\.dismiss) private var dismiss
    @State private var showImporter = false
    @State private var showInAppWeb = false

    private var importTypes: [UTType] {
        var types: [UTType] = [.plainText, .html]
        if let js = UTType(filenameExtension: "js") {
            types.insert(js, at: 0)
        }
        return types
    }

    private var versionText: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString")
            as? String) ?? ""
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Status") {
                    LabeledContent("Device", value: model.deviceSummary)
                    LabeledContent("State", value: stateText)
                    Text(model.exploitSummary)
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }

                Section {
                    LabeledContent("Attached", value: model.attachedLabel)
                    Toggle(isOn: Binding(
                        get: { model.autoAttachEnabled },
                        set: { model.setAutoAttach($0) }
                    )) {
                        Text("Auto-attach after exploit")
                    }
                    NavigationLink {
                        ProcessPickerView(model: model)
                    } label: {
                        Text("Select process manually…")
                    }
                    if !model.processError.isEmpty {
                        Text(model.processError)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                } header: {
                    Text("Target process")
                } footer: {
                    Text("Auto-attach remembers the last selected process and otherwise picks game-like candidates. Manual selection overrides and is remembered for the next exploit.")
                }

                Section {
                    LabeledContent("Mode", value: model.writeEnabled
                        ? "WRITE (opt-in)" : "READ-ONLY (default)")
                    Toggle(isOn: Binding(
                        get: { model.writeEnabled },
                        set: { model.setWriteAccess($0) }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Allow memory writes (opt-in)")
                            Text(model.writeStatus)
                                .font(.caption)
                                .foregroundColor(model.writeEnabled
                                    ? .orange : .secondary)
                        }
                    }
                    .disabled(model.busy || !model.ready)
                } header: {
                    Text("Memory")
                } footer: {
                    Text("Read-only is the default: setValue/editAll/MCP write tools are refused until this is enabled. Enabling runs a write/readback self-test on this app's own marker. No injection into target processes.")
                }

                Section {
                    Toggle(isOn: Binding(
                        get: { model.keepAliveEnabled },
                        set: { model.setKeepAlivePreference($0) }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Background keep-alive")
                            Text(model.keepAliveStatus)
                                .font(.caption)
                                .foregroundColor(model.keepAliveEnabled
                                    ? .green : .secondary)
                        }
                    }
                } header: {
                    Text("Background")
                } footer: {
                    Text("Default ON. Plays a silent audio loop (AVAudioSession playback + mixWithOthers, UIBackgroundModes audio) from exploit start so KRW, the overlay 127.0.0.1 HTTP server, WebView menu/icon and native HUD loops keep working over the game. OFF stops the server/loops and deinitializes KRW when backgrounded.")
                }

                Section {
                    Toggle(isOn: Binding(
                        get: { model.floatingIconEnabled },
                        set: { model.setFloatingIcon($0) }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Show floating H5 icon")
                            Text(model.floatingIconStatus)
                                .font(.caption)
                                .foregroundColor(model.floatingIconEnabled
                                    ? .green : .secondary)
                        }
                    }
                    .disabled(model.busy || !model.ready)
                    Picker("Icon initial position", selection: Binding(
                        get: { model.overlayIconPosition },
                        set: { model.setOverlayIconPosition($0) }
                    )) {
                        Text("右端中央 (default)").tag("right-center")
                        Text("左端中央").tag("left-center")
                        Text("右上").tag("right-top")
                        Text("左上").tag("left-top")
                    }
                    Picker("Menu initial size", selection: Binding(
                        get: { model.overlayMenuSize },
                        set: { model.setOverlayMenuSize($0) }
                    )) {
                        Text("370×420 (default)").tag("370x420")
                        Text("370×600").tag("370x600")
                        Text("340×460").tag("340x460")
                    }
                    Picker("Menu initial position", selection: Binding(
                        get: { model.overlayMenuPosition },
                        set: { model.setOverlayMenuPosition($0) }
                    )) {
                        Text("中央 (default)").tag("center")
                        Text("上寄せ").tag("top")
                        Text("下寄せ").tag("bottom")
                        Text("左上").tag("top-left")
                        Text("右上").tag("top-right")
                    }
                    Button {
                        model.restartOverlay()
                    } label: {
                        Label("Overlay 再起動（アイコン再表示）",
                              systemImage: "arrow.clockwise.circle")
                    }
                    .disabled(model.busy || !model.ready)
                } header: {
                    Text("Overlay (Legacy Duo RemoteCall — C route では OFF)")
                } footer: {
                    Text("Legacy SpringBoard overlay via Duo RemoteCall: HUD AXUIPassiveWindow (level 1000000, touch-through), floating H5GG menu UIWindow (level 1000001, 370×420 default, hidden initially), icon UIWindow (level 1000002, 56×56, right-center default). Tap = toggle menu. Long-press 0.8s = confirm menu (Respring / オーバーレイ終了 / キャンセル) with a progress ring. This build tests the C route (Hosted Overlay) instead; leave this OFF.")
                }

                Section {
                    Toggle(isOn: Binding(
                        get: { model.mcpRunning },
                        set: { model.setMCPEnabled($0) }
                    )) {
                        Text("MCP server")
                    }
                    .disabled(model.busy)
                    HStack {
                        Text("Port")
                        TextField("8765", text: $model.mcpPortText)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .disabled(model.mcpRunning)
                    }
                    if model.mcpRunning {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Endpoint").font(.caption).foregroundColor(.secondary)
                            Text(model.mcpEndpoint)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                            Text("Token").font(.caption).foregroundColor(.secondary)
                            Text(model.mcpToken)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                            HStack {
                                Button("Copy URL") {
                                    UIPasteboard.general.string = model.mcpEndpoint
                                }
                                Button("Copy token") {
                                    UIPasteboard.general.string = model.mcpToken
                                }
                            }
                            .font(.caption)
                            if let image = QRCode.image(from: model.mcpEndpoint) {
                                HStack {
                                    Spacer()
                                    Image(uiImage: image)
                                        .interpolation(.none)
                                        .resizable()
                                        .scaledToFit()
                                        .frame(width: 150, height: 150)
                                        .background(Color.white)
                                        .clipShape(RoundedRectangle(cornerRadius: 8))
                                    Spacer()
                                }
                            }
                        }
                    }
                    if !model.mcpError.isEmpty {
                        Text(model.mcpError)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                } header: {
                    Text("MCP server (LAN)")
                } footer: {
                    Text("POST JSON-RPC 2.0 to /mcp with Authorization: Bearer <token> or X-API-Key. The same server also serves the overlay UI on loopback 127.0.0.1 (/ui/*, /h5gg). The token is random per launch.")
                }

                Section {
                    if model.scripts.isEmpty {
                        Text("Documents/scripts にスクリプトがありません")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                    ForEach(model.scripts) { script in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(script.name).font(.subheadline)
                                Text("\(script.size) bytes · \(scriptDate(script))")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            Button(role: .destructive) {
                                model.deleteScript(named: script.name)
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    Button {
                        showImporter = true
                    } label: {
                        Label("Import .js / .html", systemImage: "square.and.arrow.down")
                    }
                    Picker("Startup script (overlay menu)", selection: Binding(
                        get: { model.startupScript },
                        set: { model.setStartupScript($0) }
                    )) {
                        Text("(none)").tag("")
                        ForEach(model.scripts) { script in
                            Text(script.name).tag(script.name)
                        }
                    }
                    if !model.scriptError.isEmpty {
                        Text(model.scriptError)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }
                } header: {
                    Text("Scripts")
                } footer: {
                    Text("Scripts live in Documents/scripts and are served to the SpringBoard H5GG menu over http://127.0.0.1:<port>/ui/script?name=... . The startup script is injected when the overlay H5GG menu HTML loads. MCP save_script writes to the same folder.")
                }

                Section {
                    Toggle(isOn: Binding(
                        get: { model.logSaveEnabled },
                        set: { model.setLogSaveEnabled($0) }
                    )) {
                        Text("Save log to Documents/krw-engine.log")
                    }
                    Picker("Log level", selection: Binding(
                        get: { model.logLevel },
                        set: { model.setLogLevel($0) }
                    )) {
                        Text("All (debug)").tag(0)
                        Text("Info").tag(1)
                        Text("Warnings+").tag(2)
                        Text("Errors only").tag(3)
                    }
                    HStack {
                        Button("Copy log") {
                            UIPasteboard.general.string =
                                model.logLines.suffix(200).joined(separator: "\n")
                        }
                        Button("Clear log") {
                            model.clearLog()
                        }
                    }
                    Text(KRELogFilePath())
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)
                } header: {
                    Text("Log")
                } footer: {
                    Text("Log level filters lines by keyword (warnings/errors) for the in-memory tail and file.")
                }

                Section {
                    Button(role: .destructive) {
                        model.stopExploit()
                    } label: {
                        Label("Stop / クリーンアップ", systemImage: "stop.circle")
                    }
                    .disabled(model.busy || model.exploitState == .idle)
                    Button {
                        model.restartExploit()
                    } label: {
                        Label("再 Exploit（停止 → 実行）",
                              systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(model.busy)
                } header: {
                    Text("Danger zone")
                } footer: {
                    Text("Stop releases KRW (the overlay icon/menu are hidden first). Re-Exploit stops KRW and starts a fresh exploit run.")
                }

                Section("Debug / About") {
                    Button {
                        showInAppWeb = true
                    } label: {
                        Label("In-app H5GG Web UI (debug fallback)",
                              systemImage: "safari")
                    }
                    LabeledContent("App version", value: "v\(versionText)")
                    LabeledContent("Engine", value: KREEngineVersion())
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
            .fileImporter(
                isPresented: $showImporter,
                allowedContentTypes: importTypes,
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first {
                        model.importScript(url: url)
                    }
                case .failure(let error):
                    model.scriptError = "Import failed: \(error.localizedDescription)"
                }
            }
            .fullScreenCover(isPresented: $showInAppWeb) {
                ZStack {
                    kBackground.ignoresSafeArea()
                    WebShellView().ignoresSafeArea(.keyboard, edges: .bottom)
                    VStack {
                        HStack {
                            Text("In-app H5GG (debug)")
                                .font(.caption.bold())
                            Spacer()
                            Button("Close") { showInAppWeb = false }
                                .font(.caption)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(Color.black.opacity(0.6))
                        Spacer()
                    }
                }
                .preferredColorScheme(.dark)
            }
        }
    }

    private var stateText: String {
        switch model.exploitState {
        case .idle: return "Idle"
        case .running: return "Running"
        case .ready: return "Ready"
        case .failed: return "Failed"
        }
    }

    private func scriptDate(_ script: KRWScriptRow) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm"
        return formatter.string(from: script.modified)
    }
}

private struct ProcessPickerView: View {
    @ObservedObject var model: EngineModel
    @Environment(\.dismiss) private var dismiss
    @State private var search = ""

    private var filtered: [KRWProcessRow] {
        if search.isEmpty { return model.processes }
        return model.processes.filter {
            $0.name.localizedCaseInsensitiveContains(search) ||
                String($0.pid).contains(search)
        }
    }

    var body: some View {
        List {
            if !model.processError.isEmpty {
                Text(model.processError)
                    .font(.footnote)
                    .foregroundColor(.red)
            }
            if model.processes.isEmpty && model.processError.isEmpty {
                HStack(spacing: 8) {
                    ProgressView()
                    Text("プロセス一覧を取得中…").font(.footnote)
                }
            }
            ForEach(filtered) { row in
                Button {
                    model.selectProcess(row)
                    dismiss()
                } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(row.name)
                            Text("pid \(row.pid)")
                                .font(.caption2)
                                .foregroundColor(.secondary)
                        }
                        Spacer()
                        if row.pid == KREAttachedPID() {
                            Image(systemName: "checkmark")
                                .foregroundColor(.green)
                        }
                    }
                }
                .foregroundColor(.primary)
            }
        }
        .searchable(text: $search)
        .navigationTitle("Select Process")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button("Refresh") { model.loadProcesses() }
            }
        }
        .onAppear { model.loadProcesses() }
    }
}

private enum QRCode {
    static func image(from text: String) -> UIImage? {
        guard !text.isEmpty, text != "-" else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(
            by: CGAffineTransform(scaleX: 8, y: 8))
        let context = CIContext()
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent)
        else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
