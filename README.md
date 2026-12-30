# krw-tweak-poc — Cyanide beta-7 minimal M1 (SpringBoard RemoteCall init-only)

Minimal verification harness that takes **Cyanide beta-7 (tag `beta-7`, commit `43efef8`) whole** and runs Cyanide's own Terminus/KRW exploit path plus its RemoteCall session initialization **unmodified**, against **SpringBoard only**.

Target device: iPhone18,3 / iOS 27.2.1 (24B156) / ZContainer (LiveContainer).
**No game process is ever targeted, called, or modified.** `init_remote_call` / the RemoteCall session is pinned to `"SpringBoard"` only.

This build replaces the previous mixed approach (krw-engine KRW / runtime layout + `vendor/cyanide/Cyanide/cyanide_compat.m`) that panicked on 2026-12-30 19:32:46 with `Kernel tag check fault (expected 0xf3fffe261933ca30, fault 0xf4fffe261933ca30, pc = kernel text + 0x5284, pid 1003 LiveContainer, tid 54708)`. `cyanide_compat.m` has been deleted; **no krw-engine kernel/runtime-layout source is compiled or linked** into the app.

## What's in the box

| Piece | Path | Notes |
| --- | --- | --- |
| Cyanide beta-7 kexploit + Terminus/KRW + TaskRop + remote_objc | `vendor/cyanide/Cyanide/` | **112 files copied unmodified** from tag `beta-7` (commit `43efef8`): `kexploit/*`, `TaskRop/*`, `tweaks/remote_objc.{h,m}`, `terminus/sources/{krw,kaslr}`, `terminus/resources/*.hwx`, Terminus third_party/libgrabkernel2 + partial, `LogTextView.h`, `VPhoneDebug.h`, `utils/*`. See `vendor/cyanide/README.md` for provenance, license texts and verification. |
| Minimal app UI | `app/CyanideMinimalApp.swift` | **Run Exploit** → READY → **RemoteCall Init Test** (only test button). A cleanup button appears only after a session is initialized. No 6-step batch test. |
| App bridge | `app/cyanide_minimal_bridge.{h,m}` | Step 1: Cyanide's `kernel_session_start()` (Cyanide `offsets_init`, target profile, KASLR, `krw_init`, kutils/ksafe). Step 2: RemoteCall session init only — Cyanide's Duo general session on this 42-bit target, TaskRop `init_remote_call("SpringBoard", false)` as non-Duo fallback. Logs pre/post state (offsets, kernel base/slide, `gKernelUsesMTE`, target pid, result). |
| Durable log layer | `app/cyanide_minimal_log.m` | Implements Cyanide's `LogTextView.h` surface (`log_write`, `log_user`, `printf` macro, etc.). Every line is `open(O_APPEND)` + `write(2)` + `fsync(2)` immediately to `Documents/krw-engine.log` and `Documents/krw-tweak-inject.log`, mirrored to stderr and the on-screen log view. Survives panic/reboot. |
| Kernel templates | `resources/*.hwx` | Kept from krw-tweak-poc. The 11 templates Cyanide's `target.m` references are byte-identical to `vendor/cyanide/Cyanide/terminus/resources/`; `zero_s9_template.hwx` is an extra legacy copy Cyanide itself excludes (unused). |
| Tweak dylib builder | `_tools/build_tweak.sh`, `tweak/Krwtweak.m`, `tweak/entitlements.plist` | Kept for the next stage (dylib injection); **not used by the M1 UI**, nothing is injected in this milestone. |
| CI | `.github/workflows/build.yml` | `macos-latest` (Xcode 26.6 / iOS 26.5 SDK), builds unsigned `KRWTweakPOC.ipa`, 4 `Krwtweak-*.dylib` variants, SHA256 files, artifact, and updates Release `main-latest`. |
| Xcode project generator | `_tools/gen_xcodeproj.py` | Generates `KRWEngine.xcodeproj` containing only `app/cyanide_minimal*` + `CyanideMinimalApp.swift` + the vendored Cyanide stack + resources. |
| Legacy krw-tweak-poc sources (kept, **not compiled**) | `sources/{kaslr,krw}`, old `app/*` (ContentView, EngineModel, cyanide_bridge, engine_*, hosted_overlay, inject_engine, mcp_server, …), `app/remotecall/`, `third_party/H5GG` | Remain in the tree for history / the next stage, but are not in the Xcode target and not linked into the binary. See `REPORT.md` §14.3. |

## How Step 2 initializes RemoteCall (important)

The task's literal call is `init_remote_call("SpringBoard", false)`. On **iPhone18,3 / 24B156** Cyanide beta-7 itself does **not** take that call: its Settings UI (`settings_ensure_springboard_remote_call_locked` in upstream `Cyanide/SettingsViewController.m`) checks `TerminusDuoRemoteCallSupported()` and, when true (42-bit Duo kernel), opens SpringBoard's RemoteCall session with `TerminusDuoGeneralSessionStartWithLogger(...)`. `init_remote_call("SpringBoard", false)` is Cyanide's **non-Duo fallback** (3 target threads, 5 s then 12 s first-exception timeout).

Because the owner's instruction is "take Cyanide whole and use Cyanide's working path as-is; do not mix", this build's **2. RemoteCall Init Test** follows Cyanide's actual 42-bit path on this device (`TerminusDuoGeneralSessionStartWithLogger`) and only falls back to `init_remote_call_with_first_exception_timeout("SpringBoard", false, …)` when Duo is not supported. Step 2 performs **init only**:

- no `getpid()`, no `malloc`, no `remote_read`/`remote_write`, no `objc_msgSend`, no `r_class`/`r_msg2`;
- no custom pointer tag stripping/retagging: MTE handling is Cyanide's own (`gKernelUsesMTE`, `kptr_strip`/`kptr_untag_for_range_check` in `xpaci.h`, `kutils.m`);
- logs `TerminusDuoRemoteCallSupported`, `TerminusDuoGeneralSessionStart` result, duo session/pid/generation, `remote_call_has_local_state`, `remote_call_pid`, and the pre/post offset table.

## Build

CI runs on `macos-latest` and produces:

- `KRWTweakPOC.ipa` + `KRWTweakPOC.ipa.sha256`
- `Krwtweak-unsigned.dylib`, `Krwtweak-adhoc.dylib`, `Krwtweak-codesign-adhoc.dylib`, `Krwtweak-entitled.dylib`
- `tweak-dylibs.sha256`
- GitHub Actions artifact `KRWTweakPOC-ipa` (30 days)
- Release `main-latest` updated to the built `main` commit

Local (macOS + Xcode):

```sh
python3 _tools/gen_xcodeproj.py   # only if the file set changes
bash _tools/build_tweak.sh build/Krwtweak
xcodebuild -project KRWEngine.xcodeproj -scheme KRWEngine -configuration Release \
  -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath build CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO clean build
```

## Device test (owner)

Use the **new** build from Release `main-latest` (commit containing this README). Do **not** press the old 08e136c "RemoteCall Test" button — that build ran a 6-step batch and is superseded.

1. Sign and install `KRWTweakPOC.ipa` (bundle id `com.shafuneko.krwtweakpoc`) in ZContainer / LiveContainer.
2. Launch the app → tap **1. Run Exploit (Cyanide kernel_session_start)** → wait for `Step 1 OK — READY`.
   This runs Cyanide's own Terminus ANE chain / KASLR / KRW / kutils and the read-only layout self-test. If it fails, stop and share the log.
3. Tap **2. RemoteCall Init Test (Cyanide path)** once. It opens only the SpringBoard RemoteCall session (no `getpid` / `malloc` / `objc_msgSend`).
   - Screen status shows `Step 2 INIT PASS: path=… rc=0, target_pid=…, duo_pid=…, local_state=…` or `Step 2 INIT FAILED: …` with the error/failure description.
   - Log lines: `[M1] pre-init state: …`, `[M1] path=…`, `[M1] TerminusDuoGeneralSessionStart=…`, `[M1] post-init state (…): …`, `[M1] === Cyanide RemoteCall session init end: … ===`.
4. Share `Documents/krw-engine.log` (identical copy: `Documents/krw-tweak-inject.log`) from the Files app (`UIFileSharingEnabled`). Every line is fsynced, so even a panic/reboot leaves the trace up to the last step.
5. Optional cleanup: after a successful init a **Stop RemoteCall Session (cleanup)** button appears; otherwise just relaunch the app (Cyanide's Duo worker allows one session per process).

If init PASSES, the next stage is defined in `REPORT.md` §14.8 (one step at a time: `getpid` → `malloc`/`remote_write`/`remote_read`/`free` → `UIApplication.sharedApplication`/`windows` → `UIView setTag:` → `NSProcessInfo.processIdentifier`, then dylib `dlopen`).

## Documentation

- `REPORT.md` **§14** — 「Cyanide beta-7 から取り込んだ範囲」「krw-tweak-poc 側に残したもの」「未検証項目」「次段の手順」 plus the init path and log/CI details. (§1–§13 are the historical krw-engine-based record; §13's `cyanide_compat.m` design is superseded and deleted.)
- `vendor/cyanide/README.md` — exact vendored file list, license texts (Cyanide code AGPL-3.0; Terminus parts GPL-3.0), verification against upstream tag `beta-7` commit `43efef8`.
