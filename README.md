# krw-tweak-poc — Cyanide beta-7 minimal M1.5 (SpringBoard RemoteCall one-shot tests)

Minimal verification harness that takes **Cyanide beta-7 (tag `beta-7`, commit `43efef8`) whole** and runs Cyanide's own Terminus/KRW exploit path plus its RemoteCall session **unmodified**, against **SpringBoard only**.

Target device: iPhone18,3 / iOS 27.2.1 (24B156) / ZContainer (LiveContainer).
**No game process is ever targeted, called, or modified.** RemoteCall is pinned to `"SpringBoard"` only.

**Status:** the 37de8ae device run proved M1 init PASS with Cyanide's Duo general session (`GENERAL_READY pid=37`, no-ptrauth fallback). That build **left the session open (held)** after init; after ~75 s SpringBoard was lost (`TARGET_GONE held_s=75.3`, respring). This M1.5 build fixes that: **every Step 2 test is one-shot — Init → at most one operation → immediate `TerminusDuoGeneralSessionStop()`**. The session is never held.

## What's in the box

| Piece | Path | Notes |
| --- | --- | --- |
| Cyanide beta-7 kexploit + Terminus/KRW + TaskRop + remote_objc | `vendor/cyanide/Cyanide/` | **112 files copied unmodified** from tag `beta-7` (commit `43efef8`): `kexploit/*`, `TaskRop/*`, `tweaks/remote_objc.{h,m}`, `terminus/sources/{krw,kaslr}`, `terminus/resources/*.hwx`, Terminus third_party/libgrabkernel2 + partial, `LogTextView.h`, `VPhoneDebug.h`, `utils/*`. No `cyanide_compat.m`; no krw-engine KRW/layout code is compiled or linked. See `vendor/cyanide/README.md`. |
| Minimal app UI | `app/CyanideMinimalApp.swift` | **Run Exploit** → READY → six one-shot test buttons. No hold/cleanup button. Each press consumes the single Duo session of this app launch; the UI then disables the test buttons and tells the owner to force-quit and reopen. |
| App bridge | `app/cyanide_minimal_bridge.{h,m}` | Step 1: Cyanide's `kernel_session_start()`. Step 2 one-shot functions: open session (Duo general session on this target, TaskRop `init_remote_call("SpringBoard", false)` fallback), run ≤1 operation, immediately stop, log hold time / lifecycle / result; automatic same-process re-init refusal probe; +30 s/+60 s `POST_STOP_CHECK` for SpringBoard pid liveness. |
| Durable log layer | `app/cyanide_minimal_log.m` | Implements Cyanide's `LogTextView.h` surface. Every line is `open(O_APPEND)` + `write(2)` + `fsync(2)` immediately to `Documents/krw-engine.log` and `Documents/krw-tweak-inject.log`, mirrored to stderr and the on-screen view. Survives panic/reboot. |
| Kernel templates | `resources/*.hwx` | 11 Cyanide templates + extra legacy `zero_s9_template.hwx` (unused by Cyanide's `target.m`). |
| Tweak dylib builder | `_tools/build_tweak.sh`, `tweak/Krwtweak.m`, `tweak/entitlements.plist` | Kept for a later stage; **not used by the M1.5 UI**, nothing is injected. |
| CI | `.github/workflows/build.yml` | `macos-latest` (Xcode 26.6 / iOS 26.5 SDK), unsigned `KRWTweakPOC.ipa`, 4 `Krwtweak-*.dylib` variants, SHA256 files, artifact `KRWTweakPOC-ipa`, Release `main-latest`. |
| Xcode project generator | `_tools/gen_xcodeproj.py` | Generates `KRWEngine.xcodeproj` with only `app/cyanide_minimal*` + `CyanideMinimalApp.swift` + vendored Cyanide stack + resources. |
| Legacy krw-tweak-poc sources (kept, **not compiled**) | `sources/{kaslr,krw}`, old `app/*` (ContentView, EngineModel, cyanide_bridge, engine_*, hosted_overlay, inject_engine, mcp_server, …), `app/remotecall/`, `third_party/H5GG` | Not in the Xcode target; not linked. See `REPORT.md` §14.3. |

## Why one-shot, and why one session per app launch

Source-level findings from the vendored Cyanide beta-7 code (full details and citations in `REPORT.md` §15.2):

- **Holding the Duo general session idle is unsafe.** The session parks SpringBoard's main thread at a `0x401` return trap. Its hold management is `hold budget 12 s` → `release break 3 s × 3` → `hard limit 45 s`; if SpringBoard's main queue does not service the watchdog during those breaks, SpringBoard is still killed (the 21:15 run saw `TARGET_GONE held_s=75.3`). Cyanide only keeps a session open for **live tweaks**, and those enable `krw_duo_general_set_live_pump(YES, 25)` between calls. For a non-live run Cyanide opens the session, does the work, then destroys it (`non-live run complete`); its own Duo `r_*` self-test also does start → calls → `TerminusDuoGeneralSessionStop()` immediately.
- **One Duo session per app process by design.** `TerminusDuoStartWorker()` starts a worker that accepts one connection and then exits, and `gTerminusDuoWorkerUsed` is never reset. After a graceful stop or `GENERAL_LOST`, `TerminusDuoSessionUsedUp()` is true and a second `TerminusDuoGeneralSessionStart` in the same process fails with `Close Cyanide and open it again before the next run`. **Force-quit and reopen the app** to run another test (no device reboot is needed after a clean stop; check `cleanup_requires_reboot=0` in the log).

## Step 2 one-shot tests (each press = Init → op → immediate Stop)

| Button | What it does inside the single short session | Expected PASS |
| --- | --- | --- |
| **2a. Init → Stop (no remote call)** | Opens the SpringBoard Duo session, then calls `TerminusDuoGeneralSessionStop()` immediately. No remote operation at all. | Status `INIT PASS — … no remote call — STOPPED`; log has `GENERAL_READY`, `RC DUO RESTORE verified=1`, `RC DUO HANDLER machine_flags=… restored=1`, `STOP done … duoActive=0 … usedUp=1 requiresReboot=0`, then `POST_STOP_CHECK +30s/+60s … alive=1`. Same-process re-init probe is refused as expected. |
| **2b. Init → getpid (1x) → Stop** | `do_remote_call_stable(5, "getpid", 0…)` once, compares with the session pid, stops. | `getpid=<pid> expected_pid=<pid> match=1 call_ok=1`, then stopped / `alive=1`. |
| **2c. Init → malloc/write/read/free → Stop** | `malloc(0x40)` → `remote_write` 0x5a pattern → `remote_read` → `memcmp` → `free`; stops. | `malloc_ok=1 write_ok=1 read_ok=1 pattern_match=1 free_ok=1`. |
| **2d. Init → sharedApplication/windows → Stop** | `r_class("UIApplication")` → `r_msg2_main(sharedApplication)` → `r_msg2_main(windows)` → `r_msg2_main(count)`; stops. Uses unmodified `remote_objc`. | Non-zero `UIApplication`, `sharedApplication`, `windows`, `window_count > 0`. |
| **2e. Init → UIView setTag:1337 → Stop** | `r_class("UIView")` → `r_msg2_main(alloc)` → `r_msg2_main(init)` → `r_msg2_main(setTag:, 1337)` → `r_msg2(tag)`; stops. | `alloc_ok=1 init_ok=1 setTag_ok=1 tag=1337 tag_ok=1`. The throwaway UIView is intentionally not released off-main. |
| **2f. Init → NSProcessInfo processIdentifier → Stop** | `r_class("NSProcessInfo")` → `r_msg2(processInfo)` → `r_msg2(processIdentifier)`; stops. | `processIdentifier=<SpringBoard pid> match=1`. |

Each button runs on a background queue, and `TerminusDuoGeneralSessionStop()` is called in the same function immediately after the single operation, on both success and failure. `hold_ms` is the time from `TerminusDuoGeneralSessionStart` returning to the stop call; it is logged and shown on screen. No session is left open; there is no separate hold/cleanup button.

## Device test (owner) — do these in order

Use the new build from Release `main-latest` (commit containing this README). Never use the old 08e136c 6-step batch test.

1. Sign & install `KRWTweakPOC.ipa` (bundle id `com.shafuneko.krwtweakpoc`) in ZContainer / LiveContainer.
2. Launch → **1. Run Exploit (Cyanide kernel_session_start)** → wait for `Step 1 OK — READY`.
3. **Press only 2a. Init → Stop (no remote call).** Expected screen summary: `INIT PASS — Init → Stop (no remote call): no remote call — STOPPED (hold … ms, no hold kept; … springboard_pid=37 alive=1). … Duo session consumed (1 per app launch) …`.
   - Leave the app in the foreground for 60–90 s. The log should show `POST_STOP_CHECK +30s … alive=1` and `POST_STOP_CHECK +60s … alive=1` (no respring / SpringBoard stayed alive), and no `TARGET_GONE` / `GENERAL_LOST`.
   - The log also shows `same-process REINIT probe (expected refusal by design): started=0 error=Close Cyanide and open it again before the next run` — that is Cyanide's one-session-per-process design, not a failure. Check `requiresReboot=0` after stop.
   - To confirm re-init works after a clean stop: force-quit the app, reopen it → **1. Run Exploit** → the READY state must come back (if `requiresReboot=1` was logged, reboot the device first and share the log).
4. **Then test 2b**: force-quit, reopen, Run Exploit → READY → press **2b. Init → getpid (1x) → Stop**. Expected: `getpid=37 expected_pid=37 match=1 call_ok=1`, `STOPPED … alive=1`, and keep it open 60 s to see the +30/+60 checks alive=1, no respring.
5. After 2a and 2b PASS, test 2c → 2f the same way: **one test per app launch** (force-quit → reopen → Run Exploit → press one button). Share `Documents/krw-engine.log` (identical copy: `Documents/krw-tweak-inject.log`) from the Files app.
6. If a test fails, share the full `Documents/krw-engine.log`; the failing step and `[duo]`/`[M1]` lines show exactly where it stopped.

## Build

CI runs on `macos-latest` and produces `KRWTweakPOC.ipa` + `KRWTweakPOC.ipa.sha256`, four `Krwtweak-*.dylib` variants + `tweak-dylibs.sha256`, artifact `KRWTweakPOC-ipa` (30 days), and updates Release `main-latest`. Local build commands are unchanged (`python3 _tools/gen_xcodeproj.py`, `bash _tools/build_tweak.sh build/Krwtweak`, `xcodebuild …`).

## Documentation

- `REPORT.md` **§15** — the 37de8ae device log analysis, Cyanide source findings on hold/release and `usedUp`, and this M1.5 one-shot design; **§14** — 「Cyanide beta-7 から取り込んだ範囲」「krw-tweak-poc 側に残したもの」「未検証項目」「次段の手順」. (§1–§13 are historical; §13's `cyanide_compat.m` design is deleted.)
- `vendor/cyanide/README.md` — exact vendored file list, licenses (Cyanide AGPL-3.0; Terminus parts GPL-3.0), verification against `beta-7` commit `43efef8`.
