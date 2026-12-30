# krw-tweak-poc — Cyanide beta-7 minimal M1.5 (SpringBoard RemoteCall one-shot tests)

Minimal verification harness that takes **Cyanide beta-7 (tag `beta-7`, commit `43efef8`) whole** and runs Cyanide's own Terminus/KRW exploit path plus its RemoteCall session **unmodified**, against **SpringBoard only**.

Target device: iPhone18,3 / iOS 27.2.1 (24B156) / ZContainer (LiveContainer).
**No game process is ever targeted, called, or modified.** RemoteCall is pinned to `"SpringBoard"` only.

**Status:** the 37de8ae device run proved M1 init PASS with Cyanide's Duo general session (`GENERAL_READY pid=37`, no-ptrauth fallback). That build **left the session open (held) without the live main-loop pump**; the device became very heavy/frozen because SpringBoard's main thread was parked and only got 3 s breaks in every 15 s (`release-run-loop`), and the owner turned the screen off with the power button, which produced `TARGET_GONE held_s=75.3` (not a SpringBoard crash). Cyanide's own SettingsViewController enables **`remote_call_set_live_main_loop_pump(true, 25)`** while a local Duo session is open so SpringBoard's main run loop runs in 25 ms slices between remote calls. This M1.5b build does the same: **right after `TerminusDuoGeneralSessionStartWithLogger` succeeds it calls `remote_call_set_live_main_loop_pump(true, 25)`, runs at most one operation, then turns the pump off and immediately calls `TerminusDuoGeneralSessionStop()`**. There is also an optional 20 s pump-hold responsiveness test (2g).

**Device results:** on 057edfc the owner confirmed **2a (Init → Stop only) and 2b (getpid 1x) both PASS on the real device**, with no heaviness, freeze, or TARGET_GONE. This build adds **2h (run 2c–2f in one session)** and **M2 Inject Tweak (all 4 Krwtweak dylib variants in one session)**.

## What's in the box

| Piece | Path | Notes |
| --- | --- | --- |
| Cyanide beta-7 kexploit + Terminus/KRW + TaskRop + remote_objc | `vendor/cyanide/Cyanide/` | **112 files copied unmodified** from tag `beta-7` (commit `43efef8`): `kexploit/*`, `TaskRop/*`, `tweaks/remote_objc.{h,m}`, `terminus/sources/{krw,kaslr}`, `terminus/resources/*.hwx`, Terminus third_party/libgrabkernel2 + partial, `LogTextView.h`, `VPhoneDebug.h`, `utils/*`. No `cyanide_compat.m`; no krw-engine KRW/layout code is compiled or linked. See `vendor/cyanide/README.md`. |
| Minimal app UI | `app/CyanideMinimalApp.swift` | **Run Exploit** → READY → one-shot tests 2a–2f, optional 2g 20 s live-pump hold test, **2h 2c–2f batch in one session**, and **M2 Inject Tweak (all 4 variants in one session)**. Each press consumes the single Duo session of this app launch; the UI then disables the test buttons and tells the owner to force-quit and reopen. |
| App bridge | `app/cyanide_minimal_bridge.{h,m}` | Step 1: Cyanide's `kernel_session_start()`. Step 2 one-shot functions: open session (Duo general session on this target, TaskRop `init_remote_call("SpringBoard", false)` fallback), **immediately enable `remote_call_set_live_main_loop_pump(true, 25)`**, run ≤1 operation, **disable pump and immediately stop**, log hold time / lifecycle / result; automatic same-process re-init refusal probe; +30 s/+60 s `POST_STOP_CHECK` for SpringBoard pid liveness. |
| Durable log layer | `app/cyanide_minimal_log.m` | Implements Cyanide's `LogTextView.h` surface. Every line is `open(O_APPEND)` + `write(2)` + `fsync(2)` immediately to `Documents/krw-engine.log` and `Documents/krw-tweak-inject.log`, mirrored to stderr and the on-screen view. Survives panic/reboot. |
| Kernel templates | `resources/*.hwx` | 11 Cyanide templates + extra legacy `zero_s9_template.hwx` (unused by Cyanide's `target.m`). |
| Tweak dylib builder | `_tools/build_tweak.sh`, `tweak/Krwtweak.m`, `tweak/entitlements.plist` | Kept for a later stage; **not used by the M1.5 UI**, nothing is injected. |
| CI | `.github/workflows/build.yml` | `macos-latest` (Xcode 26.6 / iOS 26.5 SDK), unsigned `KRWTweakPOC.ipa`, 4 `Krwtweak-*.dylib` variants, SHA256 files, artifact `KRWTweakPOC-ipa`, Release `main-latest`. |
| Xcode project generator | `_tools/gen_xcodeproj.py` | Generates `KRWEngine.xcodeproj` with only `app/cyanide_minimal*` + `CyanideMinimalApp.swift` + vendored Cyanide stack + resources. |
| Legacy krw-tweak-poc sources (kept, **not compiled**) | `sources/{kaslr,krw}`, old `app/*` (ContentView, EngineModel, cyanide_bridge, engine_*, hosted_overlay, inject_engine, mcp_server, …), `app/remotecall/`, `third_party/H5GG` | Not in the Xcode target; not linked. See `REPORT.md` §14.3. |

## Why the live pump, and why one session per app launch

Source-level findings from the vendored Cyanide beta-7 code (full details and citations in `REPORT.md` §15.2 and §16):

- **The Duo general session parks SpringBoard's main thread, so it needs the live main-loop pump while it is open.** Without the pump, the session only gets its hold-management breaks (`hold budget 12 s` → `release break 3 s × 3` → `hard limit 45 s`), which made the device extremely heavy/frozen in the 21:15 run. Cyanide's `settings_terminus_live_pump_refresh()` calls `remote_call_set_live_main_loop_pump(needed, 25)` (→ `krw_duo_general_set_live_pump`), and the session loop runs SpringBoard's main run loop in 25–200 ms slices between remote calls while a live tweak holds the session. This build enables the same pump **immediately after init** and disables it right before `TerminusDuoGeneralSessionStop()`.
- **Still stop the session immediately after the test.** Cyanide's non-live run opens the session, does the work, then destroys it (`non-live run complete`); its own Duo `r_*` self-test also does start → calls → `TerminusDuoGeneralSessionStop()` immediately. Our one-shot tests do the same, so the pump is on only for the short window of the test (or the optional 20 s 2g responsiveness check) and the session is never left open after the result.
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
| **2g. Init → live pump hold 20s → Stop** (optional, after 2a/2b PASS) | Opens the session, pump ON (25 ms slices), holds 20 s with 5 s progress logs, pump OFF, stops. | `LIVE_PUMP_HOLD t=5/20 … alive=1` … `t=20/20`, `RC DUO GENERAL_PUMP slices=… early=…` (slices > 0), then stopped / `alive=1`; the device should stay light during the 20 s. |
| **2h. Run 2c–2f in ONE session → Stop** | Opens the session once (pump ON) and runs, in order: `getpid` → `malloc(0x40)`/`remote_write`/`remote_read`/`free` → `UIApplication` `sharedApplication`/`windows`/`count`/`isKindOfClass:`/`firstObject` → `UIView alloc/init/setTag:1337/tag/release` → `NSProcessInfo processInfo/processIdentifier`, logging each step's return; pump OFF and stop immediately after (always, even on failure). | `[M1] batch step=1/5 … 5/5 … ok=1`; status `INIT PASS — 2c–2f batch … batch getpid=1 memory=1 app_windows=1 view_setTag=1 processInfo=1 — STOPPED …`. |

## M2 — Inject Tweak via Cyanide Duo general session (one session, 4 variants)

Button **M2. Inject Tweak (4 variants, one session)** does:

1. **Placement before the session** (keeps the held SpringBoard window short): calls Cyanide's vendored **`terminus_sbx_escape()`** (`vendor/cyanide/Cyanide/kexploit/terminus_sbx.m`, unmodified; uses Cyanide's own Terminus backend KRW, **not** krw-engine's old `krw_sandbox`/`KRESandboxEscape`), then copies the four bundled dylibs `Krwtweak-{adhoc,codesign-adhoc,entitled,unsigned}.dylib` into `/private/var/tmp/krwtweak-poc/`, `/private/var/mobile/Media/krwtweak-poc/`, `<app Documents>/krwtweak/`, and `/private/var/mobile/Library/Caches/krwtweak-poc/` where writable, chmod 0644. Each placement attempt and failure reason is logged (`[M2] placed …` / `[M2] placement failed …`).
2. **One Duo general session** (`TerminusDuoGeneralSessionStartWithLogger` → `remote_call_set_live_main_loop_pump(true, 25)`): no krw-engine Duo implementation is used.
3. For each variant in the order **adhoc → codesign-adhoc → entitled → unsigned**, and for each placed path of that variant: clear `dlerror`, `malloc` the path length in SpringBoard, `remote_write` the path, `remote_read` readback check, **`dlopen(path, RTLD_NOW)`** via Cyanide's unmodified `r_dlsym_call()` (remote_objc), and on failure `dlerror` + full string readback + classification. It frees the path buffer and moves on; the first successful `dlopen` breaks out and logs `dlopen SUCCESS ... handle=...`.
4. **Pump OFF → `TerminusDuoGeneralSessionStop()` immediately** (always, even if every variant failed), followed by the +30 s/+60 s `POST_STOP_CHECK` and same-process re-init refusal probe.

On success the dylib constructor runs in SpringBoard: look for the **56×56 translucent green `KRW-TWEAK` window with a 1-second counter** at the right edge (y=130) over Home/other apps; its log goes to `/private/var/tmp/krw-tweak.log` (fallbacks `/var/mobile/krw-tweak.log`, `/var/mobile/Media/krw-tweak.log`, SpringBoard tmp). Every `dlopen` return, tried path, and full `dlerror` text is in `Documents/krw-engine.log` / `Documents/krw-tweak-inject.log`.

Each button runs on a background queue: right after init it calls `remote_call_set_live_main_loop_pump(true, 25)` (logged as `[M1] live_main_loop_pump=on slice_ms=25`), then runs the single operation, then calls `remote_call_set_live_main_loop_pump(false, 25)` (`[M1] live_main_loop_pump=off requested`) and `TerminusDuoGeneralSessionStop()` in the same function, on both success and failure. `hold_ms` is the time from `TerminusDuoGeneralSessionStart` returning to the stop call; it is logged and shown on screen. No session is left open after the result.

## Device test (owner) — do these in order

Use the new build from Release `main-latest` (commit containing this README). Never use the old 08e136c 6-step batch test.

1. Sign & install `KRWTweakPOC.ipa` (bundle id `com.shafuneko.krwtweakpoc`) in ZContainer / LiveContainer.
2. Launch → **1. Run Exploit (Cyanide kernel_session_start)** → wait for `Step 1 OK — READY`.
3. **Press only 2a. Init → Stop (no remote call).** Expected screen summary: `INIT PASS — Init → Stop (no remote call): no remote call — STOPPED (pump ON 25 ms → OFF before stop; hold … ms, no hold kept; … springboard_pid=37 alive=1). … Duo session consumed (1 per app launch) …`.
   - Leave the app in the foreground for 60–90 s. The log should show `POST_STOP_CHECK +30s … alive=1` and `POST_STOP_CHECK +60s … alive=1` (no respring / SpringBoard stayed alive), and no `TARGET_GONE` / `GENERAL_LOST`.
   - The log also shows `same-process REINIT probe (expected refusal by design): started=0 error=Close Cyanide and open it again before the next run` — that is Cyanide's one-session-per-process design, not a failure. Check `requiresReboot=0` after stop.
   - To confirm re-init works after a clean stop: force-quit the app, reopen it → **1. Run Exploit** → the READY state must come back (if `requiresReboot=1` was logged, reboot the device first and share the log).
4. **Then test 2b**: force-quit, reopen, Run Exploit → READY → press **2b. Init → getpid (1x) → Stop**. Expected: `getpid=37 expected_pid=37 match=1 call_ok=1`, `STOPPED … alive=1`, and keep it open 60 s to see the +30/+60 checks alive=1, no respring.
5. After 2a and 2b PASS, test 2c → 2f the same way: **one test per app launch** (force-quit → reopen → Run Exploit → press one button). Share `Documents/krw-engine.log` (identical copy: `Documents/krw-tweak-inject.log`) from the Files app.
6. Optional responsiveness check: after 2a/2b PASS, run **2g. Init → live pump hold 20s → Stop** (one launch, keep the app foreground). The device should stay light while the session is held; the log shows `LIVE_PUMP_HOLD t=5/20 … t=20/20`, `RC DUO GENERAL_PUMP slices=…`, then `STOP done … usedUp=1 requiresReboot=0` and `POST_STOP_CHECK +30/+60 alive=1`.
7. Run **2h. Run 2c–2f in ONE session** (one launch: force-quit → reopen → Run Exploit → READY → press 2h). Check `[M1] batch step=1/5 … 5/5` and the status summary; the log has every return value. Share the log if any step fails.
8. Run **M2. Inject Tweak (4 variants, one session)** (one launch: force-quit → reopen → Run Exploit → READY → press M2). The log shows `[M2] terminus_sbx_escape=…`, `[M2] placed …`, `[M2] dlopen attempt …`, `dlopen(path, RTLD_NOW) … return=…`, `dlerror …`, and `dlopen SUCCESS/FAILED`. Then go Home and look for the **KRW-TWEAK 56×56 window (1 s counter)**; share `Documents/krw-engine.log` and, if load succeeded, `/private/var/tmp/krw-tweak.log`.
9. If a test fails, share the full `Documents/krw-engine.log`; the failing step and `[duo]`/`[M1]`/`[M2]` lines show exactly where it stopped.

## Build

CI runs on `macos-latest` by default (Xcode 26.6 / iOS 26.5 SDK) and produces `KRWTweakPOC.ipa` + `KRWTweakPOC.ipa.sha256`, four `Krwtweak-*.dylib` variants + `tweak-dylibs.sha256`, artifact `KRWTweakPOC-ipa` (30 days), and updates Release `main-latest`. When the arm64 `macos-latest` queue is saturated, a manual `workflow_dispatch` can pass `runner=macos-15-intel` (same workflow, same Release update); on Intel the dylib variants use the existing codesign fallback because `brew install ldid` would build OpenSSL from source (skipped by `_tools/build_tweak.sh` on non-arm64). Local build commands are unchanged (`python3 _tools/gen_xcodeproj.py`, `bash _tools/build_tweak.sh build/Krwtweak`, `xcodebuild …`).

## Documentation

- `REPORT.md` **§17** — M1.5c (2c–2f one-session batch) and M2 Inject Tweak via Cyanide Duo general session (placement with `terminus_sbx_escape`, 4-variant dlopen, dlerror classification); **§16** — the live main-loop pump fix; **§15** — the 37de8ae device log analysis, Cyanide source findings on hold/release and `usedUp`, and the one-shot design; **§14** — 「Cyanide beta-7 から取り込んだ範囲」「krw-tweak-poc 側に残したもの」「未検証項目」「次段の手順」. (§1–§13 are historical; §13's `cyanide_compat.m` design is deleted.)
- `vendor/cyanide/README.md` — exact vendored file list, licenses (Cyanide AGPL-3.0; Terminus parts GPL-3.0), verification against `beta-7` commit `43efef8`.
