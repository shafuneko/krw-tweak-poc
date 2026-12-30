# krw-tweak-poc

SpringBoard dylib injection PoC on non-jailbroken iOS 27.2.1 (iPhone 18,3 / 24B156):
**Terminus kernel R/W + Cyanide beta-7 TaskRop RemoteCall → `dlopen(Krwtweak.dylib)` inside SpringBoard**.

- Base: [shafuneko/krw-engine](https://github.com/shafuneko/krw-engine) main (Terminus exploit flow, runtime-resolved Duo layout, worker I/O, overlay/HUD).
- **RemoteCall / Inject Tweak path (current): vendored [Cyanide-terminus](https://github.com/kolbicz/Cyanide-terminus) tag `beta-7`** — `Cyanide/TaskRop/*` + `Cyanide/tweaks/remote_objc.{h,m}` are compiled unmodified and connected to krw-engine's KRW session via `vendor/cyanide/Cyanide/cyanide_compat.m` (see `vendor/cyanide/README.md`, `REPORT.md` §13).
- General RemoteCall session: adapted from [Hvrizxn](https://github.com/nyushagn12/Hvrizxn) `TweakCore` (`TCInjector.m`, `duo_milestone.m` general session) and wired into krw-engine's runtime-resolved layout (no static per-build offset table needed).
- Sandbox escape (optional, for writing to `/private/var/tmp`): Vesper's zero-length sandbox extension technique (`Vendor/Terminus/krw/sandbox_token.m`).
- H5GG GlobalView structure reference only (no H5GG code changed here).

**Target is SpringBoard only. No game process is ever injected, called, or modified.**

## What's in the box

| Piece | Path |
| --- | --- |
| Cyanide beta-7 TaskRop RemoteCall + remote_objc + krw-engine compat | `vendor/cyanide/Cyanide/` |
| Cyanide bridge (RemoteCall Test, function/memory/ObjC bridge, dlopen helper, M3 v11 overlay) | `app/cyanide_bridge.{h,m}` |
| Duo general session (`malloc`/`dlopen`/`dlerror`/`free`, target memory R/W) | `app/remotecall/duo_milestone.{h,m}` |
| Injection engine (placement, sandbox escape, P_PLATFORM, dlopen attempts, dlerror, report log) | `app/inject_engine.{h,m}` |
| Vesper-style zero-length sandbox extension escape | `app/krw_sandbox.{h,m}` |
| Tweak payload (constructor log + 56×56 UIWindow + 1 s timer) | `tweak/Krwtweak.m` |
| Tweak entitlements for the `entitled` variant | `tweak/entitlements.plist` |
| Tweak variant builder (`unsigned` / `adhoc` / `entitled`) | `_tools/build_tweak.sh` |
| CI (unsigned IPA + dylib variants + SHA256 + Release) | `.github/workflows/build.yml` |

## Build

CI (`.github/workflows/build.yml`) runs on `macos-latest` and produces:

- `KRWTweakPOC.ipa` + `KRWTweakPOC.ipa.sha256`
- `Krwtweak-unsigned.dylib` (no `LC_CODE_SIGNATURE`)
- `Krwtweak-adhoc.dylib` (`ldid -S`)
- `Krwtweak-codesign-adhoc.dylib` (`codesign --sign -`, CodeDirectory flag `CS_ADHOC`)
- `Krwtweak-entitled.dylib` (`ldid -S` with `platform-application`, `no-sandbox`, `get-task-allow`, `run-unsigned-code`, `skip-library-validation`)
- `tweak-dylibs.sha256`

Local (macOS + Xcode):

```sh
bash _tools/build_tweak.sh build/Krwtweak
xcodebuild -project KRWEngine.xcodeproj -scheme KRWEngine -configuration Release \
  -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath build CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO clean build
bash _tools/build_tweak.sh --app build/Build/Products/Release-iphoneos/KRWEngine.app
```

## Device test (owner)

1. Sign & install `KRWTweakPOC.ipa` (TrollStore etc.; bundle id `com.shafuneko.krwtweakpoc`).
   It runs inside ZContainer/LiveContainer as well: the RemoteCall/Inject Tweak path is now
   the vendored **Cyanide beta-7 TaskRop RemoteCall** implementation (adapted from Cyanide's
   working QuickLoader path on this device), not the krw-engine Duo general session.
2. Launch the app → **Run Exploit** → wait for READY.
3. **M1 — RemoteCall Test**: press **RemoteCall Test** in the "M1: Cyanide beta-7 TaskRop
   RemoteCall Test" section. It runs `init_remote_call("SpringBoard", false)` → `getpid()` →
   `malloc`/`remote_write`/`remote_read`/`free` → `r_class(UIApplication)` →
   `sharedApplication` → `r_msg2_main(windows)` → `UIView setTag:1337` → `NSProcessInfo
   processIdentifier`, and shows every step/return value both on screen and in
   `Documents/krw-engine.log` / `Documents/krw-tweak-inject.log` (`[M1]` / `[cyanide]`).
4. **M2 — Inject Tweak**: the Inject Tweak section uses this same Cyanide TaskRop session
   (`malloc` + path write + `dlopen(path, RTLD_NOW)` + full `dlerror` readback). The session
   stays open after Inject Tweak; use **Disconnect** or Stop Exploit for
   `destroy_remote_call()`.
5. In "SpringBoard Tweak Injection (PoC)" pick a variant (start with `adhoc`, then `codesign-adhoc`, then `entitled`, then `unsigned`) → **Inject Tweak**.
6. Read the result card + `Documents/krw-tweak-inject.log` (also mirrored to `Documents/krw-engine.log`):
   - each candidate path, `dlopen` return handle, full `dlerror` text and its classification
   - sandbox escape status / P_PLATFORM status
7. On Home / over any app, look for the 56×56 translucent green window at the right edge, y=130, with `KRW-TWEAK` and a `#N` counter incrementing every second.
8. Dylib-side log: `/private/var/tmp/krw-tweak.log` (fallbacks `/var/mobile/krw-tweak.log`, `/var/mobile/Media/krw-tweak.log`, SpringBoard tmp).

MCP alternative: `POST /mcp` → `tools/call` `inject_tweak` with `{variant, sandbox_escape, grant_platform}` and `inject_status`.
MCP Cyanide bridge tools: `cyanide_status`, `cyanide_connect`, `cyanide_disconnect`,
`cyanide_call {name, args, timeout}`, `cyanide_read`, `cyanide_write`,
`cyanide_objc {op: class|sel|nsstr|responds|msg|msg_main}`.

### ZContainer / non-PAC alternative (M3, hidden from Ready UI; MCP remains)

The hosted overlay (cs_blob / OSEntitlements + SBS accessibility window hosting) is deferred
per the M1/M2 scope and removed from the Ready screen; the code and MCP tools remain:

- **Probe** (read-only): dumps `proc → p_textvp → vnode → ubc_info → cs_blob → OSEntitlements H/R`,
  signature XML/DER, `csops` XML, and probes donor processes for
  `com.apple.springboard.accessibility-window-hosting`.
- **Test Hosted Overlay**: borrows a donor's `OSEntitlementsReadOnly` into an aperture-mapped
  page (rewrites this process's `OSEntitlements->readOnly` pointer `H+0x10`), then creates an
  in-process `KRWHostedWindow` (windowLevel 10000010) and calls
  `SBSAccessibilityWindowHostingController registerWindowWithContextID:atLevel:` with its
  `_contextId`. Check whether the green "KRW HOSTED OVERLAY" panel appears above Home/other apps.
- **Stop** hides the window; `Stop Exploit` / app termination restores `H+0x10` and unmaps the
  fake page.

MCP: `entitlement_probe`, `hosted_overlay_test {borrow_entitlements, donor, grant_platform}`,
`hosted_overlay_stop`, `hosted_overlay_status`.
Details and 24B156 kernel/AMFI analysis: `REPORT.md` §11–§12.

## Full report

See [REPORT.md](REPORT.md) for implementation details, signing/AMFI analysis, sandbox escape offsets, unverified items, and next steps if `dlopen` is rejected by code signing.
