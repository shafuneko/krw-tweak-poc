# krw-tweak-poc — `hosted-overlay` branch (C route)

C route PoC on non-jailbroken iOS 27.2.1 (iPhone 18,3 / 24B156), ZContainer (LiveContainer):
**Terminus kernel R/W → borrow a donor's `OSEntitlementsReadOnly` → host this app's own
`UIWindow` over SpringBoard via `SBSAccessibilityWindowHostingController`**.

- No Duo RemoteCall, no PAC/TaskRop, no dylib injection, no `dlopen` into SpringBoard.
- Base commit: `cceb10c` (old hosted-overlay PoC), branch `hosted-overlay` (do not mix with
  current `main`, which is the Cyanide M1/M2 RemoteCall line).
- The in-process `UIWindow` (windowLevel `10000010`) contains a bright 56×56 panel
  (`KRW / #N / T0`): `#N` increments every second, `T0` increments on tap when Interactive
  is ON. Keep-alive uses background audio (`UIBackgroundModes: audio`).

## What's in the box

| Piece | Path |
| --- | --- |
| Entitlement probe / borrow / restore, hosted window, fsync-per-line log | `app/hosted_overlay.{h,m}` |
| UI: Run Exploit → Probe → Borrow → Hosted Overlay Test → Stop / Restore | `app/ContentView.swift`, `app/EngineModel.swift` |
| MCP tools (`entitlement_probe`, `entitlement_borrow`, `entitlement_restore`, `hosted_overlay_*`) | `app/mcp_server.m` |
| CI (unsigned IPA + dylibs + SHA256 + Release `hosted-overlay-latest`) | `.github/workflows/build.yml` |
| Legacy Duo RemoteCall injection code (collapsed "Legacy" section; not used by C route) | `app/inject_engine.{h,m}`, `app/remotecall/*` |

## Build / install

CI runs on `macos-latest` (workflow_dispatch also accepts `runner=macos-15-intel` as fallback)
for pushes to `hosted-overlay` and publishes:

- Release tag **`hosted-overlay-latest`**: `KRWTweakPOC.ipa`, `KRWTweakPOC.ipa.sha256`,
  dylib variants + `tweak-dylibs.sha256`; also uploaded as the `KRWTweakPOC-ipa` artifact
  (30 days) on every run.
- Unsigned IPA, bundle id `com.shafuneko.krwtweakpoc`, version `1.1 (2)`.

Local build (macOS + Xcode) is the same as CI:

```sh
bash _tools/build_tweak.sh build/Krwtweak
xcodebuild -project KRWEngine.xcodeproj -scheme KRWEngine -configuration Release \
  -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath build CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO clean build
bash _tools/build_tweak.sh --app build/Build/Products/Release-iphoneos/KRWEngine.app
```

## Device test procedure (owner, C route only)

Prep: enable **Settings → Accessibility → Touch → AssistiveTouch** so `assistivetouchd` is
resident. (If no donor is found, the log lists every donor probed and the candidate list;
you can also type a donor name such as `assistivetouchd` / `AccessibilityUIServer` /
`SpringBoard` in the Donor field.)

1. Install `KRWTweakPOC.ipa` (TrollStore etc.) and launch the app.
2. **Run Exploit** → wait for READY. (No RemoteCall / Inject Tweak button is used in this build;
   the legacy section is collapsed and the floating H5GG overlay is forced OFF.)
3. **1. Entitlement Probe** (read-only). Check `Documents/krw-hosted.log` for:
   - `proc → p_textvp → vnode → ubc_info → cs_blob` chain and offsets
   - `cs_blob` field offsets, `OSEntitlements H/R`, `H+0x10` raw, `R` layout/owner,
     DER/XML blob extraction and `entitlement_keys` summary
   - donor probes (`assistivetouchd`, `AccessibilityUIServer`, `axassetsd`, `SpringBoard`,
     `backboardd`, `Preferences`) with `hasKey` / `csopsKey` / key summary
   - live `csops(CS_OPS_ENTITLEMENTS_BLOB)` XML for self.
4. **2. Borrow Entitlements** (Donor blank = auto; or type a donor name):
   - chooses a running donor whose entitlements contain
     `com.apple.springboard.accessibility-window-hosting`
   - copies the donor `OSEntitlementsReadOnly` (0xF0 bytes) into an `mmap` user page,
     rewrites `R+0x00 owner` to self `H`, obtains the physical-aperture alias, logs
     `kwrite #1: addr/old/new` and readback, points self `H+0x10` at the alias
   - verifies with `csops` XML that `com.apple.springboard.accessibility-window-hosting`
     is present; verifies the app did not crash
   - no read-only kernel zone (`cs_blob` / `amfi.OSEntitlements`) is written.
5. **3. Hosted Overlay Test**: creates a `KRWHostedWindow` (windowLevel `10000010`,
   `_isSystemWindow`, `_isWindowServerHostingManaged=NO`, `_ignoreHitTest` pass-through),
   gets `_contextId` via NSInvocation, calls
   `SBSAccessibilityWindowHostingController registerWindowWithContextID:atLevel:`.
   - Press Home (or open another app): look for the bright green 56×56 panel at the right
     edge, y≈150, showing `KRW / #N / T0` with `#N` incrementing every second.
   - Check smoothness / battery / device load; the window is rendered by this app's process
     (no RemoteCall, no PAC, no SpringBoard main-thread park).
   - Background survival: leave the app (Home) with keep-alive ON (default) and confirm the
     panel stays visible / counter keeps running. `Documents/krw-engine.log` gets
     `[keepalive] background: ... hostedVisible=1 hostedCtx=...`.
   - Touch (optional): turn **Interactive** ON *before* Hosted Overlay Test
     (`_ignoresHitTest=NO`), then tap the panel; `T0` should increment and the panel flashes
     yellow. Default OFF is touch pass-through like TrollSpeed.
   - `P_PLATFORM` is an optional experimental toggle (granted via `p_flag |= 0x80000000`).
6. **Stop (hide window)** sends `unregisterWindowWithContextID:` and hides the window while
   keeping the borrowed entitlement. **Restore Entitlements** writes the original `H+0x10`
   back (`kwrite #2`), unmaps the fake page, and verifies `csops` no longer reports the
   hosting key. `Stop / クリーンアップ` and app termination do Stop then Restore automatically
   before `krw_deinit`.

Logs:
- `Documents/krw-hosted.log` — every hosted line is appended and **fsynced individually**
  (`O_APPEND` + `write` + `fsync`); contains all offsets, H/R/owner, `kwrite` old/new/readback
  and `csops` XML before/after. Mirrored to the on-screen Log card and `Documents/krw-engine.log`.
- `Documents/krw-engine.log` — general engine/keepalive log.

MCP alternative: `POST /mcp` → `tools/call` `entitlement_probe`, `entitlement_borrow {donor}`,
`entitlement_restore`, `hosted_overlay_test {borrow_entitlements, donor, grant_platform, interactive}`,
`hosted_overlay_stop`, `hosted_overlay_status`.

## Unverified / known caveats

- Real-device results on iPhone18,3 / iOS 27.2.1 (24B156) in ZContainer are **not yet verified**:
  - whether `cs_blob` / `OSEntitlements` offsets resolve as expected (Probe log),
  - whether `H+0x10` redirect survives AMFI checks and `csops` XML shows the hosting key,
  - whether SpringBoard accepts the registration and composites the hosted window over Home /
    other apps,
  - whether the background-audio keep-alive keeps the hosted window alive while backgrounded,
  - whether touch works with Interactive ON without blocking other touches,
  - whether `P_PLATFORM` or additional donor entitlements are needed.
- Donor must be running and alive while patched (the copied ReadOnly object points to the
  donor's DER/identity memory). AssistiveTouch ON keeps `assistivetouchd` resident.
- Borrowing copies the donor's full entitlement set (not just the hosting key); the log prints
  which relevant TrollSpeed-style keys the donor carries.

## Legacy (not used on this branch)

The previous line (`main`, commits after `cceb10c`) injects `Krwtweak.dylib` into SpringBoard
through Duo RemoteCall (`dlopen` was rejected by AMFI with
`mapping process is a platform binary, but mapped file is not`). The code/UI remains in the
collapsed "Legacy" section and in `app/inject_engine.*` / `app/remotecall/*` for reference,
but this build does not trigger RemoteCall automatically. See `REPORT.md` §12 for the
24B156 kernel/AMFI analysis.
