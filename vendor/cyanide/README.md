# Vendored Cyanide beta-7 TaskRop / RemoteCall / remote_objc

Source: https://github.com/kolbicz/Cyanide-terminus tag `beta-7`
(commit `43efef8`, "Beta 7: sideload source entry", 2026-12-29).
License: GPL-3.0 (see `LICENSE`; release notes in `BETA7_RELEASE_NOTES.md`).
Cyanide's Terminus-derived files remain under GPL-3.0 per their upstream
headers. krw-tweak-poc itself is GPL-3.0.

## Files copied unmodified from beta-7

- `Cyanide/TaskRop/{RemoteCall,Exception,PAC,Thread,VM,MigFilterBypassThread}.{h,m}`
  — Cyanide's TaskRop RemoteCall implementation (exception-port synthetic worker
  thread / EXC_GUARD hijack, no local PACIA dependency for SpringBoard state
  conversion) that works on iPhone18,3 / 24B156 / iOS 27.2.1 inside
  ZContainer/LiveContainer non-PAC processes (proven with QuickLoader +
  overlay-poc.js v11).
- `Cyanide/tweaks/{remote_objc.h,remote_objc.m}` — the Objective-C bridge used
  by QuickLoader (`r_class`, `r_sel`, `r_msg2`, `r_msg2_main`, `r_nsstr_retained`,
  `r_responds`, `r_dlsym_call`, memory read/write, `RemoteCallSession`).
- `Cyanide/LogTextView.h`, `Cyanide/VPhoneDebug.h` — upstream headers.
- `Cyanide/kexploit/{krw,offsets,kutils,ksafe,kernel_session,terminus_backend,
  terminus_a13_legacy,persistence,xpaci}.h` — upstream interfaces (declarations
  only; implementations are replaced by `cyanide_compat.m`).
- `Cyanide/terminus/sources/krw/rc_layout.h` — upstream RemoteCall layout
  interface (the RCDemo* symbols are provided by krw-engine's
  `app/demo_target.m`, which resolves the same runtime layout).

## krw-tweak-poc adapter files (new, not from Cyanide)

- `Cyanide/cyanide_compat.m` — maps Cyanide's kernel layer (kread/kwrite,
  kutils, ksafe stubs, offsets, kernel_session, terminus_backend, persistence,
  A13 legacy/Duo stubs) onto krw-engine's already-active Terminus KRW session
  (`krw_is_ready`, `krw_kreadbuf`, `krw_kwritebuf`, `krw_kmax64`,
  `krw_kwrite64_exact`, `krw_pid_hash_descriptor`) and krw-engine's
  runtime-resolved `RCDemoLayout`. Offset defaults are the 24B156 / 42-bit
  xnu-13432 wide-VA values, overridden by `RCDemoCurrentLayout()` at runtime.
  Duo general-session symbols already exported by krw-engine
  (`krw_duo_general_session_stop/_active/_pid/_generation/_call_name/_read/
  _write`) are intentionally not redefined here.
- `Cyanide/terminus/sources/krw/duo_milestone.h` — minimal compat declaration
  surface (only symbols referenced by the vendored TaskRop/remote_objc TUs).
- `Cyanide/utils/process.h` — minimal compat declaration surface
  (`procmgr_task_thread_count_offset` only; returns -1/uncalibrated).
- `app/cyanide_bridge.{h,m}` — app-level wrapper: session init/disconnect,
  generic function/memory/ObjC bridge, `KRECyanideDlopenPath` for Inject Tweak,
  and a native equivalent of QuickLoader `overlay-poc.js` v11 (M3, not exposed
  in the M1/M2 UI).
