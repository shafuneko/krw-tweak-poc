# Vendored Cyanide beta-7 — full kexploit / Terminus KRW + TaskRop RemoteCall + remote_objc

Source: https://github.com/kolbicz/Cyanide-terminus tag `beta-7`
(commit `43efef8`, "Beta 7: sideload source entry", 2026-12-29).

## Licenses (kept from upstream, unmodified)

- **Cyanide application / `kexploit` / `TaskRop` / `tweaks` code: AGPL-3.0.**
  `LICENSE` is copied unchanged from upstream (`LICENSE` at commit `43efef8`,
  GNU Affero General Public License v3); `BETA7_RELEASE_NOTES.md` is upstream's
  `RELEASE_NOTES_BETA_7.md` (renamed only).
- **Terminus-derived code: GPL-3.0.** `Cyanide/terminus/LICENSE-Terminus-GPL-3.0.txt`,
  `NOTICE-Terminus.txt` and `PROVENANCE.txt` are Cyanide's upstream copies
  (upstream Terminus commit `ab98ffe002422df52f26d3480f6e839ac982f51f`).
  Cyanide marks the Terminus-derived parts (including `TaskRop/RemoteCall.m`,
  `Thread.m`, `VM.m` and `kexploit/kutils.m`) as remaining under GPL-3.0 in
  `PROVENANCE.txt`.
- This repository (krw-tweak-poc) is GPL-3.0 (`../../LICENSE.txt`).
  Redistribution of this directory must comply with AGPL-3.0 and GPL-3.0.

## Files copied unmodified from beta-7 / `43efef8`

All **112 files** under `Cyanide/` are byte-identical to the upstream tag
`beta-7` tree (verified by SHA-256 against the GitHub tarball with line endings
normalized; the worktree may show CRLF because of `core.autocrlf=true` on
Windows). Nothing in this directory is patched or replaced.

| Upstream directory | Files | Contents |
| --- | --- | --- |
| `Cyanide/kexploit/` | 30 | `terminus_backend.{h,m}` (Terminus backend init/ready/helper protocol), `offsets.{h,m}` (27 / 24B156 offsets, `gKernelUsesMTE`, `device_has_mte`, `offsets_init`), `krw.{h,m}`, `kutils.{h,m}` (MTE-aware `kutils_decode_kernel_ptr`, `kread64`/`kwrite64`, `proc_*`), `ksafe.{h,m}`, `kernel_session.{h,m}` (`kernel_session_start`), `terminus_duo_selftest.{h,m}` (`TerminusDuoRemoteCallSupported`, `TerminusDuoGeneralSessionStart*`, `TerminusDynamicLayoutSelfTest`), `terminus_a13_legacy.{h,m}`, `terminus_prober.{h,m}`, `terminus_sbx.{h,m}`, `terminus_proc_lookup.h`, `terminus_beta_build.h`, `machine_info.h`, `os_version_gate.h`, `persistence.{h,m}`, `vnode.{h,m}`, `apfs_fsnode.h`, `xpaci.h` |
| `Cyanide/TaskRop/` | 12 | `RemoteCall.{h,m}` (`init_remote_call`, `destroy_remote_call`, `do_remote_call_stable`, `remote_read`/`remote_write`, Duo session hooks), `Exception.{h,m}`, `PAC.{h,m}`, `Thread.{h,m}`, `VM.{h,m}`, `MigFilterBypassThread.{h,m}` |
| `Cyanide/tweaks/` | 2 | `remote_objc.{h,m}` — the QuickLoader JS bridge (`r_class`, `r_sel`, `r_msg2`, `r_msg2_main`, `r_nsstr_retained`, `r_responds`, memory helpers) |
| `Cyanide/terminus/sources/krw/` | 31 | `krw.m`, `krw_ane_read.m`, `krw_ane_write.m`, `krw_api.m`, `krw_bulk.m`, `krw_private.m`, `krw_socket.m`, `krw_util.m`, `transport.m`, `target.m`, `target_profile.m`, `hwx_layout.m`, `rc_layout.m`, `duo_milestone.m`, `duo_worker_io.m`, `offsets_24a94425.h`, `kernel_manifest.h`, headers |
| `Cyanide/terminus/sources/kaslr/` | 7 | `kaslr_slide.c`, `kernel_layout.c`, `leak.c`, headers |
| `Cyanide/terminus/resources/` | 11 | `read_h12/h13/s6/s9/template.hwx`, `write_exact6/max_template.hwx`, `zero_h12/h18/s6/template.hwx` (upstream Cyanide excludes `zero_s9`) |
| `Cyanide/terminus/third_party/` | 11 | `libgrabkernel2` (7: include/src/LICENSE) and `partial` (4: include/src/LICENSE) |
| `Cyanide/` headers + `utils/` | 4 | `LogTextView.h` (logging surface implemented app-side), `VPhoneDebug.h`, `utils/process.h`, `utils/sandbox.h` |
| `Cyanide/terminus/` docs/licenses | 4 | `LICENSE-Terminus-GPL-3.0.txt`, `NOTICE-Terminus.txt`, `PROVENANCE.txt`, `README-terminus.md` |

Also copied unmodified from the GitHub repository root: `LICENSE`,
`BETA7_RELEASE_NOTES.md` (upstream `RELEASE_NOTES_BETA_7.md`).

## Not vendored from Cyanide

- Cyanide's app/UI and unrelated features: `SettingsViewController.m`,
  `AppDelegate`, installer, file browser, process viewer and all other
  `Cyanide/tweaks/*` (including `QuickLoader.m`; only `remote_objc` is needed
  for the native equivalent of the QuickLoader calls).
- The launchd persistent helper installer (`terminus_backend_install_helper_with_handoff()`).
  `terminus_backend.m` references it only from
  `terminus_backend_transition_to_helper()`; the minimal app provides a no-op
  stub in `app/cyanide_minimal_bridge.m` that logs and returns `false`, so the
  Duo SpringBoard session always runs locally in the app process (the same
  local path Cyanide uses when no helper is installed).
- `zero_s9_template.hwx`: upstream Cyanide already excludes it
  (`PROVENANCE.txt`); the app bundle still has the extra legacy copy under
  `resources/`, which Cyanide's `target.m` does not reference.

## krw-tweak-poc adapter files (new, not from Cyanide)

- `app/cyanide_minimal.h`, `app/cyanide_minimal_bridge.m` — Step 1
  `kernel_session_start()`; Step 2 RemoteCall session init only for
  SpringBoard (Cyanide's Duo general session when supported, TaskRop
  `init_remote_call("SpringBoard", false)` fallback); stop/status; logs
  pre/post offsets + `gKernelUsesMTE` + target pid.
- `app/cyanide_minimal_log.m` — implements Cyanide's `LogTextView.h` logging
  API (`log_write`, `log_write_raw_no_timestamp`, `log_user`, `printf` macro
  targets, session/flush helpers, `cyanide_build_stamp`) and fsyncs every line
  to `Documents/krw-engine.log` and `Documents/krw-tweak-inject.log`. Also
  provides `procmgr_task_thread_count_offset()` (returns -1; RemoteCall.m
  diagnostic only).
- `app/CyanideMinimalApp.swift` — minimal SwiftUI UI (Run Exploit →
  RemoteCall Init Test; cleanup button only after init success).
- `app/cyanide_minimal_bridge.m` does not replace any Cyanide KRW primitives,
  offsets, layout or MTE logic. `vendor/cyanide/Cyanide/cyanide_compat.m`
  (the old krw-engine adapter) has been removed and does not exist.
