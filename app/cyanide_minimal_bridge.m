// cyanide_minimal_bridge.m
//
// M0/M1 minimal test harness for the fully vendored Cyanide beta-7 stack:
//   1. kernel_session_start()  — Cyanide's own Terminus offsets / krw_init /
//      target_profile / kaslr / kutils / ksafe path (krw-engine is NOT linked).
//   2. init_remote_call("SpringBoard", false) — init only; no getpid, no objc.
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
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/krw.h"
#import "../vendor/cyanide/Cyanide/terminus/sources/krw/duo_milestone.h"
#import "../vendor/cyanide/Cyanide/TaskRop/RemoteCall.h"

#import <Foundation/Foundation.h>
#import <stdio.h>
#import <string.h>
#import <sys/sysctl.h>
#import <unistd.h>

static NSString *KRECyanideHex(uint64_t value) {
    return [NSString stringWithFormat:@"0x%016llx", value];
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

// Cyanide defines this in its SettingsViewController (launchd persistent-helper
// install path). The minimal M1 build never installs a helper; terminus_backend.m
// only references it from terminus_backend_transition_to_helper(), which is not
// used by kernel_session_start()/init_remote_call().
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

NSDictionary<NSString *, id> *KRECyanideMinimalRemoteCallInitOnly(void) {
    KRECyanideMinimalLogLine(@"[M1] === Cyanide RemoteCall session init only begin (NO getpid / NO objc_msgSend) ===");
    if (!kernel_session_ready()) {
        KRECyanideMinimalLogLine(@"[M1] refused: kernel_session_ready()=0; run Step 1 (kernel_session_start) first");
        return @{@"ok": @NO, @"rc": @(-1),
            @"error": @"kernel_session_ready() is false", @"init_only": @YES};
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

    if (duoSupported) {
        // This is what Cyanide beta-7's SettingsViewController does on
        // iPhone18,3 / 24B156 (42-bit Duo target): open Terminus's general
        // SpringBoard session (krw_duo_general_session_start), not the TaskRop
        // init_remote_call fallback. Init only: no remote function is called.
        KRECyanideMinimalLogLine(@"[M1] path=terminus-duo-general-session (Cyanide beta-7 working path for this target; raw init_remote_call(TaskRop) is Cyanide's non-Duo fallback and is NOT called)");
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
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] === Cyanide RemoteCall session init end: path=duo-general started=%d (NO getpid/objc call was made) ===",
            started ? 1 : 0]);
        KRECyanideLogInitState(@"post-init state (duo-general)");
        return @{
            @"ok": @(started),
            @"rc": @(started ? 0 : -1),
            @"path": @"terminus-duo-general-session",
            @"init_only": @YES,
            @"error": duoError ?: @"",
            @"duo_session_active": @(duoActive),
            @"remote_call_duo_active": @(rcSessionActive),
            @"has_local_state": @(localState),
            @"target_pid": @(rcPID),
            @"duo_pid": @(duoPID),
            @"generation": @((unsigned long long)duoGeneration),
            @"kernel_ready": @(kernel_session_ready() ? YES : NO),
        };
    }

    // Non-Duo fallback: TaskRop init_remote_call, matching Cyanide's
    // SettingsViewController attempt settings (3 target threads, 5s then 12s).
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
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] === Cyanide RemoteCall session init end: path=taskrop rc=%d (NO getpid/objc call was made) ===",
        rc]);
    KRECyanideLogInitState(@"post-init state (taskrop)");
    NSMutableDictionary *result = [@{
        @"ok": @(rc == 0),
        @"rc": @(rc),
        @"path": @"taskrop-init_remote_call",
        @"init_only": @YES,
        @"failure": @((unsigned long long)failure),
        @"failure_description": failureText,
        @"failure_pid": @(remote_call_last_init_failure_pid()),
        @"has_local_state": @(hasState),
        @"target_pid": @(remotePID),
        @"generation": @((unsigned long long)generation),
        @"last_call_ok": @(lastOK),
        @"kernel_ready": @(kernel_session_ready() ? YES : NO),
    } mutableCopy];
    return [result copy];
}

NSDictionary<NSString *, id> *KRECyanideMinimalRemoteCallDestroy(void) {
    KRECyanideMinimalLogLine(@"[M1] RemoteCall session stop/destroy begin");
    int rc = 0;
    if (TerminusDuoGeneralSessionActive() ||
        krw_duo_general_session_active()) {
        KRECyanideMinimalLogLine(@"[M1] stopping Terminus Duo general session");
        TerminusDuoGeneralSessionStop();
        KRECyanideMinimalLogLine([NSString stringWithFormat:
            @"[M1] after TerminusDuoGeneralSessionStop: duoActive=%d remoteCallDuoActive=%d localState=%d",
            krw_duo_general_session_active() ? 1 : 0,
            remote_call_duo_session_active() ? 1 : 0,
            remote_call_has_local_state() ? 1 : 0]);
        return @{@"ok": @(!krw_duo_general_session_active()),
            @"rc": @(rc), @"path": @"terminus-duo-general-session",
            @"local_state": @(remote_call_has_local_state() ? YES : NO)};
    }
    rc = destroy_remote_call();
    KRECyanideMinimalLogLine([NSString stringWithFormat:
        @"[M1] destroy_remote_call rc=%d local_state=%d", rc,
        remote_call_has_local_state() ? 1 : 0]);
    return @{@"ok": @(rc == 0), @"rc": @(rc), @"path": @"taskrop",
        @"local_state": @(remote_call_has_local_state() ? YES : NO)};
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
        @"gKernelUsesMTE": @(gKernelUsesMTE ? YES : NO),
        @"device_has_mte": @(device_has_mte() ? YES : NO),
        @"log_path": KRECyanideMinimalLogPath(),
    };
}
