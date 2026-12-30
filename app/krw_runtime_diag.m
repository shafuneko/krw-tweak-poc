#import "krw_runtime_diag.h"

#import "krw.h"
#import "remotecall/duo_milestone.h"

#import <dlfcn.h>
#import <errno.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/machine.h>
#import <string.h>
#import <sys/sysctl.h>
#import <unistd.h>

extern char **environ;
extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);
extern int proc_name(int pid, void *buffer, uint32_t buffersize);
extern int _NSGetExecutablePath(char *buf, uint32_t *bufsize);

static NSString *KREDiagSysctlString(const char *name) {
    char value[256] = {0};
    size_t size = sizeof(value) - 1;
    if (sysctlbyname(name, value, &size, NULL, 0) != 0 || size == 0)
        return @"(unavailable)";
    value[sizeof(value) - 1] = '\0';
    return [NSString stringWithUTF8String:value] ?: @"(invalid)";
}

static NSString *KREDiagSysctlInt(const char *name, BOOL *ok) {
    int32_t value = 0;
    size_t size = sizeof(value);
    if (sysctlbyname(name, &value, &size, NULL, 0) == 0) {
        if (ok) *ok = YES;
        return [NSString stringWithFormat:@"0x%08x", (uint32_t)value];
    }
    if (ok) *ok = NO;
    return [NSString stringWithFormat:@"(errno=%d)", errno];
}

static NSString *KREDiagArchName(uint32_t cputype, uint32_t cpusubtype) {
    uint32_t subtype = cpusubtype & 0x00ffffffU;
    if (cputype == CPU_TYPE_ARM64) {
        if (subtype == CPU_SUBTYPE_ARM64E) {
            NSString *abi = @"no-PTRAUTH_ABI-flag";
            if (cpusubtype & 0x80000000U) abi = @"ABI-v2(PAC)";
            else if (cpusubtype & 0x40000000U) abi = @"ABI-v1(PAC)";
            return [NSString stringWithFormat:
                @"arm64e %@ cputype=0x%08x subtype=0x%08x", abi, cputype,
                cpusubtype];
        }
        if (subtype == 1) { // CPU_SUBTYPE_ARM64_V8
            return [NSString stringWithFormat:
                @"arm64v8 cputype=0x%08x subtype=0x%08x", cputype, cpusubtype];
        }
        if (subtype == CPU_SUBTYPE_ARM64_ALL) {
            return [NSString stringWithFormat:
                @"arm64 cputype=0x%08x subtype=0x%08x", cputype, cpusubtype];
        }
        return [NSString stringWithFormat:
            @"arm64(subtype=%u) cputype=0x%08x subtype=0x%08x", subtype,
            cputype, cpusubtype];
    }
    return [NSString stringWithFormat:@"cputype=0x%08x subtype=0x%08x",
            cputype, cpusubtype];
}

static BOOL KREDiagIsArm64e(uint32_t cputype, uint32_t cpusubtype) {
    return cputype == CPU_TYPE_ARM64 &&
        (cpusubtype & 0x00ffffffU) == CPU_SUBTYPE_ARM64E;
}

static NSString *KREDiagKernelPathForPID(pid_t pid) {
    char buffer[4096] = {0};
    if (proc_pidpath(pid, buffer, sizeof(buffer)) > 0 && buffer[0])
        return [NSString stringWithUTF8String:buffer] ?: @"";
    return @"";
}

static NSString *KREDiagProcNameForPID(pid_t pid) {
    char buffer[256] = {0};
    if (proc_name(pid, buffer, sizeof(buffer)) > 0 && buffer[0])
        return [NSString stringWithUTF8String:buffer] ?: @"";
    return @"";
}

static BOOL KREDiagStringMentionsWrapper(NSString *text) {
    if (!text.length) return NO;
    NSString *lower = text.lowercaseString;
    return [lower containsString:@"livecontainer"] ||
        [lower containsString:@"liveprocess"] ||
        [lower containsString:@"/documents/applications/"];
}

static NSString *KREDiagImagePath(NSString *path) {
    if (!path.length) return @"";
    return [path stringByStandardizingPath];
}

NSDictionary<NSString *, id> *KRERuntimeDiagnostics(void) {
    pid_t pid = getpid();
    pid_t ppid = getppid();
    NSString *parentName = KREDiagProcNameForPID(ppid);
    NSString *parentPath = KREDiagKernelPathForPID(ppid);
    NSString *kernelExecPath = KREDiagKernelPathForPID(pid);
    char nsPathBuffer[4096] = {0};
    uint32_t nsPathSize = sizeof(nsPathBuffer);
    NSString *nsGetExecPath = @"";
    if (_NSGetExecutablePath(nsPathBuffer, &nsPathSize) == 0 &&
        nsPathBuffer[0]) {
        nsGetExecPath = [NSString stringWithUTF8String:nsPathBuffer] ?: @"";
    }
    NSBundle *mainBundle = NSBundle.mainBundle;
    NSString *bundlePath = mainBundle.bundlePath ?: @"";
    NSString *bundleExecutable = mainBundle.executablePath ?: @"";
    NSString *bundleIdentifier = mainBundle.bundleIdentifier ?: @"";
    NSArray<NSString *> *arguments = NSProcessInfo.processInfo.arguments;
    NSString *argv0 = arguments.firstObject ?: @"";

    // Dyld image 0 = real process main executable (LiveProcess.appex on
    // LiveContainer). The guest app image is loaded later via dlopen, so its
    // arm64e header does not decide the process CPU/PAC mode.
    const struct mach_header_64 *mainHeader =
        (const struct mach_header_64 *)_dyld_get_image_header(0);
    uint32_t mainCPUType = mainHeader ? mainHeader->cputype : 0;
    uint32_t mainCPUSubtype = mainHeader ? mainHeader->cpusubtype : 0;
    const char *mainNameC = _dyld_get_image_name(0);
    NSString *mainImageName = mainNameC ?
        [NSString stringWithUTF8String:mainNameC] : @"";

    Dl_info selfInfo = {0};
    const struct mach_header_64 *selfHeader = NULL;
    if (dladdr((const void *)&KRERuntimeDiagnostics, &selfInfo) != 0 &&
        selfInfo.dli_fbase) {
        selfHeader = (const struct mach_header_64 *)selfInfo.dli_fbase;
    }
    uint32_t selfCPUType = selfHeader ? selfHeader->cputype : 0;
    uint32_t selfCPUSubtype = selfHeader ? selfHeader->cpusubtype : 0;
    NSString *selfImageName = (selfInfo.dli_fname && selfInfo.dli_fname[0]) ?
        [NSString stringWithUTF8String:selfInfo.dli_fname] : @"";

    // Loaded images: look for LiveContainer / LiveProcess / TweakLoader /
    // this app's own guest image.
    NSMutableArray<NSString *> *interestingImages = [NSMutableArray array];
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t i = 0; i < imageCount; ++i) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *path = [NSString stringWithUTF8String:name] ?: @"";
        NSString *lower = path.lowercaseString;
        if ([lower containsString:@"livecontainer"] ||
            [lower containsString:@"liveprocess"] ||
            [lower containsString:@"tweakloader"] ||
            [lower containsString:@"krwtweak"] ||
            [lower containsString:@"krwengine"] ||
            [lower containsString:@"com.shafuneko"]) {
            [interestingImages addObject:
                [NSString stringWithFormat:@"%u:%@", i, path]];
            if (interestingImages.count >= 12) break;
        }
    }

    // Selected environment variables (LiveContainer guest hooks set LP_/LC_).
    NSMutableDictionary<NSString *, NSString *> *env = [NSMutableDictionary dictionary];
    for (char **entry = environ; entry && *entry; ++entry) {
        NSString *item = [NSString stringWithUTF8String:*entry];
        if (!item.length) continue;
        NSRange equals = [item rangeOfString:@"="];
        if (equals.location == NSNotFound) continue;
        NSString *key = [item substringToIndex:equals.location];
        NSString *upper = key.uppercaseString;
        BOOL wanted = [upper hasPrefix:@"LC_"] || [upper hasPrefix:@"LP_"] ||
            [upper containsString:@"LIVECONTAINER"] ||
            [upper containsString:@"LIVE_CONTAINER"] ||
            [upper containsString:@"LIVEPROCESS"] ||
            [upper hasPrefix:@"DYLD_"] || [upper hasPrefix:@"TROLLSTORE"] ||
            [upper hasPrefix:@"TSSERVER"] || [upper hasPrefix:@"SIDESTORE"] ||
            [upper hasPrefix:@"ALTOSTORE"];
        if (!wanted) continue;
        NSString *value = [item substringFromIndex:equals.location + 1];
        if (value.length > 320) value = [[value substringToIndex:320]
            stringByAppendingString:@"..."];
        env[key] = value;
    }

    BOOL procCPUTypeOK = NO, procCPUSubtypeOK = NO;
    NSString *procCPUType = KREDiagSysctlInt("sysctl.proc_cputype", &procCPUTypeOK);
    NSString *procCPUSubtype = KREDiagSysctlInt("sysctl.proc_cpusubtype", &procCPUSubtypeOK);
    BOOL hwCPUTypeOK = NO, hwCPUSubtypeOK = NO;
    NSString *hwCPUType = KREDiagSysctlInt("hw.cputype", &hwCPUTypeOK);
    NSString *hwCPUSubtype = KREDiagSysctlInt("hw.cpusubtype", &hwCPUSubtypeOK);

    BOOL mainArm64e = KREDiagIsArm64e(mainCPUType, mainCPUSubtype);
    BOOL selfArm64e = KREDiagIsArm64e(selfCPUType, selfCPUSubtype);
    BOOL archMismatch = selfArm64e && !mainArm64e;

    // LiveContainer / LiveProcess detection reasons.
    NSMutableArray<NSString *> *reasons = [NSMutableArray array];
    if (KREDiagStringMentionsWrapper(bundlePath))
        [reasons addObject:[NSString stringWithFormat:@"bundle path: %@",
                            bundlePath]];
    if (KREDiagStringMentionsWrapper(bundleExecutable))
        [reasons addObject:[NSString stringWithFormat:@"bundle executable: %@",
                            bundleExecutable]];
    if (KREDiagStringMentionsWrapper(kernelExecPath))
        [reasons addObject:[NSString stringWithFormat:@"kernel executable path: %@",
                            kernelExecPath]];
    if (KREDiagStringMentionsWrapper(mainImageName))
        [reasons addObject:[NSString stringWithFormat:@"dyld main image: %@",
                            mainImageName]];
    if (KREDiagStringMentionsWrapper(parentName) ||
        KREDiagStringMentionsWrapper(parentPath)) {
        [reasons addObject:[NSString stringWithFormat:
            @"parent process %d: %@ (%@)", ppid, parentName, parentPath]];
    }
    if (env[@"LP_HOME_PATH"] || env[@"LC_HOME_PATH"]) {
        [reasons addObject:[NSString stringWithFormat:
            @"LiveContainer/LiveProcess environment (LP_HOME_PATH=%@ LC_HOME_PATH=%@)",
            env[@"LP_HOME_PATH"] ?: @"-", env[@"LC_HOME_PATH"] ?: @"-"]];
    }
    for (NSString *key in env) {
        if ([key.uppercaseString hasPrefix:@"LC_"]) {
            [reasons addObject:[NSString stringWithFormat:
                @"environment variable %@ is set", key]];
            break;
        }
    }
    if (kernelExecPath.length && nsGetExecPath.length &&
        ![kernelExecPath isEqualToString:nsGetExecPath]) {
        [reasons addObject:[NSString stringWithFormat:
            @"executable path overridden (kernel=%@ NSGetExecutablePath=%@)",
            kernelExecPath, nsGetExecPath]];
    }
    for (NSString *image in interestingImages) {
        if (KREDiagStringMentionsWrapper(image)) {
            [reasons addObject:[NSString stringWithFormat:@"loaded image %@",
                                image]];
        }
    }
    if (archMismatch) {
        [reasons addObject:[NSString stringWithFormat:
            @"arch mismatch: process main image is %@ but this image is %@",
            KREDiagArchName(mainCPUType, mainCPUSubtype),
            KREDiagArchName(selfCPUType, selfCPUSubtype)]];
    }
    BOOL liveContainer = reasons.count > 0;

    NSDictionary *pac = krw_duo_pac_diagnostics();
    NSDictionary *process = @{
        @"pid": @(pid),
        @"ppid": @(ppid),
        @"parent_name": parentName ?: @"",
        @"parent_path": parentPath ?: @"",
        @"kernel_executable_path": kernelExecPath ?: @"",
        @"nsget_executable_path": nsGetExecPath ?: @"",
        @"bundle_path": bundlePath,
        @"bundle_executable": bundleExecutable,
        @"bundle_identifier": bundleIdentifier,
        @"argv0": argv0 ?: @"",
    };
    NSDictionary *arch = @{
        @"hw_machine": KREDiagSysctlString("hw.machine"),
        @"hw_model": KREDiagSysctlString("hw.model"),
        @"os_version": KREDiagSysctlString("kern.osversion"),
        @"hw_cputype": hwCPUType,
        @"hw_cpusubtype": hwCPUSubtype,
        @"proc_cputype": procCPUType,
        @"proc_cpusubtype": procCPUSubtype,
        @"proc_cputype_available": @(procCPUTypeOK),
        @"proc_cpusubtype_available": @(procCPUSubtypeOK),
        @"main_image_name": mainImageName ?: @"",
        @"main_image_cputype": @(mainCPUType),
        @"main_image_cpusubtype": @(mainCPUSubtype),
        @"main_image_arch": KREDiagArchName(mainCPUType, mainCPUSubtype),
        @"main_image_is_arm64e": @(mainArm64e),
        @"self_image_name": selfImageName ?: @"",
        @"self_image_cputype": @(selfCPUType),
        @"self_image_cpusubtype": @(selfCPUSubtype),
        @"self_image_arch": KREDiagArchName(selfCPUType, selfCPUSubtype),
        @"self_image_is_arm64e": @(selfArm64e),
        @"arch_mismatch": @(archMismatch),
        @"dyld_image_count": @(imageCount),
        @"interesting_images": interestingImages,
    };
    NSDictionary *livecontainer = @{
        @"detected": @(liveContainer),
        @"reasons": reasons,
    };
    return @{
        @"process": process,
        @"arch": arch,
        @"livecontainer": livecontainer,
        @"environment": env,
        @"interest_images": interestingImages,
        @"pac": pac ?: @{},
    };
}

BOOL KRERuntimeIsLiveContainer(NSDictionary<NSString *, id> *diagnostics) {
    id section = diagnostics[@"livecontainer"];
    if (![section isKindOfClass:NSDictionary.class]) return NO;
    return [((NSDictionary *)section)[@"detected"] boolValue];
}

NSArray<NSString *> *KRERuntimeDiagnosticsLines(
    NSDictionary<NSString *, id> *diagnostics) {
    if (![diagnostics isKindOfClass:NSDictionary.class] ||
        diagnostics.count == 0) {
        return @[@"runtime: (unavailable)"];
    }
    NSDictionary *process = [diagnostics[@"process"] isKindOfClass:NSDictionary.class]
        ? diagnostics[@"process"] : @{};
    NSDictionary *arch = [diagnostics[@"arch"] isKindOfClass:NSDictionary.class]
        ? diagnostics[@"arch"] : @{};
    NSDictionary *livecontainer =
        [diagnostics[@"livecontainer"] isKindOfClass:NSDictionary.class]
            ? diagnostics[@"livecontainer"] : @{};
    NSDictionary *env = [diagnostics[@"environment"] isKindOfClass:NSDictionary.class]
        ? diagnostics[@"environment"] : @{};
    NSDictionary *pac = [diagnostics[@"pac"] isKindOfClass:NSDictionary.class]
        ? diagnostics[@"pac"] : @{};

    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    [lines addObject:[NSString stringWithFormat:
        @"runtime process: pid=%@ ppid=%@ parent=%@ parent_path=%@ kernel_exec=%@ bundle=%@ argv0=%@",
        process[@"pid"] ?: @"?", process[@"ppid"] ?: @"?",
        process[@"parent_name"] ?: @"?", process[@"parent_path"] ?: @"?",
        process[@"kernel_executable_path"] ?: @"?",
        process[@"bundle_path"] ?: @"?", process[@"argv0"] ?: @"?"]];
    if (![process[@"nsget_executable_path"] isEqual:process[@"kernel_executable_path"]]) {
        [lines addObject:[NSString stringWithFormat:
            @"runtime process path override: nsget_executable_path=%@",
            process[@"nsget_executable_path"] ?: @"?"]];
    }
    [lines addObject:[NSString stringWithFormat:
        @"runtime arch: device=%@ (%@) hw.cputype=%@ hw.cpusubtype=%@ sysctl.proc_cputype=%@ sysctl.proc_cpusubtype=%@",
        arch[@"hw_machine"] ?: @"?", arch[@"hw_model"] ?: @"?",
        arch[@"hw_cputype"] ?: @"?", arch[@"hw_cpusubtype"] ?: @"?",
        arch[@"proc_cputype"] ?: @"?", arch[@"proc_cpusubtype"] ?: @"?"]];
    [lines addObject:[NSString stringWithFormat:
        @"runtime main_image (dyld image 0): %@ name=%@",
        arch[@"main_image_arch"] ?: @"?", arch[@"main_image_name"] ?: @"?"]];
    [lines addObject:[NSString stringWithFormat:
        @"runtime self_image: %@ name=%@",
        arch[@"self_image_arch"] ?: @"?", arch[@"self_image_name"] ?: @"?"]];
    NSArray *reasons = [livecontainer[@"reasons"] isKindOfClass:NSArray.class]
        ? livecontainer[@"reasons"] : @[];
    [lines addObject:[NSString stringWithFormat:
        @"runtime livecontainer: detected=%@ reasons=%@",
        [livecontainer[@"detected"] boolValue] ? @"YES" : @"NO",
        reasons.count ? [reasons componentsJoinedByString:@" | "] : @"none"]];
    NSMutableArray<NSString *> *envPairs = [NSMutableArray array];
    for (NSString *key in [env.allKeys sortedArrayUsingSelector:
            @selector(compare:)]) {
        [envPairs addObject:[NSString stringWithFormat:@"%@=%@", key,
                             env[key]]];
    }
    [lines addObject:[NSString stringWithFormat:@"runtime env: %@",
        envPairs.count ? [envPairs componentsJoinedByString:@" "] : @"(no LC_/LP_/DYLD_/TrollStore variables)"]];
    NSArray *images = [arch[@"interesting_images"] isKindOfClass:NSArray.class]
        ? arch[@"interesting_images"] : @[];
    if (images.count) {
        [lines addObject:[NSString stringWithFormat:
            @"runtime interesting_images: %@",
            [images componentsJoinedByString:@" | "]]];
    }
    [lines addObject:[NSString stringWithFormat:
        @"runtime pac: input=%@ signed=%@ low_bits_match=%@ pac_present=%@ high_input=%@ high_signed=%@ high_pac_present=%@ layout_supported=%@ pass=%@ error=%@",
        pac[@"input"] ?: @"?", pac[@"signed"] ?: @"?",
        pac[@"low_bits_match"] ?: @"?", pac[@"pac_present"] ?: @"?",
        pac[@"high_input"] ?: @"?", pac[@"high_signed"] ?: @"?",
        pac[@"high_pac_present"] ?: @"?", pac[@"layout_supported"] ?: @"?",
        pac[@"pass"] ?: @"?", pac[@"error"] ?: @""]];
    return lines;
}

NSString *KRERuntimePacFailureMessage(NSDictionary<NSString *, id> *diagnostics) {
    if (![diagnostics isKindOfClass:NSDictionary.class]) return nil;
    NSDictionary *pac = [diagnostics[@"pac"] isKindOfClass:NSDictionary.class]
        ? diagnostics[@"pac"] : nil;
    if (!pac) return nil;
    BOOL pass = [pac[@"pass"] boolValue];
    BOOL pacPresent = [pac[@"pac_present"] boolValue];
    BOOL layoutSupported = [pac[@"layout_supported"] boolValue];
    if (pass) return nil;
    NSString *signedValue = pac[@"signed"] ?: @"?";
    NSDictionary *arch = [diagnostics[@"arch"] isKindOfClass:NSDictionary.class]
        ? diagnostics[@"arch"] : @{};
    if (!layoutSupported) {
        return [NSString stringWithFormat:
            @"PAC self-test could not run: RemoteCall layout is not resolved yet (PACIA signed=%@). Run Exploit until READY first.",
            signedValue];
    }
    if (!pacPresent) {
        if (KRERuntimeIsLiveContainer(diagnostics)) {
            NSDictionary *process =
                [diagnostics[@"process"] isKindOfClass:NSDictionary.class]
                    ? diagnostics[@"process"] : @{};
            return [NSString stringWithFormat:
                @"PACIA self-test failed: PACIA produced no signature in this process (%@ → signed=%@). "
                @"LiveContainer/LiveProcess 経由で実行されています（process main image: %@; guest image: %@; parent=%@）。"
                @"LiveContainer はゲスト IPA を LiveProcess プロセス内で dlopen するため、プロセスは arm64 (non-PAC) で動作し PACIA が NOP になります。"
                @"LiveContainer ではなく IPA を直接インストール（TrollStore / Feather / Sideloadly / AltStore 等）して起動し直してください。"
                @"（Direct install: install the IPA directly, not through LiveContainer, and launch it.）",
                pac[@"input"] ?: @"0x401", signedValue,
                arch[@"main_image_arch"] ?: @"?",
                arch[@"self_image_arch"] ?: @"?",
                process[@"parent_name"] ?: @"?"];
        }
        return [NSString stringWithFormat:
            @"PACIA self-test failed: PACIA produced no signature in this process (%@ → signed=%@). "
            @"This process is not running as arm64e/PAC (main image: %@; self image: %@). "
            @"Install and launch the IPA directly as an arm64e app (not as a non-PAC arm64 guest).",
            pac[@"input"] ?: @"0x401", signedValue,
            arch[@"main_image_arch"] ?: @"?",
            arch[@"self_image_arch"] ?: @"?"];
    }
    return nil;
}
