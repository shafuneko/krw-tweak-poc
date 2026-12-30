// Minimal compat surface of Cyanide beta-7's Terminus duo_milestone.h.
// Only the declarations referenced by the vendored TaskRop / remote_objc
// translation units are provided. The Duo general session itself is not used
// on krw-tweak-poc (TaskRop is the active path), so these are implemented as
// inactive stubs in cyanide_compat.m unless noted.

#ifndef KRW_DUO_MILESTONE_COMPAT_H
#define KRW_DUO_MILESTONE_COMPAT_H

#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(int, KRWDuoSessionLoss) {
    KRWDuoSessionLossNone = 0,
    KRWDuoSessionLossRestarted = 1,
    KRWDuoSessionLossHeldTooLong = 2,
    KRWDuoSessionLossNoReturn = 3,
};

FOUNDATION_EXPORT BOOL krw_duo_general_session_active(void);
FOUNDATION_EXPORT void krw_duo_general_session_stop(void);
FOUNDATION_EXPORT KRWDuoSessionLoss krw_duo_general_session_loss(void);
FOUNDATION_EXPORT pid_t krw_duo_general_session_pid(void);
FOUNDATION_EXPORT uint64_t krw_duo_general_session_generation(void);
FOUNDATION_EXPORT BOOL krw_duo_general_call_name(
    const char *name, const uint64_t * _Nullable args,
    uint64_t * _Nullable result, NSError **error);
FOUNDATION_EXPORT BOOL krw_duo_general_call_address(
    uint64_t address, const uint64_t * _Nullable args,
    uint64_t * _Nullable result, NSError **error);
FOUNDATION_EXPORT BOOL krw_duo_general_read(
    uint64_t address, void *buffer, size_t size, NSError **error);
FOUNDATION_EXPORT BOOL krw_duo_general_write(
    uint64_t address, const void *buffer, size_t size, NSError **error);
FOUNDATION_EXPORT BOOL krw_duo_general_run_loop(unsigned milliseconds,
                                                NSError **error);
FOUNDATION_EXPORT void krw_duo_general_set_live_pump(BOOL enabled,
                                                     unsigned sliceMs);
FOUNDATION_EXPORT BOOL TerminusDuoCleanupReopenSuffices(void);

NS_ASSUME_NONNULL_END

#endif
