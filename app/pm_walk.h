#ifndef KRE_PM_WALK_H
#define KRE_PM_WALK_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    KREWALK_OK = 0,
    KREWALK_ERR_NO_ROOT = -1,
    KREWALK_ERR_READ = -2,
    KREWALK_ERR_ENTRY = -3,
    KREWALK_ERR_MAP = -4,
    KREWALK_ERR_BLOCK = -5,
    KREWALK_ERR_EMPTY = -6,
};

typedef struct {
    /// Returns 1 and stores the 64-bit word on success, 0 on failure.
    uint64_t (*read64)(void *ctx, uint64_t address, uint64_t *value);
    /// Maps a physical address (page-aligned table page, or an unaligned root
    /// PA) to a readable kernel VA. Returns 0 on success.
    int (*map_physical)(void *ctx, uint64_t physical, uint64_t *alias);
    void *ctx;
} KREWalkOps;

typedef struct {
    uint64_t roots[4];
    unsigned root_count;
    int preferred_root;
    uint64_t preferred_l1_mask;
    uint32_t va_bits;
} KREWalkState;

void krewalk_state_init(KREWalkState *state, uint32_t va_bits);
int krewalk_add_root(KREWalkState *state, uint64_t root);

/// Translates user VA `va` through the pmap roots recorded in `state`.
/// For 42-bit targets both the 6-bit (0x3f) and 3-bit (0x07) L1 index masks
/// are tried, matching the observed 42-bit wide-VA layouts. The successful
/// (root, mask) pair is cached in `state` for subsequent translations.
int krewalk_translate(KREWalkState *state, const KREWalkOps *ops,
                      uint64_t va, uint64_t *physical);

const char *krewalk_error_string(int code);

#ifdef __cplusplus
}
#endif

#endif /* KRE_PM_WALK_H */
