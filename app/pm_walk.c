#include "pm_walk.h"

#include <string.h>

#define KREWALK_TABLE_MASK       0x0000ffffffffc000ULL
#define KREWALK_BLOCK_MASK       0x0000fffffe000000ULL
#define KREWALK_BLOCK_OFF_MASK   0x1ffffffULL
#define KREWALK_PAGE_MASK        0x3fffULL

void krewalk_state_init(KREWalkState *state, uint32_t va_bits) {
    if (!state) return;
    memset(state, 0, sizeof(*state));
    state->va_bits = va_bits;
    state->preferred_root = -1;
    state->preferred_l1_mask = 0;
}

int krewalk_add_root(KREWalkState *state, uint64_t root) {
    if (!state || !root) return -1;
    for (unsigned i = 0; i < state->root_count; ++i) {
        if (state->roots[i] == root) return 0;
    }
    if (state->root_count >= sizeof(state->roots) / sizeof(state->roots[0])) {
        return -1;
    }
    state->roots[state->root_count++] = root;
    return 0;
}

static int krewalk_try(const KREWalkState *state, const KREWalkOps *ops,
                       uint64_t root, uint64_t l1_mask, uint64_t va,
                       uint64_t *physical) {
    (void)state;
    uint64_t l1_index = (va >> 36) & l1_mask;
    uint64_t l2_index = (va >> 25) & 0x7ffULL;
    uint64_t l3_index = (va >> 14) & 0x7ffULL;
    uint64_t offset = va & KREWALK_PAGE_MASK;

    uint64_t entry = root + (l1_index << 3);
    if (entry < root) return KREWALK_ERR_READ;
    uint64_t e1 = 0;
    if (!ops->read64(ops->ctx, entry, &e1)) return KREWALK_ERR_READ;
    if ((e1 & 3ULL) != 3ULL) return KREWALK_ERR_ENTRY;

    uint64_t t2_pa = e1 & KREWALK_TABLE_MASK;
    if (!t2_pa) return KREWALK_ERR_EMPTY;
    uint64_t t2_va = 0;
    if (ops->map_physical(ops->ctx, t2_pa, &t2_va) != 0 || !t2_va) {
        return KREWALK_ERR_MAP;
    }
    entry = t2_va + (l2_index << 3);
    if (entry < t2_va) return KREWALK_ERR_READ;
    uint64_t e2 = 0;
    if (!ops->read64(ops->ctx, entry, &e2)) return KREWALK_ERR_READ;

    uint64_t kind = e2 & 3ULL;
    if (kind == 1ULL) {
        // 32 MiB block descriptor at level 2 (16 KiB granule).
        uint64_t base = e2 & KREWALK_BLOCK_MASK;
        if (!base) return KREWALK_ERR_BLOCK;
        if (physical) *physical = base | (va & KREWALK_BLOCK_OFF_MASK);
        return KREWALK_OK;
    }
    if (kind != 3ULL) return KREWALK_ERR_ENTRY;

    uint64_t t3_pa = e2 & KREWALK_TABLE_MASK;
    if (!t3_pa) return KREWALK_ERR_EMPTY;
    uint64_t t3_va = 0;
    if (ops->map_physical(ops->ctx, t3_pa, &t3_va) != 0 || !t3_va) {
        return KREWALK_ERR_MAP;
    }
    entry = t3_va + (l3_index << 3);
    if (entry < t3_va) return KREWALK_ERR_READ;
    uint64_t e3 = 0;
    if (!ops->read64(ops->ctx, entry, &e3)) return KREWALK_ERR_READ;
    if ((e3 & 3ULL) != 3ULL) return KREWALK_ERR_ENTRY;

    uint64_t page_pa = e3 & KREWALK_TABLE_MASK;
    if (!page_pa) return KREWALK_ERR_EMPTY;
    if (physical) *physical = page_pa | offset;
    return KREWALK_OK;
}

int krewalk_translate(KREWalkState *state, const KREWalkOps *ops,
                      uint64_t va, uint64_t *physical) {
    if (!state || !ops || !ops->read64 || !ops->map_physical) {
        return KREWALK_ERR_READ;
    }
    if (state->root_count == 0) return KREWALK_ERR_NO_ROOT;

    // Fast path: reuse the previously proven (root, L1 mask) pair.
    if (state->preferred_root >= 0 &&
        (unsigned)state->preferred_root < state->root_count &&
        state->preferred_l1_mask) {
        int status = krewalk_try(state, ops,
                                 state->roots[state->preferred_root],
                                 state->preferred_l1_mask, va, physical);
        if (status == KREWALK_OK) return KREWALK_OK;
        state->preferred_root = -1;
        state->preferred_l1_mask = 0;
    }

    uint64_t masks[2] = {0x3fULL, 0x7ULL};
    unsigned mask_count = 2;
    if (state->va_bits != 42) {
        masks[0] = 0x7ULL;
        mask_count = 1;
    }
    int first_error = KREWALK_ERR_NO_ROOT;
    int have_error = 0;
    for (unsigned ri = 0; ri < state->root_count; ++ri) {
        for (unsigned mi = 0; mi < mask_count; ++mi) {
            int status = krewalk_try(state, ops, state->roots[ri],
                                     masks[mi], va, physical);
            if (status == KREWALK_OK) {
                state->preferred_root = (int)ri;
                state->preferred_l1_mask = masks[mi];
                return KREWALK_OK;
            }
            if (!have_error) {
                first_error = status;
                have_error = 1;
            }
        }
    }
    return first_error;
}

const char *krewalk_error_string(int code) {
    switch (code) {
        case KREWALK_OK: return "ok";
        case KREWALK_ERR_NO_ROOT: return "no pmap root candidate";
        case KREWALK_ERR_READ: return "page-table entry read failed";
        case KREWALK_ERR_ENTRY: return "page-table entry is invalid";
        case KREWALK_ERR_MAP: return "page-table page could not be mapped";
        case KREWALK_ERR_BLOCK: return "page-table block descriptor is empty";
        case KREWALK_ERR_EMPTY: return "page-table entry is empty";
        default: return "page-table walk failed";
    }
}
