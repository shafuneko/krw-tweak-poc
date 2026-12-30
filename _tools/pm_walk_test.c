// Host-side unit test for the pmap page-table walk (app/pm_walk.c).
// Build & run: clang -std=c11 -Iapp app/pm_walk.c _tools/pm_walk_test.c -o pm_walk_test
#include "pm_walk.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TABLE_MASK 0x0000ffffffffc000ULL
#define PAGE_TABLE_ENTRIES 2048

typedef struct {
    uint64_t pa_start;
    uint64_t va_start;
    uint64_t pages;
} MapRange;

typedef struct {
    MapRange ranges[8];
    int range_count;
    uint64_t root_va;
    uint64_t t2_va;
    uint64_t t3_va;
    uint64_t root_entries[64];
    uint64_t l2_entries[PAGE_TABLE_ENTRIES];
    uint64_t l3_entries[PAGE_TABLE_ENTRIES];
    int read_calls;
    int map_calls;
} Mock;

static uint64_t mock_read64(void *ctx, uint64_t address, uint64_t *value) {
    Mock *mock = ctx;
    mock->read_calls++;
    const uint64_t table_bytes = PAGE_TABLE_ENTRIES * sizeof(uint64_t);
    if (address >= mock->root_va &&
        address - mock->root_va + 8 <= sizeof(mock->root_entries) &&
        ((address - mock->root_va) & 7) == 0) {
        *value = mock->root_entries[(address - mock->root_va) / 8];
        return 1;
    }
    if (address >= mock->t2_va && address - mock->t2_va + 8 <= table_bytes &&
        ((address - mock->t2_va) & 7) == 0) {
        *value = mock->l2_entries[(address - mock->t2_va) / 8];
        return 1;
    }
    if (address >= mock->t3_va && address - mock->t3_va + 8 <= table_bytes &&
        ((address - mock->t3_va) & 7) == 0) {
        *value = mock->l3_entries[(address - mock->t3_va) / 8];
        return 1;
    }
    return 0;
}

static int mock_map_physical(void *ctx, uint64_t physical, uint64_t *alias) {
    Mock *mock = ctx;
    mock->map_calls++;
    for (int i = 0; i < mock->range_count; ++i) {
        MapRange *range = &mock->ranges[i];
        uint64_t span = range->pages << 14;
        if (physical >= range->pa_start && physical < range->pa_start + span) {
            *alias = range->va_start + (physical - range->pa_start);
            return 0;
        }
    }
    return -1;
}

static const uint64_t kRootPA = 0x0000010145243800ULL;   // unaligned raw root PA
static const uint64_t kRootVA = 0xfffffdf137133800ULL;   // aperture root VA (low 0x3800)
static const uint64_t kT2PA = 0x0000010145000000ULL;
static const uint64_t kT3PA = 0x0000010146000000ULL;
static const uint64_t kDataPA = 0x0000010150000000ULL;
static const uint64_t kT2VA = 0xfffffdf136000000ULL;
static const uint64_t kT3VA = 0xfffffdf137000000ULL;
static const uint64_t kBlockBase = 0x0000010140000000ULL; // 32 MiB aligned
// Synthetic VA whose L1 index is 0x10 under the 6-bit mask and 0x0 under the
// 3-bit mask (bits 41:39 set), used to exercise both mask fallbacks.
static const uint64_t kVA = 0x0000010000001234ULL;
static const uint64_t kFakeRoot = 0xfffffdf137140000ULL;  // unmapped root candidate

static void mock_init(Mock *mock) {
    memset(mock, 0, sizeof(*mock));
    mock->root_va = kRootVA;
    mock->t2_va = kT2VA;
    mock->t3_va = kT3VA;
    mock->ranges[0] = (MapRange){0x0000010145240000ULL, 0xfffffdf137130000ULL, 4};
    mock->ranges[1] = (MapRange){kT2PA, kT2VA, 16};
    mock->ranges[2] = (MapRange){kT3PA, kT3VA, 16};
    mock->range_count = 3;
}

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static void install_levels(Mock *mock, uint64_t va, int l1_index, int l3_kind) {
    uint64_t l2_index = (va >> 25) & 0x7ffULL;
    uint64_t l3_index = (va >> 14) & 0x7ffULL;
    mock->root_entries[l1_index] = (kT2PA & TABLE_MASK) | 3ULL;
    mock->l2_entries[l2_index] = (kT3PA & TABLE_MASK) | 3ULL;
    mock->l3_entries[l3_index] = (kDataPA & TABLE_MASK) | (uint64_t)l3_kind;
}

int main(void) {
    // Sanity: the mock ptov maps the unaligned raw root PA into the aperture
    // VA with the same low 0x3800 offset (matching the device log).
    Mock mock;
    mock_init(&mock);
    KREWalkOps ops = {mock_read64, mock_map_physical, &mock};
    uint64_t alias = 0;
    check("ptov(unaligned root PA) keeps low offset",
          mock_map_physical(&mock, kRootPA, &alias) == 0 && alias == kRootVA);
    uint64_t aligned_alias = 0;
    check("ptov(aligned root PA page) maps page base",
          mock_map_physical(&mock, kRootPA & TABLE_MASK, &aligned_alias) == 0 &&
          aligned_alias == (kRootVA & ~0x3fffULL));

    // 1. 42-bit root with aperture VA and low 0x3800 bits, L1 mask 0x3f.
    mock_init(&mock);
    install_levels(&mock, kVA, 0x10, 3);
    KREWalkState state;
    krewalk_state_init(&state, 42);
    check("add root", krewalk_add_root(&state, kRootVA) == 0);
    uint64_t physical = 0;
    int status = krewalk_translate(&state, &ops, kVA, &physical);
    check("42-bit aperture root + unaligned PA walks with L1 mask 0x3f",
          status == KREWALK_OK && physical == (kDataPA | (kVA & 0x3fffULL)));
    check("preferred pair cached as root 0 / mask 0x3f",
          state.preferred_root == 0 && state.preferred_l1_mask == 0x3fULL);

    // 7. Cached fast path translates another VA in the same table.
    uint64_t va2 = kVA + 0x2000;
    uint64_t l3_index2 = (va2 >> 14) & 0x7ffULL;
    mock.l3_entries[l3_index2] = (kDataPA & TABLE_MASK) | 3ULL;
    int reads_before = mock.read_calls;
    physical = 0;
    status = krewalk_translate(&state, &ops, va2, &physical);
    check("cached preferred pair translates a second VA",
          status == KREWALK_OK &&
          physical == (kDataPA | (va2 & 0x3fffULL)) &&
          (mock.read_calls - reads_before) == 3); // e1 + e2 + e3

    // 2. L1 mask 0x3f fails (index 0x10 empty) and 0x7 succeeds (index 0).
    mock_init(&mock);
    install_levels(&mock, kVA, 0x00, 3);
    krewalk_state_init(&state, 42);
    krewalk_add_root(&state, kRootVA);
    physical = 0;
    status = krewalk_translate(&state, &ops, kVA, &physical);
    check("L1 mask 0x3f falls back to 0x7",
          status == KREWALK_OK && physical == (kDataPA | (kVA & 0x3fffULL)) &&
          state.preferred_root == 0 && state.preferred_l1_mask == 0x7ULL);

    // 3. Multi-root fallback: first root candidate is unmapped.
    mock_init(&mock);
    install_levels(&mock, kVA, 0x10, 3);
    krewalk_state_init(&state, 42);
    krewalk_add_root(&state, kFakeRoot);
    krewalk_add_root(&state, kRootVA);
    krewalk_add_root(&state, kRootVA); // duplicate is ignored
    check("duplicate root ignored", state.root_count == 2);
    physical = 0;
    status = krewalk_translate(&state, &ops, kVA, &physical);
    check("second root candidate succeeds",
          status == KREWALK_OK && physical == (kDataPA | (kVA & 0x3fffULL)) &&
          state.preferred_root == 1);

    // 4. L2 block descriptor (32 MiB block).
    mock_init(&mock);
    uint64_t l2_index = (kVA >> 25) & 0x7ffULL;
    mock.root_entries[0x10] = (kT2PA & TABLE_MASK) | 3ULL;
    mock.l2_entries[l2_index] = (kBlockBase & 0x0000fffffe000000ULL) | 1ULL;
    krewalk_state_init(&state, 42);
    krewalk_add_root(&state, kRootVA);
    physical = 0;
    status = krewalk_translate(&state, &ops, kVA, &physical);
    check("L2 block descriptor translates",
          status == KREWALK_OK &&
          physical == (kBlockBase | (kVA & 0x1ffffffULL)));

    // 5. Invalid leaf descriptor fails closed.
    mock_init(&mock);
    install_levels(&mock, kVA, 0x10, 2);
    krewalk_state_init(&state, 42);
    krewalk_add_root(&state, kRootVA);
    physical = 0;
    status = krewalk_translate(&state, &ops, kVA, &physical);
    check("invalid L3 descriptor returns entry error",
          status == KREWALK_ERR_ENTRY);

    // 6. No root candidate -> NO_ROOT.
    krewalk_state_init(&state, 42);
    status = krewalk_translate(&state, &ops, kVA, &physical);
    check("missing root returns no-root error",
          status == KREWALK_ERR_NO_ROOT);

    // 8. 39-bit target uses only the 3-bit L1 mask.
    mock_init(&mock);
    install_levels(&mock, kVA, 0x00, 3);
    krewalk_state_init(&state, 39);
    krewalk_add_root(&state, kRootVA);
    physical = 0;
    status = krewalk_translate(&state, &ops, kVA, &physical);
    check("39-bit target walks with mask 0x7",
          status == KREWALK_OK && physical == (kDataPA | (kVA & 0x3fffULL)) &&
          state.preferred_l1_mask == 0x7ULL);

    printf("pm_walk_test: %s (%d failure(s))\n",
           failures == 0 ? "ALL PASS" : "FAILED", failures);
    return failures == 0 ? 0 : 1;
}
