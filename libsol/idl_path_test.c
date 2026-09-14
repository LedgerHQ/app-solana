// Unit tests for idl_path.

#include "idl_path.h"
#include "idl_pool.h"
#include "test_utils.h"
#include "app_mem_utils.h"  // mock allocator + test controls (mock_mem_*)

#include <assert.h>
#include <stdio.h>
#include <string.h>

// Load a pool written as its entry bytes, prefixed here with the entry count.
static void load_pool(const uint8_t *entries, size_t size, uint8_t count, uint8_t root) {
    idl_pool_reset();
    mock_mem_reset();
    uint8_t buffer[64];
    assert(size + 1 <= sizeof(buffer));
    buffer[0] = count;
    memcpy(buffer + 1, entries, size);
    assert(idl_pool_provide(buffer, size + 1, root) == 0);
}

static void unload_pool(void) {
    idl_pool_reset();
    assert(mock_mem_outstanding() == 0);
}

// STRUCT{ u8, ARRAY_PREFIXED(u16 count, u8) } with the struct as the root.
static const uint8_t PREFIXED_POOL[] = {
    IDL_KIND_U8,  // 0
    IDL_KIND_ARRAY_PREFIXED,
    IDL_KIND_U16,
    0,  // 1
    IDL_KIND_STRUCT,
    0x02,
    0,
    1,  // 2
};

// STRUCT{ u8, ARRAY_FIXED(2, u8) } with the struct as the root.
static const uint8_t FIXED_POOL[] = {
    IDL_KIND_U8,  // 0
    IDL_KIND_ARRAY_FIXED,
    0x00,
    0x02,
    0,  // 1
    IDL_KIND_STRUCT,
    0x02,
    0,
    1,  // 2
};

void test_path_names_a_leaf() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x01, 0x00};
    assert(idl_path_check(path, sizeof(path), true) == 0);

    unload_pool();
}

void test_path_iterates_a_host_counted_array() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0xFF, 0xFF};
    assert(idl_path_check(path, sizeof(path), true) == 0);

    unload_pool();
}

void test_path_refuses_a_literal_index_under_a_host_counted_array() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0x00, 0x00};
    assert(idl_path_check(path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_iteration_where_one_value_is_read() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0xFF, 0xFF};
    assert(idl_path_check(path, sizeof(path), false) == -1);

    unload_pool();
}

void test_path_accepts_a_literal_index_under_a_fixed_array() {
    load_pool(FIXED_POOL, sizeof(FIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0x00, 0x01};
    assert(idl_path_check(path, sizeof(path), true) == 0);

    unload_pool();
}

void test_path_refuses_an_index_past_the_declared_count() {
    load_pool(FIXED_POOL, sizeof(FIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0x00, 0x02};
    assert(idl_path_check(path, sizeof(path), true) == -1);

    unload_pool();
}

// The count is the descriptor's own, so such a path yields nothing for every possible
// instruction data.
void test_path_refuses_iterating_an_empty_fixed_array() {
    const uint8_t pool[] = {
        IDL_KIND_U8,  // 0
        IDL_KIND_ARRAY_FIXED,
        0x00,
        0x00,
        0,  // 1
    };
    load_pool(pool, sizeof(pool), 2, 1);

    const uint8_t path[] = {0x01, 0xFF, 0xFF};
    assert(idl_path_check(path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_a_struct_field_out_of_range() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x01, 0x05};
    assert(idl_path_check(path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_ending_on_a_container() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    // The array itself names no value: the walk emits nothing for it.
    const uint8_t path[] = {0x01, 0x01};
    assert(idl_path_check(path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_descending_into_a_leaf() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x00, 0x00};
    assert(idl_path_check(path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_truncated_and_trailing_bytes() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    // Two steps declared, the second one cut short.
    const uint8_t truncated[] = {0x02, 0x01, 0xFF};
    assert(idl_path_check(truncated, sizeof(truncated), true) == -1);

    // One step declared, a byte left over.
    const uint8_t trailing[] = {0x01, 0x00, 0x00};
    assert(idl_path_check(trailing, sizeof(trailing), true) == -1);

    unload_pool();
}

void test_path_refuses_an_empty_path_and_a_missing_pool() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);
    assert(idl_path_check(NULL, 0, true) == -1);
    const uint8_t path[] = {0x01, 0x00};
    assert(idl_path_check(path, 0, true) == -1);
    unload_pool();

    assert(idl_path_check(path, sizeof(path), true) == -1);
}

// A variant payload ships per transaction, so the pool alone cannot judge the steps below
// an enum. The walk checks that tail as it descends it.
void test_path_accepts_a_tail_below_an_enum() {
    const uint8_t pool[] = {
        IDL_KIND_ENUM,
        IDL_KIND_U8,
        0x00,
        0x04,
        0x01,
        'e',  // 0: enum "e", u8 discriminator, 4 variants
    };
    load_pool(pool, sizeof(pool), 1, 0);

    const uint8_t path[] = {0x03, 0x01, 0x00, 0x07};
    assert(idl_path_check(path, sizeof(path), true) == 0);

    // The variant index itself is bounded by the pool, so an impossible one is refused.
    const uint8_t out_of_range[] = {0x01, 0x09};
    assert(idl_path_check(out_of_range, sizeof(out_of_range), true) == -1);

    unload_pool();
}

// A path ending at an enum names the discriminator, whose value is the selected variant.
void test_path_ends_on_an_enum() {
    const uint8_t pool[] = {
        IDL_KIND_ENUM,
        IDL_KIND_U8,
        0x00,
        0x04,
        0x01,
        'e',  // 0
        IDL_KIND_STRUCT,
        0x01,
        0,  // 1
    };
    load_pool(pool, sizeof(pool), 2, 1);

    const uint8_t path[] = {0x01, 0x00};
    assert(idl_path_check(path, sizeof(path), true) == 0);

    unload_pool();
}

// An option wraps one type, and the step table gives 0 as the only value naming it.
void test_path_refuses_an_option_step_other_than_zero() {
    const uint8_t pool[] = {
        IDL_KIND_U8,  // 0
        IDL_KIND_OPTION_DYNAMIC,
        IDL_KIND_U8,
        0,  // 1
    };
    load_pool(pool, sizeof(pool), 2, 1);

    const uint8_t inner[] = {0x01, 0x00};
    assert(idl_path_check(inner, sizeof(inner), true) == 0);
    const uint8_t other[] = {0x01, 0x01};
    assert(idl_path_check(other, sizeof(other), true) == -1);

    unload_pool();
}

// A hidden wrapper stores [skip, inner] while the step table names the visible inner 0.
void test_path_reaches_the_visible_side_of_a_hidden_wrapper() {
    const uint8_t pool[] = {
        IDL_KIND_BYTES_FIXED,
        0x00,
        0x04,  // 0: the hidden prefix
        IDL_KIND_U64,  // 1: the visible inner
        IDL_KIND_HIDDEN_PREFIX,
        0,
        1,  // 2
    };
    load_pool(pool, sizeof(pool), 3, 2);

    const uint8_t visible[] = {0x01, 0x00};
    assert(idl_path_check(visible, sizeof(visible), true) == 0);
    const uint8_t hidden[] = {0x01, 0x01};
    assert(idl_path_check(hidden, sizeof(hidden), true) == 0);
    const uint8_t out_of_range[] = {0x01, 0x02};
    assert(idl_path_check(out_of_range, sizeof(out_of_range), true) == -1);

    unload_pool();
}

int main() {
    printf("idl_path_test\n");

    RUN_TEST(test_path_names_a_leaf);
    RUN_TEST(test_path_iterates_a_host_counted_array);
    RUN_TEST(test_path_refuses_a_literal_index_under_a_host_counted_array);
    RUN_TEST(test_path_refuses_iteration_where_one_value_is_read);
    RUN_TEST(test_path_accepts_a_literal_index_under_a_fixed_array);
    RUN_TEST(test_path_refuses_an_index_past_the_declared_count);
    RUN_TEST(test_path_refuses_iterating_an_empty_fixed_array);
    RUN_TEST(test_path_refuses_a_struct_field_out_of_range);
    RUN_TEST(test_path_refuses_ending_on_a_container);
    RUN_TEST(test_path_refuses_descending_into_a_leaf);
    RUN_TEST(test_path_refuses_truncated_and_trailing_bytes);
    RUN_TEST(test_path_refuses_an_empty_path_and_a_missing_pool);
    RUN_TEST(test_path_accepts_a_tail_below_an_enum);
    RUN_TEST(test_path_ends_on_an_enum);
    RUN_TEST(test_path_refuses_an_option_step_other_than_zero);
    RUN_TEST(test_path_reaches_the_visible_side_of_a_hidden_wrapper);

    printf("passed\n");
    return 0;
}
