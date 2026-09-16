// Unit tests for idl_path.

#include "idl_path.h"
#include "idl_pool.h"
#include "cs_enum_cache.h"
#include "test_utils.h"
#include "app_mem_utils.h"  // mock allocator + test controls (mock_mem_*)

#include <assert.h>
#include <stdio.h>
#include <string.h>

// Load a pool written as its entry bytes, prefixed here with the entry count.
static const uint8_t TEST_PROGRAM_ID[PUBKEY_SIZE] = {0x0e};

static uint8_t G_pool_bytes[64];

static void load_pool(const uint8_t *entries, size_t size, uint8_t count, uint8_t root) {
    idl_pool_reset();
    mock_mem_reset();
    // The parsed entries borrow these bytes until the pool is reset, so they outlive the
    // call rather than sitting on the caller's stack.
    assert(size + 1 <= sizeof(G_pool_bytes));
    G_pool_bytes[0] = count;
    memcpy(G_pool_bytes + 1, entries, size);
    assert(idl_pool_provide(G_pool_bytes, size + 1, root) == 0);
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
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == 0);

    unload_pool();
}

void test_path_iterates_a_host_counted_array() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0xFF, 0xFF};
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == 0);

    unload_pool();
}

void test_path_refuses_a_literal_index_under_a_host_counted_array() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0x00, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_iteration_where_one_value_is_read() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0xFF, 0xFF};
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), false) == -1);

    unload_pool();
}

void test_path_accepts_a_literal_index_under_a_fixed_array() {
    load_pool(FIXED_POOL, sizeof(FIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0x00, 0x01};
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == 0);

    unload_pool();
}

void test_path_refuses_an_index_past_the_declared_count() {
    load_pool(FIXED_POOL, sizeof(FIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x01, 0x00, 0x02};
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == -1);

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
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_a_struct_field_out_of_range() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x01, 0x05};
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_ending_on_a_container() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    // The array itself names no value: the walk emits nothing for it.
    const uint8_t path[] = {0x01, 0x01};
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_descending_into_a_leaf() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    const uint8_t path[] = {0x02, 0x00, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == -1);

    unload_pool();
}

void test_path_refuses_truncated_and_trailing_bytes() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);

    // Two steps declared, the second one cut short.
    const uint8_t truncated[] = {0x02, 0x01, 0xFF};
    assert(idl_path_check(TEST_PROGRAM_ID, truncated, sizeof(truncated), true) == -1);

    // One step declared, a byte left over.
    const uint8_t trailing[] = {0x01, 0x00, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, trailing, sizeof(trailing), true) == -1);

    unload_pool();
}

void test_path_refuses_an_empty_path_and_a_missing_pool() {
    load_pool(PREFIXED_POOL, sizeof(PREFIXED_POOL), 3, 2);
    assert(idl_path_check(TEST_PROGRAM_ID, NULL, 0, true) == -1);
    const uint8_t path[] = {0x01, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, path, 0, true) == -1);
    unload_pool();

    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == -1);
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
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == 0);

    // The variant index itself is bounded by the pool, so an impossible one is refused.
    const uint8_t out_of_range[] = {0x01, 0x09};
    assert(idl_path_check(TEST_PROGRAM_ID, out_of_range, sizeof(out_of_range), true) == -1);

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
    assert(idl_path_check(TEST_PROGRAM_ID, path, sizeof(path), true) == 0);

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
    assert(idl_path_check(TEST_PROGRAM_ID, inner, sizeof(inner), true) == 0);
    const uint8_t other[] = {0x01, 0x01};
    assert(idl_path_check(TEST_PROGRAM_ID, other, sizeof(other), true) == -1);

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
    assert(idl_path_check(TEST_PROGRAM_ID, visible, sizeof(visible), true) == 0);
    const uint8_t hidden[] = {0x01, 0x01};
    assert(idl_path_check(TEST_PROGRAM_ID, hidden, sizeof(hidden), true) == 0);
    const uint8_t out_of_range[] = {0x01, 0x02};
    assert(idl_path_check(TEST_PROGRAM_ID, out_of_range, sizeof(out_of_range), true) == -1);

    unload_pool();
}

// STRUCT{ ENUM "sw" } with the struct as the root, so one step reaches the enum and the
// next one descends into a variant.
static const uint8_t ENUM_POOL[] = {
    IDL_KIND_ENUM,
    IDL_KIND_U8,
    0x00,
    0x04,
    0x02,
    's',
    'w',  // 0: enum "sw", u8 discriminator, 4 variants
    IDL_KIND_STRUCT,
    0x01,
    0,  // 1
};

static const uint8_t ENUM_ID[] = {'s', 'w'};

// Store one variant descriptor for enum "sw" under the program the checks run against.
static void cache_variant(uint16_t index,
                          uint8_t payload_kind,
                          const uint8_t *payload,
                          size_t payload_size) {
    assert(cs_enum_cache_add(TEST_PROGRAM_ID,
                             ENUM_ID,
                             sizeof(ENUM_ID),
                             index,
                             "Orca",
                             strlen("Orca"),
                             payload_kind,
                             payload,
                             payload_size) == 0);
}

static void unload_pool_and_cache(void) {
    cs_enum_cache_reset();
    unload_pool();
}

// The variant descriptor names the fields under it, so a step past them names no value for
// any instruction data, and the walk would report the same absence as an untaken branch.
void test_path_refuses_an_impossible_step_inside_a_variant_payload() {
    load_pool(ENUM_POOL, sizeof(ENUM_POOL), 2, 1);
    const uint8_t two_fields[] = {IDL_KIND_STRUCT, 0x02, IDL_KIND_U8, IDL_KIND_U8};
    cache_variant(1, CS_VARIANT_PAYLOAD_INLINE, two_fields, sizeof(two_fields));

    const uint8_t second_field[] = {0x03, 0x00, 0x01, 0x01};
    assert(idl_path_check(TEST_PROGRAM_ID, second_field, sizeof(second_field), true) == 0);
    const uint8_t field_seven[] = {0x03, 0x00, 0x01, 0x07};
    assert(idl_path_check(TEST_PROGRAM_ID, field_seven, sizeof(field_seven), true) == -1);

    unload_pool_and_cache();
}

// A step below an option is the case the walk cannot judge: the option states the absence,
// and the impossible step under it never shows.
void test_path_refuses_an_impossible_step_below_an_option_in_a_variant() {
    load_pool(ENUM_POOL, sizeof(ENUM_POOL), 2, 1);
    const uint8_t option_of_pair[] = {
        IDL_KIND_STRUCT,
        0x01,
        IDL_KIND_OPTION_DYNAMIC,
        IDL_KIND_U8,
        IDL_KIND_STRUCT,
        0x02,
        IDL_KIND_U8,
        IDL_KIND_U8,
    };
    cache_variant(1, CS_VARIANT_PAYLOAD_INLINE, option_of_pair, sizeof(option_of_pair));

    const uint8_t second_field[] = {0x05, 0x00, 0x01, 0x00, 0x00, 0x01};
    assert(idl_path_check(TEST_PROGRAM_ID, second_field, sizeof(second_field), true) == 0);
    const uint8_t field_seven[] = {0x05, 0x00, 0x01, 0x00, 0x00, 0x07};
    assert(idl_path_check(TEST_PROGRAM_ID, field_seven, sizeof(field_seven), true) == -1);

    unload_pool_and_cache();
}

// A variant that carries no type descriptor holds no field to name, whichever payload kind
// states that. A path stopping at the enum still names the discriminator.
void test_path_refuses_a_tail_below_a_variant_without_a_payload() {
    const uint8_t raw_size[] = {0x00, 0x04};
    load_pool(ENUM_POOL, sizeof(ENUM_POOL), 2, 1);
    cache_variant(1, CS_VARIANT_PAYLOAD_EMPTY, NULL, 0);
    cache_variant(2, CS_VARIANT_PAYLOAD_RAW_SIZE, raw_size, sizeof(raw_size));

    const uint8_t below_empty[] = {0x03, 0x00, 0x01, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, below_empty, sizeof(below_empty), true) == -1);
    const uint8_t below_raw_size[] = {0x03, 0x00, 0x02, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, below_raw_size, sizeof(below_raw_size), true) == -1);
    const uint8_t the_enum[] = {0x01, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, the_enum, sizeof(the_enum), true) == 0);

    unload_pool_and_cache();
}

// The terminal check applies inside a variant too: the walk emits no value for a container.
void test_path_refuses_ending_on_a_container_inside_a_variant() {
    load_pool(ENUM_POOL, sizeof(ENUM_POOL), 2, 1);
    const uint8_t nested[] = {IDL_KIND_STRUCT, 0x01, IDL_KIND_STRUCT, 0x01, IDL_KIND_U8};
    cache_variant(1, CS_VARIANT_PAYLOAD_INLINE, nested, sizeof(nested));

    const uint8_t on_the_struct[] = {0x03, 0x00, 0x01, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, on_the_struct, sizeof(on_the_struct), true) == -1);
    const uint8_t on_the_leaf[] = {0x04, 0x00, 0x01, 0x00, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, on_the_leaf, sizeof(on_the_leaf), true) == 0);

    unload_pool_and_cache();
}

// An enum inside a variant payload is read from the same cache, by the id its inline header
// carries.
void test_path_descends_an_enum_inside_a_variant() {
    load_pool(ENUM_POOL, sizeof(ENUM_POOL), 2, 1);
    const uint8_t inner_enum[] = {
        IDL_KIND_STRUCT,
        0x01,
        IDL_KIND_ENUM,
        IDL_KIND_U8,
        0x00,
        0x02,
        0x02,
        'i',
        'n',
    };
    const uint8_t one_field[] = {IDL_KIND_STRUCT, 0x01, IDL_KIND_U8};
    const uint8_t inner_id[] = {'i', 'n'};
    cache_variant(1, CS_VARIANT_PAYLOAD_INLINE, inner_enum, sizeof(inner_enum));
    assert(cs_enum_cache_add(TEST_PROGRAM_ID,
                             inner_id,
                             sizeof(inner_id),
                             0,
                             "Leg",
                             strlen("Leg"),
                             CS_VARIANT_PAYLOAD_INLINE,
                             one_field,
                             sizeof(one_field)) == 0);

    const uint8_t inner_leaf[] = {0x05, 0x00, 0x01, 0x00, 0x00, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID, inner_leaf, sizeof(inner_leaf), true) == 0);
    const uint8_t inner_out_of_range[] = {0x05, 0x00, 0x01, 0x00, 0x05, 0x00};
    assert(idl_path_check(TEST_PROGRAM_ID,
                          inner_out_of_range,
                          sizeof(inner_out_of_range),
                          true) == -1);

    unload_pool_and_cache();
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
    RUN_TEST(test_path_refuses_an_impossible_step_inside_a_variant_payload);
    RUN_TEST(test_path_refuses_an_impossible_step_below_an_option_in_a_variant);
    RUN_TEST(test_path_refuses_a_tail_below_a_variant_without_a_payload);
    RUN_TEST(test_path_refuses_ending_on_a_container_inside_a_variant);
    RUN_TEST(test_path_descends_an_enum_inside_a_variant);

    printf("passed\n");
    return 0;
}
