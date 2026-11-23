// Unit tests for cs_display_renderer.

#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "cs_display_renderer.h"
#include "cs_instruction_template.h"
#include "idl_kinds.h"
#include "app_mem_utils.h"
#include "dynamic_token_info.h"
#include "cs_trusted_name_cache.h"
#include "sol/printer.h"

// Test helper: the cache takes an explicit length, while every case here passes a C string.
static int add_trusted_name(const uint8_t *address, const char *name, uint8_t type) {
    size_t name_len = 0;
    if (name != NULL) {
        name_len = strlen(name);
    }
    return cs_trusted_name_cache_add(address, name, name_len, type);
}

#define TN_TYPE_TOKEN          0x04
#define TN_TYPE_SMART_CONTRACT 0x02

// display_fields, resolved, field_mint and field_decimals are dynamic in production. The renderer
// only reads them, so tests back them with fixed local storage sized to the
// largest fixture any renderer test builds, and bind the struct pointers to it.
#define TEST_RENDER_MAX_FIELDS 4
// Values one field may resolve to: one for a plain path, several for a path that iterates.
#define TEST_RENDER_MAX_VALUES 4

// Give one display field the single value a plain path resolves to.
static void set_field_value(idl_resolved_slot_t *slot,
                            uint8_t kind,
                            const uint8_t *value,
                            size_t value_size) {
    slot->values[0].kind = kind;
    slot->values[0].value = value;
    slot->values[0].value_size = value_size;
    slot->value_count = 1;
}

// Add one more value to a field that walks an array, taken from element `element_index`.
static void add_field_instance(idl_resolved_slot_t *slot,
                               uint8_t kind,
                               const uint8_t *value,
                               size_t value_size,
                               uint16_t element_index) {
    slot->values[slot->value_count].kind = kind;
    slot->values[slot->value_count].value = value;
    slot->values[slot->value_count].value_size = value_size;
    slot->instance_keys[slot->value_count] = element_index;
    slot->value_count++;
    slot->key_width = 1;
}

#define RENDER_TEST_TEMPLATE(tpl)                            \
    cs_instruction_template_t tpl;                           \
    cs_display_field_t tpl##_fields[TEST_RENDER_MAX_FIELDS]; \
    memset(&(tpl), 0, sizeof(tpl));                          \
    memset(tpl##_fields, 0, sizeof(tpl##_fields));           \
    (tpl).display_fields = tpl##_fields

#define RENDER_TEST_RESULT(res)                                                       \
    cs_instruction_result_t res;                                                      \
    idl_resolved_slot_t res##_resolved[TEST_RENDER_MAX_FIELDS];                       \
    idl_resolved_leaf_t res##_leaves[TEST_RENDER_MAX_FIELDS][TEST_RENDER_MAX_VALUES]; \
    uint16_t res##_keys[TEST_RENDER_MAX_FIELDS][TEST_RENDER_MAX_VALUES];              \
    const uint8_t *res##_field_mint[TEST_RENDER_MAX_FIELDS];                          \
    cs_field_decimals_t res##_field_decimals[TEST_RENDER_MAX_FIELDS];                 \
    memset(&(res), 0, sizeof(res));                                                   \
    memset(res##_resolved, 0, sizeof(res##_resolved));                                \
    memset(res##_leaves, 0, sizeof(res##_leaves));                                    \
    memset(res##_keys, 0, sizeof(res##_keys));                                        \
    memset(res##_field_mint, 0, sizeof(res##_field_mint));                            \
    memset(res##_field_decimals, 0, sizeof(res##_field_decimals));                    \
    for (size_t slot_i = 0; slot_i < TEST_RENDER_MAX_FIELDS; slot_i++) {              \
        res##_resolved[slot_i].values = res##_leaves[slot_i];                         \
        res##_resolved[slot_i].instance_keys = res##_keys[slot_i];                    \
    }                                                                                 \
    (res).resolved = res##_resolved;                                                  \
    (res).field_mint = res##_field_mint;                                              \
    (res).field_decimals = res##_field_decimals

// A hand-built field with no descriptor allow-list permits every cached name.
static void allow_all_names(cs_display_field_t *field) {
    if (field->source == CS_VALUE_SOURCE_ACCOUNT_PATH) {
        field->account.trusted_name.allowed_types_mask = UINT8_MAX;
        field->account.trusted_name.allowed_sources_mask = UINT8_MAX;
    } else {
        field->constant.trusted_name.allowed_types_mask = UINT8_MAX;
        field->constant.trusted_name.allowed_sources_mask = UINT8_MAX;
    }
}

// Fetch a flat element by index, asserting that it exists.
// Returns a pointer to a static: valid until the next call.
static const cs_display_flat_element_t *get_flat(size_t index) {
    static cs_display_flat_element_t flat;
    assert(cs_display_renderer_flat_element(index, &flat) == 0);
    return &flat;
}

// Dummy template used by tests that don't care about operation_type/names.
static cs_instruction_template_t G_dummy_template;
static cs_display_field_t G_dummy_fields[TEST_RENDER_MAX_FIELDS];

static void init_dummy_template(void) {
    memset(&G_dummy_template, 0, sizeof(G_dummy_template));
    memset(G_dummy_fields, 0, sizeof(G_dummy_fields));
    G_dummy_template.display_fields = G_dummy_fields;
    G_dummy_template.operation_type = "Transfer";
    G_dummy_template.display_fields[0].name = "Amount";
    G_dummy_template.display_fields[1].name = "Recipient";
}

static void test_initial_state(void) {
    printf("  test_initial_state\n");
    cs_display_renderer_reset();
    assert(cs_display_renderer_flat_count() == 0);
    assert(cs_display_renderer_instruction_count() == 0);
}

static void test_render_u64_leaf(void) {
    printf("  test_render_u64_leaf\n");
    mock_mem_reset();
    cs_display_renderer_reset();
    init_dummy_template();

    // 1000000 in little-endian
    uint8_t value[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &G_dummy_template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // 1 intent field + 1 data field = 2 elements (no program field: system is native)
    assert(cs_display_renderer_flat_count() == 2);

    const cs_display_flat_element_t *header = get_flat(0);
    assert(header != NULL);
    assert(strcmp(header->title, "Instruction intent") == 0);
    assert(strcmp(header->value, "Transfer") == 0);

    const cs_display_flat_element_t *elem = get_flat(1);
    assert(elem != NULL);
    assert(strcmp(elem->title, "Amount") == 0);
    assert(strcmp(elem->value, "1000000") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A u32 with the high bit set must render as an unsigned value, not sign-extended into 64 bits.
static void test_render_u32_high_bit_leaf(void) {
    printf("  test_render_u32_high_bit_leaf\n");
    mock_mem_reset();
    cs_display_renderer_reset();
    init_dummy_template();

    // 0x80000000 (2147483648) little-endian: high bit of the u32 set.
    uint8_t value[] = {0x00, 0x00, 0x00, 0x80};
    RENDER_TEST_RESULT(instr);
    instr.template = &G_dummy_template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);

    const cs_display_flat_element_t *elem = get_flat(1);
    assert(elem != NULL);
    assert(strcmp(elem->title, "Amount") == 0);
    assert(strcmp(elem->value, "2147483648") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_bool_leaf(void) {
    printf("  test_render_bool_leaf\n");
    mock_mem_reset();
    cs_display_renderer_reset();
    init_dummy_template();

    uint8_t val_true = 1;
    uint8_t val_false = 0;

    RENDER_TEST_RESULT(instr);
    instr.template = &G_dummy_template;
    set_field_value(&instr.resolved[0], IDL_KIND_BOOL_U8, &val_true, 1);
    set_field_value(&instr.resolved[1], IDL_KIND_BOOL_U8, &val_false, 1);
    instr.resolved_count = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // 1 intent + 2 fields = 3 elements (no program field: system is native)
    assert(cs_display_renderer_flat_count() == 3);
    assert(strcmp(get_flat(0)->title, "Instruction intent") == 0);
    assert(strcmp(get_flat(0)->value, "Transfer") == 0);
    assert(strcmp(get_flat(1)->title, "Amount") == 0);
    assert(strcmp(get_flat(1)->value, "True") == 0);
    assert(strcmp(get_flat(2)->title, "Recipient") == 0);
    assert(strcmp(get_flat(2)->value, "False") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A display field whose path descends through an absent OPTION reaches no leaf. Curated IDLs
// declare such fields routinely, so the instance simply does not carry them: the field is
// left out and the rest of the instruction still renders.
static void test_render_absent_field_is_omitted(void) {
    printf("  test_render_absent_field_is_omitted\n");
    mock_mem_reset();
    cs_display_renderer_reset();
    init_dummy_template();

    RENDER_TEST_RESULT(instr);
    instr.template = &G_dummy_template;

    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // Intent still emitted, the absent field contributes nothing (native program: no
    // program line).
    assert(cs_display_renderer_flat_count() == 1);
    assert(strcmp(get_flat(0)->title, "Instruction intent") == 0);
    assert(strcmp(get_flat(0)->value, "Transfer") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_empty_input(void) {
    printf("  test_render_empty_input\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    assert(cs_display_renderer_run(NULL, 0, NULL) == 0);
    assert(cs_display_renderer_flat_count() == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_alloc_failure(void) {
    printf("  test_alloc_failure\n");
    mock_mem_reset();
    cs_display_renderer_reset();
    init_dummy_template();

    uint8_t value[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &G_dummy_template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    // The very first allocation (instruction array) fails before any instruction
    // is appended, so the run returns -1 with the renderer still empty.
    mock_mem_fail_after(0);
    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);
    assert(cs_display_renderer_flat_count() == 0);

    mock_mem_reset();
    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// Each allocation after the instruction array fails in turn: the run returns -1 and the reset
// frees the partial group whole. The sweep ends at the budget that lets the run finish, so a new
// allocation in the render path is covered with no bound to update here.
static void test_oom_at_each_alloc_site(void) {
    printf("  test_oom_at_each_alloc_site\n");
    init_dummy_template();

    uint8_t value[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &G_dummy_template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    // Well past what one single-field instruction takes. Reaching it means the run never
    // completed, and the sweep would otherwise spin.
    const int budget_limit = 32;
    int budget = 1;
    bool completed = false;
    while (!completed) {
        assert(budget < budget_limit);
        mock_mem_reset();
        cs_display_renderer_reset();

        mock_mem_fail_after(budget);
        bool survivor = true;
        completed = (cs_display_renderer_run(&instr, 1, &survivor) == 0);
        if (!completed) {
            // The instruction and its intent are in place before any allocation past the
            // first, so the group is retained rather than self-dropped.
            assert(cs_display_renderer_flat_count() >= 1);
        }

        // Fault injection off, and the counter left alone, so the teardown cannot fail while
        // it releases the partial group and a block it keeps still shows.
        mock_mem_fail_after(-1);
        cs_display_renderer_reset();
        assert(mock_mem_outstanding() == 0);
        budget++;
    }
    // More than one allocation, or the sweep only failed the instruction array.
    assert(budget > 2);
}

static void test_header_value_with_program_name(void) {
    printf("  test_header_value_with_program_name\n");
    mock_mem_reset();
    cs_display_renderer_reset();
    init_dummy_template();
    G_dummy_template.program_name = "Jupiter";
    // Non-native program_id so the "Program" field is shown
    memset(G_dummy_template.program_id, 0xAA, PUBKEY_SIZE);

    RENDER_TEST_RESULT(instr);
    instr.template = &G_dummy_template;
    instr.resolved_count = 0;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // intent + program = 2 elements
    assert(cs_display_renderer_flat_count() == 2);

    const cs_display_flat_element_t *intent = get_flat(0);
    assert(strcmp(intent->title, "Instruction intent") == 0);
    assert(strcmp(intent->value, "Transfer") == 0);

    const cs_display_flat_element_t *program = get_flat(1);
    assert(strcmp(program->title, "Program") == 0);
    assert(strcmp(program->value, "Jupiter") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_header_value_fallback_to_program_address(void) {
    printf("  test_header_value_fallback_to_program_address\n");
    mock_mem_reset();
    cs_display_renderer_reset();
    init_dummy_template();
    // program_name left empty (zeroed by init_dummy_template)
    // Set a known program_id: all-ones gives a deterministic base58 (non-native)
    memset(G_dummy_template.program_id, 1, 32);

    RENDER_TEST_RESULT(instr);
    instr.template = &G_dummy_template;
    instr.resolved_count = 0;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // intent + program = 2 elements
    assert(cs_display_renderer_flat_count() == 2);

    const cs_display_flat_element_t *intent = get_flat(0);
    assert(strcmp(intent->title, "Instruction intent") == 0);
    assert(strcmp(intent->value, "Transfer") == 0);

    const cs_display_flat_element_t *program = get_flat(1);
    assert(strcmp(program->title, "Program") == 0);
    // The value should be a base58 address (non-empty)
    assert(strlen(program->value) > 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_mixed_argument_and_account_fields(void) {
    printf("  test_render_mixed_argument_and_account_fields\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Swap";
    template.program_name = "Jupiter";
    // Non-native program_id so the "Program" field is shown
    memset(template.program_id, 0xAA, PUBKEY_SIZE);

    // Field 0: ACCOUNT_PATH (resolved to pubkey externally)
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_fields[0].account.index = 2;
    template.display_fields[0].name = "Destination";

    // Field 1: ARGUMENT_PATH (resolved by walker to u32)
    template.display_fields[1].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[1].name = "Amount";

    template.display_field_count = 2;

    // Build the resolved array as walk_transaction would produce it
    uint8_t pubkey[32];
    memset(pubkey, 0x42, 32);
    uint8_t amount_bytes[] = {0xE8, 0x03, 0x00, 0x00};  // 1000

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    instr.resolved_count = 2;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, pubkey, 32);
    set_field_value(&instr.resolved[1], IDL_KIND_U32, amount_bytes, 4);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // 1 intent + 1 program + 2 content fields = 4 elements
    assert(cs_display_renderer_flat_count() == 4);

    const cs_display_flat_element_t *intent = get_flat(0);
    assert(strcmp(intent->title, "Instruction intent") == 0);
    assert(strcmp(intent->value, "Swap") == 0);

    const cs_display_flat_element_t *program = get_flat(1);
    assert(strcmp(program->title, "Program") == 0);
    assert(strcmp(program->value, "Jupiter") == 0);

    const cs_display_flat_element_t *dest = get_flat(2);
    assert(strcmp(dest->title, "Destination") == 0);
    // Value should be a base58-encoded pubkey (all 0x42 bytes)
    assert(strlen(dest->value) > 0);

    const cs_display_flat_element_t *amount = get_flat(3);
    assert(strcmp(amount->title, "Amount") == 0);
    assert(strcmp(amount->value, "1000") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A descriptor-embedded address renders as its cached trusted name, and as the base58
// address when no name is cached.
static void test_render_constant_address(void) {
    printf("  test_render_constant_address\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t named[PUBKEY_SIZE];
    memset(named, 0x42, sizeof(named));
    uint8_t unnamed[PUBKEY_SIZE];
    memset(unnamed, 0x43, sizeof(unnamed));
    assert(add_trusted_name(named, "Jupiter", TN_TYPE_SMART_CONTRACT) == 0);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Fee account";
    template.display_fields[0].source = CS_VALUE_SOURCE_CONSTANT;
    allow_all_names(&template.display_fields[0]);
    template.display_fields[1].name = "Mint";
    template.display_fields[1].source = CS_VALUE_SOURCE_CONSTANT;
    allow_all_names(&template.display_fields[1]);
    template.display_field_count = 2;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, named, sizeof(named));
    set_field_value(&instr.resolved[1], IDL_KIND_PUBKEY_32, unnamed, sizeof(unnamed));
    instr.resolved_count = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 3);
    assert(strcmp(get_flat(1)->title, "Fee account") == 0);
    assert(strcmp(get_flat(1)->value, "Jupiter") == 0);
    assert(strcmp(get_flat(2)->title, "Mint") == 0);
    assert(strcmp(get_flat(2)->value, "5XZobBCgcyuBM4m1E1rZVei7Me6V8FzwSLexuU194KcN") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_amount_with_decimals(void) {
    printf("  test_render_amount_with_decimals\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_AMOUNT;
    template.display_fields[0].argument.format.amount.decimals = 9;
    template.display_field_count = 1;

    // 1_000_000_000 lamports = 1 SOL (9 decimals)
    uint8_t value[] = {0x00, 0xCA, 0x9A, 0x3B, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->title, "Amount") == 0);
    assert(strcmp(get_flat(1)->value, "1") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_amount_zero_decimals(void) {
    printf("  test_render_amount_zero_decimals\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Count";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_AMOUNT;
    template.display_fields[0].argument.format.amount.decimals = 0;
    template.display_field_count = 1;

    uint8_t value[] = {0xE8, 0x03, 0x00, 0x00};  // 1000 in u32 LE
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "1000") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A PARAM_AMOUNT whose leaf is at the u64 maximum renders its MAX_LABEL instead
// of the scaled number.
static void test_render_amount_max_label(void) {
    printf("  test_render_amount_max_label\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Approve";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_AMOUNT;
    template.display_fields[0].argument.format.amount.decimals = 9;
    template.display_fields[0].argument.format.amount.max_label = "Unlimited";
    template.display_field_count = 1;

    uint8_t value[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};  // u64 max
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "Unlimited") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A MAX_LABEL present but the leaf below its type maximum renders the number.
static void test_render_amount_max_label_below_max(void) {
    printf("  test_render_amount_max_label_below_max\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Approve";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_AMOUNT;
    template.display_fields[0].argument.format.amount.decimals = 0;
    template.display_fields[0].argument.format.amount.max_label = "Unlimited";
    template.display_field_count = 1;

    uint8_t value[] = {0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};  // u64 max - 1
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "18446744073709551614") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// MAX_LABEL applies to the leaf's own IDL width: a u8 leaf at 0xFF is at max even
// though it is far below the u64 maximum.
static void test_render_amount_max_label_u8_width(void) {
    printf("  test_render_amount_max_label_u8_width\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Approve";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_AMOUNT;
    template.display_fields[0].argument.format.amount.decimals = 0;
    template.display_fields[0].argument.format.amount.max_label = "Max";
    template.display_field_count = 1;

    uint8_t value[] = {0xFF};  // u8 max
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U8, value, 1);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "Max") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A PARAM_TOKEN_AMOUNT at its type maximum renders MAX_LABEL instead of the
// amount + ticker.
static void test_render_token_amount_max_label(void) {
    printf("  test_render_token_amount_max_label\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Approve";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0].argument.format.token_amount.mint_source = CS_TOKEN_MINT_NATIVE;
    template.display_fields[0].argument.format.token_amount.max_label = "Unlimited";
    template.display_field_count = 1;

    uint8_t value[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};  // u64 max
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "Unlimited") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// The spec bounds MAX_LABEL nowhere, so a long one renders whole. A shortened label would
// misrepresent the amount, and the value buffer is sized to the label the field carries.
static void test_render_amount_long_max_label(void) {
    printf("  test_render_amount_long_max_label\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    char long_label[200];
    memset(long_label, 'x', sizeof(long_label) - 1);
    long_label[sizeof(long_label) - 1] = '\0';

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Approve";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_AMOUNT;
    template.display_fields[0].argument.format.amount.decimals = 0;
    template.display_fields[0].argument.format.amount.max_label = long_label;
    template.display_field_count = 1;

    uint8_t value[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};  // u64 max
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, long_label) == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A MAX_LABEL present but the token amount below its type maximum renders the
// normal amount + ticker, not the label.
static void test_render_token_amount_below_max_with_label(void) {
    printf("  test_render_token_amount_below_max_with_label\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Approve";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0].argument.format.token_amount.mint_source = CS_TOKEN_MINT_NATIVE;
    template.display_fields[0].argument.format.token_amount.max_label = "Unlimited";
    template.display_field_count = 1;

    // 1_000_000_000 lamports = 1 SOL, well below the u64 maximum.
    uint8_t value[] = {0x00, 0xCA, 0x9A, 0x3B, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "1 SOL") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_token_amount_native(void) {
    printf("  test_render_token_amount_native\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0].argument.format.token_amount.mint_source = CS_TOKEN_MINT_NATIVE;
    template.display_field_count = 1;

    // 1_000_000_000 lamports = 1 SOL
    uint8_t value[] = {0x00, 0xCA, 0x9A, 0x3B, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "1 SOL") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A descriptor that declares no mint (NONE) renders the amount bare, with no
// ticker and no decimal scaling.
static void test_render_token_amount_none(void) {
    printf("  test_render_token_amount_none\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0].argument.format.token_amount.mint_source = CS_TOKEN_MINT_NONE;
    template.display_field_count = 1;

    // 1000000 in u64 LE
    uint8_t value[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "1000000") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A descriptor that references a mint (CONSTANT here) which the registry does
// not recognize renders with a "???" ticker and no decimal scaling.
static void test_render_token_amount_unknown(void) {
    printf("  test_render_token_amount_unknown\n");
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0].argument.format.token_amount.mint_source = CS_TOKEN_MINT_CONSTANT;
    template.display_field_count = 1;

    // 1000000 in u64 LE
    uint8_t value[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint8_t unknown_mint[32];
    memset(unknown_mint, 0x55, 32);
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;
    instr.field_mint[0] = unknown_mint;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "1000000 ???") == 0);

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_account_full_address(void) {
    printf("  test_render_account_full_address\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "To";
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_field_count = 1;

    uint8_t pubkey[32];
    memset(pubkey, 0x42, 32);
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, pubkey, 32);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);

    const char *val = get_flat(1)->value;
    // Full base58 address (32 bytes all-0x42 encodes to a ~44 char string)
    assert(strlen(val) > 30);
    // Must not be truncated short form
    assert(val[7] != '.' || val[8] != '.');

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_enum_variant_name(void) {
    printf("  test_render_enum_variant_name\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Test";
    template.display_fields[0].name = "Kind";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_ENUM;
    template.display_field_count = 1;

    // The walker resolves an enum leaf to the selected variant's display name.
    const char *variant_name = "Withdraw";
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0],
                    IDL_KIND_ENUM,
                    (const uint8_t *) variant_name,
                    strlen(variant_name));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "Withdraw") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A long variant name renders whole: the value buffer follows the leaf's own size, so no
// shared ceiling turns a legitimate descriptor into a refusal.
static void test_render_long_enum_variant_name(void) {
    printf("  test_render_long_enum_variant_name\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Test";
    template.display_fields[0].name = "Kind";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_ENUM;
    template.display_field_count = 1;

    uint8_t long_name[256];
    memset(long_name, 'x', sizeof(long_name));
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_ENUM, long_name, sizeof(long_name));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strlen(get_flat(1)->value) == sizeof(long_name));

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_string_long_now_renders(void) {
    printf("  test_render_string_long_now_renders\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Test";
    template.display_fields[0].name = "Kind";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_ENUM;
    template.display_field_count = 1;

    char long_value[101];
    memset(long_value, 'y', 100);
    long_value[100] = '\0';
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_ENUM, (uint8_t *) long_value, 100);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strlen(get_flat(1)->value) == 100);
    assert(strcmp(get_flat(1)->value, long_value) == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_unsupported_param_type(void) {
    printf("  test_render_unsupported_param_type\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Test";
    template.display_fields[0].name = "Field";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = 0xFF;  // no such param type
    template.display_field_count = 1;

    uint8_t value = 1;
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U8, &value, 1);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_token_amount_resolved_mint(void) {
    printf("  test_render_token_amount_resolved_mint\n");
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    // Register a mock token: USDC with 6 decimals
    uint8_t usdc_mint[32];
    memset(usdc_mint, 0xAA, 32);
    mock_dynamic_token_info_set(usdc_mint, "USDC", 6);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0]
        .argument.format.token_amount.mint_source = CS_TOKEN_MINT_ACCOUNT_INDEX;
    template.display_field_count = 1;

    // 1_500_000 = 1.5 USDC (6 decimals)
    uint8_t value[] = {0x60, 0xE3, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;
    instr.field_mint[0] = usdc_mint;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "1.5 USDC") == 0);

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
}

// DECIMALS with no mint scales the amount by the resolved value and shows no ticker.
static void test_render_token_amount_none_with_decimals(void) {
    printf("  test_render_token_amount_none_with_decimals\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0].argument.format.token_amount.mint_source = CS_TOKEN_MINT_NONE;
    template.display_fields[0].argument.format.token_amount.has_decimals = true;
    template.display_field_count = 1;

    uint8_t value[] = {0x96, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};  // 150
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;
    instr.field_decimals[0].is_known = true;
    instr.field_decimals[0].value = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "1.5") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// DECIMALS with a known mint takes the ticker from TOKEN_INFO and the scale from DECIMALS.
static void test_render_token_amount_resolved_mint_with_decimals(void) {
    printf("  test_render_token_amount_resolved_mint_with_decimals\n");
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    uint8_t mint[32];
    memset(mint, 0xAA, 32);
    mock_dynamic_token_info_set(mint, "AAA", 6);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0]
        .argument.format.token_amount.mint_source = CS_TOKEN_MINT_ACCOUNT_INDEX;
    template.display_fields[0].argument.format.token_amount.has_decimals = true;
    template.display_field_count = 1;

    uint8_t value[] = {0x96, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};  // 150
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;
    instr.field_mint[0] = mint;
    instr.field_decimals[0].is_known = true;
    instr.field_decimals[0].value = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "1.5 AAA") == 0);

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
}

// Render one TOKEN_AMOUNT field that declares DECIMALS the instruction does not hold.
static int render_unknown_decimals(uint8_t mint_source) {
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    uint8_t mint[32];
    memset(mint, 0xAA, 32);
    mock_dynamic_token_info_set(mint, "AAA", 6);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0].argument.format.token_amount.mint_source = mint_source;
    template.display_fields[0].argument.format.token_amount.has_decimals = true;
    template.display_field_count = 1;

    uint8_t value[] = {0x96, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};  // 150
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, sizeof(value));
    instr.resolved_count = 1;
    instr.field_mint[0] = mint;

    bool survivor = true;
    int status = cs_display_renderer_run(&instr, 1, &survivor);

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
    return status;
}

// A value whose declared scale is unknown is refused, with or without a mint.
static void test_render_token_amount_unknown_decimals_refused(void) {
    printf("  test_render_token_amount_unknown_decimals_refused\n");
    assert(render_unknown_decimals(CS_TOKEN_MINT_NONE) == -1);
    assert(render_unknown_decimals(CS_TOKEN_MINT_CONSTANT) == -1);
}

// Helper: build a single-field template rooted at an ARGUMENT_PATH.
static void init_argument_template(cs_instruction_template_t *template,
                                   char *field_name,
                                   uint8_t param_type) {
    // Backing for the caller's template; one such template is live at a time.
    static cs_display_field_t fields[TEST_RENDER_MAX_FIELDS];
    memset(template, 0, sizeof(*template));
    memset(fields, 0, sizeof(fields));
    template->display_fields = fields;
    template->operation_type = "Test";
    template->display_fields[0].name = field_name;
    template->display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template->display_fields[0].argument.param_type = param_type;
    if (param_type == CS_PARAM_TYPE_ACCOUNT) {
        template->display_fields[0].argument.format.trusted_name.allowed_types_mask = UINT8_MAX;
        template->display_fields[0].argument.format.trusted_name.allowed_sources_mask = UINT8_MAX;
    }
    template->display_field_count = 1;
}

static void test_render_datetime(void) {
    printf("  test_render_datetime\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "When", CS_PARAM_TYPE_DATETIME);
    template.display_fields[0].argument.format.datetime.ticks_per_second = 1;

    // 1700000000 seconds since Unix epoch -> 2023-11-14T22:13:20+00:00
    // 1700000000 == 0x6553F100
    uint8_t value[] = {0x00, 0xF1, 0x53, 0x65, 0x00, 0x00, 0x00, 0x00};

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert(strcmp(get_flat(1)->value, "2023-11-14T22:13:20+00:00") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_datetime_ticks_scaling(void) {
    printf("  test_render_datetime_ticks_scaling\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "When", CS_PARAM_TYPE_DATETIME);
    // Milliseconds: 1000 ticks per second.
    template.display_fields[0].argument.format.datetime.ticks_per_second = 1000;

    // 1700000000000 ms = 0x18BC33FDE00 -> 1700000000 seconds
    uint64_t ticks = 1700000000000ULL;
    uint8_t value[8];
    for (size_t i = 0; i < 8; i++) {
        value[i] = (uint8_t) (ticks >> (8 * i));
    }

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "2023-11-14T22:13:20+00:00") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A Solana UnixTimestamp is an i64: a DATETIME field over a signed leaf must
// render, not be refused.
static void test_render_datetime_signed_i64(void) {
    printf("  test_render_datetime_signed_i64\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "When", CS_PARAM_TYPE_DATETIME);
    template.display_fields[0].argument.format.datetime.ticks_per_second = 1;

    // 1700000000 seconds -> 2023-11-14T22:13:20+00:00, stored as i64.
    uint8_t value[] = {0x00, 0xF1, 0x53, 0x65, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "2023-11-14T22:13:20+00:00");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A negative i64 timestamp is a valid pre-1970 date.
static void test_render_datetime_negative_i64(void) {
    printf("  test_render_datetime_negative_i64\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "When", CS_PARAM_TYPE_DATETIME);
    template.display_fields[0].argument.format.datetime.ticks_per_second = 1;

    // -1 second -> 1969-12-31T23:59:59+00:00.
    uint8_t value[8];
    memset(value, 0xFF, sizeof(value));
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "1969-12-31T23:59:59+00:00");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_datetime_out_of_range(void) {
    printf("  test_render_datetime_out_of_range\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "When", CS_PARAM_TYPE_DATETIME);
    template.display_fields[0].argument.format.datetime.ticks_per_second = 1;

    // Adding 2^32 days leaves the truncated 32-bit day number unchanged, so only the range
    // check keeps this value from rendering as 2026-08-17
    int64_t ticks = 1787000000 + (INT64_C(1) << 32) * 86400;
    uint8_t value[8];
    for (size_t i = 0; i < 8; i++) {
        value[i] = (uint8_t) ((uint64_t) ticks >> (8 * i));
    }

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_duration(void) {
    printf("  test_render_duration\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Duration", CS_PARAM_TYPE_DURATION);

    // 3661 seconds = 01:01:01
    uint8_t value[] = {0x4D, 0x0E, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "01:01:01") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_duration_zero(void) {
    printf("  test_render_duration_zero\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Duration", CS_PARAM_TYPE_DURATION);

    uint8_t value = 0;
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U8, &value, 1);
    instr.resolved_count = 1;

    bool survivor = true;
    // A zero value is a valid duration of no elapsed time.
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "00:00:00") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A duration held in a signed integer renders like the unsigned form.
static void test_render_duration_signed(void) {
    printf("  test_render_duration_signed\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Duration", CS_PARAM_TYPE_DURATION);

    // 3661 seconds = 01:01:01, encoded as a little-endian i64.
    uint8_t value[] = {0x4D, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "01:01:01") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A negative signed duration has no meaning and must be refused.
static void test_render_duration_negative(void) {
    printf("  test_render_duration_negative\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Duration", CS_PARAM_TYPE_DURATION);

    // -1 as a little-endian i64.
    uint8_t value[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_unit_suffix(void) {
    printf("  test_render_unit_suffix\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Rate", CS_PARAM_TYPE_UNIT);
    template.display_fields[0].argument.format.unit.symbol = "%";
    template.display_fields[0].argument.format.unit.decimals = 2;
    template.display_fields[0].argument.format.unit.prefix = false;

    // 1250 with 2 decimals -> "12.5"
    uint8_t value[] = {0xE2, 0x04, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "12.5 %") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_unit_prefix(void) {
    printf("  test_render_unit_prefix\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Price", CS_PARAM_TYPE_UNIT);
    template.display_fields[0].argument.format.unit.symbol = "$";
    template.display_fields[0].argument.format.unit.decimals = 0;
    template.display_fields[0].argument.format.unit.prefix = true;

    uint8_t value[] = {0x2A, 0x00, 0x00, 0x00};  // 42
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "$ 42") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A symbol-less unit must render the bare number with no dangling separator.
static void test_render_unit_no_symbol(void) {
    printf("  test_render_unit_no_symbol\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Count", CS_PARAM_TYPE_UNIT);
    template.display_fields[0].argument.format.unit.symbol = NULL;
    template.display_fields[0].argument.format.unit.decimals = 0;
    template.display_fields[0].argument.format.unit.prefix = false;

    uint8_t value[] = {0x2A, 0x00, 0x00, 0x00};  // 42
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "42") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A unit held in a signed integer renders like the unsigned form.
static void test_render_unit_signed_positive(void) {
    printf("  test_render_unit_signed_positive\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Slippage", CS_PARAM_TYPE_UNIT);
    template.display_fields[0].argument.format.unit.symbol = NULL;
    template.display_fields[0].argument.format.unit.decimals = 0;
    template.display_fields[0].argument.format.unit.prefix = false;

    uint8_t value[] = {0x05, 0x00, 0x00, 0x00};  // 5 as a little-endian i32
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "5") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A negative unit keeps its sign ahead of the scaled number.
static void test_render_unit_signed_negative(void) {
    printf("  test_render_unit_signed_negative\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Rate", CS_PARAM_TYPE_UNIT);
    template.display_fields[0].argument.format.unit.symbol = "%";
    template.display_fields[0].argument.format.unit.decimals = 2;
    template.display_fields[0].argument.format.unit.prefix = false;

    // -1250 as a little-endian i32, which 2 decimals scale to -12.5
    uint8_t value[] = {0x1E, 0xFB, 0xFF, 0xFF};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "-12.5 %") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A prefixed symbol stays ahead of the sign of a negative unit.
static void test_render_unit_signed_negative_prefix(void) {
    printf("  test_render_unit_signed_negative_prefix\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Price", CS_PARAM_TYPE_UNIT);
    template.display_fields[0].argument.format.unit.symbol = "$";
    template.display_fields[0].argument.format.unit.decimals = 0;
    template.display_fields[0].argument.format.unit.prefix = true;

    // -42 as a little-endian i64
    uint8_t value[] = {0xD6, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "$ -42") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// The most negative i64 has no positive counterpart, so its magnitude must still print.
static void test_render_unit_signed_minimum(void) {
    printf("  test_render_unit_signed_minimum\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Offset", CS_PARAM_TYPE_UNIT);
    template.display_fields[0].argument.format.unit.symbol = NULL;
    template.display_fields[0].argument.format.unit.decimals = 0;
    template.display_fields[0].argument.format.unit.prefix = false;

    // INT64_MIN as a little-endian i64
    uint8_t value[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_I64, value, 8);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "-9223372036854775808") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A transaction-level field appended after a normal run becomes the last element.
static void test_display_renderer_append(void) {
    printf("  test_display_renderer_append\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    // A NULL title or value is refused and appends nothing.
    assert(cs_display_renderer_append_transaction_field(NULL, "value") == -1);
    assert(cs_display_renderer_append_transaction_field("title", NULL) == -1);
    assert(cs_display_renderer_flat_count() == 0);

    cs_instruction_template_t template;
    init_argument_template(&template, "Count", CS_PARAM_TYPE_UNIT);
    template.display_fields[0].argument.format.unit.symbol = NULL;

    uint8_t value[] = {0x2A, 0x00, 0x00, 0x00};  // 42
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    size_t before = cs_display_renderer_flat_count();
    assert(before >= 1);

    assert(cs_display_renderer_append_transaction_field("Max priority fees", "0.001 SOL") == 0);
    assert(cs_display_renderer_flat_count() == before + 1);
    assert(strcmp(get_flat(before)->title, "Max priority fees") == 0);
    assert(strcmp(get_flat(before)->value, "0.001 SOL") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// PARAM_ACCOUNT over an instruction-data leaf shows the same address form as a slot of the
// accounts array.
static void test_render_argument_account_address(void) {
    printf("  test_render_argument_account_address\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Owner", CS_PARAM_TYPE_ACCOUNT);

    uint8_t pubkey[32];
    memset(pubkey, 0x42, 32);
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, pubkey, 32);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "5TeWSsjg2gbxCyWVniXeCmwM7UtHTCK7svzJr5xYJzHf") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A cached trusted name whose (type, source) satisfy the field allow-list is
// rendered as the human-readable name.
static void test_render_trusted_name_resolved(void) {
    printf("  test_render_trusted_name_resolved\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t pubkey[32];
    memset(pubkey, 0x42, 32);
    assert(add_trusted_name(pubkey, "CODE", TN_TYPE_TOKEN) == 0);

    cs_instruction_template_t template;
    init_argument_template(&template, "Token", CS_PARAM_TYPE_TRUSTED_NAME);
    template.display_fields[0]
        .argument.format.trusted_name.allowed_types_mask = (uint8_t) (1 << TN_TYPE_TOKEN);
    template.display_fields[0]
        .argument.format.trusted_name
        .allowed_sources_mask = (uint8_t) (1 << CS_TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST);

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, pubkey, 32);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "CODE") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// The spec bounds NAME nowhere, so a long trusted name is rendered in full. This length
// overruns any single shared render buffer, which is what makes it worth pinning.
#define LONG_TRUSTED_NAME_LEN 200

static void test_render_trusted_name_long(void) {
    printf("  test_render_trusted_name_long\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    char long_name[LONG_TRUSTED_NAME_LEN + 1];
    memset(long_name, 'A', LONG_TRUSTED_NAME_LEN);
    long_name[LONG_TRUSTED_NAME_LEN] = '\0';

    uint8_t pubkey[32];
    memset(pubkey, 0x42, 32);
    assert(add_trusted_name(pubkey, long_name, TN_TYPE_TOKEN) == 0);

    cs_instruction_template_t template;
    init_argument_template(&template, "Token", CS_PARAM_TYPE_TRUSTED_NAME);
    template.display_fields[0]
        .argument.format.trusted_name.allowed_types_mask = (uint8_t) (1 << TN_TYPE_TOKEN);
    template.display_fields[0]
        .argument.format.trusted_name
        .allowed_sources_mask = (uint8_t) (1 << CS_TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST);

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, pubkey, 32);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // The full name is rendered, not truncated.
    assert(strlen(get_flat(1)->value) == LONG_TRUSTED_NAME_LEN);
    assert(strcmp(get_flat(1)->value, long_name) == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// No cached descriptor for the address: fall back to the base58 address.
static void test_render_trusted_name_cache_miss(void) {
    printf("  test_render_trusted_name_cache_miss\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Token", CS_PARAM_TYPE_TRUSTED_NAME);

    uint8_t pubkey[32];
    memset(pubkey, 0x42, 32);
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, pubkey, 32);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "5TeWSsjg2gbxCyWVniXeCmwM7UtHTCK7svzJr5xYJzHf") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// A cached name whose type is outside the field's allow-list is not used; the base58
// address is shown instead.
static void test_render_trusted_name_type_not_allowed(void) {
    printf("  test_render_trusted_name_type_not_allowed\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t pubkey[32];
    memset(pubkey, 0x42, 32);
    // Cached as SMART_CONTRACT, but the field only permits TOKEN.
    assert(add_trusted_name(pubkey, "Jupiter", TN_TYPE_SMART_CONTRACT) == 0);

    cs_instruction_template_t template;
    init_argument_template(&template, "Token", CS_PARAM_TYPE_TRUSTED_NAME);
    template.display_fields[0]
        .argument.format.trusted_name.allowed_types_mask = (uint8_t) (1 << TN_TYPE_TOKEN);
    template.display_fields[0]
        .argument.format.trusted_name
        .allowed_sources_mask = (uint8_t) (1 << CS_TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST);

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, pubkey, 32);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "5TeWSsjg2gbxCyWVniXeCmwM7UtHTCK7svzJr5xYJzHf") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// An empty allow-list mask permits nothing: the cached name is not used and the
// base58 address is shown.
static void test_render_trusted_name_empty_mask(void) {
    printf("  test_render_trusted_name_empty_mask\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t pubkey[32];
    memset(pubkey, 0x42, 32);
    assert(add_trusted_name(pubkey, "Jupiter", TN_TYPE_SMART_CONTRACT) == 0);

    cs_instruction_template_t template;
    init_argument_template(&template, "Program", CS_PARAM_TYPE_TRUSTED_NAME);

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, pubkey, 32);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "5TeWSsjg2gbxCyWVniXeCmwM7UtHTCK7svzJr5xYJzHf") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// A plain PARAM_ACCOUNT field (e.g. a mint) is labelled with its trusted name
// when the CAL provided one, even though the field carries no allow-list.
static void test_render_account_resolves_trusted_name(void) {
    printf("  test_render_account_resolves_trusted_name\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t mint[32];
    memset(mint, 0x55, 32);
    assert(add_trusted_name(mint, "USDC", TN_TYPE_TOKEN) == 0);

    cs_instruction_template_t template;
    init_argument_template(&template, "Mint", CS_PARAM_TYPE_ACCOUNT);

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, mint, 32);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "USDC") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// An address field whose path lands on a longer byte leaf is refused: rendering its first
// 32 bytes would show an address while the tail stays unseen and signed.
static void test_render_account_rejects_oversized_leaf(void) {
    printf("  test_render_account_rejects_oversized_leaf\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Owner", CS_PARAM_TYPE_ACCOUNT);

    uint8_t bytes[64];
    memset(bytes, 0x42, sizeof(bytes));
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// The leaf is the right length but not the public-key type, so it names no address.
static void test_render_account_rejects_non_pubkey_kind(void) {
    printf("  test_render_account_rejects_non_pubkey_kind\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Owner", CS_PARAM_TYPE_ACCOUNT);

    uint8_t bytes[32];
    memset(bytes, 0x42, sizeof(bytes));
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_BYTES_FIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A cached name sitting on the same bytes does not make a non-pubkey leaf an address: the
// name is not looked up and the field is refused.
static void test_render_trusted_name_rejects_non_pubkey_kind(void) {
    printf("  test_render_trusted_name_rejects_non_pubkey_kind\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t bytes[32];
    memset(bytes, 0x42, sizeof(bytes));
    assert(add_trusted_name(bytes, "CODE", TN_TYPE_TOKEN) == 0);

    cs_instruction_template_t template;
    init_argument_template(&template, "Token", CS_PARAM_TYPE_TRUSTED_NAME);
    template.display_fields[0]
        .argument.format.trusted_name.allowed_types_mask = (uint8_t) (1 << TN_TYPE_TOKEN);
    template.display_fields[0]
        .argument.format.trusted_name
        .allowed_sources_mask = (uint8_t) (1 << CS_TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST);

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_FIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// A public-key leaf must carry exactly 32 bytes.
static void test_render_account_rejects_short_pubkey(void) {
    printf("  test_render_account_rejects_short_pubkey\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Owner", CS_PARAM_TYPE_ACCOUNT);

    uint8_t bytes[32];
    memset(bytes, 0x42, sizeof(bytes));
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, bytes, 31);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_string_ascii(void) {
    printf("  test_render_string_ascii\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Memo", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_ASCII;
    template.display_fields[0].argument.format.string.has_slice = false;

    const char *text = "hello";
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0],
                    IDL_KIND_STRING_PREFIXED,
                    (const uint8_t *) text,
                    strlen(text));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "hello") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A code point the screen has no glyph for is drawn as the substitute, so the row still says
// that the field holds content the device could not draw in full.
static void test_render_string_substitutes_undrawable(void) {
    printf("  test_render_string_substitutes_undrawable\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Memo", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_ASCII;
    template.display_fields[0].argument.format.string.has_slice = false;

    uint8_t bytes[] = {'h', 'i', 0x01};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_PREFIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "hi?") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// The empty marker means the transaction stated no value here, which holds only while no
// transaction can spell it.
static void test_render_string_cannot_forge_empty_marker(void) {
    printf("  test_render_string_cannot_forge_empty_marker\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Memo", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_UTF8;
    template.display_fields[0].argument.format.string.has_slice = false;

    const char *text = "<empty>";
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0],
                    IDL_KIND_STRING_PREFIXED,
                    (const uint8_t *) text,
                    strlen(text));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "?empty>") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A row of spaces draws the same picture as a row that was never rendered, so a value made
// of spaces is refused rather than presented as a field the transaction left empty.
static void test_render_string_white_space_only_refused(void) {
    printf("  test_render_string_white_space_only_refused\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Memo", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_ASCII;
    template.display_fields[0].argument.format.string.has_slice = false;

    const char *text = "    ";
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0],
                    IDL_KIND_STRING_PREFIXED,
                    (const uint8_t *) text,
                    strlen(text));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A window selecting nothing of a value that had bytes means the descriptor and this
// transaction disagree on the length, which is refused rather than drawn as an empty row.
static void test_render_string_empty_slice_window_refused(void) {
    printf("  test_render_string_empty_slice_window_refused\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Slice", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_ASCII;
    template.display_fields[0].argument.format.string.has_slice = true;
    template.display_fields[0].argument.format.string.slice_kind = CS_SLICE_KIND_BOUNDED;
    template.display_fields[0].argument.format.string.slice_start = 2;
    template.display_fields[0].argument.format.string.slice.bounded.end = 2;
    template.display_fields[0].argument.format.string.slice_applies_to = CS_SLICE_APPLIES_TO_SOURCE;

    const char *text = "abcdef";
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0],
                    IDL_KIND_STRING_PREFIXED,
                    (const uint8_t *) text,
                    strlen(text));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A fixed-size window reserves every byte whatever the text length, so its trailing NULs are
// padding and the text renders without them.
static void test_render_string_fixed_strips_padding(void) {
    printf("  test_render_string_fixed_strips_padding\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Name", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_UTF8;
    template.display_fields[0].argument.format.string.has_slice = false;

    uint8_t bytes[] = {'S', 'O', 'L', 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_FIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "SOL") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A window of padding only states that the transaction put no text here. The marker is
// longer than the window, which is what the capacity of such a field must allow for.
static void test_render_string_fixed_all_padding_is_empty(void) {
    printf("  test_render_string_fixed_all_padding_is_empty\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Name", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_ASCII;
    template.display_fields[0].argument.format.string.has_slice = false;

    uint8_t bytes[] = {0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_FIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "<empty>") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// Only trailing NULs are padding. A NUL between characters ends the string the device draws
// from, so the screen would show fewer bytes than were signed.
static void test_render_string_fixed_interior_nul_refused(void) {
    printf("  test_render_string_fixed_interior_nul_refused\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Name", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_ASCII;
    template.display_fields[0].argument.format.string.has_slice = false;

    uint8_t bytes[] = {'S', 'O', 0x00, 'L', 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_FIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A prefixed string is sized by the transaction itself, so a trailing NUL is a byte it chose
// to sign and not padding to drop.
static void test_render_string_prefixed_trailing_nul_refused(void) {
    printf("  test_render_string_prefixed_trailing_nul_refused\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Memo", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_ASCII;
    template.display_fields[0].argument.format.string.has_slice = false;

    uint8_t bytes[] = {'h', 'i', 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_PREFIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_string_hex(void) {
    printf("  test_render_string_hex\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Data", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_HEX;
    template.display_fields[0].argument.format.string.has_slice = false;

    uint8_t bytes[] = {0xDE, 0xAD, 0xBE, 0xEF};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_PREFIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "deadbeef") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A BASE58 field longer than 32 bytes renders, and the pool scratch it takes is freed.
static void test_render_string_base58_long_value(void) {
    printf("  test_render_string_base58_long_value\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Data", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_BASE58;
    template.display_fields[0].argument.format.string.has_slice = false;

    uint8_t signature[64];
    for (size_t i = 0; i < sizeof(signature); i++) {
        signature[i] = (uint8_t) (i + 1);
    }
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_BYTES_FIXED, signature, sizeof(signature));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value,
                  "2Ana1pUpv2ZbMVkwF5FXapYeBEjdxDatLn7nvJkhgTSXbs59SyZSx866bXirPgj8QQVB5"
                  "7uxHJBG1YFvkRbFj4T") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_string_base64(void) {
    printf("  test_render_string_base64\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Data", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_BASE64;
    template.display_fields[0].argument.format.string.has_slice = false;

    // "Man" -> "TWFu"; "Ma" -> "TWE="
    const char *text = "Man";
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0],
                    IDL_KIND_STRING_PREFIXED,
                    (const uint8_t *) text,
                    strlen(text));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "TWFu") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_string_base64_padding(void) {
    printf("  test_render_string_base64_padding\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Data", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_BASE64;
    template.display_fields[0].argument.format.string.has_slice = false;

    const char *text = "Ma";
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0],
                    IDL_KIND_STRING_PREFIXED,
                    (const uint8_t *) text,
                    strlen(text));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "TWE=") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_string_slice_source_bounded(void) {
    printf("  test_render_string_slice_source_bounded\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Slice", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_ASCII;
    template.display_fields[0].argument.format.string.has_slice = true;
    template.display_fields[0].argument.format.string.slice_kind = CS_SLICE_KIND_BOUNDED;
    template.display_fields[0].argument.format.string.slice_start = 1;
    template.display_fields[0].argument.format.string.slice.bounded.end = 4;
    template.display_fields[0].argument.format.string.slice_applies_to = CS_SLICE_APPLIES_TO_SOURCE;

    const char *text = "abcdef";
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0],
                    IDL_KIND_STRING_PREFIXED,
                    (const uint8_t *) text,
                    strlen(text));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // Bytes [1,4) = "bcd"
    assert(strcmp(get_flat(1)->value, "bcd") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_string_slice_formatted_sized_reversed(void) {
    printf("  test_render_string_slice_formatted_sized_reversed\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    cs_instruction_template_t template;
    init_argument_template(&template, "Tail", CS_PARAM_TYPE_STRING);
    template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_HEX;
    template.display_fields[0].argument.format.string.has_slice = true;
    template.display_fields[0].argument.format.string.slice_kind = CS_SLICE_KIND_SIZED;
    template.display_fields[0].argument.format.string.slice.sized.size = 4;
    template.display_fields[0].argument.format.string.slice.sized.reversed = true;
    template.display_fields[0]
        .argument.format.string.slice_applies_to = CS_SLICE_APPLIES_TO_FORMATTED;

    uint8_t bytes[] = {0xDE, 0xAD, 0xBE, 0xEF};  // hex "deadbeef", last 4 chars "beef"
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_PREFIXED, bytes, sizeof(bytes));
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "beef") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// Build a result with one RAW field that holds the given leaf.
static void run_raw_leaf(uint8_t kind,
                         const uint8_t *value,
                         size_t value_size,
                         cs_instruction_result_t *instr,
                         cs_instruction_template_t *template) {
    // Backing for the caller's result; one such result is live at a time.
    static idl_resolved_slot_t resolved[TEST_RENDER_MAX_FIELDS];
    static idl_resolved_leaf_t leaves[TEST_RENDER_MAX_FIELDS][TEST_RENDER_MAX_VALUES];
    static const uint8_t *field_mint[TEST_RENDER_MAX_FIELDS];
    static cs_field_decimals_t field_decimals[TEST_RENDER_MAX_FIELDS];
    init_argument_template(template, "Raw", CS_PARAM_TYPE_RAW);
    memset(instr, 0, sizeof(*instr));
    memset(resolved, 0, sizeof(resolved));
    memset(leaves, 0, sizeof(leaves));
    memset(field_mint, 0, sizeof(field_mint));
    memset(field_decimals, 0, sizeof(field_decimals));
    for (size_t slot_i = 0; slot_i < TEST_RENDER_MAX_FIELDS; slot_i++) {
        resolved[slot_i].values = leaves[slot_i];
    }
    instr->resolved = resolved;
    instr->field_mint = field_mint;
    instr->field_decimals = field_decimals;
    instr->template = template;
    set_field_value(&instr->resolved[0], kind, value, value_size);
    instr->resolved_count = 1;
}

static void test_render_raw_i64_negative(void) {
    printf("  test_render_raw_i64_negative\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    int64_t signed_value = -1000000;
    uint8_t value[8];
    for (size_t i = 0; i < 8; i++) {
        value[i] = (uint8_t) ((uint64_t) signed_value >> (8 * i));
    }
    cs_instruction_result_t instr;
    cs_instruction_template_t template;
    run_raw_leaf(IDL_KIND_I64, value, sizeof(value), &instr, &template);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "-1000000");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_raw_i32_negative(void) {
    printf("  test_render_raw_i32_negative\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    // -42 in 4-byte little-endian, must sign-extend correctly.
    uint8_t value[] = {0xD6, 0xFF, 0xFF, 0xFF};
    cs_instruction_result_t instr;
    cs_instruction_template_t template;
    run_raw_leaf(IDL_KIND_I32, value, sizeof(value), &instr, &template);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "-42");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_raw_u128(void) {
    printf("  test_render_raw_u128\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    // 2^64 = 18446744073709551616 (byte 8 set).
    uint8_t value[16] = {0};
    value[8] = 1;
    cs_instruction_result_t instr;
    cs_instruction_template_t template;
    run_raw_leaf(IDL_KIND_U128, value, sizeof(value), &instr, &template);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "18446744073709551616");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_raw_i128_negative(void) {
    printf("  test_render_raw_i128_negative\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    // -1: all bytes 0xFF.
    uint8_t value[16];
    memset(value, 0xFF, sizeof(value));
    cs_instruction_result_t instr;
    cs_instruction_template_t template;
    run_raw_leaf(IDL_KIND_I128, value, sizeof(value), &instr, &template);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "-1");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_raw_short_u16_multibyte(void) {
    printf("  test_render_raw_short_u16_multibyte\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    // 300 as compact-u16: 0xAC 0x02.
    uint8_t value[] = {0xAC, 0x02};
    cs_instruction_result_t instr;
    cs_instruction_template_t template;
    run_raw_leaf(IDL_KIND_SHORT_U16, value, sizeof(value), &instr, &template);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "300");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_raw_bool_u16_high_byte(void) {
    printf("  test_render_raw_bool_u16_high_byte\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    // Only the high byte is set: still True.
    uint8_t value[] = {0x00, 0x01};
    cs_instruction_result_t instr;
    cs_instruction_template_t template;
    run_raw_leaf(IDL_KIND_BOOL_U16, value, sizeof(value), &instr, &template);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "True");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// PARAM_RAW renders scalars only: a text or byte leaf has its encoding in the type pool, not in
// the resolved leaf, so such a field is a descriptor error.
static void test_render_raw_text_and_bytes_refused(void) {
    printf("  test_render_raw_text_and_bytes_refused\n");
    const uint8_t kinds[] = {IDL_KIND_STRING_FIXED,
                             IDL_KIND_STRING_PREFIXED,
                             IDL_KIND_BYTES_FIXED,
                             IDL_KIND_BYTES_REMAINDER};

    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        mock_mem_reset();
        cs_display_renderer_reset();

        // The bytes after the NUL are signed, and a C string copy would show only "approved".
        const uint8_t value[] = "approved\0 then DRAIN 999 SOL";
        cs_instruction_result_t instr;
        cs_instruction_template_t template;
        run_raw_leaf(kinds[i], value, sizeof(value) - 1, &instr, &template);

        bool survivor = true;
        assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

        cs_display_renderer_reset();
        assert(mock_mem_outstanding() == 0);
    }
}

// A hex encoding doubles the byte count, and the value buffer is sized from the leaf, so a
// long byte string renders whole however wide it is.
static void test_render_string_hex_long(void) {
    printf("  test_render_string_hex_long\n");
    const size_t byte_counts[] = {33, 64, 256};

    for (size_t i = 0; i < sizeof(byte_counts) / sizeof(byte_counts[0]); i++) {
        mock_mem_reset();
        cs_display_renderer_reset();

        cs_instruction_template_t template;
        init_argument_template(&template, "Data", CS_PARAM_TYPE_STRING);
        template.display_fields[0].argument.format.string.encoding = CS_STRING_ENCODING_HEX;
        template.display_fields[0].argument.format.string.has_slice = false;

        uint8_t value[256];
        memset(value, 0xAB, byte_counts[i]);
        RENDER_TEST_RESULT(instr);
        instr.template = &template;
        set_field_value(&instr.resolved[0], IDL_KIND_BYTES_REMAINDER, value, byte_counts[i]);
        instr.resolved_count = 1;

        bool survivor = true;
        assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
        assert(strlen(get_flat(1)->value) == byte_counts[i] * 2);

        cs_display_renderer_reset();
        assert(mock_mem_outstanding() == 0);
    }
}

static void test_render_raw_f32(void) {
    printf("  test_render_raw_f32\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    float f = 1.5f;
    uint8_t value[4];
    memcpy(value, &f, sizeof(value));
    cs_instruction_result_t instr;
    cs_instruction_template_t template;
    run_raw_leaf(IDL_KIND_F32, value, sizeof(value), &instr, &template);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "1.5");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_raw_f64(void) {
    printf("  test_render_raw_f64\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    double d = -2.5;
    uint8_t value[8];
    memcpy(value, &d, sizeof(value));
    cs_instruction_result_t instr;
    cs_instruction_template_t template;
    run_raw_leaf(IDL_KIND_F64, value, sizeof(value), &instr, &template);

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "-2.5");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A resolved port covering the field's account slot substitutes the displayed
// address. The port's (post-merge) account differs from the field's own leaf, so
// the rendered name is the port's, proving the override fires.
static void test_override_account_address(void) {
    printf("  test_override_account_address\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t field_account[32];
    memset(field_account, 0x11, 32);
    uint8_t port_account[32];
    memset(port_account, 0x22, 32);
    assert(add_trusted_name(field_account, "FIELD_ACCT", TN_TYPE_TOKEN) == 0);
    assert(add_trusted_name(port_account, "PORT_ACCT", TN_TYPE_TOKEN) == 0);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_fields[0].account.index = 2;
    template.display_fields[0].name = "Source";
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    ports[0].direction = CS_PORT_DIRECTION_INPUT;
    template.ports = ports;
    template.port_count = 1;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, field_account, 32);
    instr.resolved_count = 1;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account = port_account;
    resolved_ports[0].account_index = 2;  // same slot the field references
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "PORT_ACCT") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// A port resolving to a different account slot than the field does not override
// it: the field keeps its own resolved address.
static void test_override_account_no_match(void) {
    printf("  test_override_account_no_match\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t field_account[32];
    memset(field_account, 0x11, 32);
    uint8_t port_account[32];
    memset(port_account, 0x22, 32);
    assert(add_trusted_name(field_account, "FIELD_ACCT", TN_TYPE_TOKEN) == 0);
    assert(add_trusted_name(port_account, "PORT_ACCT", TN_TYPE_TOKEN) == 0);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_fields[0].account.index = 2;
    template.display_fields[0].name = "Source";
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, field_account, 32);
    instr.resolved_count = 1;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account = port_account;
    resolved_ports[0].account_index = 5;  // different slot: no override
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "FIELD_ACCT") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// An ACCOUNT_PATH field with no port on its slot and no 32-byte value shows no account, so the
// review is refused.
static void test_override_account_field_without_account_refused(void) {
    printf("  test_override_account_field_without_account_refused\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "To";
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_field_count = 1;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, NULL, 0);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A port whose amount the walk read from the field's leaf substitutes the displayed amount with
// the port's (post-merge) value.
static void test_override_amount_argument_path(void) {
    printf("  test_override_amount_argument_path\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    uint8_t path[] = {0x00};

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_AMOUNT;
    template.display_fields[0].argument.format.amount.decimals = 0;
    template.display_fields[0].argument.path = path;
    template.display_fields[0].argument.path_size = sizeof(path);
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    uint8_t field_amount[] = {0x64, 0x00, 0x00, 0x00};  // 100
    uint8_t port_amount[] = {0xFA, 0x00, 0x00, 0x00};   // 250
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, field_amount, sizeof(field_amount));
    instr.resolved_count = 1;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].amount_kind = CS_AMOUNT_KIND_NUMERIC;
    resolved_ports[0].amount_le = port_amount;
    resolved_ports[0].instruction_amount_le = field_amount;
    resolved_ports[0].amount_size = sizeof(port_amount);
    resolved_ports[0].amount_leaf_kind = IDL_KIND_U32;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "250") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A TOKEN_AMOUNT whose mint comes from an account slot a port covers uses the
// port's (post-merge) mint for the ticker and decimals.
static void test_override_token_mint(void) {
    printf("  test_override_token_mint\n");
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    uint8_t field_mint[32];
    memset(field_mint, 0xAA, 32);
    mock_dynamic_token_info_set(field_mint, "AAA", 6);
    uint8_t port_mint[32];
    memset(port_mint, 0xBB, 32);
    mock_dynamic_token_info_set(port_mint, "BBB", 6);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0]
        .argument.format.token_amount.mint_source = CS_TOKEN_MINT_ACCOUNT_INDEX;
    template.display_fields[0].argument.format.token_amount.ref.account_index = 3;
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    // 1_500_000 = 1.5 at 6 decimals
    uint8_t value[] = {0x60, 0xE3, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;
    instr.field_mint[0] = field_mint;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account_index = 3;  // same slot as the mint reference
    resolved_ports[0].mint = port_mint;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "1.5 BBB") == 0);

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
}

// A port covering the field but carrying the same value the field resolved to
// leaves the output unchanged: the pre-merge identity the all-survive path relies on.
static void test_override_identity_when_value_matches(void) {
    printf("  test_override_identity_when_value_matches\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t account[32];
    memset(account, 0x33, 32);
    assert(add_trusted_name(account, "SAME_ACCT", TN_TYPE_TOKEN) == 0);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_fields[0].account.index = 1;
    template.display_fields[0].name = "Source";
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, account, 32);
    instr.resolved_count = 1;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account = account;  // identical to the field's own account
    resolved_ports[0].account_index = 1;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "SAME_ACCT") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// When one account slot is covered by both an input and an output port (a
// transformer touches its token account as both), the output port's account
// wins the display override, matching the POC build order. Streamed input-first.
static void test_override_output_port_wins(void) {
    printf("  test_override_output_port_wins\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t field_account[32];
    memset(field_account, 0x11, 32);
    uint8_t input_account[32];
    memset(input_account, 0x22, 32);
    uint8_t output_account[32];
    memset(output_account, 0x33, 32);
    assert(add_trusted_name(field_account, "FIELD_ACCT", TN_TYPE_TOKEN) == 0);
    assert(add_trusted_name(input_account, "INPUT_ACCT", TN_TYPE_TOKEN) == 0);
    assert(add_trusted_name(output_account, "OUTPUT_ACCT", TN_TYPE_TOKEN) == 0);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Wrap";
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_fields[0].account.index = 2;
    template.display_fields[0].name = "Account";
    template.display_field_count = 1;

    cs_value_flow_port_t ports[2];
    memset(ports, 0, sizeof(ports));
    ports[0].direction = CS_PORT_DIRECTION_INPUT;
    ports[1].direction = CS_PORT_DIRECTION_OUTPUT;
    template.ports = ports;
    template.port_count = 2;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, field_account, 32);
    instr.resolved_count = 1;

    cs_resolved_port_t resolved_ports[2];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account = input_account;
    resolved_ports[0].account_index = 2;
    resolved_ports[1].resolved = true;
    resolved_ports[1].account = output_account;
    resolved_ports[1].account_index = 2;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "OUTPUT_ACCT") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// Same as above but the output port is streamed first: the output must still win,
// proving the precedence is by direction, not array order.
static void test_override_output_port_wins_output_streamed_first(void) {
    printf("  test_override_output_port_wins_output_streamed_first\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t input_account[32];
    memset(input_account, 0x22, 32);
    uint8_t output_account[32];
    memset(output_account, 0x33, 32);
    assert(add_trusted_name(input_account, "INPUT_ACCT", TN_TYPE_TOKEN) == 0);
    assert(add_trusted_name(output_account, "OUTPUT_ACCT", TN_TYPE_TOKEN) == 0);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Wrap";
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_fields[0].account.index = 2;
    template.display_fields[0].name = "Account";
    template.display_field_count = 1;

    cs_value_flow_port_t ports[2];
    memset(ports, 0, sizeof(ports));
    ports[0].direction = CS_PORT_DIRECTION_OUTPUT;
    ports[1].direction = CS_PORT_DIRECTION_INPUT;
    template.ports = ports;
    template.port_count = 2;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, input_account, 32);
    instr.resolved_count = 1;

    cs_resolved_port_t resolved_ports[2];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account = output_account;
    resolved_ports[0].account_index = 2;
    resolved_ports[1].resolved = true;
    resolved_ports[1].account = input_account;
    resolved_ports[1].account_index = 2;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "OUTPUT_ACCT") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// A port resolving to a different slot than a TOKEN_AMOUNT's mint reference does
// not override the mint: the field keeps its own resolved mint.
static void test_override_token_mint_no_match(void) {
    printf("  test_override_token_mint_no_match\n");
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    uint8_t field_mint[32];
    memset(field_mint, 0xAA, 32);
    mock_dynamic_token_info_set(field_mint, "AAA", 6);
    uint8_t port_mint[32];
    memset(port_mint, 0xBB, 32);
    mock_dynamic_token_info_set(port_mint, "BBB", 6);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0]
        .argument.format.token_amount.mint_source = CS_TOKEN_MINT_ACCOUNT_INDEX;
    template.display_fields[0].argument.format.token_amount.ref.account_index = 3;
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    // 1_500_000 = 1.5 at 6 decimals
    uint8_t value[] = {0x60, 0xE3, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;
    instr.field_mint[0] = field_mint;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account_index = 7;  // different slot: no override
    resolved_ports[0].mint = port_mint;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "1.5 AAA") == 0);

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
}

// A port covering the mint slot whose token reference went unread takes the field's mint
// from the port's own account, which a merge may have rewritten.
static void test_override_token_mint_unread(void) {
    printf("  test_override_token_mint_unread\n");
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    uint8_t field_mint[32];
    memset(field_mint, 0xAA, 32);
    mock_dynamic_token_info_set(field_mint, "AAA", 6);
    uint8_t port_account[32];
    memset(port_account, 0xCC, 32);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0]
        .argument.format.token_amount.mint_source = CS_TOKEN_MINT_ACCOUNT_INDEX;
    template.display_fields[0].argument.format.token_amount.ref.account_index = 3;
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    // 1_500_000 = 1.5 at 6 decimals
    uint8_t value[] = {0x60, 0xE3, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;
    instr.field_mint[0] = field_mint;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account = port_account;
    resolved_ports[0].account_index = 3;  // same slot as the mint reference
    resolved_ports[0].token_kind = CS_TOKEN_KIND_RESOLVE;
    resolved_ports[0].mint = NULL;
    // No binding covers the account, so metadata resolution falls back to the account itself.
    resolved_ports[0].account_display_mint = port_account;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "1500000 ???") == 0);

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
}

// The amount override also applies to a TOKEN_AMOUNT field, not only PARAM_AMOUNT.
static void test_override_amount_on_token_amount_field(void) {
    printf("  test_override_amount_on_token_amount_field\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    uint8_t path[] = {0x00};

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0].argument.format.token_amount.mint_source = CS_TOKEN_MINT_NATIVE;
    template.display_fields[0].argument.path = path;
    template.display_fields[0].argument.path_size = sizeof(path);
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    uint8_t field_amount[] = {0x00, 0xCA, 0x9A, 0x3B, 0x00, 0x00, 0x00, 0x00};  // 1 SOL
    uint8_t port_amount[] = {0x00, 0x94, 0x35, 0x77, 0x00, 0x00, 0x00, 0x00};   // 2 SOL
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, field_amount, sizeof(field_amount));
    instr.resolved_count = 1;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].amount_kind = CS_AMOUNT_KIND_NUMERIC;
    resolved_ports[0].amount_le = port_amount;
    resolved_ports[0].instruction_amount_le = field_amount;
    resolved_ports[0].amount_size = sizeof(port_amount);
    resolved_ports[0].amount_leaf_kind = IDL_KIND_U64;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(strcmp(get_flat(1)->value, "2 SOL") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// Render one field fed by a port in the `units` state a merge left it in. The field's own mint
// is AAA and the port states BBB, both at 6 decimals. The field reads 1.0 from the instruction
// data, and the port carries 1.5 when `figure_merged`, 1.0 otherwise.
// Returns the renderer status and copies the rendered value on success.
static int render_merged_amount(uint8_t param_type,
                                uint8_t mint_source,
                                bool has_decimals,
                                uint8_t units,
                                bool figure_merged,
                                char *value_out,
                                size_t value_out_size) {
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    uint8_t field_mint[32];
    memset(field_mint, 0xAA, 32);
    mock_dynamic_token_info_set(field_mint, "AAA", 6);
    uint8_t port_mint[32];
    memset(port_mint, 0xBB, 32);
    mock_dynamic_token_info_set(port_mint, "BBB", 6);
    uint8_t path[] = {0x00};
    char unit_symbol[] = "AAA";

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Swap";
    template.display_fields[0].name = "You Pay";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = param_type;
    template.display_fields[0].argument.path = path;
    template.display_fields[0].argument.path_size = sizeof(path);
    if (param_type == CS_PARAM_TYPE_TOKEN_AMOUNT) {
        template.display_fields[0].argument.format.token_amount.mint_source = mint_source;
        // A slot no port covers, so only the amount port can speak for the token.
        template.display_fields[0].argument.format.token_amount.ref.account_index = 7;
        template.display_fields[0].argument.format.token_amount.has_decimals = has_decimals;
        template.display_fields[0]
            .argument.format.token_amount.decimals.source = CS_VALUE_SOURCE_CONSTANT;
        template.display_fields[0].argument.format.token_amount.decimals.constant = 6;
    } else if (param_type == CS_PARAM_TYPE_UNIT) {
        template.display_fields[0].argument.format.unit.symbol = unit_symbol;
        template.display_fields[0].argument.format.unit.decimals = 6;
    } else if (param_type == CS_PARAM_TYPE_AMOUNT) {
        template.display_fields[0].argument.format.amount.decimals = 6;
    } else {
        printf("render_merged_amount: param_type=%u takes no format\n", param_type);
    }
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    uint8_t field_amount[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};  // 1_000_000
    uint8_t port_amount[] = {0x60, 0xE3, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00};   // 1_500_000
    if (!figure_merged) {
        memcpy(port_amount, field_amount, sizeof(port_amount));
    }
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, field_amount, sizeof(field_amount));
    instr.resolved_count = 1;
    instr.field_mint[0] = field_mint;
    instr.field_decimals[0].is_known = true;
    instr.field_decimals[0].value = 6;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].amount_kind = CS_AMOUNT_KIND_NUMERIC;
    resolved_ports[0].amount_le = port_amount;
    resolved_ports[0].instruction_amount_le = field_amount;
    resolved_ports[0].amount_size = sizeof(port_amount);
    resolved_ports[0].amount_leaf_kind = IDL_KIND_U64;
    resolved_ports[0].token_kind = CS_TOKEN_KIND_DIRECT;
    resolved_ports[0].mint = port_mint;
    resolved_ports[0].units = units;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    int status = cs_display_renderer_run(&instr, 1, &survivor);
    if (status == 0) {
        strlcpy(value_out, get_flat(1)->value, value_out_size);
    }

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
    return status;
}

// A field whose mint comes from an account takes the token of the port its amount comes
// from once a merge rewrote that token, and keeps its own otherwise.
static void test_rewritten_units_follow_the_amount_port(void) {
    printf("  test_rewritten_units_follow_the_amount_port\n");
    char value[32];
    assert(render_merged_amount(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                CS_TOKEN_MINT_ACCOUNT_INDEX,
                                false,
                                CS_PORT_UNITS_REWRITTEN,
                                true,
                                value,
                                sizeof(value)) == 0);
    assert(strcmp(value, "1.5 BBB") == 0);
    assert(render_merged_amount(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                CS_TOKEN_MINT_ACCOUNT_INDEX,
                                false,
                                CS_PORT_UNITS_ORIGINAL,
                                true,
                                value,
                                sizeof(value)) == 0);
    assert(strcmp(value, "1.5 AAA") == 0);
}

// A field that states its units itself cannot show a figure a merge brought in from
// another token, so the renderer refuses rather than scale it as the field's own token.
static void test_rewritten_units_refused_under_fixed_units(void) {
    printf("  test_rewritten_units_refused_under_fixed_units\n");
    char value[32];
    assert(render_merged_amount(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                CS_TOKEN_MINT_NATIVE,
                                false,
                                CS_PORT_UNITS_REWRITTEN,
                                true,
                                value,
                                sizeof(value)) == -1);
    assert(render_merged_amount(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                CS_TOKEN_MINT_CONSTANT,
                                false,
                                CS_PORT_UNITS_REWRITTEN,
                                true,
                                value,
                                sizeof(value)) == -1);
    assert(render_merged_amount(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                CS_TOKEN_MINT_NONE,
                                false,
                                CS_PORT_UNITS_REWRITTEN,
                                true,
                                value,
                                sizeof(value)) == -1);
    assert(render_merged_amount(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                CS_TOKEN_MINT_ACCOUNT_INDEX,
                                true,
                                CS_PORT_UNITS_REWRITTEN,
                                true,
                                value,
                                sizeof(value)) == -1);
    assert(render_merged_amount(CS_PARAM_TYPE_AMOUNT,
                                CS_TOKEN_MINT_NONE,
                                false,
                                CS_PORT_UNITS_REWRITTEN,
                                true,
                                value,
                                sizeof(value)) == -1);
    assert(render_merged_amount(CS_PARAM_TYPE_UNIT,
                                CS_TOKEN_MINT_NONE,
                                false,
                                CS_PORT_UNITS_REWRITTEN,
                                true,
                                value,
                                sizeof(value)) == -1);
}

// A unit field reading a port amount shows the figure a merge moved onto that port.
static void test_unit_field_shows_the_merged_figure(void) {
    printf("  test_unit_field_shows_the_merged_figure\n");
    char value[32];
    assert(render_merged_amount(CS_PARAM_TYPE_UNIT,
                                CS_TOKEN_MINT_NONE,
                                false,
                                CS_PORT_UNITS_ORIGINAL,
                                true,
                                value,
                                sizeof(value)) == 0);
    assert(strcmp(value, "1.5 AAA") == 0);
}

// A raw field reading a port amount shows the instruction data, so the renderer refuses it
// once a merge changed the figure or the units of that port.
static void test_raw_field_refuses_a_merged_port(void) {
    printf("  test_raw_field_refuses_a_merged_port\n");
    char value[32];
    assert(render_merged_amount(CS_PARAM_TYPE_RAW,
                                CS_TOKEN_MINT_NONE,
                                false,
                                CS_PORT_UNITS_ORIGINAL,
                                true,
                                value,
                                sizeof(value)) == -1);
    assert(render_merged_amount(CS_PARAM_TYPE_RAW,
                                CS_TOKEN_MINT_NONE,
                                false,
                                CS_PORT_UNITS_REWRITTEN,
                                false,
                                value,
                                sizeof(value)) == -1);
    assert(render_merged_amount(CS_PARAM_TYPE_RAW,
                                CS_TOKEN_MINT_NONE,
                                false,
                                CS_PORT_UNITS_ORIGINAL,
                                false,
                                value,
                                sizeof(value)) == 0);
    assert(strcmp(value, "1000000") == 0);
}

// A port whose figure is measured in another token than it states has no units to show it
// in, whatever the field's formatter.
static void test_split_units_refused(void) {
    printf("  test_split_units_refused\n");
    char value[32];
    assert(render_merged_amount(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                CS_TOKEN_MINT_ACCOUNT_INDEX,
                                false,
                                CS_PORT_UNITS_SPLIT,
                                true,
                                value,
                                sizeof(value)) == -1);
}

#define LEAF_PORTS_MAX 3

// Fill a resolved port carrying `amount` in the given units.
static void set_leaf_port(cs_resolved_port_t *port,
                          const uint8_t *amount,
                          size_t amount_size,
                          uint8_t leaf_kind,
                          uint8_t units) {
    memset(port, 0, sizeof(*port));
    port->resolved = true;
    port->amount_kind = CS_AMOUNT_KIND_NUMERIC;
    port->amount_le = amount;
    port->amount_size = amount_size;
    port->amount_leaf_kind = leaf_kind;
    port->units = units;
}

// Render one field reading 1_000_000 from the instruction-data leaf every given port reads. Each
// port has the direction at the same position of `port_directions`.
// Returns the renderer status and copies the rendered value on success.
static int render_field_over_leaf_ports(uint8_t param_type,
                                        const cs_resolved_port_t *resolved_ports,
                                        const uint8_t *port_directions,
                                        size_t port_count,
                                        char *value_out,
                                        size_t value_out_size) {
    assert(port_count <= LEAF_PORTS_MAX);
    mock_mem_reset();
    cs_display_renderer_reset();
    uint8_t path[] = {0x00};

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = param_type;
    template.display_fields[0].argument.path = path;
    template.display_fields[0].argument.path_size = sizeof(path);
    template.display_field_count = 1;

    cs_value_flow_port_t ports[LEAF_PORTS_MAX];
    memset(ports, 0, sizeof(ports));
    for (size_t p = 0; p < port_count; p++) {
        ports[p].direction = port_directions[p];
    }
    template.ports = ports;
    template.port_count = port_count;

    uint8_t field_amount[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};  // 1_000_000
    cs_resolved_port_t merged_ports[LEAF_PORTS_MAX];
    memcpy(merged_ports, resolved_ports, port_count * sizeof(merged_ports[0]));
    for (size_t p = 0; p < port_count; p++) {
        merged_ports[p].instruction_amount_le = field_amount;
    }

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, field_amount, sizeof(field_amount));
    instr.resolved_count = 1;
    instr.resolved_ports = merged_ports;
    instr.resolved_port_count = port_count;

    bool survivor = true;
    int status = cs_display_renderer_run(&instr, 1, &survivor);
    if (status == 0) {
        strlcpy(value_out, get_flat(1)->value, value_out_size);
    }

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
    return status;
}

// A merge can copy a drained balance the device knows onto a NUMERIC port. The field follows
// that balance, and refuses when the copied balance is unknown.
static void test_merged_balance_port_drives_the_field(void) {
    printf("  test_merged_balance_port_drives_the_field\n");
    uint8_t balance[] = {0x60, 0xE3, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00};  // 1_500_000
    const uint8_t input[] = {CS_PORT_DIRECTION_INPUT};
    cs_resolved_port_t ports[1];
    char value[32];

    set_leaf_port(&ports[0], balance, sizeof(balance), IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    ports[0].amount_kind = CS_AMOUNT_KIND_BALANCE;
    assert(
        render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT, ports, input, 1, value, sizeof(value)) ==
        0);
    assert(strcmp(value, "1500000") == 0);
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_RAW, ports, input, 1, value, sizeof(value)) ==
           -1);

    set_leaf_port(&ports[0], NULL, 0, IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    ports[0].amount_kind = CS_AMOUNT_KIND_BALANCE;
    ports[0].is_symbolic = true;
    assert(
        render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT, ports, input, 1, value, sizeof(value)) ==
        -1);
}

// The fee relay of the spec: a merge put the outflow of the source account on the survivor's
// input port, and its output port keeps the survivor's own figure. Input ports supply the
// figure of the leaf, output ports only when no input port reads it.
static void test_input_port_supplies_the_leaf_figure(void) {
    printf("  test_input_port_supplies_the_leaf_figure\n");
    uint8_t own_amount[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};     // 1_000_000
    uint8_t merged_amount[] = {0x60, 0xE3, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00};  // 1_500_000
    uint8_t other_amount[] = {0x80, 0x84, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00};   // 2_000_000
    uint8_t own_amount_u32[] = {0x40, 0x42, 0x0F, 0x00};                         // 1_000_000
    const uint8_t input_then_output[] = {CS_PORT_DIRECTION_INPUT, CS_PORT_DIRECTION_OUTPUT};
    const uint8_t output_then_input[] = {CS_PORT_DIRECTION_OUTPUT, CS_PORT_DIRECTION_INPUT};
    const uint8_t two_inputs[] = {CS_PORT_DIRECTION_INPUT, CS_PORT_DIRECTION_INPUT};
    const uint8_t two_outputs[] = {CS_PORT_DIRECTION_OUTPUT, CS_PORT_DIRECTION_OUTPUT};
    const uint8_t input_then_two_outputs[] = {CS_PORT_DIRECTION_INPUT,
                                              CS_PORT_DIRECTION_OUTPUT,
                                              CS_PORT_DIRECTION_OUTPUT};
    cs_resolved_port_t ports[LEAF_PORTS_MAX];
    char value[32];

    set_leaf_port(&ports[0],
                  merged_amount,
                  sizeof(merged_amount),
                  IDL_KIND_U64,
                  CS_PORT_UNITS_ORIGINAL);
    set_leaf_port(&ports[1], own_amount, sizeof(own_amount), IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        input_then_output,
                                        2,
                                        value,
                                        sizeof(value)) == 0);
    assert_string_equal(value, "1500000");
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_RAW,
                                        ports,
                                        input_then_output,
                                        2,
                                        value,
                                        sizeof(value)) == -1);

    set_leaf_port(&ports[0], own_amount, sizeof(own_amount), IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    set_leaf_port(&ports[1],
                  merged_amount,
                  sizeof(merged_amount),
                  IDL_KIND_U64,
                  CS_PORT_UNITS_ORIGINAL);
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        output_then_input,
                                        2,
                                        value,
                                        sizeof(value)) == 0);
    assert_string_equal(value, "1500000");

    // A merge rewrote the output leg, and the input still states what leaves the source account.
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        input_then_output,
                                        2,
                                        value,
                                        sizeof(value)) == 0);
    assert_string_equal(value, "1000000");
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_RAW,
                                        ports,
                                        input_then_output,
                                        2,
                                        value,
                                        sizeof(value)) == 0);
    assert_string_equal(value, "1000000");

    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        two_inputs,
                                        2,
                                        value,
                                        sizeof(value)) == -1);
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        two_outputs,
                                        2,
                                        value,
                                        sizeof(value)) == -1);

    set_leaf_port(&ports[0],
                  merged_amount,
                  sizeof(merged_amount),
                  IDL_KIND_U64,
                  CS_PORT_UNITS_ORIGINAL);
    set_leaf_port(&ports[1], own_amount, sizeof(own_amount), IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    set_leaf_port(&ports[2],
                  other_amount,
                  sizeof(other_amount),
                  IDL_KIND_U64,
                  CS_PORT_UNITS_ORIGINAL);
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        input_then_two_outputs,
                                        3,
                                        value,
                                        sizeof(value)) == 0);
    assert_string_equal(value, "1500000");

    // Same figure, but one input now states another token.
    set_leaf_port(&ports[0], own_amount, sizeof(own_amount), IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    set_leaf_port(&ports[1], own_amount, sizeof(own_amount), IDL_KIND_U64, CS_PORT_UNITS_REWRITTEN);
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        two_inputs,
                                        2,
                                        value,
                                        sizeof(value)) == -1);

    // Same figure read through different integer widths.
    set_leaf_port(&ports[0], own_amount, sizeof(own_amount), IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    set_leaf_port(&ports[1],
                  own_amount_u32,
                  sizeof(own_amount_u32),
                  IDL_KIND_U32,
                  CS_PORT_UNITS_ORIGINAL);
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        two_inputs,
                                        2,
                                        value,
                                        sizeof(value)) == 0);
    assert_string_equal(value, "1000000");
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_RAW,
                                        ports,
                                        two_inputs,
                                        2,
                                        value,
                                        sizeof(value)) == -1);

    set_leaf_port(&ports[0],
                  own_amount_u32,
                  sizeof(own_amount_u32),
                  IDL_KIND_U32,
                  CS_PORT_UNITS_ORIGINAL);
    set_leaf_port(&ports[1], own_amount, sizeof(own_amount), IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        two_inputs,
                                        2,
                                        value,
                                        sizeof(value)) == 0);
    assert_string_equal(value, "1000000");
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_RAW,
                                        ports,
                                        two_inputs,
                                        2,
                                        value,
                                        sizeof(value)) == -1);

    // An unbounded movement on the leaf refuses the field, even when an input port has a figure.
    set_leaf_port(&ports[0], own_amount, sizeof(own_amount), IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    set_leaf_port(&ports[1], NULL, 0, IDL_KIND_U64, CS_PORT_UNITS_ORIGINAL);
    ports[1].amount_kind = CS_AMOUNT_KIND_BALANCE;
    ports[1].is_symbolic = true;
    assert(render_field_over_leaf_ports(CS_PARAM_TYPE_AMOUNT,
                                        ports,
                                        input_then_output,
                                        2,
                                        value,
                                        sizeof(value)) == -1);
}

// An empty string field starts at the address of the amount leaf after it. Only the amount
// field binds to the port that reads that leaf.
static void test_empty_leaf_binds_to_no_port(void) {
    printf("  test_empty_leaf_binds_to_no_port\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    uint8_t memo_path[] = {0x00};
    uint8_t amount_path[] = {0x01};
    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Memo";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_STRING;
    template.display_fields[0].argument.path = memo_path;
    template.display_fields[0].argument.path_size = sizeof(memo_path);
    template.display_fields[1].name = "Amount";
    template.display_fields[1].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[1].argument.param_type = CS_PARAM_TYPE_AMOUNT;
    template.display_fields[1].argument.path = amount_path;
    template.display_fields[1].argument.path_size = sizeof(amount_path);
    template.display_field_count = 2;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    uint8_t field_amount[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};  // 1_000_000
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_STRING_PREFIXED, field_amount, 0);
    set_field_value(&instr.resolved[1], IDL_KIND_U64, field_amount, sizeof(field_amount));
    instr.resolved_count = 2;

    cs_resolved_port_t resolved_ports[1];
    set_leaf_port(&resolved_ports[0],
                  field_amount,
                  sizeof(field_amount),
                  IDL_KIND_U64,
                  CS_PORT_UNITS_ORIGINAL);
    resolved_ports[0].instruction_amount_le = field_amount;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert_string_equal(get_flat(1)->value, "<empty>");
    assert_string_equal(get_flat(2)->value, "1000000");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// The port covering the field's mint slot was rewritten to another token while the field's
// amount comes from elsewhere, so that token does not measure the figure shown.
static void test_rewritten_slot_port_refused(void) {
    printf("  test_rewritten_slot_port_refused\n");
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    uint8_t field_mint[32];
    memset(field_mint, 0xAA, 32);
    mock_dynamic_token_info_set(field_mint, "AAA", 6);
    uint8_t port_mint[32];
    memset(port_mint, 0xBB, 32);
    mock_dynamic_token_info_set(port_mint, "BBB", 6);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Swap";
    template.display_fields[0].name = "Minimum Received";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = CS_PARAM_TYPE_TOKEN_AMOUNT;
    template.display_fields[0]
        .argument.format.token_amount.mint_source = CS_TOKEN_MINT_ACCOUNT_INDEX;
    template.display_fields[0].argument.format.token_amount.ref.account_index = 3;
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    uint8_t value[] = {0x60, 0xE3, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U64, value, 8);
    instr.resolved_count = 1;
    instr.field_mint[0] = field_mint;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account_index = 3;
    resolved_ports[0].token_kind = CS_TOKEN_KIND_DIRECT;
    resolved_ports[0].mint = port_mint;
    resolved_ports[0].units = CS_PORT_UNITS_REWRITTEN;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == -1);

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
}

// Two fields each covered by a distinct port: each field takes its own port's
// value with no cross-contamination between fields.
static void test_override_multi_field_isolation(void) {
    printf("  test_override_multi_field_isolation\n");
    mock_mem_reset();
    cs_trusted_name_cache_reset();
    cs_display_renderer_reset();

    uint8_t raw_one[32];
    memset(raw_one, 0x11, 32);
    uint8_t raw_two[32];
    memset(raw_two, 0x22, 32);
    uint8_t port_one[32];
    memset(port_one, 0x33, 32);
    uint8_t port_two[32];
    memset(port_two, 0x44, 32);
    assert(add_trusted_name(raw_one, "RAW_ONE", TN_TYPE_TOKEN) == 0);
    assert(add_trusted_name(raw_two, "RAW_TWO", TN_TYPE_TOKEN) == 0);
    assert(add_trusted_name(port_one, "PORT_ONE", TN_TYPE_TOKEN) == 0);
    assert(add_trusted_name(port_two, "PORT_TWO", TN_TYPE_TOKEN) == 0);

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[0]);
    template.display_fields[0].account.index = 1;
    template.display_fields[0].name = "First";
    template.display_fields[1].source = CS_VALUE_SOURCE_ACCOUNT_PATH;
    allow_all_names(&template.display_fields[1]);
    template.display_fields[1].account.index = 2;
    template.display_fields[1].name = "Second";
    template.display_field_count = 2;

    cs_value_flow_port_t ports[2];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 2;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_PUBKEY_32, raw_one, 32);
    set_field_value(&instr.resolved[1], IDL_KIND_PUBKEY_32, raw_two, 32);
    instr.resolved_count = 2;

    cs_resolved_port_t resolved_ports[2];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].account = port_one;
    resolved_ports[0].account_index = 1;
    resolved_ports[1].resolved = true;
    resolved_ports[1].account = port_two;
    resolved_ports[1].account_index = 2;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 3);
    assert(strcmp(get_flat(1)->value, "PORT_ONE") == 0);
    assert(strcmp(get_flat(2)->value, "PORT_TWO") == 0);

    cs_display_renderer_reset();
    cs_trusted_name_cache_reset();
    assert(mock_mem_outstanding() == 0);
}

// Two instructions (one native, one non-native) with no transaction fields:
// the flat layout inserts separator screens before each instruction group.
static void test_multi_instruction_flat_layout(void) {
    printf("  test_multi_instruction_flat_layout\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    // Instruction A: native program (system), one field.
    RENDER_TEST_TEMPLATE(template_a);
    template_a.operation_type = "Transfer";
    template_a.display_fields[0].name = "Amount";
    template_a.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template_a.display_field_count = 1;

    uint8_t value_a[] = {0x64, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr_a);
    instr_a.template = &template_a;
    set_field_value(&instr_a.resolved[0], IDL_KIND_U32, value_a, 4);
    instr_a.resolved_count = 1;

    // Instruction B: non-native program with a program name, one field.
    RENDER_TEST_TEMPLATE(template_b);
    template_b.operation_type = "Swap";
    template_b.program_name = "Jupiter";
    memset(template_b.program_id, 0xAA, PUBKEY_SIZE);
    template_b.display_fields[0].name = "Min out";
    template_b.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template_b.display_field_count = 1;

    uint8_t value_b[] = {0xE8, 0x03, 0x00, 0x00};
    RENDER_TEST_RESULT(instr_b);
    instr_b.template = &template_b;
    set_field_value(&instr_b.resolved[0], IDL_KIND_U32, value_b, 4);
    instr_b.resolved_count = 1;

    cs_instruction_result_t instructions[2] = {instr_a, instr_b};
    bool survivors[2] = {true, true};
    assert(cs_display_renderer_run(instructions, 2, survivors) == 0);
    assert(cs_display_renderer_instruction_count() == 2);

    // Multi-instruction layout:
    //  0: separator "Review instruction" / "1 of 2"  (centered, no force_page_start)
    //  1: intent "Transfer"
    //  2: field "Amount" = "100"
    //  3: separator "Review instruction" / "2 of 2"  (centered, force_page_start)
    //  4: intent "Swap"
    //  5: program "Jupiter"
    //  6: field "Min out" = "1000"
    assert(cs_display_renderer_flat_count() == 7);

    const cs_display_flat_element_t *sep0 = get_flat(0);
    assert(strcmp(sep0->title, "Review instruction") == 0);
    assert(strcmp(sep0->value, "1 of 2") == 0);
    assert(sep0->centered_info == true);
    assert(sep0->force_page_start == false);

    assert(strcmp(get_flat(1)->title, "Instruction intent") == 0);
    assert(strcmp(get_flat(1)->value, "Transfer") == 0);
    assert(get_flat(1)->centered_info == false);

    assert(strcmp(get_flat(2)->title, "Amount") == 0);
    assert(strcmp(get_flat(2)->value, "100") == 0);

    const cs_display_flat_element_t *sep1 = get_flat(3);
    assert(strcmp(sep1->title, "Review instruction") == 0);
    assert(strcmp(sep1->value, "2 of 2") == 0);
    assert(sep1->centered_info == true);
    assert(sep1->force_page_start == true);

    assert(strcmp(get_flat(4)->title, "Instruction intent") == 0);
    assert(strcmp(get_flat(4)->value, "Swap") == 0);

    assert(strcmp(get_flat(5)->title, "Program") == 0);
    assert(strcmp(get_flat(5)->value, "Jupiter") == 0);

    assert(strcmp(get_flat(6)->title, "Min out") == 0);
    assert(strcmp(get_flat(6)->value, "1000") == 0);

    // Out of range returns -1.
    cs_display_flat_element_t out_of_range;
    assert(cs_display_renderer_flat_element(7, &out_of_range) == -1);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// Two instructions with a transaction-level priority fee field: the flat layout includes
// a "Review priority fees" separator screen before the priority fee section.
static void test_multi_instruction_flat_layout_with_fees(void) {
    printf("  test_multi_instruction_flat_layout_with_fees\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template_a);
    template_a.operation_type = "Transfer";
    template_a.display_fields[0].name = "Amount";
    template_a.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template_a.display_field_count = 1;

    uint8_t value_a[] = {0x01, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr_a);
    instr_a.template = &template_a;
    set_field_value(&instr_a.resolved[0], IDL_KIND_U32, value_a, 4);
    instr_a.resolved_count = 1;

    RENDER_TEST_TEMPLATE(template_b);
    template_b.operation_type = "Stake";
    template_b.display_fields[0].name = "Validator";
    template_b.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template_b.display_field_count = 1;

    uint8_t value_b[] = {0x02, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr_b);
    instr_b.template = &template_b;
    set_field_value(&instr_b.resolved[0], IDL_KIND_U32, value_b, 4);
    instr_b.resolved_count = 1;

    cs_instruction_result_t instructions[2] = {instr_a, instr_b};
    bool survivors[2] = {true, true};
    assert(cs_display_renderer_run(instructions, 2, survivors) == 0);
    assert(cs_display_renderer_append_transaction_field("Max priority fees", "0.001 SOL") == 0);

    // Multi-instruction with fees:
    //  0: separator "1 of 2"
    //  1: intent "Transfer"
    //  2: field "Amount"
    //  3: separator "2 of 2"
    //  4: intent "Stake"
    //  5: field "Validator"
    //  6: separator "Review priority fees" (centered, force_page_start)
    //  7: field "Max priority fees"
    assert(cs_display_renderer_flat_count() == 8);

    // Verify the fee separator
    const cs_display_flat_element_t *fee_sep = get_flat(6);
    assert(strcmp(fee_sep->title, "Review priority fees") == 0);
    assert(strcmp(fee_sep->value, "") == 0);
    assert(fee_sep->centered_info == true);
    assert(fee_sep->force_page_start == true);

    // Verify the fee field
    assert(strcmp(get_flat(7)->title, "Max priority fees") == 0);
    assert(strcmp(get_flat(7)->value, "0.001 SOL") == 0);
    assert(get_flat(7)->centered_info == false);
    assert(get_flat(7)->force_page_start == false);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// A single instruction with a transaction-level field: no separators at all.
static void test_single_instruction_with_fees_no_separators(void) {
    printf("  test_single_instruction_with_fees_no_separators\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Transfer";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_field_count = 1;

    uint8_t value[] = {0x01, 0x00, 0x00, 0x00};
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], IDL_KIND_U32, value, 4);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_append_transaction_field("Max priority fees", "0.001 SOL") == 0);

    // Single instruction: intent + field + fee field, no separators.
    assert(cs_display_renderer_flat_count() == 3);

    assert(strcmp(get_flat(0)->title, "Instruction intent") == 0);
    assert(get_flat(0)->centered_info == false);
    assert(get_flat(0)->force_page_start == false);

    assert(strcmp(get_flat(1)->title, "Amount") == 0);
    assert(strcmp(get_flat(2)->title, "Max priority fees") == 0);
    assert(strcmp(get_flat(2)->value, "0.001 SOL") == 0);

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// =============================================================================
// Iteration groups
// =============================================================================

// Two display fields over one array of structs: `recipients.*.to` and `recipients.*.amount`,
// packed as step_count=3 || struct field 0 || 0xFFFF || struct field n.
static void init_iterating_template(cs_instruction_template_t *template,
                                    uint8_t *path_first,
                                    uint8_t *path_second) {
    static cs_display_field_t fields[TEST_RENDER_MAX_FIELDS];
    memset(template, 0, sizeof(*template));
    memset(fields, 0, sizeof(fields));
    template->display_fields = fields;
    template->operation_type = "Transfer";
    template->display_fields[0].name = "Recipient";
    template->display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template->display_fields[0].argument.param_type = CS_PARAM_TYPE_RAW;
    template->display_fields[0].argument.path = path_first;
    template->display_fields[0].argument.path_size = 5;
    template->display_fields[1].name = "Amount";
    template->display_fields[1].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template->display_fields[1].argument.param_type = CS_PARAM_TYPE_RAW;
    template->display_fields[1].argument.path = path_second;
    template->display_fields[1].argument.path_size = 5;
    template->display_field_count = 2;
}

// Mark a slot as one that walked an array, three steps deep with the wildcard second.
static void mark_iterating_slot(idl_resolved_slot_t *slot) {
    slot->key_width = 1;
    slot->group_prefix_size = 3;
    slot->group_step_count = 2;
}

static void test_render_array_numbers_each_instance(void) {
    printf("  test_render_array_numbers_each_instance\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    uint8_t path_first[] = {3, 0x00, 0xFF, 0xFF, 0x00};
    uint8_t path_second[] = {3, 0x00, 0xFF, 0xFF, 0x01};
    cs_instruction_template_t template;
    init_iterating_template(&template, path_first, path_second);
    template.display_field_count = 1;

    uint8_t first = 7;
    uint8_t second = 9;
    uint8_t third = 11;
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &first, 1, 0);
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &second, 1, 1);
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &third, 1, 2);
    mark_iterating_slot(&instr.resolved[0]);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    // The intent line plus one line per element.
    assert(cs_display_renderer_flat_count() == 4);
    assert_string_equal(get_flat(1)->title, "Recipient (1/3)");
    assert_string_equal(get_flat(1)->value, "7");
    assert_string_equal(get_flat(2)->title, "Recipient (2/3)");
    assert_string_equal(get_flat(2)->value, "9");
    assert_string_equal(get_flat(3)->title, "Recipient (3/3)");
    assert_string_equal(get_flat(3)->value, "11");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_iteration_group_is_element_by_element(void) {
    printf("  test_render_iteration_group_is_element_by_element\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    uint8_t path_first[] = {3, 0x00, 0xFF, 0xFF, 0x00};
    uint8_t path_second[] = {3, 0x00, 0xFF, 0xFF, 0x01};
    cs_instruction_template_t template;
    init_iterating_template(&template, path_first, path_second);

    uint8_t to_first = 1;
    uint8_t to_second = 2;
    uint8_t amount_first = 30;
    uint8_t amount_second = 40;
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &to_first, 1, 0);
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &to_second, 1, 1);
    mark_iterating_slot(&instr.resolved[0]);
    add_field_instance(&instr.resolved[1], IDL_KIND_U8, &amount_first, 1, 0);
    add_field_instance(&instr.resolved[1], IDL_KIND_U8, &amount_second, 1, 1);
    mark_iterating_slot(&instr.resolved[1]);
    instr.resolved_count = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 5);
    // Both fields of element 1, then both fields of element 2, so one element reads as one
    // record instead of as two lists the reviewer has to align.
    assert_string_equal(get_flat(1)->title, "Recipient (1/2)");
    assert_string_equal(get_flat(1)->value, "1");
    assert_string_equal(get_flat(2)->title, "Amount (1/2)");
    assert_string_equal(get_flat(2)->value, "30");
    assert_string_equal(get_flat(3)->title, "Recipient (2/2)");
    assert_string_equal(get_flat(3)->value, "2");
    assert_string_equal(get_flat(4)->title, "Amount (2/2)");
    assert_string_equal(get_flat(4)->value, "40");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_member_absent_from_one_element_keeps_its_ordinal(void) {
    printf("  test_render_member_absent_from_one_element_keeps_its_ordinal\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    uint8_t path_first[] = {3, 0x00, 0xFF, 0xFF, 0x00};
    uint8_t path_second[] = {3, 0x00, 0xFF, 0xFF, 0x01};
    cs_instruction_template_t template;
    init_iterating_template(&template, path_first, path_second);
    template.display_fields[1].name = "Tip";

    uint8_t to_first = 1;
    uint8_t to_second = 2;
    uint8_t tip = 7;
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &to_first, 1, 0);
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &to_second, 1, 1);
    mark_iterating_slot(&instr.resolved[0]);
    // Only the second recipient tips, so its tip must read as the second element's.
    add_field_instance(&instr.resolved[1], IDL_KIND_U8, &tip, 1, 1);
    mark_iterating_slot(&instr.resolved[1]);
    instr.resolved_count = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 4);
    assert_string_equal(get_flat(1)->title, "Recipient (1/2)");
    assert_string_equal(get_flat(2)->title, "Recipient (2/2)");
    assert_string_equal(get_flat(3)->title, "Tip (2/2)");
    assert_string_equal(get_flat(3)->value, "7");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_single_instance_carries_no_ordinal(void) {
    printf("  test_render_single_instance_carries_no_ordinal\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    uint8_t path_first[] = {3, 0x00, 0xFF, 0xFF, 0x00};
    uint8_t path_second[] = {3, 0x00, 0xFF, 0xFF, 0x01};
    cs_instruction_template_t template;
    init_iterating_template(&template, path_first, path_second);
    template.display_field_count = 1;

    uint8_t only = 5;
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &only, 1, 0);
    mark_iterating_slot(&instr.resolved[0]);
    instr.resolved_count = 1;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 2);
    assert_string_equal(get_flat(1)->title, "Recipient");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

static void test_render_two_arrays_do_not_group(void) {
    printf("  test_render_two_arrays_do_not_group\n");
    mock_mem_reset();
    cs_display_renderer_reset();

    // The two paths walk different arrays: their prefixes differ at the first step.
    uint8_t path_first[] = {3, 0x00, 0xFF, 0xFF, 0x00};
    uint8_t path_second[] = {3, 0x01, 0xFF, 0xFF, 0x00};
    cs_instruction_template_t template;
    init_iterating_template(&template, path_first, path_second);
    template.display_fields[1].name = "Fee";

    uint8_t first = 1;
    uint8_t second = 2;
    uint8_t fee = 3;
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &first, 1, 0);
    add_field_instance(&instr.resolved[0], IDL_KIND_U8, &second, 1, 1);
    mark_iterating_slot(&instr.resolved[0]);
    add_field_instance(&instr.resolved[1], IDL_KIND_U8, &fee, 1, 0);
    mark_iterating_slot(&instr.resolved[1]);
    instr.resolved_count = 2;

    bool survivor = true;
    assert(cs_display_renderer_run(&instr, 1, &survivor) == 0);
    assert(cs_display_renderer_flat_count() == 4);
    // Element 1 of one array says nothing about element 1 of the other, so the two render
    // as their own groups and the lone fee keeps no ordinal.
    assert_string_equal(get_flat(1)->title, "Recipient (1/2)");
    assert_string_equal(get_flat(2)->title, "Recipient (2/2)");
    assert_string_equal(get_flat(3)->title, "Fee");

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
}

// Render a field iterating two u64 elements, 1.0 and 2.0 at 6 decimals, where a port reads
// element 1 alone and a merge moved 2.5 onto it. Returns the renderer status and copies the
// two rendered values on success.
static int render_iterated_merged_element(uint8_t param_type,
                                          char *first_out,
                                          char *second_out,
                                          size_t value_out_size) {
    mock_mem_reset();
    cs_display_renderer_reset();

    uint8_t path_first[] = {3, 0x00, 0xFF, 0xFF, 0x00};
    uint8_t path_second[] = {3, 0x00, 0xFF, 0xFF, 0x01};
    char unit_symbol[] = "AAA";
    cs_instruction_template_t template;
    init_iterating_template(&template, path_first, path_second);
    template.display_fields[0].argument.param_type = param_type;
    if (param_type == CS_PARAM_TYPE_UNIT) {
        template.display_fields[0].argument.format.unit.symbol = unit_symbol;
        template.display_fields[0].argument.format.unit.decimals = 6;
    }
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    template.ports = ports;
    template.port_count = 1;

    uint8_t elements[] = {0x40,
                          0x42,
                          0x0F,
                          0x00,
                          0x00,
                          0x00,
                          0x00,
                          0x00,  // 1_000_000
                          0x80,
                          0x84,
                          0x1E,
                          0x00,
                          0x00,
                          0x00,
                          0x00,
                          0x00};                                                 // 2_000_000
    uint8_t merged_amount[] = {0xA0, 0x25, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00};  // 2_500_000
    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    add_field_instance(&instr.resolved[0], IDL_KIND_U64, &elements[0], 8, 0);
    add_field_instance(&instr.resolved[0], IDL_KIND_U64, &elements[8], 8, 1);
    mark_iterating_slot(&instr.resolved[0]);
    instr.resolved_count = 1;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].amount_kind = CS_AMOUNT_KIND_NUMERIC;
    resolved_ports[0].instruction_amount_le = &elements[8];
    resolved_ports[0].amount_le = merged_amount;
    resolved_ports[0].amount_size = sizeof(merged_amount);
    resolved_ports[0].amount_leaf_kind = IDL_KIND_U64;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    int status = cs_display_renderer_run(&instr, 1, &survivor);
    if (status == 0) {
        strlcpy(first_out, get_flat(1)->value, value_out_size);
        strlcpy(second_out, get_flat(2)->value, value_out_size);
    }

    cs_display_renderer_reset();
    assert(mock_mem_outstanding() == 0);
    return status;
}

// A port reading one element of an array binds to the instance of that element in a field
// iterating the array, though their paths differ.
static void test_iterated_instance_follows_its_element_port(void) {
    printf("  test_iterated_instance_follows_its_element_port\n");
    char first[32];
    char second[32];
    assert(render_iterated_merged_element(CS_PARAM_TYPE_UNIT, first, second, sizeof(first)) == 0);
    assert_string_equal(first, "1 AAA");
    assert_string_equal(second, "2.5 AAA");
    assert(render_iterated_merged_element(CS_PARAM_TYPE_RAW, first, second, sizeof(first)) == -1);
}

// Render a field with MAX_LABEL "Unlimited" whose instruction data holds `field_amount` of kind
// `field_leaf_kind`, fed by one input port carrying `port_amount` in `units`. A TOKEN_AMOUNT field
// is native SOL under original units, and otherwise takes its token AAA from an account while the
// port states BBB.
// Returns the renderer status and copies the rendered value on success.
static int render_max_label_field(uint8_t param_type,
                                  const uint8_t *field_amount,
                                  size_t field_amount_size,
                                  uint8_t field_leaf_kind,
                                  const uint8_t *port_amount,
                                  size_t port_amount_size,
                                  uint8_t port_leaf_kind,
                                  uint8_t units,
                                  char *value_out,
                                  size_t value_out_size) {
    mock_mem_reset();
    mock_dynamic_token_info_reset();
    cs_display_renderer_reset();

    uint8_t field_mint[32];
    memset(field_mint, 0xAA, 32);
    mock_dynamic_token_info_set(field_mint, "AAA", 6);
    uint8_t port_mint[32];
    memset(port_mint, 0xBB, 32);
    mock_dynamic_token_info_set(port_mint, "BBB", 6);

    uint8_t path[] = {0x00};
    char max_label[] = "Unlimited";
    RENDER_TEST_TEMPLATE(template);
    template.operation_type = "Approve";
    template.display_fields[0].name = "Amount";
    template.display_fields[0].source = CS_VALUE_SOURCE_ARGUMENT_PATH;
    template.display_fields[0].argument.param_type = param_type;
    template.display_fields[0].argument.path = path;
    template.display_fields[0].argument.path_size = sizeof(path);
    if (param_type == CS_PARAM_TYPE_TOKEN_AMOUNT && units == CS_PORT_UNITS_ORIGINAL) {
        template.display_fields[0].argument.format.token_amount.mint_source = CS_TOKEN_MINT_NATIVE;
        template.display_fields[0].argument.format.token_amount.max_label = max_label;
    } else if (param_type == CS_PARAM_TYPE_TOKEN_AMOUNT) {
        template.display_fields[0]
            .argument.format.token_amount.mint_source = CS_TOKEN_MINT_ACCOUNT_INDEX;
        // A slot no port covers, so only the amount port can speak for the token.
        template.display_fields[0].argument.format.token_amount.ref.account_index = 7;
        template.display_fields[0].argument.format.token_amount.max_label = max_label;
    } else {
        template.display_fields[0].argument.format.amount.max_label = max_label;
    }
    template.display_field_count = 1;

    cs_value_flow_port_t ports[1];
    memset(ports, 0, sizeof(ports));
    ports[0].direction = CS_PORT_DIRECTION_INPUT;
    template.ports = ports;
    template.port_count = 1;

    RENDER_TEST_RESULT(instr);
    instr.template = &template;
    set_field_value(&instr.resolved[0], field_leaf_kind, field_amount, field_amount_size);
    instr.resolved_count = 1;
    instr.field_mint[0] = field_mint;

    cs_resolved_port_t resolved_ports[1];
    memset(resolved_ports, 0, sizeof(resolved_ports));
    resolved_ports[0].resolved = true;
    resolved_ports[0].amount_kind = CS_AMOUNT_KIND_NUMERIC;
    resolved_ports[0].instruction_amount_le = field_amount;
    resolved_ports[0].amount_le = port_amount;
    resolved_ports[0].amount_size = port_amount_size;
    resolved_ports[0].amount_leaf_kind = port_leaf_kind;
    resolved_ports[0].token_kind = CS_TOKEN_KIND_DIRECT;
    resolved_ports[0].mint = port_mint;
    resolved_ports[0].units = units;
    instr.resolved_ports = resolved_ports;
    instr.resolved_port_count = 1;

    bool survivor = true;
    int status = cs_display_renderer_run(&instr, 1, &survivor);
    if (status == 0) {
        strlcpy(value_out, get_flat(1)->value, value_out_size);
    }

    cs_display_renderer_reset();
    mock_dynamic_token_info_reset();
    assert(mock_mem_outstanding() == 0);
    return status;
}

// MAX_LABEL replaces the figure shown when it is at the maximum of the field's own leaf type,
// whatever port supplies the figure and whatever its units.
static void test_max_label_at_the_maximum_of_the_field_leaf_type(void) {
    printf("  test_max_label_at_the_maximum_of_the_field_leaf_type\n");
    const uint8_t max_amount[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    const uint8_t field_amount[8] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};  // 1_000_000
    const uint8_t field_amount_u32[4] = {0x40, 0x42, 0x0F, 0x00};                      // 1_000_000
    const uint8_t u32_max_amount_u64[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00};
    uint8_t merged_u8_amount[] = {0xFF};
    char value[32];

    assert(render_max_label_field(CS_PARAM_TYPE_AMOUNT,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  CS_PORT_UNITS_ORIGINAL,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "Unlimited");
    assert(render_max_label_field(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  CS_PORT_UNITS_ORIGINAL,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "Unlimited");

    // A merged figure at the maximum of the field's u64 type.
    assert(render_max_label_field(CS_PARAM_TYPE_AMOUNT,
                                  field_amount,
                                  sizeof(field_amount),
                                  IDL_KIND_U64,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  CS_PORT_UNITS_ORIGINAL,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "Unlimited");
    assert(render_max_label_field(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                  field_amount,
                                  sizeof(field_amount),
                                  IDL_KIND_U64,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  CS_PORT_UNITS_REWRITTEN,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "Unlimited");

    // A merged figure at the maximum of its own u8 type, below the maximum of the field's type.
    assert(render_max_label_field(CS_PARAM_TYPE_AMOUNT,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  merged_u8_amount,
                                  sizeof(merged_u8_amount),
                                  IDL_KIND_U8,
                                  CS_PORT_UNITS_ORIGINAL,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "255");
    assert(render_max_label_field(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  merged_u8_amount,
                                  sizeof(merged_u8_amount),
                                  IDL_KIND_U8,
                                  CS_PORT_UNITS_ORIGINAL,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "0.000000255 SOL");

    // A wider merged figure at the maximum of the field's u32 type.
    assert(render_max_label_field(CS_PARAM_TYPE_AMOUNT,
                                  field_amount_u32,
                                  sizeof(field_amount_u32),
                                  IDL_KIND_U32,
                                  u32_max_amount_u64,
                                  sizeof(u32_max_amount_u64),
                                  IDL_KIND_U64,
                                  CS_PORT_UNITS_ORIGINAL,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "Unlimited");

    // The field's own figure in the token a merge rewrote the port to.
    assert(render_max_label_field(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  max_amount,
                                  sizeof(max_amount),
                                  IDL_KIND_U64,
                                  CS_PORT_UNITS_REWRITTEN,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "Unlimited");
    assert(render_max_label_field(CS_PARAM_TYPE_TOKEN_AMOUNT,
                                  field_amount,
                                  sizeof(field_amount),
                                  IDL_KIND_U64,
                                  field_amount,
                                  sizeof(field_amount),
                                  IDL_KIND_U64,
                                  CS_PORT_UNITS_REWRITTEN,
                                  value,
                                  sizeof(value)) == 0);
    assert_string_equal(value, "1 BBB");
}

int main(void) {
    printf("cs_display_renderer_test\n");
    test_initial_state();
    test_render_array_numbers_each_instance();
    test_render_iteration_group_is_element_by_element();
    test_render_member_absent_from_one_element_keeps_its_ordinal();
    test_render_single_instance_carries_no_ordinal();
    test_render_two_arrays_do_not_group();
    test_render_u64_leaf();
    test_render_u32_high_bit_leaf();
    test_render_bool_leaf();
    test_render_absent_field_is_omitted();
    test_render_empty_input();
    test_alloc_failure();
    test_oom_at_each_alloc_site();
    test_header_value_with_program_name();
    test_header_value_fallback_to_program_address();
    test_render_mixed_argument_and_account_fields();
    test_render_constant_address();
    test_render_amount_with_decimals();
    test_render_amount_zero_decimals();
    test_render_amount_max_label();
    test_render_amount_max_label_below_max();
    test_render_amount_max_label_u8_width();
    test_render_amount_long_max_label();
    test_render_token_amount_max_label();
    test_render_token_amount_below_max_with_label();
    test_render_token_amount_native();
    test_render_token_amount_none();
    test_render_token_amount_unknown();
    test_render_token_amount_resolved_mint();
    test_render_token_amount_none_with_decimals();
    test_render_token_amount_resolved_mint_with_decimals();
    test_render_token_amount_unknown_decimals_refused();
    test_render_account_full_address();
    test_render_enum_variant_name();
    test_render_long_enum_variant_name();
    test_render_string_long_now_renders();
    test_render_unsupported_param_type();
    test_render_datetime();
    test_render_datetime_ticks_scaling();
    test_render_datetime_signed_i64();
    test_render_datetime_negative_i64();
    test_render_datetime_out_of_range();
    test_render_duration();
    test_render_duration_zero();
    test_render_duration_signed();
    test_render_duration_negative();
    test_render_unit_suffix();
    test_render_unit_prefix();
    test_render_unit_no_symbol();
    test_render_unit_signed_positive();
    test_render_unit_signed_negative();
    test_render_unit_signed_negative_prefix();
    test_render_unit_signed_minimum();
    test_display_renderer_append();
    test_render_argument_account_address();
    test_render_trusted_name_resolved();
    test_render_trusted_name_long();
    test_render_trusted_name_cache_miss();
    test_render_trusted_name_type_not_allowed();
    test_render_trusted_name_empty_mask();
    test_render_account_resolves_trusted_name();
    test_render_account_rejects_oversized_leaf();
    test_render_account_rejects_non_pubkey_kind();
    test_render_trusted_name_rejects_non_pubkey_kind();
    test_render_account_rejects_short_pubkey();
    test_render_string_ascii();
    test_render_string_substitutes_undrawable();
    test_render_string_cannot_forge_empty_marker();
    test_render_string_white_space_only_refused();
    test_render_string_empty_slice_window_refused();
    test_render_string_fixed_strips_padding();
    test_render_string_fixed_all_padding_is_empty();
    test_render_string_fixed_interior_nul_refused();
    test_render_string_prefixed_trailing_nul_refused();
    test_render_string_hex();
    test_render_string_hex_long();
    test_render_string_base58_long_value();
    test_render_string_base64();
    test_render_string_base64_padding();
    test_render_string_slice_source_bounded();
    test_render_string_slice_formatted_sized_reversed();
    test_render_raw_i64_negative();
    test_render_raw_i32_negative();
    test_render_raw_u128();
    test_render_raw_i128_negative();
    test_render_raw_short_u16_multibyte();
    test_render_raw_bool_u16_high_byte();
    test_render_raw_text_and_bytes_refused();
    test_render_raw_f32();
    test_render_raw_f64();
    test_override_account_address();
    test_override_account_no_match();
    test_override_account_field_without_account_refused();
    test_override_amount_argument_path();
    test_override_token_mint();
    test_override_identity_when_value_matches();
    test_override_output_port_wins();
    test_override_output_port_wins_output_streamed_first();
    test_override_token_mint_no_match();
    test_override_token_mint_unread();
    test_override_amount_on_token_amount_field();
    test_override_multi_field_isolation();
    test_rewritten_units_follow_the_amount_port();
    test_rewritten_units_refused_under_fixed_units();
    test_unit_field_shows_the_merged_figure();
    test_raw_field_refuses_a_merged_port();
    test_split_units_refused();
    test_merged_balance_port_drives_the_field();
    test_input_port_supplies_the_leaf_figure();
    test_empty_leaf_binds_to_no_port();
    test_iterated_instance_follows_its_element_port();
    test_max_label_at_the_maximum_of_the_field_leaf_type();
    test_rewritten_slot_port_refused();
    test_multi_instruction_flat_layout();
    test_multi_instruction_flat_layout_with_fees();
    test_single_instruction_with_fees_no_separators();
    printf("  All passed!\n");
    return 0;
}
