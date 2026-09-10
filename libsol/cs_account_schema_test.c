// Unit tests for cs_account_schema (ACCOUNT_SCHEMA decoding and enforcement).

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "cs_account_schema.h"
#include "app_mem_utils.h"

// The spec worked example, spl_token.transfer:
//   slot 0 source       SIGNER=EITHER   WRITABLE=REQUIRED -> 0x9
//   slot 1 destination  SIGNER=EITHER   WRITABLE=REQUIRED -> 0x9
//   slot 2 authority    SIGNER=EITHER   WRITABLE=EITHER   -> 0x5
//   remaining           SIGNER=EITHER   WRITABLE=EITHER   -> 0x5
static const uint8_t TRANSFER_SCHEMA[] = {0x03, 0xFF, 0x03, 0x05, 0x99, 0x05};

// Message header shaped for the tests: three signers, of which one is readonly,
// then three static non-signers, of which one is readonly. So the resolved key
// ordering is: 0-1 writable signers, 2 readonly signer, 3-4 writable static,
// 5 readonly static, 6+ ALT-loaded.
static MessageHeader test_header(void) {
    MessageHeader header;
    memset(&header, 0, sizeof(header));
    header.pubkeys_header.num_required_signatures = 3;
    header.pubkeys_header.num_readonly_signed_accounts = 1;
    header.pubkeys_header.num_readonly_unsigned_accounts = 1;
    header.pubkeys_header.pubkeys_length = 6;
    return header;
}

static Instruction test_instruction(const uint8_t *accounts, size_t accounts_length) {
    Instruction instruction;
    memset(&instruction, 0, sizeof(instruction));
    instruction.accounts = accounts;
    instruction.accounts_length = accounts_length;
    return instruction;
}

// ---- Decoding ---------------------------------------------------------------

static void test_decode_worked_example(void) {
    printf("  test_decode_worked_example\n");
    mock_mem_reset();

    cs_account_schema_t schema;
    assert(cs_account_schema_decode(TRANSFER_SCHEMA, sizeof(TRANSFER_SCHEMA), &schema) == 0);
    assert(schema.count_min == 3);
    assert(schema.count_max == CS_ACCOUNT_COUNT_UNBOUNDED);
    assert(schema.slot_count == 3);

    cs_account_constraint_pair_t pair;
    assert(cs_account_schema_slot_constraint(&schema, 0, &pair) == 0);
    assert(pair.signer == CS_ACCOUNT_CONSTRAINT_EITHER);
    assert(pair.writable == CS_ACCOUNT_CONSTRAINT_REQUIRED);
    cs_account_schema_slot_constraint(&schema, 1, &pair);
    assert(pair.signer == CS_ACCOUNT_CONSTRAINT_EITHER);
    assert(pair.writable == CS_ACCOUNT_CONSTRAINT_REQUIRED);
    cs_account_schema_slot_constraint(&schema, 2, &pair);
    assert(pair.signer == CS_ACCOUNT_CONSTRAINT_EITHER);
    assert(pair.writable == CS_ACCOUNT_CONSTRAINT_EITHER);
    // Past SLOT_COUNT the remaining policy takes over.
    cs_account_schema_slot_constraint(&schema, 7, &pair);
    assert(pair.signer == CS_ACCOUNT_CONSTRAINT_EITHER);
    assert(pair.writable == CS_ACCOUNT_CONSTRAINT_EITHER);

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

// An even SLOT_COUNT packs both nibbles of every mask byte.
static void test_decode_even_slot_count(void) {
    printf("  test_decode_even_slot_count\n");
    mock_mem_reset();

    // slot 0 = 0x2 (SIGNER REQUIRED), slot 1 = 0x8 (WRITABLE REQUIRED).
    const uint8_t payload[] = {0x02, 0xFF, 0x02, 0x05, 0x82};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == 0);
    assert(schema.slot_count == 2);

    cs_account_constraint_pair_t pair;
    cs_account_schema_slot_constraint(&schema, 0, &pair);
    assert(pair.signer == CS_ACCOUNT_CONSTRAINT_REQUIRED);
    assert(pair.writable == CS_ACCOUNT_CONSTRAINT_FORBIDDEN);
    cs_account_schema_slot_constraint(&schema, 1, &pair);
    assert(pair.signer == CS_ACCOUNT_CONSTRAINT_FORBIDDEN);
    assert(pair.writable == CS_ACCOUNT_CONSTRAINT_REQUIRED);

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

// A schema declaring no slot is a header alone; every slot falls to the policy.
static void test_decode_zero_slots(void) {
    printf("  test_decode_zero_slots\n");
    mock_mem_reset();

    const uint8_t payload[] = {0x00, 0xFF, 0x00, 0x05};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == 0);
    assert(schema.slot_count == 0);
    assert(schema.slot_mask == NULL);

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_decode_payload_too_short(void) {
    printf("  test_decode_payload_too_short\n");
    mock_mem_reset();

    const uint8_t payload[] = {0x00, 0xFF, 0x00};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == -1);
    assert(mock_mem_outstanding() == 0);
}

static void test_decode_mask_size_mismatch(void) {
    printf("  test_decode_mask_size_mismatch\n");
    mock_mem_reset();

    // SLOT_COUNT 3 needs two mask bytes.
    const uint8_t too_short[] = {0x03, 0xFF, 0x03, 0x05, 0x99};
    const uint8_t too_long[] = {0x03, 0xFF, 0x03, 0x05, 0x99, 0x05, 0x00};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(too_short, sizeof(too_short), &schema) == -1);
    assert(cs_account_schema_decode(too_long, sizeof(too_long), &schema) == -1);
    assert(mock_mem_outstanding() == 0);
}

static void test_decode_trailing_nibble_not_zero(void) {
    printf("  test_decode_trailing_nibble_not_zero\n");
    mock_mem_reset();

    // SLOT_COUNT 3 leaves the high nibble of the last mask byte unused.
    const uint8_t payload[] = {0x03, 0xFF, 0x03, 0x05, 0x99, 0x15};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == -1);
    assert(mock_mem_outstanding() == 0);
}

// The reserved constraint value has no meaning, so it is refused rather than
// read as "no constraint".
// The high nibble of REMAINING_POLICY carries nothing, so it must be zero just
// like the SLOT_MASK padding nibble.
static void test_decode_remaining_policy_high_nibble_not_zero(void) {
    printf("  test_decode_remaining_policy_high_nibble_not_zero\n");
    mock_mem_reset();

    const uint8_t payload[] = {0x01, 0xFF, 0x01, 0x15, 0x05};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == -1);
    assert(mock_mem_outstanding() == 0);
}

static void test_decode_reserved_constraint(void) {
    printf("  test_decode_reserved_constraint\n");
    mock_mem_reset();

    cs_account_schema_t schema;
    // Reserved on the SIGNER axis of slot 0.
    const uint8_t reserved_signer[] = {0x01, 0xFF, 0x01, 0x05, 0x07};
    assert(cs_account_schema_decode(reserved_signer, sizeof(reserved_signer), &schema) == -1);
    // Reserved on the WRITABLE axis of slot 0.
    const uint8_t reserved_writable[] = {0x01, 0xFF, 0x01, 0x05, 0x0D};
    assert(cs_account_schema_decode(reserved_writable, sizeof(reserved_writable), &schema) == -1);
    // Reserved inside REMAINING_POLICY.
    const uint8_t reserved_policy[] = {0x01, 0xFF, 0x01, 0x0D, 0x05};
    assert(cs_account_schema_decode(reserved_policy, sizeof(reserved_policy), &schema) == -1);
    assert(mock_mem_outstanding() == 0);
}

static void test_decode_oom_rejected(void) {
    printf("  test_decode_oom_rejected\n");
    mock_mem_reset();
    mock_mem_fail_after(0);

    cs_account_schema_t schema;
    assert(cs_account_schema_decode(TRANSFER_SCHEMA, sizeof(TRANSFER_SCHEMA), &schema) == -1);
    assert(mock_mem_outstanding() == 0);
    mock_mem_reset();
}

// ---- Enforcement ------------------------------------------------------------

static void test_matches_worked_example(void) {
    printf("  test_matches_worked_example\n");
    mock_mem_reset();

    cs_account_schema_t schema;
    assert(cs_account_schema_decode(TRANSFER_SCHEMA, sizeof(TRANSFER_SCHEMA), &schema) == 0);
    MessageHeader header = test_header();

    // Two writable static accounts and one readonly signer as the authority.
    const uint8_t accounts[] = {3, 4, 2};
    Instruction instruction = test_instruction(accounts, sizeof(accounts));
    assert(cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_matches_count_below_minimum(void) {
    printf("  test_matches_count_below_minimum\n");
    mock_mem_reset();

    cs_account_schema_t schema;
    assert(cs_account_schema_decode(TRANSFER_SCHEMA, sizeof(TRANSFER_SCHEMA), &schema) == 0);
    MessageHeader header = test_header();

    const uint8_t accounts[] = {3, 4};
    Instruction instruction = test_instruction(accounts, sizeof(accounts));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

// COUNT_MAX 0xFF is the unbounded sentinel, so an undeclared tail is admitted
// and judged by REMAINING_POLICY.
static void test_matches_unbounded_tail(void) {
    printf("  test_matches_unbounded_tail\n");
    mock_mem_reset();

    cs_account_schema_t schema;
    assert(cs_account_schema_decode(TRANSFER_SCHEMA, sizeof(TRANSFER_SCHEMA), &schema) == 0);
    MessageHeader header = test_header();

    const uint8_t accounts[] = {3, 4, 2, 5, 5, 5};
    Instruction instruction = test_instruction(accounts, sizeof(accounts));
    assert(cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_matches_count_above_maximum(void) {
    printf("  test_matches_count_above_maximum\n");
    mock_mem_reset();

    // Same slots as the worked example, but COUNT_MAX pinned to 3.
    const uint8_t payload[] = {0x03, 0x03, 0x03, 0x05, 0x99, 0x05};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == 0);
    MessageHeader header = test_header();

    const uint8_t fitting[] = {3, 4, 2};
    Instruction instruction = test_instruction(fitting, sizeof(fitting));
    assert(cs_account_schema_matches(&schema, &header, &instruction, 0));

    const uint8_t overflowing[] = {3, 4, 2, 5};
    instruction = test_instruction(overflowing, sizeof(overflowing));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_matches_writable_required(void) {
    printf("  test_matches_writable_required\n");
    mock_mem_reset();

    cs_account_schema_t schema;
    assert(cs_account_schema_decode(TRANSFER_SCHEMA, sizeof(TRANSFER_SCHEMA), &schema) == 0);
    MessageHeader header = test_header();

    // Slot 1 must be writable, but index 5 is the readonly static account.
    const uint8_t accounts[] = {3, 5, 2};
    Instruction instruction = test_instruction(accounts, sizeof(accounts));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_matches_signer_required(void) {
    printf("  test_matches_signer_required\n");
    mock_mem_reset();

    // One slot demanding a signer.
    const uint8_t payload[] = {0x01, 0xFF, 0x01, 0x05, 0x06};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == 0);
    MessageHeader header = test_header();

    const uint8_t signing[] = {0};
    Instruction instruction = test_instruction(signing, sizeof(signing));
    assert(cs_account_schema_matches(&schema, &header, &instruction, 0));

    const uint8_t not_signing[] = {3};
    instruction = test_instruction(not_signing, sizeof(not_signing));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_matches_signer_forbidden(void) {
    printf("  test_matches_signer_forbidden\n");
    mock_mem_reset();

    // One slot refusing a signer.
    const uint8_t payload[] = {0x01, 0xFF, 0x01, 0x05, 0x04};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == 0);
    MessageHeader header = test_header();

    const uint8_t not_signing[] = {3};
    Instruction instruction = test_instruction(not_signing, sizeof(not_signing));
    assert(cs_account_schema_matches(&schema, &header, &instruction, 0));

    const uint8_t signing[] = {0};
    instruction = test_instruction(signing, sizeof(signing));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_matches_writable_forbidden(void) {
    printf("  test_matches_writable_forbidden\n");
    mock_mem_reset();

    // One slot refusing a writable account.
    const uint8_t payload[] = {0x01, 0xFF, 0x01, 0x05, 0x01};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == 0);
    MessageHeader header = test_header();

    const uint8_t readonly[] = {5};
    Instruction instruction = test_instruction(readonly, sizeof(readonly));
    assert(cs_account_schema_matches(&schema, &header, &instruction, 0));

    const uint8_t writable[] = {3};
    instruction = test_instruction(writable, sizeof(writable));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

// A slot past SLOT_COUNT is judged by REMAINING_POLICY, not left unchecked.
static void test_matches_remaining_policy_applies(void) {
    printf("  test_matches_remaining_policy_applies\n");
    mock_mem_reset();

    // One declared slot; every later slot must be writable.
    const uint8_t payload[] = {0x01, 0xFF, 0x01, 0x09, 0x05};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(payload, sizeof(payload), &schema) == 0);
    MessageHeader header = test_header();

    const uint8_t writable_tail[] = {5, 3, 4};
    Instruction instruction = test_instruction(writable_tail, sizeof(writable_tail));
    assert(cs_account_schema_matches(&schema, &header, &instruction, 0));

    const uint8_t readonly_tail[] = {5, 3, 5};
    instruction = test_instruction(readonly_tail, sizeof(readonly_tail));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

// An ALT-loaded slot is judged by the writable block of the loaded range, and
// can never satisfy a signer requirement.
static void test_matches_alt_loaded_slot(void) {
    printf("  test_matches_alt_loaded_slot\n");
    mock_mem_reset();

    // One slot demanding a writable account.
    const uint8_t writable_payload[] = {0x01, 0xFF, 0x01, 0x05, 0x09};
    cs_account_schema_t schema;
    assert(cs_account_schema_decode(writable_payload, sizeof(writable_payload), &schema) == 0);
    MessageHeader header = test_header();

    // Two writable ALT-loaded accounts: index 6 and 7 are writable, index 8 is not.
    const uint8_t loaded_writable[] = {7};
    Instruction instruction = test_instruction(loaded_writable, sizeof(loaded_writable));
    assert(cs_account_schema_matches(&schema, &header, &instruction, 2));

    const uint8_t loaded_readonly[] = {8};
    instruction = test_instruction(loaded_readonly, sizeof(loaded_readonly));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 2));
    cs_account_schema_free(&schema);

    // One slot demanding a signer: no ALT-loaded account can satisfy it.
    const uint8_t signer_payload[] = {0x01, 0xFF, 0x01, 0x05, 0x06};
    assert(cs_account_schema_decode(signer_payload, sizeof(signer_payload), &schema) == 0);
    instruction = test_instruction(loaded_writable, sizeof(loaded_writable));
    assert(!cs_account_schema_matches(&schema, &header, &instruction, 2));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_slot_constraint_null_parameters(void) {
    printf("  test_slot_constraint_null_parameters\n");
    mock_mem_reset();

    cs_account_schema_t schema;
    assert(cs_account_schema_decode(TRANSFER_SCHEMA, sizeof(TRANSFER_SCHEMA), &schema) == 0);
    cs_account_constraint_pair_t pair;
    assert(cs_account_schema_slot_constraint(NULL, 0, &pair) == -1);
    assert(cs_account_schema_slot_constraint(&schema, 0, NULL) == -1);

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

static void test_matches_null_parameters(void) {
    printf("  test_matches_null_parameters\n");
    mock_mem_reset();

    cs_account_schema_t schema;
    assert(cs_account_schema_decode(TRANSFER_SCHEMA, sizeof(TRANSFER_SCHEMA), &schema) == 0);
    MessageHeader header = test_header();
    const uint8_t accounts[] = {3, 4, 2};
    Instruction instruction = test_instruction(accounts, sizeof(accounts));

    assert(!cs_account_schema_matches(NULL, &header, &instruction, 0));
    assert(!cs_account_schema_matches(&schema, NULL, &instruction, 0));
    assert(!cs_account_schema_matches(&schema, &header, NULL, 0));

    cs_account_schema_free(&schema);
    assert(mock_mem_outstanding() == 0);
}

int main(void) {
    printf("cs_account_schema_test\n");
    test_decode_worked_example();
    test_decode_even_slot_count();
    test_decode_zero_slots();
    test_decode_payload_too_short();
    test_decode_mask_size_mismatch();
    test_decode_trailing_nibble_not_zero();
    test_decode_remaining_policy_high_nibble_not_zero();
    test_decode_reserved_constraint();
    test_decode_oom_rejected();
    test_matches_worked_example();
    test_matches_count_below_minimum();
    test_matches_unbounded_tail();
    test_matches_count_above_maximum();
    test_matches_writable_required();
    test_matches_signer_required();
    test_matches_signer_forbidden();
    test_matches_writable_forbidden();
    test_matches_remaining_policy_applies();
    test_matches_alt_loaded_slot();
    test_slot_constraint_null_parameters();
    test_matches_null_parameters();
    printf("  All passed!\n");
    return 0;
}
