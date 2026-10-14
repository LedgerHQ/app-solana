#include "compute_budget_instruction.c"
#include "sol/parser.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

void test_parse_compute_budget_instruction_kind() {
    uint8_t message[] = {1, 2, 3, 4};

    enum ComputeBudgetInstructionKind instruction_kind_target;

    Parser parser = {message, sizeof(message)};

    // ComputeBudgetRequestHeapFrame
    assert(parse_compute_budget_instruction_kind(&parser, &instruction_kind_target) == 0);
    assert(instruction_kind_target == ComputeBudgetRequestHeapFrame);

    // ComputeBudgetChangeUnitLimit
    assert(parse_compute_budget_instruction_kind(&parser, &instruction_kind_target) == 0);
    assert(instruction_kind_target == ComputeBudgetChangeUnitLimit);

    // ComputeBudgetChangeUnitPrice
    assert(parse_compute_budget_instruction_kind(&parser, &instruction_kind_target) == 0);
    assert(instruction_kind_target == ComputeBudgetChangeUnitPrice);

    // ComputeBudgetSetLoadedAccountsDataSizeLimit
    assert(parse_compute_budget_instruction_kind(&parser, &instruction_kind_target) == 0);
    assert(instruction_kind_target == ComputeBudgetSetLoadedAccountsDataSizeLimit);

    // Buffer empty, should fail
    // parse_u8 should return 1
    assert(parse_compute_budget_instruction_kind(&parser, &instruction_kind_target) == 1);
}

/**
 * Buffer with invalid data should return error and not modify passed *kind pointer
 */
void test_parse_compute_budget_instruction_kind_invalid() {
    uint8_t message[] = {0x21, 0x37};

    enum ComputeBudgetInstructionKind instruction_kind_target = 0;

    Parser parser = {message, sizeof(message)};

    // instruction kind not found with given value
    assert(parse_compute_budget_instruction_kind(&parser, &instruction_kind_target) == 1);
    assert(instruction_kind_target == 0);  // instruction_kind_target is not modified
}

/**
 * Test parsing instruction kind.
 * Code execution should not get to the switch statement
 */
void test_parse_compute_budget_instructions_invalid_kind() {
    uint8_t message[] = {5};

    Instruction instruction = {.data = message,
                               .data_length = sizeof(message),
                               .accounts_length = 0};

    MessageHeader *header = {0};

    ComputeBudgetInfo info;

    int result = parse_compute_budget_instructions(&instruction, header, &info);

    assert(result == 1);  // Invalid instruction kind for ComputeBudget program
}

// Verify fee calculation with typical values
void test_calculate_max_fee_normal() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = 1000};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) == 0);
    assert(fee == 5200);
}

// Verify fee calculation is correct when result exceeds UINT32_MAX
void test_calculate_max_fee_no_truncation() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_C(4294967296)};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 1000000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) == 0);
    assert(fee == UINT64_C(4294972296));
}

// Verify no overflow in intermediate computations with large unit price
void test_calculate_max_fee_large_price() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_C(10000000000000)};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 1400000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) == 0);
    assert(fee == UINT64_C(14000000005000));
}

// Without unit price, fee is base fee only
void test_calculate_max_fee_base_only() {
    ComputeBudgetFeeInfo info = {
        .change_unit_price = NULL,
        .change_unit_limit = NULL,
        .instructions_count = 3,
        .signatures_count = 2,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) == 0);
    assert(fee == 10000);
}

// Without explicit unit limit, default max compute is used
void test_calculate_max_fee_default_compute_limit() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = 2000000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = NULL,
        .instructions_count = 3,
        .signatures_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) == 0);
    assert(fee == 1205000);
}

// Overflow in unit_price * max_compute must reject (return error)
void test_calculate_max_fee_overflow_rejects() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_MAX};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 2};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) != 0);
}

// Another overflow case: large price with realistic limit must reject
void test_calculate_max_fee_overflow_large_price_rejects() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_C(18446744073709551615)};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 1400000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) != 0);
}

// Boundary: max_compute=1 should never overflow
void test_calculate_max_fee_no_overflow_unit_compute() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_MAX};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 1};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) == 0);
    // UINT64_MAX / 1000000 rounded up + 5000
    assert(fee == UINT64_C(18446744073709551615) / 1000000 + 1 + 5000);
}

// Compute fee rounds a partial lamport up and stays exact on a multiple of 10^6
void test_calculate_max_fee_rounds_up() {
    const uint64_t prices[] = {4, 5, 6};
    const uint64_t expected_fees[] = {5001, 5001, 5002};
    for (size_t i = 0; i < ARRAY_LEN(prices); i++) {
        ComputeBudgetChangeUnitPriceInfo price = {.units = prices[i]};
        ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
        ComputeBudgetFeeInfo info = {
            .change_unit_price = &price,
            .change_unit_limit = &limit,
            .instructions_count = 1,
            .signatures_count = 1,
        };
        uint64_t fee = 0;
        assert(calculate_max_fee(&info, &fee) == 0);
        assert(fee == expected_fees[i]);
    }
}

// Boundary: max_compute=0 should yield base fee only
void test_calculate_max_fee_zero_compute() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_MAX};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 0};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_fee(&info, &fee) == 0);
    assert(fee == 5000);
}

// Legacy and v0: the fee comes from the ComputeBudget unit price and limit.
void test_transaction_fee_compute_legacy_price_and_limit() {
    MessageHeader header = {.version = MessageVersionLegacy};
    ComputeBudgetChangeUnitPriceInfo price = {.units = 1000};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(transaction_fee_compute(&header, NULL, 0, &info, &fee_is_set, &fee) == 0);
    assert(fee_is_set);
    assert(fee == 5200);
}

// Legacy and v0: without ComputeBudget fee instructions, no fee is set.
void test_transaction_fee_compute_legacy_no_compute_budget() {
    MessageHeader header = {.version = MessageVersion0};
    ComputeBudgetFeeInfo info = {0};
    bool fee_is_set = true;
    uint64_t fee = 42;
    assert(transaction_fee_compute(&header, NULL, 0, &info, &fee_is_set, &fee) == 0);
    assert(!fee_is_set);
    assert(fee == 42);
}

// Legacy and v0: a fee overflow is refused.
void test_transaction_fee_compute_legacy_overflow_refused() {
    MessageHeader header = {.version = MessageVersionLegacy};
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_MAX};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 2};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(transaction_fee_compute(&header, NULL, 0, &info, &fee_is_set, &fee) == -1);
}

// V1: the fee is the signature fee plus the priority fee of the message config.
void test_transaction_fee_compute_v1_priority_fee() {
    MessageHeader header = {.version = MessageVersion1,
                            .pubkeys_header = {.num_required_signatures = 2},
                            .config = {.has_priority_fee = true,
                                       .priority_fee_lamports = 1000000}};
    ComputeBudgetFeeInfo info = {0};
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(transaction_fee_compute(&header, NULL, 0, &info, &fee_is_set, &fee) == 0);
    assert(fee_is_set);
    assert(fee == 1010000);
}

// V1: ComputeBudget values have no effect, only the message config sets a fee.
void test_transaction_fee_compute_v1_ignores_compute_budget() {
    MessageHeader header = {.version = MessageVersion1,
                            .pubkeys_header = {.num_required_signatures = 1}};
    ComputeBudgetChangeUnitPriceInfo price = {.units = 1000000};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
        .signatures_count = 1,
    };
    bool fee_is_set = true;
    uint64_t fee = 42;
    assert(transaction_fee_compute(&header, NULL, 0, &info, &fee_is_set, &fee) == 0);
    assert(!fee_is_set);
    assert(fee == 42);
}

// V1: a fee overflow is refused.
void test_transaction_fee_compute_v1_overflow_refused() {
    MessageHeader header = {.version = MessageVersion1,
                            .pubkeys_header = {.num_required_signatures = 1},
                            .config = {.has_priority_fee = true,
                                       .priority_fee_lamports = UINT64_MAX}};
    ComputeBudgetFeeInfo info = {0};
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(transaction_fee_compute(&header, NULL, 0, &info, &fee_is_set, &fee) == -1);
}

// V1: each signature that a precompile instruction verifies is charged like a message signature.
void test_transaction_fee_compute_v1_precompile_signatures() {
    Pubkey pubkeys[] = {
        {{BYTES32_BS58_2}},
        {{PROGRAM_ID_ED25519}},
        {{PROGRAM_ID_SECP256K1}},
        {{PROGRAM_ID_SECP256R1}},
    };
    // program index, accounts count, data length (u16 LE)
    const uint8_t instruction_headers[] = {1, 0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 0, 0, 1, 0};
    const uint8_t instructions_section[] = {2, 1, 3, 9};
    MessageHeader header = {.version = MessageVersion1,
                            .pubkeys_header = {1, 0, 3, ARRAY_LEN(pubkeys)},
                            .pubkeys = pubkeys,
                            .instructions_length = 4,
                            .config = {.has_priority_fee = true, .priority_fee_lamports = 1000},
                            .instruction_headers = instruction_headers};
    ComputeBudgetFeeInfo info = {0};
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(transaction_fee_compute(&header,
                                   instructions_section,
                                   sizeof(instructions_section),
                                   &info,
                                   &fee_is_set,
                                   &fee) == 0);
    assert(fee_is_set);
    assert(fee == 5000 * (1 + 2 + 1 + 3) + 1000);
}

// V1: a precompile instruction without data verifies no signature.
void test_transaction_fee_compute_v1_precompile_without_data() {
    Pubkey pubkeys[] = {
        {{BYTES32_BS58_2}},
        {{PROGRAM_ID_ED25519}},
    };
    const uint8_t instruction_headers[] = {1, 0, 0, 0};
    MessageHeader header = {.version = MessageVersion1,
                            .pubkeys_header = {1, 0, 1, ARRAY_LEN(pubkeys)},
                            .pubkeys = pubkeys,
                            .instructions_length = 1,
                            .config = {.has_priority_fee = true, .priority_fee_lamports = 1000},
                            .instruction_headers = instruction_headers};
    ComputeBudgetFeeInfo info = {0};
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(transaction_fee_compute(&header, NULL, 0, &info, &fee_is_set, &fee) == 0);
    assert(fee_is_set);
    assert(fee == 5000 + 1000);
}

// V1: an instruction that does not fit in the instructions section is refused.
void test_transaction_fee_compute_v1_truncated_instruction_refused() {
    Pubkey pubkeys[] = {
        {{BYTES32_BS58_2}},
        {{PROGRAM_ID_ED25519}},
    };
    const uint8_t instruction_headers[] = {1, 0, 2, 0};
    const uint8_t instructions_section[] = {2};
    MessageHeader header = {.version = MessageVersion1,
                            .pubkeys_header = {1, 0, 1, ARRAY_LEN(pubkeys)},
                            .pubkeys = pubkeys,
                            .instructions_length = 1,
                            .config = {.has_priority_fee = true, .priority_fee_lamports = 1000},
                            .instruction_headers = instruction_headers};
    ComputeBudgetFeeInfo info = {0};
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(transaction_fee_compute(&header,
                                   instructions_section,
                                   sizeof(instructions_section),
                                   &info,
                                   &fee_is_set,
                                   &fee) == -1);
}

// The V1 fee is exact, the legacy and v0 fee is an upper bound.
void test_transaction_fee_title() {
    MessageHeader legacy_header = {.version = MessageVersionLegacy};
    MessageHeader v0_header = {.version = MessageVersion0};
    MessageHeader v1_header = {.version = MessageVersion1};
    assert(strcmp(transaction_fee_title(&legacy_header), "Max fees") == 0);
    assert(strcmp(transaction_fee_title(&v0_header), "Max fees") == 0);
    assert(strcmp(transaction_fee_title(&v1_header), "Fees") == 0);
}

int main() {
    test_parse_compute_budget_instruction_kind();
    test_parse_compute_budget_instruction_kind_invalid();
    test_parse_compute_budget_instructions_invalid_kind();
    test_calculate_max_fee_normal();
    test_calculate_max_fee_no_truncation();
    test_calculate_max_fee_large_price();
    test_calculate_max_fee_base_only();
    test_calculate_max_fee_default_compute_limit();
    test_calculate_max_fee_overflow_rejects();
    test_calculate_max_fee_overflow_large_price_rejects();
    test_calculate_max_fee_no_overflow_unit_compute();
    test_calculate_max_fee_rounds_up();
    test_calculate_max_fee_zero_compute();
    test_transaction_fee_compute_legacy_price_and_limit();
    test_transaction_fee_compute_legacy_no_compute_budget();
    test_transaction_fee_compute_legacy_overflow_refused();
    test_transaction_fee_compute_v1_priority_fee();
    test_transaction_fee_compute_v1_ignores_compute_budget();
    test_transaction_fee_compute_v1_overflow_refused();
    test_transaction_fee_compute_v1_precompile_signatures();
    test_transaction_fee_compute_v1_precompile_without_data();
    test_transaction_fee_compute_v1_truncated_instruction_refused();
    test_transaction_fee_title();

    printf("passed\n");
    return 0;
}
