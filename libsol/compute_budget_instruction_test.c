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

    ComputeBudgetInfo info;

    int result = parse_compute_budget_instructions(&instruction, &info);

    assert(result == 1);  // Invalid instruction kind for ComputeBudget program
}

// Verify fee calculation with typical values
void test_calculate_max_priority_fee_normal() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = 1000};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_priority_fee(&info, &fee) == 0);
    assert(fee == 200);
}

// Verify fee calculation is correct when result exceeds UINT32_MAX
void test_calculate_max_priority_fee_no_truncation() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_C(4294967296)};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 1000000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_priority_fee(&info, &fee) == 0);
    assert(fee == UINT64_C(4294967296));
}

// Verify no overflow in intermediate computations with large unit price
void test_calculate_max_priority_fee_large_price() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_C(10000000000000)};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 1400000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_priority_fee(&info, &fee) == 0);
    assert(fee == UINT64_C(14000000000000));
}

// Without unit price there is no priority fee to compute
void test_calculate_max_priority_fee_without_price_refused() {
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = NULL,
        .change_unit_limit = &limit,
        .instructions_count = 3,
    };
    uint64_t fee = 42;
    assert(calculate_max_priority_fee(&info, &fee) == -1);
    assert(fee == 42);
}

// Without explicit unit limit, default max compute is used
void test_calculate_max_priority_fee_default_compute_limit() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = 2000000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = NULL,
        .instructions_count = 3,
    };
    uint64_t fee = 0;
    assert(calculate_max_priority_fee(&info, &fee) == 0);
    assert(fee == 1200000);
}

// Overflow in unit_price * max_compute must reject (return error)
void test_calculate_max_priority_fee_overflow_rejects() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_MAX};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 2};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_priority_fee(&info, &fee) != 0);
}

// Another overflow case: large price with realistic limit must reject
void test_calculate_max_priority_fee_overflow_large_price_rejects() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_C(18446744073709551615)};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 1400000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_priority_fee(&info, &fee) != 0);
}

// Boundary: max_compute=1 should never overflow
void test_calculate_max_priority_fee_no_overflow_unit_compute() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_MAX};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 1};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    uint64_t fee = 0;
    assert(calculate_max_priority_fee(&info, &fee) == 0);
    // UINT64_MAX / 1000000 rounded up
    assert(fee == UINT64_C(18446744073709551615) / 1000000 + 1);
}

// Compute fee rounds a partial lamport up and stays exact on a multiple of 10^6
void test_calculate_max_priority_fee_rounds_up() {
    const uint64_t prices[] = {4, 5, 6};
    const uint64_t expected_fees[] = {1, 1, 2};
    for (size_t i = 0; i < ARRAY_LEN(prices); i++) {
        ComputeBudgetChangeUnitPriceInfo price = {.units = prices[i]};
        ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
        ComputeBudgetFeeInfo info = {
            .change_unit_price = &price,
            .change_unit_limit = &limit,
            .instructions_count = 1,
        };
        uint64_t fee = 0;
        assert(calculate_max_priority_fee(&info, &fee) == 0);
        assert(fee == expected_fees[i]);
    }
}

// Boundary: max_compute=0 should yield no priority fee
void test_calculate_max_priority_fee_zero_compute() {
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_MAX};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 0};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    uint64_t fee = 42;
    assert(calculate_max_priority_fee(&info, &fee) == 0);
    assert(fee == 0);
}

// Legacy and v0: the priority fee comes from the ComputeBudget unit price and limit.
void test_priority_fee_compute_legacy_price_and_limit() {
    MessageHeader header = {.version = MessageVersionLegacy};
    ComputeBudgetChangeUnitPriceInfo price = {.units = 1000};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(priority_fee_compute(&header, &info, &fee_is_set, &fee) == 0);
    assert(fee_is_set);
    assert(fee == 200);
}

// Legacy and v0: without ComputeBudget fee instructions, no priority fee is set.
void test_priority_fee_compute_legacy_no_compute_budget() {
    MessageHeader header = {.version = MessageVersion0};
    ComputeBudgetFeeInfo info = {0};
    bool fee_is_set = true;
    uint64_t fee = 42;
    assert(priority_fee_compute(&header, &info, &fee_is_set, &fee) == 0);
    assert(!fee_is_set);
    assert(fee == 42);
}

// Legacy and v0: a unit limit without a unit price sets no priority fee.
void test_priority_fee_compute_legacy_limit_only() {
    MessageHeader header = {.version = MessageVersionLegacy};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = NULL,
        .change_unit_limit = &limit,
        .instructions_count = 2,
    };
    bool fee_is_set = true;
    uint64_t fee = 42;
    assert(priority_fee_compute(&header, &info, &fee_is_set, &fee) == 0);
    assert(!fee_is_set);
    assert(fee == 42);
}

// Legacy and v0: a unit price of 0 sets a priority fee of 0.
void test_priority_fee_compute_legacy_zero_price() {
    MessageHeader header = {.version = MessageVersionLegacy};
    ComputeBudgetChangeUnitPriceInfo price = {.units = 0};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = NULL,
        .instructions_count = 2,
    };
    bool fee_is_set = false;
    uint64_t fee = 42;
    assert(priority_fee_compute(&header, &info, &fee_is_set, &fee) == 0);
    assert(fee_is_set);
    assert(fee == 0);
}

// Legacy and v0: a fee overflow is refused.
void test_priority_fee_compute_legacy_overflow_refused() {
    MessageHeader header = {.version = MessageVersionLegacy};
    ComputeBudgetChangeUnitPriceInfo price = {.units = UINT64_MAX};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 2};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(priority_fee_compute(&header, &info, &fee_is_set, &fee) == -1);
}

// V1: the priority fee is the one of the message config.
void test_priority_fee_compute_v1_priority_fee() {
    MessageHeader header = {.version = MessageVersion1,
                            .pubkeys_header = {.num_required_signatures = 2},
                            .config = {.has_priority_fee = true,
                                       .priority_fee_lamports = 1000000}};
    ComputeBudgetFeeInfo info = {0};
    bool fee_is_set = false;
    uint64_t fee = 0;
    assert(priority_fee_compute(&header, &info, &fee_is_set, &fee) == 0);
    assert(fee_is_set);
    assert(fee == 1000000);
}

// V1: ComputeBudget values have no effect, only the message config sets a priority fee.
void test_priority_fee_compute_v1_ignores_compute_budget() {
    MessageHeader header = {.version = MessageVersion1,
                            .pubkeys_header = {.num_required_signatures = 1}};
    ComputeBudgetChangeUnitPriceInfo price = {.units = 1000000};
    ComputeBudgetChangeUnitLimitInfo limit = {.units = 200000};
    ComputeBudgetFeeInfo info = {
        .change_unit_price = &price,
        .change_unit_limit = &limit,
        .instructions_count = 1,
    };
    bool fee_is_set = true;
    uint64_t fee = 42;
    assert(priority_fee_compute(&header, &info, &fee_is_set, &fee) == 0);
    assert(!fee_is_set);
    assert(fee == 42);
}

// The V1 priority fee is exact, the legacy and v0 priority fee is an upper bound.
void test_priority_fee_title() {
    MessageHeader legacy_header = {.version = MessageVersionLegacy};
    MessageHeader v0_header = {.version = MessageVersion0};
    MessageHeader v1_header = {.version = MessageVersion1};
    assert(strcmp(priority_fee_title(&legacy_header), "Max priority fees") == 0);
    assert(strcmp(priority_fee_title(&v0_header), "Max priority fees") == 0);
    assert(strcmp(priority_fee_title(&v1_header), "Priority fees") == 0);
}

int main() {
    test_parse_compute_budget_instruction_kind();
    test_parse_compute_budget_instruction_kind_invalid();
    test_parse_compute_budget_instructions_invalid_kind();
    test_calculate_max_priority_fee_normal();
    test_calculate_max_priority_fee_no_truncation();
    test_calculate_max_priority_fee_large_price();
    test_calculate_max_priority_fee_without_price_refused();
    test_calculate_max_priority_fee_default_compute_limit();
    test_calculate_max_priority_fee_overflow_rejects();
    test_calculate_max_priority_fee_overflow_large_price_rejects();
    test_calculate_max_priority_fee_no_overflow_unit_compute();
    test_calculate_max_priority_fee_rounds_up();
    test_calculate_max_priority_fee_zero_compute();
    test_priority_fee_compute_legacy_price_and_limit();
    test_priority_fee_compute_legacy_no_compute_budget();
    test_priority_fee_compute_legacy_limit_only();
    test_priority_fee_compute_legacy_zero_price();
    test_priority_fee_compute_legacy_overflow_refused();
    test_priority_fee_compute_v1_priority_fee();
    test_priority_fee_compute_v1_ignores_compute_budget();
    test_priority_fee_title();

    printf("passed\n");
    return 0;
}
