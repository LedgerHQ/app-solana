#include "compute_budget_instruction.h"
#include "sol/transaction_summary.h"
#include <limits.h>

const Pubkey compute_budget_program_id = {{PROGRAM_ID_COMPUTE_BUDGET}};

static int parse_compute_budget_instruction_kind(Parser *parser,
                                                 enum ComputeBudgetInstructionKind *kind) {
    uint8_t maybe_kind;
    BAIL_IF(parse_u8(parser, &maybe_kind));
    switch (maybe_kind) {
        case ComputeBudgetRequestHeapFrame:
        case ComputeBudgetChangeUnitLimit:
        case ComputeBudgetChangeUnitPrice:
        case ComputeBudgetSetLoadedAccountsDataSizeLimit:
            *kind = (enum ComputeBudgetInstructionKind) maybe_kind;
            return 0;
        default:
            return 1;
    }
}

static int parse_request_heap_frame_instruction(Parser *parser,
                                                ComputeBudgetRequestHeapFrameInfo *info) {
    BAIL_IF(parse_u32(parser, &info->bytes));

    return 0;
}

static int parse_unit_limit_instruction(Parser *parse, ComputeBudgetChangeUnitLimitInfo *info) {
    BAIL_IF(parse_u32(parse, &info->units));

    return 0;
}

static int parse_unit_price_instruction(Parser *parse, ComputeBudgetChangeUnitPriceInfo *info) {
    BAIL_IF(parse_u64(parse, &info->units));

    return 0;
}

static int parse_loaded_accounts_data_size_limit(
    Parser *parse,
    ComputeBudgetSetLoadedAccountsDataSizeLimitInfo *info) {
    BAIL_IF(parse_u32(parse, &info->units));

    return 0;
}

int calculate_max_priority_fee(const ComputeBudgetFeeInfo *info, uint64_t *max_priority_fee) {
    if (info == NULL || max_priority_fee == NULL) {
        PRINTF("calculate_max_priority_fee invalid argument\n");
        return -1;
    }
    if (info->change_unit_price == NULL) {
        PRINTF("calculate_max_priority_fee: no unit price\n");
        return -1;
    }

    uint64_t max_compute = 0;
    if (info->change_unit_limit != NULL) {
        PRINTF("calculate_max_priority_fee: requested unit limit\n");
        max_compute = info->change_unit_limit->units;
    } else {
        PRINTF("calculate_max_priority_fee: estimated unit limit\n");
        max_compute = MIN(info->instructions_count * MAX_CU_PER_INSTRUCTION,
                          MAX_CU_PER_TRANSACTION);
    }
    PRINTF("max_compute=%llu unit_price=%llu\n", max_compute, info->change_unit_price->units);
    if (max_compute != 0 && info->change_unit_price->units > UINT64_MAX / max_compute) {
        PRINTF("Overflow in priority fee calculation, rejecting\n");
        return -1;
    }
    uint64_t micro_lamport_fee = info->change_unit_price->units * max_compute;
    PRINTF("micro_lamport_fee=%llu\n", micro_lamport_fee);
    *max_priority_fee = micro_lamport_fee / MICRO_LAMPORT_MULTIPLIER;
    // the runtime charges a partial lamport as a full lamport
    if (micro_lamport_fee % MICRO_LAMPORT_MULTIPLIER != 0) {
        PRINTF("Priority fee rounded up to the next lamport\n");
        (*max_priority_fee)++;
    }
    PRINTF("max_priority_fee=%llu\n", *max_priority_fee);
    return 0;
}

const char *priority_fee_title(const MessageHeader *header) {
    const char *title;
    // The V1 priority fee is read from the message, the legacy and v0 one can use an estimated
    // compute limit
    if (header->version == MessageVersion1) {
        PRINTF("priority_fee_title: V1 priority fee is exact\n");
        title = PRIORITY_FEE_TITLE_EXACT;
    } else {
        PRINTF("priority_fee_title: legacy or v0 priority fee is an upper bound\n");
        title = PRIORITY_FEE_TITLE_MAXIMUM;
    }
    return title;
}

void print_priority_fee(uint64_t priority_fee, const PrintConfig *print_config) {
    PRINTF("print_priority_fee: priority_fee=%llu\n", priority_fee);
    SummaryItem *item = transaction_summary_general_item();
    summary_item_set_amount(item, priority_fee_title(&print_config->header), priority_fee);
}

int priority_fee_compute(const MessageHeader *header,
                         const ComputeBudgetFeeInfo *compute_budget,
                         bool *fee_is_set,
                         uint64_t *fee) {
    if (header->version == MessageVersion1) {
        PRINTF("priority_fee_compute: priority fee from the V1 message config\n");
        *fee_is_set = header->config.has_priority_fee;
        if (*fee_is_set) {
            *fee = header->config.priority_fee_lamports;
        }
    } else {
        PRINTF("priority_fee_compute: priority fee from the ComputeBudget instructions\n");
        *fee_is_set = (compute_budget->change_unit_price != NULL);
        if (*fee_is_set) {
            BAIL_IF(calculate_max_priority_fee(compute_budget, fee));
        }
    }
    PRINTF("priority_fee_compute: fee_is_set=%d\n", *fee_is_set);
    return 0;
}

int parse_compute_budget_instructions(const Instruction *instruction, ComputeBudgetInfo *info) {
    Parser parser = {instruction->data, instruction->data_length};

    BAIL_IF(parse_compute_budget_instruction_kind(&parser, &info->kind));
    PRINTF("parse_compute_budget_instructions: kind=%d\n", info->kind);

    switch (info->kind) {
        case ComputeBudgetRequestHeapFrame:
            return parse_request_heap_frame_instruction(&parser, &info->request_heap_frame);
        case ComputeBudgetChangeUnitLimit:
            return parse_unit_limit_instruction(&parser, &info->change_unit_limit);
        case ComputeBudgetChangeUnitPrice:
            return parse_unit_price_instruction(&parser, &info->change_unit_price);
        case ComputeBudgetSetLoadedAccountsDataSizeLimit:
            return parse_loaded_accounts_data_size_limit(
                &parser,
                &info->set_loaded_accounts_data_size_limit);
        default:
            return 1;
    }
}
