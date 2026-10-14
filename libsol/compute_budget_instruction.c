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

int calculate_max_fee(const ComputeBudgetFeeInfo *info, uint64_t *max_fee) {
    uint64_t compute_fee = 0;

    if (info == NULL || max_fee == NULL) {
        PRINTF("calculate_max_fee invalid argument\n");
        return -1;
    }

    uint64_t base_fee = (uint64_t) FEE_LAMPORTS_PER_SIGNATURE * info->signatures_count;
    PRINTF("Base fee from signatures: %llu\n", base_fee);

    if (info->change_unit_price != NULL) {
        uint64_t max_compute = 0;
        if (info->change_unit_limit != NULL) {
            max_compute = info->change_unit_limit->units;
        } else {
            max_compute = MIN(info->instructions_count * MAX_CU_PER_INSTRUCTION,
                              MAX_CU_PER_TRANSACTION);
        }
        if (max_compute != 0 && info->change_unit_price->units > UINT64_MAX / max_compute) {
            PRINTF("Overflow in compute fee calculation, rejecting\n");
            return -1;
        }
        uint64_t micro_lamport_fee = info->change_unit_price->units * max_compute;
        PRINTF("micro_lamport_fee=%llu\n", micro_lamport_fee);
        compute_fee = micro_lamport_fee / MICRO_LAMPORT_MULTIPLIER;
        // the runtime charges a partial lamport as a full lamport
        if (micro_lamport_fee % MICRO_LAMPORT_MULTIPLIER != 0) {
            PRINTF("Compute fee rounded up to the next lamport\n");
            compute_fee++;
        }
        PRINTF("Fees from ComputeBudget: %llu\n", compute_fee);
    }

    if (base_fee > UINT64_MAX - compute_fee) {
        PRINTF("Overflow in total fee calculation, rejecting\n");
        return -1;
    }

    *max_fee = base_fee + compute_fee;
    PRINTF("Total fee: %llu\n", *max_fee);
    return 0;
}

const char *transaction_fee_title(const MessageHeader *header) {
    const char *title;
    // The V1 fee is read from the message, the legacy and v0 fee can use an estimated compute limit
    if (header->version == MessageVersion1) {
        PRINTF("transaction_fee_title: V1 fee is exact\n");
        title = FEE_TITLE_EXACT;
    } else {
        PRINTF("transaction_fee_title: legacy or v0 fee is an upper bound\n");
        title = FEE_TITLE_MAXIMUM;
    }
    return title;
}

void print_transaction_fee(uint64_t fee, const PrintConfig *print_config) {
    PRINTF("print_transaction_fee: fee=%llu\n", fee);
    SummaryItem *item = transaction_summary_general_item();
    summary_item_set_amount(item, transaction_fee_title(&print_config->header), fee);
}

static bool program_is_precompile(const Pubkey *program_id) {
    static const Pubkey precompile_program_ids[] = {
        {{PROGRAM_ID_ED25519}},
        {{PROGRAM_ID_SECP256K1}},
        {{PROGRAM_ID_SECP256R1}},
    };
    bool is_precompile = false;
    for (size_t i = 0; i < ARRAY_LEN(precompile_program_ids); i++) {
        if (memcmp(program_id, &precompile_program_ids[i], PUBKEY_SIZE) == 0) {
            PRINTF("program_is_precompile: precompile %u\n", i);
            is_precompile = true;
        }
    }
    return is_precompile;
}

// Counts the signatures that the precompile instructions of a V1 message verify
static int v1_precompile_signatures_count(const MessageHeader *header,
                                          const uint8_t *instructions_section,
                                          size_t instructions_section_length,
                                          uint64_t *count) {
    InstructionIterator iterator;
    instruction_iterator_init(&iterator, header, instructions_section, instructions_section_length);
    *count = 0;
    for (size_t i = 0; i < header->instructions_length; i++) {
        Instruction instruction;
        if (instruction_iterator_next(&iterator, &instruction) != 0) {
            PRINTF("v1_precompile_signatures_count: malformed instruction %u\n", i);
            return -1;
        }
        if (instruction.program_id_index >= header->pubkeys_header.pubkeys_length) {
            PRINTF("v1_precompile_signatures_count: program index %d out of range\n",
                   instruction.program_id_index);
            return -1;
        }
        // The runtime reads the signature count in the first data byte, an empty data counts 0
        if (program_is_precompile(&header->pubkeys[instruction.program_id_index]) &&
            (instruction.data_length > 0)) {
            PRINTF("v1_precompile_signatures_count: instruction %u verifies %d signatures\n",
                   i,
                   instruction.data[0]);
            *count += instruction.data[0];
        }
    }
    PRINTF("v1_precompile_signatures_count: count=%llu\n", *count);
    return 0;
}

static int v1_transaction_fee(const MessageHeader *header,
                              const uint8_t *instructions_section,
                              size_t instructions_section_length,
                              uint64_t *fee) {
    uint64_t precompile_signatures_count;
    BAIL_IF(v1_precompile_signatures_count(header,
                                           instructions_section,
                                           instructions_section_length,
                                           &precompile_signatures_count));
    uint64_t base_fee =
        (uint64_t) FEE_LAMPORTS_PER_SIGNATURE *
        (header->pubkeys_header.num_required_signatures + precompile_signatures_count);
    PRINTF("v1_transaction_fee: base_fee=%llu priority_fee=%llu\n",
           base_fee,
           header->config.priority_fee_lamports);
    if (header->config.priority_fee_lamports > UINT64_MAX - base_fee) {
        PRINTF("v1_transaction_fee: overflow, rejecting\n");
        return -1;
    }
    *fee = base_fee + header->config.priority_fee_lamports;
    PRINTF("v1_transaction_fee: fee=%llu\n", *fee);
    return 0;
}

int transaction_fee_compute(const MessageHeader *header,
                            const uint8_t *instructions_section,
                            size_t instructions_section_length,
                            const ComputeBudgetFeeInfo *compute_budget,
                            bool *fee_is_set,
                            uint64_t *fee) {
    if (header->version == MessageVersion1) {
        PRINTF("transaction_fee_compute: fee from the V1 message config\n");
        *fee_is_set = header->config.has_priority_fee;
        if (*fee_is_set) {
            BAIL_IF(
                v1_transaction_fee(header, instructions_section, instructions_section_length, fee));
        }
    } else {
        PRINTF("transaction_fee_compute: fee from the ComputeBudget instructions\n");
        *fee_is_set = (compute_budget->change_unit_limit != NULL) ||
                      (compute_budget->change_unit_price != NULL);
        if (*fee_is_set) {
            BAIL_IF(calculate_max_fee(compute_budget, fee));
        }
    }
    PRINTF("transaction_fee_compute: fee_is_set=%d\n", *fee_is_set);
    return 0;
}

int parse_compute_budget_instructions(const Instruction *instruction,
                                      const MessageHeader *header,
                                      ComputeBudgetInfo *info) {
    Parser parser = {instruction->data, instruction->data_length};

    BAIL_IF(parse_compute_budget_instruction_kind(&parser, &info->kind));

    info->signatures_count = header->pubkeys_header.num_required_signatures;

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
