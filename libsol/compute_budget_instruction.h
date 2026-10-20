#pragma once

#include "common_byte_strings.h"
#include "util.h"
#include "sol/parser.h"
#include "sol/print_config.h"

// https://solana.com/docs/core/fees#compute-unit-limit
#define MAX_CU_PER_INSTRUCTION     200000
#define MAX_CU_PER_TRANSACTION     1400000
#define MICRO_LAMPORT_MULTIPLIER   1000000

extern const Pubkey compute_budget_program_id;

enum ComputeBudgetInstructionKind {
    ComputeBudgetRequestHeapFrame = 1,
    ComputeBudgetChangeUnitLimit,
    ComputeBudgetChangeUnitPrice,
    ComputeBudgetSetLoadedAccountsDataSizeLimit
};

typedef struct ComputeBudgetRequestHeapFrameInfo {
    uint32_t bytes;
} ComputeBudgetRequestHeapFrameInfo;

typedef struct ComputeBudgetChangeUnitLimitInfo {
    uint32_t units;
} ComputeBudgetChangeUnitLimitInfo;

typedef struct ComputeBudgetChangeUnitPriceInfo {
    uint64_t units;
} ComputeBudgetChangeUnitPriceInfo;

typedef struct ComputeBudgetSetLoadedAccountsDataSizeLimitInfo {
    uint32_t units;
} ComputeBudgetSetLoadedAccountsDataSizeLimitInfo;

typedef struct ComputeBudgetInfo {
    enum ComputeBudgetInstructionKind kind;
    union {
        ComputeBudgetRequestHeapFrameInfo request_heap_frame;
        ComputeBudgetChangeUnitLimitInfo change_unit_limit;
        ComputeBudgetChangeUnitPriceInfo change_unit_price;
        ComputeBudgetSetLoadedAccountsDataSizeLimitInfo set_loaded_accounts_data_size_limit;
    };
} ComputeBudgetInfo;

typedef struct ComputeBudgetFeeInfo {
    ComputeBudgetChangeUnitLimitInfo *change_unit_limit;
    ComputeBudgetChangeUnitPriceInfo *change_unit_price;
    size_t instructions_count;
} ComputeBudgetFeeInfo;

int parse_compute_budget_instructions(const Instruction *instruction, ComputeBudgetInfo *info);

// Returns -1 when the unit price is absent or on overflow
int calculate_max_priority_fee(const ComputeBudgetFeeInfo *info, uint64_t *max_priority_fee);

#define PRIORITY_FEE_TITLE_MAXIMUM "Max priority fees"
#define PRIORITY_FEE_TITLE_EXACT   "Priority fees"

const char *priority_fee_title(const MessageHeader *header);

void print_priority_fee(uint64_t priority_fee, const PrintConfig *print_config);

// Computes the priority fee of the transaction in lamports. `fee_is_set` is false when the message
// sets no priority fee, and then `fee` is not written. Returns -1 on overflow.
int priority_fee_compute(const MessageHeader *header,
                         const ComputeBudgetFeeInfo *compute_budget,
                         bool *fee_is_set,
                         uint64_t *fee);
