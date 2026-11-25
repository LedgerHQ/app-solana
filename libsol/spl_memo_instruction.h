#pragma once

#include "sol/parser.h"

extern const Pubkey spl_memo_program_id;

typedef struct SplMemoInfo {
    const uint8_t *memo;
    size_t memo_length;
} SplMemoInfo;

void parse_spl_memo_instruction(const Instruction *instruction, SplMemoInfo *info);
int print_spl_memo_info(const SplMemoInfo *info);
