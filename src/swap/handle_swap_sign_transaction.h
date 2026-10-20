#pragma once

#include "swap_lib_calls.h"
#include "sol/parser.h"
#include "swap_common.h"

bool swap_copy_transaction_parameters(create_transaction_parameters_t *sign_transaction_params);

bool is_swap_extra_id_supported(void);

bool check_swap_amount(const char *text);

bool check_swap_fee(const char *text);

// Checks that the lamports the transaction spends outside of the swap amount stay within the fee
// validated by Exchange
bool check_swap_fee_raw_less_or_equal(uint64_t lamports);

bool check_swap_recipient(const char *text);

// Reports whether the swap validated by Exchange pays with a token
bool is_token_transaction(void);
