#pragma once

#include "sol/parser.h"
#include "sol/printer.h"
#include "spl/token.h"

// TransactionSummary management
//
// TransactionSummary sits behind a singleton and is expected to be accessed
// via the following methods
//
// A TransactionSummary consists of several SummaryItems.  If set previously,
// they will be displayed in the following order:
//
// primary          -- Required
// general[0..N]    -- Optional
// nonce_account    -- Optional
// nonce_authority  -- Optional
// fee_payer        -- Required
//
// If all _Required_ `SummaryItem`s have not been set, finalization will fail.

// Two composite printers compete for the worst case, the budget takes the larger one.
//
// print_create_stake_account_with_seed_and_delegate:                 11
//   print_system_create_account_with_seed_info (display_owner=false): 4
//     deposit + from + base + seed
//   print_stake_initialize_info:                                      5
//     new_stake_auth + new_withdraw_auth + lockup_time + lockup_epoch + lockup_authority
//   print_delegate_stake_info:                                        2
//     vote_account + authorized_by
//
// print_spl_token_create_multisig:                     Token_MAX_SIGNERS + 3
//   one identity per signer:                           Token_MAX_SIGNERS
//   required signers + funded by + funded with:                        3
//
// plus what the callers of the composite printers add on top of it:
//   print_compute_budget_max_fee:                                     1
//     max_fees
//   print_spl_token_extension_warning:                                2
//     warning + verify prompt
#define NUM_GENERAL_ITEMS          (Token_MAX_SIGNERS + 3 + 1 + 2)
#define DEFAULT_COMPUTE_UNIT_LIMIT 200000
#define COMPUTE_UNIT_PRICE_DIVIDER 1000000
#define MAX_TRANSACTION_SUMMARY_ITEMS           \
    (1                   /* primary */          \
     + NUM_GENERAL_ITEMS /* optional generic */ \
     + 1                 /* nonce_account */    \
     + 1                 /* nonce_authority */  \
     + 1                 /* fee_payer */        \
    )

typedef struct TokenAmount {
    uint64_t value;
    const char *symbol;
    uint8_t decimals;
} TokenAmount;

enum SummaryItemKind {
    SummaryItemNone = 0,  // SummaryItemNone always zero
    SummaryItemAmount,
    SummaryItemTokenAmount,
    SummaryItemI64,
    SummaryItemU64,
    SummaryItemPubkey,
    SummaryItemIndexedPubkey,
    SummaryItemHash,
    SummaryItemSizedString,
    SummaryItemString,
    SummaryItemTimestamp,
    SummaryItemOffchainMessageApplicationDomain,
};
typedef enum SummaryItemKind SummaryItemKind_t;

typedef struct SummaryItem SummaryItem;

extern char G_transaction_summary_title[TITLE_SIZE];
#define TEXT_BUFFER_LENGTH BASE58_PUBKEY_LENGTH

extern char G_transaction_summary_text[TEXT_BUFFER_LENGTH];

void transaction_summary_reset();
enum DisplayFlags {
    DisplayFlagNone = 0,
    DisplayFlagLongPubkeys = 1 << 0,
    DisplayFlagAll = DisplayFlagLongPubkeys,
};
int transaction_summary_display_item(size_t item_index, enum DisplayFlags flags);
// Reads the lamports of an amount item, so a caller can add amounts instead of comparing the
// strings they display as
int transaction_summary_get_item_amount(size_t item_index, uint64_t *amount);
// Reads the raw pubkey of a pubkey item, so a caller can compare bytes instead of base58 strings
int transaction_summary_get_item_pubkey(size_t item_index, const Pubkey **pubkey);
int transaction_summary_finalize(enum SummaryItemKind *item_kinds, size_t *item_kinds_len);
// Whether every one of the first item_count items fits the display buffers
bool transaction_summary_can_display_all_items(size_t item_count, enum DisplayFlags flags);

typedef enum transaction_type_e {
    // Default
    TRANSACTION_TYPE_OTHER = 0,
    TRANSACTION_TYPE_SOL_TRANSFER,
    TRANSACTION_TYPE_SPL_TRANSFER,
    TRANSACTION_TYPE_SOL_STAKING,
    TRANSACTION_TYPE_SOL_DEACTIVATE_STAKE,
    TRANSACTION_TYPE_SOL_ACTIVATE_STAKE,
    TRANSACTION_TYPE_SOL_WITHDRAW,
    TRANSACTION_TYPE_BLIND_SIGNING,
} transaction_type_t;

// Get a pointer to the requested SummaryItem. NULL if it has already been set
SummaryItem *transaction_summary_primary_item();
SummaryItem *transaction_summary_fee_payer_item();
SummaryItem *transaction_summary_nonce_account_item();
SummaryItem *transaction_summary_nonce_authority_item();
SummaryItem *transaction_summary_general_item();
SummaryItem *transaction_summary_primary_or_general_item();

int transaction_summary_set_fee_payer_pubkey(const Pubkey *pubkey);

// Assign type/title/value to a SummaryItem
void summary_item_set_amount(SummaryItem *item, const char *title, uint64_t value);
void summary_item_set_token_amount(SummaryItem *item,
                                   const char *title,
                                   uint64_t value,
                                   const char *symbol,
                                   uint8_t decimals);
void summary_item_set_i64(SummaryItem *item, const char *title, int64_t value);
void summary_item_set_u64(SummaryItem *item, const char *title, uint64_t value);
void summary_item_set_pubkey(SummaryItem *item, const char *title, const Pubkey *value);
// Numbers the title at display time, so a list of pubkeys needs no title per position
void summary_item_set_indexed_pubkey(SummaryItem *item,
                                     const char *title,
                                     uint8_t index,
                                     const Pubkey *value);
void summary_item_set_hash(SummaryItem *item, const char *title, const Hash *value);
void summary_item_set_sized_string(SummaryItem *item, const char *title, const SizedString *value);
void summary_item_set_string(SummaryItem *item, const char *title, const char *value);
// Refuses a value the display layer cannot render as a date
int summary_item_set_timestamp(SummaryItem *item, const char *title, int64_t value);
void transaction_summary_set_token_fee_warning(bool fee_warning);
void transaction_summary_set_token_hook_warning(bool hook_warning);
void transaction_summary_get_token_warnings(bool *fee_warning, bool *hook_warning);
void transaction_summary_set_is_token_2022_transfer(bool is_token_2022_transfer);
void transaction_summary_get_is_token_2022_transfer(bool *is_token_2022_transfer);
void transaction_summary_set_transaction_type(transaction_type_t transaction_type);
void transaction_summary_get_transaction_type(transaction_type_t *transaction_type);
void transaction_summary_set_blind_signing(bool is_blind_signing);
bool transaction_summary_is_blind_signing();
void summary_item_set_offchain_message_application_domain(
    SummaryItem *item,
    const char *title,
    const OffchainMessageApplicationDomain *value);
