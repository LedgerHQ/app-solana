#pragma once

#include "sol/parser.h"
#include "sol/printer.h"
#include "spl/token.h"

// Singleton summary of the transaction to display.
// Items show in this order: primary (required), general, text, nonce_account, nonce_authority,
// fee_payer (required). Finalization fails when a required item is not set.

// Largest general item count: the larger of two composite printers, plus the items its callers add.
// print_create_stake_account_with_seed_and_delegate: 11 = create with seed, owner not shown
// (deposit, from, base, seed) + initialize (stake auth, withdraw auth, lockup time, lockup epoch,
// lockup authority) + delegate (vote account, authorized by).
// print_spl_token_create_multisig: Token_MAX_SIGNERS + 3 = one identity per signer + required
// signers, funded by, funded with.
// Callers: priority fee (1), extension warning and verify prompt (2).
#define NUM_GENERAL_ITEMS          (Token_MAX_SIGNERS + 3 + 1 + 2)
#define DEFAULT_COMPUTE_UNIT_LIMIT 200000
#define COMPUTE_UNIT_PRICE_DIVIDER 1000000

typedef struct TokenAmount {
    uint64_t value;
    const char *symbol;
    uint8_t decimals;
} TokenAmount;

enum SummaryItemKind {
    SummaryItemNone = 0,  // a zeroed item is unused
    SummaryItemAmount,
    SummaryItemTokenAmount,
    SummaryItemI64,
    SummaryItemU64,
    SummaryItemPubkey,
    SummaryItemPubkeyWithAlternate,
    SummaryItemIndexedPubkey,
    SummaryItemHash,
    SummaryItemSizedString,
    SummaryItemString,
    SummaryItemTimestamp,
    SummaryItemOffchainMessageApplicationDomain,
    SummaryItemText,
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
// Writes the title of an item to G_transaction_summary_title and gives a pointer to its value
int transaction_summary_display_item(size_t item_index,
                                     enum DisplayFlags flags,
                                     const char **value);
// Reads the lamports of an amount item, so a caller can add amounts instead of comparing the
// strings they display as
int transaction_summary_get_item_amount(size_t item_index, uint64_t *amount);
// Reads the raw pubkey of a pubkey item, so a caller can compare bytes instead of base58 strings
int transaction_summary_get_item_pubkey(size_t item_index, const Pubkey **pubkey);
bool transaction_summary_item_has_alternate(size_t item_index);
// Gives the title and the full base58 value of the alternate pubkey of an item
int transaction_summary_get_item_alternate(size_t item_index,
                                           const char **title,
                                           char *text,
                                           size_t text_size);
int transaction_summary_get_item_kind(size_t item_index, enum SummaryItemKind *kind);
int transaction_summary_finalize(size_t *item_count);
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

// Allocates the text items of the summary, once per summary
int transaction_summary_allocate_text_items(size_t count);
// Refuses text that is not printable ASCII or line feed
int transaction_summary_add_text_item(const char *title, const uint8_t *data, size_t data_length);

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
// Displays value, the review lets the user open alternate_value
void summary_item_set_pubkey_with_alternate(SummaryItem *item,
                                            const char *title,
                                            const Pubkey *value,
                                            const char *alternate_title,
                                            const Pubkey *alternate_value);
// Numbers the title at display time, so a list of pubkeys needs no title per position
void summary_item_set_indexed_pubkey(SummaryItem *item,
                                     const char *title,
                                     uint8_t index,
                                     const Pubkey *value);
void summary_item_set_hash(SummaryItem *item, const char *title, const Hash *value);
// Refuses a value the display layer cannot show whole, as printable ASCII
int summary_item_set_sized_string(SummaryItem *item, const char *title, const SizedString *value);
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
// Set when a token transfer destination has no known owner
void transaction_summary_set_unknown_owner_warning(bool unknown_owner_warning);
bool transaction_summary_has_unknown_owner_warning(void);
void transaction_summary_set_blind_signing(bool is_blind_signing);
bool transaction_summary_is_blind_signing();
void summary_item_set_offchain_message_application_domain(
    SummaryItem *item,
    const char *title,
    const OffchainMessageApplicationDomain *value);
