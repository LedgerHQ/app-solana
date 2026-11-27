#include "os.h"
#include "rfc3339.h"
#include "sol/parser.h"
#include "sol/printer.h"
#include "sol/transaction_summary.h"
#include "util.h"
#include "sol/string_utils.h"
#include "app_mem_utils.h"
#include <string.h>

struct SummaryItem {
    const char *title;
    enum SummaryItemKind kind;

    union {
        uint64_t u64;
        int64_t i64;
        const Pubkey *pubkey;
        struct {
            const Pubkey *pubkey;
            const char *alternate_title;
            const Pubkey *alternate_pubkey;
        } pubkey_with_alternate;
        struct {
            const Pubkey *pubkey;
            uint8_t index;
        } indexed_pubkey;
        const Hash *hash;
        const char *string;
        SizedString sized_string;
        TokenAmount token_amount;
        const OffchainMessageApplicationDomain *application_domain;
        char *text;
    };
};

#define RETURN_IF_NO_ITEM(item)                 \
    do {                                        \
        if ((item) == NULL) {                   \
            PRINTF("No summary item to set\n"); \
            return;                             \
        }                                       \
    } while (0)

void summary_item_set_amount(SummaryItem *item, const char *title, uint64_t value) {
    RETURN_IF_NO_ITEM(item);
    item->kind = SummaryItemAmount;
    item->title = title;
    item->u64 = value;
}

void summary_item_set_token_amount(SummaryItem *item,
                                   const char *title,
                                   uint64_t value,
                                   const char *symbol,
                                   uint8_t decimals) {
    RETURN_IF_NO_ITEM(item);
    item->kind = SummaryItemTokenAmount;
    item->title = title;
    item->token_amount.value = value;
    item->token_amount.symbol = symbol;
    item->token_amount.decimals = decimals;
}

void summary_item_set_i64(SummaryItem *item, const char *title, int64_t value) {
    RETURN_IF_NO_ITEM(item);
    item->kind = SummaryItemI64;
    item->title = title;
    item->i64 = value;
}

void summary_item_set_u64(SummaryItem *item, const char *title, uint64_t value) {
    RETURN_IF_NO_ITEM(item);
    item->kind = SummaryItemU64;
    item->title = title;
    item->u64 = value;
}

void summary_item_set_pubkey(SummaryItem *item, const char *title, const Pubkey *value) {
    RETURN_IF_NO_ITEM(item);
    item->kind = SummaryItemPubkey;
    item->title = title;
    item->pubkey = value;
}

void summary_item_set_pubkey_with_alternate(SummaryItem *item,
                                            const char *title,
                                            const Pubkey *value,
                                            const char *alternate_title,
                                            const Pubkey *alternate_value) {
    RETURN_IF_NO_ITEM(item);
    PRINTF("Set pubkey item '%s' with alternate '%s'\n", title, alternate_title);
    item->kind = SummaryItemPubkeyWithAlternate;
    item->title = title;
    item->pubkey_with_alternate.pubkey = value;
    item->pubkey_with_alternate.alternate_title = alternate_title;
    item->pubkey_with_alternate.alternate_pubkey = alternate_value;
}

void summary_item_set_indexed_pubkey(SummaryItem *item,
                                     const char *title,
                                     uint8_t index,
                                     const Pubkey *value) {
    RETURN_IF_NO_ITEM(item);
    PRINTF("Set indexed pubkey item at position %u\n", index);
    item->kind = SummaryItemIndexedPubkey;
    item->title = title;
    item->indexed_pubkey.pubkey = value;
    item->indexed_pubkey.index = index;
}

void summary_item_set_hash(SummaryItem *item, const char *title, const Hash *value) {
    RETURN_IF_NO_ITEM(item);
    item->kind = SummaryItemHash;
    item->title = title;
    item->hash = value;
}

static bool is_sized_string_displayable(const SizedString *value) {
    bool displayable = false;
    if (value->length >= TEXT_BUFFER_LENGTH) {
        PRINTF("Sized string of length %llu does not fit the display\n", value->length);
    } else if (!is_data_printable_ascii((const uint8_t *) value->string, value->length)) {
        PRINTF("Sized string holds a byte the screen does not draw\n");
    } else {
        PRINTF("Sized string of length %llu is displayable\n", value->length);
        displayable = true;
    }
    return displayable;
}

int summary_item_set_sized_string(SummaryItem *item, const char *title, const SizedString *value) {
    BAIL_IF(item == NULL);
    // The display callback can only exit on failure, pre-check now that every byte is displayed
    BAIL_IF(!is_sized_string_displayable(value));
    item->kind = SummaryItemSizedString;
    item->title = title;
    item->sized_string.length = value->length;
    item->sized_string.string = value->string;
    return 0;
}

void summary_item_set_string(SummaryItem *item, const char *title, const char *value) {
    RETURN_IF_NO_ITEM(item);
    item->kind = SummaryItemString;
    item->title = title;
    item->string = value;
}

int summary_item_set_timestamp(SummaryItem *item, const char *title, int64_t value) {
    BAIL_IF(item == NULL);
    // The display callback can only exit on failure, pre-check now that the date is displayable
    BAIL_IF(!rfc3339_is_displayable(value));
    item->kind = SummaryItemTimestamp;
    item->title = title;
    item->i64 = value;
    return 0;
}

void summary_item_set_offchain_message_application_domain(
    SummaryItem *item,
    const char *title,
    const OffchainMessageApplicationDomain *value) {
    RETURN_IF_NO_ITEM(item);
    item->kind = SummaryItemOffchainMessageApplicationDomain;
    item->title = title;
    item->application_domain = value;
}

typedef struct TransactionSummary {
    bool is_token_2022_transfer;
    bool fee_warning;
    bool hook_warning;
    bool unknown_owner_warning;
    bool is_blind_signing;
    // Set when an item was asked for and none was available. transaction_summary_reset()
    // bzeroes the struct, so it clears with the rest of the summary.
    bool overflow;
    transaction_type_t transaction_type;
    SummaryItem primary;
    SummaryItem fee_payer;
    SummaryItem nonce_account;
    SummaryItem nonce_authority;
    SummaryItem general[NUM_GENERAL_ITEMS];
    SummaryItem *text_items;
    size_t text_items_count;
} TransactionSummary;

static TransactionSummary G_transaction_summary;

char G_transaction_summary_title[TITLE_SIZE];
char G_transaction_summary_text[TEXT_BUFFER_LENGTH];

static void free_text_items(void) {
    if (G_transaction_summary.text_items == NULL) {
        PRINTF("No text items to free\n");
    } else {
        PRINTF("Freeing %u text items\n", G_transaction_summary.text_items_count);
        for (size_t i = 0; i < G_transaction_summary.text_items_count; i++) {
            if (G_transaction_summary.text_items[i].text != NULL) {
                APP_MEM_FREE_AND_NULL((void **) &G_transaction_summary.text_items[i].text);
            }
        }
        APP_MEM_FREE_AND_NULL((void **) &G_transaction_summary.text_items);
    }
}

void transaction_summary_reset() {
    free_text_items();
    explicit_bzero(&G_transaction_summary, sizeof(TransactionSummary));
    explicit_bzero(&G_transaction_summary_title, TITLE_SIZE);
    explicit_bzero(&G_transaction_summary_text, TEXT_BUFFER_LENGTH);
}

static bool is_summary_item_used(const SummaryItem *item) {
    return (item->kind != SummaryItemNone);
}

static SummaryItem *summary_item_as_unused(SummaryItem *item) {
    if (!is_summary_item_used(item)) {
        return item;
    }
    PRINTF("Summary item already set\n");
    G_transaction_summary.overflow = true;
    return NULL;
}

SummaryItem *transaction_summary_primary_item() {
    SummaryItem *item = &G_transaction_summary.primary;
    return summary_item_as_unused(item);
}

SummaryItem *transaction_summary_fee_payer_item() {
    SummaryItem *item = &G_transaction_summary.fee_payer;
    return summary_item_as_unused(item);
}

SummaryItem *transaction_summary_nonce_account_item() {
    SummaryItem *item = &G_transaction_summary.nonce_account;
    return summary_item_as_unused(item);
}

SummaryItem *transaction_summary_nonce_authority_item() {
    SummaryItem *item = &G_transaction_summary.nonce_authority;
    return summary_item_as_unused(item);
}

SummaryItem *transaction_summary_general_item() {
    for (size_t i = 0; i < NUM_GENERAL_ITEMS; i++) {
        SummaryItem *item = &G_transaction_summary.general[i];
        if (!is_summary_item_used(item)) {
            return item;
        }
    }
    PRINTF("No general summary item left\n");
    G_transaction_summary.overflow = true;
    return NULL;
}

int transaction_summary_allocate_text_items(size_t count) {
    if (G_transaction_summary.text_items != NULL) {
        PRINTF("Text items are already allocated\n");
        return -1;
    }
    if (count == 0) {
        PRINTF("Refusing to allocate zero text items\n");
        return -1;
    }
    PRINTF("Allocating %u text items\n", count);
    if (!APP_MEM_CALLOC((void **) &G_transaction_summary.text_items,
                        count * sizeof(*G_transaction_summary.text_items))) {
        PRINTF("Text items allocation failed\n");
        return -1;
    }
    G_transaction_summary.text_items_count = count;
    return 0;
}

static SummaryItem *transaction_summary_text_item(void) {
    for (size_t i = 0; i < G_transaction_summary.text_items_count; i++) {
        if (!is_summary_item_used(&G_transaction_summary.text_items[i])) {
            PRINTF("Using text item %u\n", i);
            return &G_transaction_summary.text_items[i];
        }
    }
    PRINTF("No text summary item left\n");
    G_transaction_summary.overflow = true;
    return NULL;
}

// Copies the text unchanged into a buffer allocated for the item
static int render_text_item(SummaryItem *item, const uint8_t *data, size_t data_length) {
    PRINTF("data_length=%u\n", data_length);
    if (data_length != 0 && !is_data_ascii(data, data_length)) {
        PRINTF("Text is not printable ASCII or line feed\n");
        return -1;
    }
    if (!APP_MEM_CALLOC((void **) &item->text, data_length + 1)) {
        PRINTF("Text buffer allocation failed\n");
        return -1;
    }
    if (data_length == 0) {
        PRINTF("Empty text, displayed blank\n");
    } else {
        PRINTF("Copy the text\n");
        memcpy(item->text, data, data_length);
    }
    return 0;
}

int transaction_summary_add_text_item(const char *title, const uint8_t *data, size_t data_length) {
    SummaryItem *item = transaction_summary_text_item();
    if (item == NULL) {
        PRINTF("No text item for '%s'\n", title);
        return -1;
    }
    if (render_text_item(item, data, data_length) != 0) {
        PRINTF("Error rendering text item '%s'\n", title);
        return -1;
    }
    item->kind = SummaryItemText;
    item->title = title;
    PRINTF("Text item '%s' = '%s'\n", title, item->text);
    return 0;
}

void transaction_summary_set_token_fee_warning(bool fee_warning) {
    G_transaction_summary.fee_warning = fee_warning;
}

void transaction_summary_set_token_hook_warning(bool hook_warning) {
    G_transaction_summary.hook_warning = hook_warning;
}

void transaction_summary_get_token_warnings(bool *fee_warning, bool *hook_warning) {
    *fee_warning = G_transaction_summary.fee_warning;
    *hook_warning = G_transaction_summary.hook_warning;
}

void transaction_summary_set_unknown_owner_warning(bool unknown_owner_warning) {
    PRINTF("unknown_owner_warning=%d\n", unknown_owner_warning);
    G_transaction_summary.unknown_owner_warning = unknown_owner_warning;
}

bool transaction_summary_has_unknown_owner_warning(void) {
    PRINTF("has unknown_owner_warning=%d\n", G_transaction_summary.unknown_owner_warning);
    return G_transaction_summary.unknown_owner_warning;
}

void transaction_summary_set_is_token_2022_transfer(bool is_token_2022_transfer) {
    G_transaction_summary.is_token_2022_transfer = is_token_2022_transfer;
}

void transaction_summary_get_is_token_2022_transfer(bool *is_token_2022_transfer) {
    *is_token_2022_transfer = G_transaction_summary.is_token_2022_transfer;
}

void transaction_summary_set_transaction_type(transaction_type_t transaction_type) {
    G_transaction_summary.transaction_type = transaction_type;
}

void transaction_summary_get_transaction_type(transaction_type_t *transaction_type) {
    *transaction_type = G_transaction_summary.transaction_type;
}

void transaction_summary_set_blind_signing(bool is_blind_signing) {
    G_transaction_summary.is_blind_signing = is_blind_signing;
}

bool transaction_summary_is_blind_signing() {
    return G_transaction_summary.is_blind_signing;
}

#define FEE_PAYER_TITLE "Fee payer"

SummaryItem *transaction_summary_primary_or_general_item() {
    SummaryItem *item = &G_transaction_summary.primary;
    if (!is_summary_item_used(item)) {
        return item;
    }
    return transaction_summary_general_item();
}

int transaction_summary_set_fee_payer_pubkey(const Pubkey *pubkey) {
    SummaryItem *item = transaction_summary_fee_payer_item();
    BAIL_IF(item == NULL);
    summary_item_set_pubkey(item, FEE_PAYER_TITLE, pubkey);
    return 0;
}

// Writes a pubkey to the display text buffer, in full or shortened to its two ends
static int set_display_text_from_pubkey(const Pubkey *pubkey, enum DisplayFlags flags) {
    char encoded[BASE58_PUBKEY_LENGTH];

    BAIL_IF(encode_base58(pubkey, PUBKEY_SIZE, encoded, sizeof(encoded)));
    if (flags & DisplayFlagLongPubkeys) {
        BAIL_IF(print_string(encoded, G_transaction_summary_text, TEXT_BUFFER_LENGTH));
    } else {
        BAIL_IF(print_summary(encoded,
                              G_transaction_summary_text,
                              BASE58_PUBKEY_SHORT,
                              SUMMARY_LENGTH,
                              SUMMARY_LENGTH));
    }
    return 0;
}

static int transaction_summary_update_display_for_item(const SummaryItem *item,
                                                       enum DisplayFlags flags) {
    switch (item->kind) {
        case SummaryItemNone:
            return 1;
        case SummaryItemAmount:
            BAIL_IF(print_amount(item->u64, G_transaction_summary_text, BASE58_PUBKEY_LENGTH));
            break;
        case SummaryItemTokenAmount:
            BAIL_IF(print_token_amount(item->token_amount.value,
                                       item->token_amount.symbol,
                                       item->token_amount.decimals,
                                       G_transaction_summary_text,
                                       TEXT_BUFFER_LENGTH));
            break;
        case SummaryItemI64:
            BAIL_IF(print_i64(item->i64, G_transaction_summary_text, TEXT_BUFFER_LENGTH));
            break;
        case SummaryItemU64:
            BAIL_IF(print_u64(item->u64, G_transaction_summary_text, TEXT_BUFFER_LENGTH));
            break;
        case SummaryItemPubkey:
            BAIL_IF(set_display_text_from_pubkey(item->pubkey, flags));
            break;
        case SummaryItemPubkeyWithAlternate:
            BAIL_IF(set_display_text_from_pubkey(item->pubkey_with_alternate.pubkey, flags));
            break;
        case SummaryItemIndexedPubkey:
            BAIL_IF(set_display_text_from_pubkey(item->indexed_pubkey.pubkey, flags));
            break;
        case SummaryItemHash:
            BAIL_IF(encode_base58(item->hash,
                                  BLOCKHASH_SIZE,
                                  G_transaction_summary_text,
                                  TEXT_BUFFER_LENGTH));
            break;
        case SummaryItemString:
            print_string(item->string, G_transaction_summary_text, TEXT_BUFFER_LENGTH);
            break;
        case SummaryItemSizedString:
            BAIL_IF(print_sized_string(&item->sized_string,
                                       G_transaction_summary_text,
                                       TEXT_BUFFER_LENGTH));
            break;
        case SummaryItemTimestamp:
            BAIL_IF(print_timestamp(item->i64, G_transaction_summary_text, TEXT_BUFFER_LENGTH));
            break;
        case SummaryItemOffchainMessageApplicationDomain:
            BAIL_IF(encode_base58(item->application_domain,
                                  OFFCHAIN_MESSAGE_APPLICATION_DOMAIN_LENGTH,
                                  G_transaction_summary_text,
                                  TEXT_BUFFER_LENGTH));
            break;
        case SummaryItemText:
            PRINTF("A text item keeps its value in its own buffer\n");
            return -1;
    }
    // The position is appended here, so a numbered list needs no stored title per position
    if (item->kind == SummaryItemIndexedPubkey) {
        BAIL_IF(print_indexed_title(item->title,
                                    item->indexed_pubkey.index,
                                    G_transaction_summary_title,
                                    TITLE_SIZE));
    } else {
        print_string(item->title, G_transaction_summary_title, TITLE_SIZE);
    }
    return 0;
}

// find item_index in G_transaction_summary in the following order:
//     summary->primary
//     used items of summary->general[]
//     used items of summary->text_items[]
//     used summary->nonce_account
//     used summary->nonce_authority
//     summary->fee_payer
static SummaryItem *transaction_summary_find_item(size_t item_index) {
    struct TransactionSummary *summary = &G_transaction_summary;
    size_t current_index = 0;

    if (current_index == item_index) {
        return &summary->primary;
    }
    ++current_index;

    for (size_t i = 0; i < NUM_GENERAL_ITEMS; i++) {
        if (is_summary_item_used(&summary->general[i])) {
            if (current_index == item_index) {
                return &summary->general[i];
            }
            ++current_index;
        }
    }

    for (size_t i = 0; i < summary->text_items_count; i++) {
        if (is_summary_item_used(&summary->text_items[i])) {
            if (current_index == item_index) {
                return &summary->text_items[i];
            }
            ++current_index;
        }
    }

    if (is_summary_item_used(&summary->nonce_account)) {
        if (current_index == item_index) {
            return &summary->nonce_account;
        }
        ++current_index;
    }

    if (is_summary_item_used(&summary->nonce_authority)) {
        if (current_index == item_index) {
            return &summary->nonce_authority;
        }
        ++current_index;
    }

    if (current_index == item_index) {
        return &summary->fee_payer;
    }

    return NULL;
}

int transaction_summary_get_item_kind(size_t item_index, enum SummaryItemKind *kind) {
    const SummaryItem *item = transaction_summary_find_item(item_index);

    if (item == NULL) {
        PRINTF("No summary item at index %u\n", item_index);
        return -1;
    }

    PRINTF("Summary item %u is kind %d\n", item_index, item->kind);
    *kind = item->kind;
    return 0;
}

int transaction_summary_get_item_amount(size_t item_index, uint64_t *amount) {
    const SummaryItem *item = transaction_summary_find_item(item_index);

    if (item == NULL) {
        PRINTF("No summary item at index %u\n", item_index);
        return -1;
    }
    if (item->kind != SummaryItemAmount) {
        PRINTF("Summary item %u is kind %d, not a lamport amount\n", item_index, item->kind);
        return -1;
    }

    *amount = item->u64;
    return 0;
}

int transaction_summary_get_item_pubkey(size_t item_index, const Pubkey **pubkey) {
    const SummaryItem *item = transaction_summary_find_item(item_index);

    if (item == NULL) {
        PRINTF("No summary item at index %u\n", item_index);
        return -1;
    }
    if (item->kind != SummaryItemPubkey) {
        PRINTF("Summary item %u is kind %d, not a pubkey\n", item_index, item->kind);
        return -1;
    }

    *pubkey = item->pubkey;
    return 0;
}

bool transaction_summary_item_has_alternate(size_t item_index) {
    const SummaryItem *item = transaction_summary_find_item(item_index);
    bool has_alternate = (item != NULL && item->kind == SummaryItemPubkeyWithAlternate);
    PRINTF("Summary item %u has_alternate=%d\n", item_index, has_alternate);
    return has_alternate;
}

int transaction_summary_get_item_alternate(size_t item_index,
                                           const char **title,
                                           char *text,
                                           size_t text_size) {
    const SummaryItem *item = transaction_summary_find_item(item_index);

    if (item == NULL) {
        PRINTF("No summary item at index %u\n", item_index);
        return -1;
    }
    if (item->kind != SummaryItemPubkeyWithAlternate) {
        PRINTF("Summary item %u is kind %d, it has no alternate\n", item_index, item->kind);
        return -1;
    }
    if (encode_base58(item->pubkey_with_alternate.alternate_pubkey, PUBKEY_SIZE, text, text_size) !=
        0) {
        PRINTF("Failed to encode the alternate of summary item %u\n", item_index);
        return -1;
    }

    *title = item->pubkey_with_alternate.alternate_title;
    PRINTF("Summary item %u alternate '%s' = %s\n", item_index, *title, text);
    return 0;
}

int transaction_summary_display_item(size_t item_index,
                                     enum DisplayFlags flags,
                                     const char **value) {
    const SummaryItem *item = transaction_summary_find_item(item_index);

    if (item == NULL) {
        PRINTF("No summary item at index %u\n", item_index);
        return -1;
    }

    if (item->kind == SummaryItemText) {
        PRINTF("Summary item %u is a text, its value is read from its own buffer\n", item_index);
        if (print_string(item->title, G_transaction_summary_title, TITLE_SIZE) != 0) {
            PRINTF("Title of summary text item %u does not fit\n", item_index);
            return -1;
        }
        *value = item->text;
    } else {
        PRINTF("Summary item %u is kind %d, its value is rendered in the display buffer\n",
               item_index,
               item->kind);
        if (transaction_summary_update_display_for_item(item, flags) != 0) {
            PRINTF("Summary item %u cannot be displayed\n", item_index);
            return -1;
        }
        *value = G_transaction_summary_text;
    }
    return 0;
}

bool transaction_summary_can_display_all_items(size_t item_count, enum DisplayFlags flags) {
    PRINTF("Checking that the %u summary items can be displayed\n", item_count);
    for (size_t index = 0; index < item_count; index++) {
        const char *value = NULL;
        if (transaction_summary_display_item(index, flags, &value) != 0) {
            PRINTF("Summary item %u cannot be displayed\n", index);
            return false;
        }
        if (transaction_summary_item_has_alternate(index)) {
            const char *alternate_title;
            char alternate_text[BASE58_PUBKEY_LENGTH];
            if (transaction_summary_get_item_alternate(index,
                                                       &alternate_title,
                                                       alternate_text,
                                                       sizeof(alternate_text)) != 0) {
                PRINTF("Alternate of summary item %u cannot be displayed\n", index);
                return false;
            }
        }
    }
    return true;
}

#define COUNT_IF_USED(item, count)          \
    do {                                    \
        if (item.kind != SummaryItemNone) { \
            count++;                        \
        }                                   \
    } while (0)

int transaction_summary_finalize(size_t *item_count) {
    const TransactionSummary *summary = &G_transaction_summary;
    size_t count = 0;

    if (summary->overflow) {
        PRINTF("Error transaction summary ran out of items\n");
        return 1;
    }

    if (summary->primary.kind == SummaryItemNone) {
        PRINTF("Error transaction summary is unset\n");
        return 1;
    }
    PRINTF("summary->primary.kind = %d\n", summary->primary.kind);

    COUNT_IF_USED(summary->primary, count);

    for (size_t i = 0; i < NUM_GENERAL_ITEMS; i++) {
        COUNT_IF_USED(summary->general[i], count);
    }

    for (size_t i = 0; i < summary->text_items_count; i++) {
        COUNT_IF_USED(summary->text_items[i], count);
    }

    COUNT_IF_USED(summary->nonce_account, count);
    COUNT_IF_USED(summary->nonce_authority, count);
    COUNT_IF_USED(summary->fee_payer, count);

    PRINTF("Summary holds %u items\n", count);
    *item_count = count;
    return 0;
}
