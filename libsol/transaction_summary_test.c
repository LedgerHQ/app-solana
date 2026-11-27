#include "common_byte_strings.h"
#include "sol/transaction_summary.h"
#include "transaction_summary.c"
#include "test_utils.h"
#include "app_mem_utils.h"
#include <assert.h>
#include <stdio.h>

void test_summary_item_setters() {
    SummaryItem item;

    summary_item_set_amount(&item, "amount", 42);
    assert(item.kind == SummaryItemAmount);
    assert_string_equal(item.title, "amount");
    assert(item.u64 == 42);

    summary_item_set_token_amount(&item, "token", 42, "TST", 2);
    assert(item.kind == SummaryItemTokenAmount);
    assert_string_equal(item.title, "token");
    assert(item.token_amount.value == 42);
    assert_string_equal(item.token_amount.symbol, "TST");
    assert(item.token_amount.decimals == 2);

    summary_item_set_i64(&item, "i64", -42);
    assert(item.kind == SummaryItemI64);
    assert_string_equal(item.title, "i64");
    assert(item.i64 == -42);

    summary_item_set_u64(&item, "u64", 4242);
    assert(item.kind == SummaryItemU64);
    assert_string_equal(item.title, "u64");
    assert(item.u64 == 4242);

    Pubkey pubkey = {{BYTES32_BS58_2}};
    summary_item_set_pubkey(&item, "pubkey", &pubkey);
    assert(item.kind == SummaryItemPubkey);
    assert_string_equal(item.title, "pubkey");
    assert(item.pubkey == &pubkey);

    Pubkey alternate_pubkey = {{BYTES32_BS58_4}};
    summary_item_set_pubkey_with_alternate(&item,
                                           "pubkey",
                                           &pubkey,
                                           "alternate",
                                           &alternate_pubkey);
    assert(item.kind == SummaryItemPubkeyWithAlternate);
    assert_string_equal(item.title, "pubkey");
    assert(item.pubkey_with_alternate.pubkey == &pubkey);
    assert_string_equal(item.pubkey_with_alternate.alternate_title, "alternate");
    assert(item.pubkey_with_alternate.alternate_pubkey == &alternate_pubkey);

    Hash hash = {{BYTES32_BS58_3}};
    summary_item_set_hash(&item, "hash", &hash);
    assert(item.kind == SummaryItemHash);
    assert_string_equal(item.title, "hash");
    assert(item.hash == &hash);

    const char *string = "value";
    summary_item_set_string(&item, "string", string);
    assert(item.kind == SummaryItemString);
    assert_string_equal(item.title, "string");
    assert(item.string == string);

    uint8_t string_data[4] = {0x74, 0x65, 0x73, 0x74};
    SizedString sized_string = {
        sizeof(string_data),
        (char *) string_data,
    };
    assert(summary_item_set_sized_string(&item, "sizedString", &sized_string) == 0);
    assert(item.kind == SummaryItemSizedString);
    assert_string_equal(item.title, "sizedString");
    assert(item.sized_string.length == sizeof(string_data));
    assert(strncmp("test", item.sized_string.string, item.sized_string.length) == 0);

    assert(summary_item_set_timestamp(&item, "timestamp", 42) == 0);
    assert(item.kind == SummaryItemTimestamp);
    assert_string_equal(item.title, "timestamp");
    assert(item.i64 == 42);
}

static void assert_sized_string_refused(const uint8_t *data, size_t length) {
    SummaryItem item;
    item.kind = SummaryItemNone;
    SizedString sized_string = {length, (const char *) data};
    assert(summary_item_set_sized_string(&item, "Seed", &sized_string) != 0);
    assert(item.kind == SummaryItemNone);
}

void test_summary_item_set_sized_string_refuses_undisplayable() {
    const uint8_t hidden_suffix[] = {'s', 'e', 0x00, 'e', 'd'};
    const uint8_t line_feed[] = {'s', 'e', 0x0A, 'e', 'd'};
    const uint8_t del[] = {'s', 'e', 0x7F, 'e', 'd'};
    const uint8_t accent[] = {'c', 'a', 'f', 0xC3, 0xA9};
    uint8_t too_long[TEXT_BUFFER_LENGTH];
    memset(too_long, 'a', sizeof(too_long));

    assert_sized_string_refused(hidden_suffix, sizeof(hidden_suffix));
    assert_sized_string_refused(line_feed, sizeof(line_feed));
    assert_sized_string_refused(del, sizeof(del));
    assert_sized_string_refused(accent, sizeof(accent));
    assert_sized_string_refused(too_long, sizeof(too_long));

    SizedString valid = {sizeof(too_long) - 1, (const char *) too_long};
    assert(summary_item_set_sized_string(NULL, "Seed", &valid) != 0);
}

void test_summary_item_set_sized_string_longest_displayed_whole() {
    char longest[TEXT_BUFFER_LENGTH];
    memset(longest, 'a', sizeof(longest) - 1);
    longest[sizeof(longest) - 1] = '\0';
    SizedString sized_string = {sizeof(longest) - 1, longest};

    SummaryItem item;
    assert(summary_item_set_sized_string(&item, "Seed", &sized_string) == 0);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_string_equal(G_transaction_summary_text, longest);
}

void test_summary_item_as_unused() {
    SummaryItem item;

    item.kind = SummaryItemNone;
    assert(summary_item_as_unused(&item) != NULL);

    item.kind = SummaryItemAmount;
    assert(summary_item_as_unused(&item) == NULL);

    item.kind = SummaryItemTokenAmount;
    assert(summary_item_as_unused(&item) == NULL);

    item.kind = SummaryItemI64;
    assert(summary_item_as_unused(&item) == NULL);

    item.kind = SummaryItemU64;
    assert(summary_item_as_unused(&item) == NULL);

    item.kind = SummaryItemPubkey;
    assert(summary_item_as_unused(&item) == NULL);

    item.kind = SummaryItemHash;
    assert(summary_item_as_unused(&item) == NULL);

    item.kind = SummaryItemSizedString;
    assert(summary_item_as_unused(&item) == NULL);

    item.kind = SummaryItemString;
    assert(summary_item_as_unused(&item) == NULL);

    item.kind = SummaryItemTimestamp;
    assert(summary_item_as_unused(&item) == NULL);
}

void test_transaction_summary_reset() {
    memset(&G_transaction_summary, 1, sizeof(TransactionSummary));
    // The text items are owned allocations, the reset frees them
    G_transaction_summary.text_items = NULL;
    G_transaction_summary.text_items_count = 0;
    memset(G_transaction_summary_title, 1, TITLE_SIZE);
    memset(G_transaction_summary_text, 1, TEXT_BUFFER_LENGTH);

    transaction_summary_reset();

    assert(strlen(G_transaction_summary_title) == 0);
    assert(strlen(G_transaction_summary_text) == 0);

    SummaryItem *item;

    assert((item = transaction_summary_primary_item()) != NULL);
    assert(item->kind == SummaryItemNone);

    assert((item = transaction_summary_fee_payer_item()) != NULL);
    assert(item->kind == SummaryItemNone);

    assert((item = transaction_summary_nonce_account_item()) != NULL);
    assert(item->kind == SummaryItemNone);

    assert((item = transaction_summary_nonce_authority_item()) != NULL);
    assert(item->kind == SummaryItemNone);

    for (size_t i = 0; i < NUM_GENERAL_ITEMS; i++) {
        assert((item = transaction_summary_general_item()) != NULL);
        assert(item->kind == SummaryItemNone);
    }
}

void test_transaction_summary_item_getters() {
    SummaryItem *item;

    assert((item = transaction_summary_primary_item()) != NULL);
    summary_item_set_u64(item, "item", 42);
    assert(transaction_summary_primary_item() == NULL);

    assert((item = transaction_summary_fee_payer_item()) != NULL);
    summary_item_set_u64(item, "item", 42);
    assert(transaction_summary_fee_payer_item() == NULL);

    assert((item = transaction_summary_nonce_account_item()) != NULL);
    summary_item_set_u64(item, "item", 42);
    assert(transaction_summary_nonce_account_item() == NULL);

    assert((item = transaction_summary_nonce_authority_item()) != NULL);
    summary_item_set_u64(item, "item", 42);
    assert(transaction_summary_nonce_authority_item() == NULL);

    for (size_t i = 0; i < NUM_GENERAL_ITEMS; i++) {
        assert((item = transaction_summary_general_item()) != NULL);
        summary_item_set_u64(item, "item", 42);
    }
    assert(transaction_summary_general_item() == NULL);
}

#define assert_transaction_summary_display(title, text)          \
    do {                                                         \
        assert_string_equal(G_transaction_summary_title, title); \
        assert_string_equal(G_transaction_summary_text, text);   \
    } while (0)

void test_transaction_summary_update_display_for_item() {
    SummaryItem item;

    item.kind = SummaryItemNone;
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 1);

    summary_item_set_amount(&item, "amount", 42);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("amount", "0.000000042 SOL");

    summary_item_set_token_amount(&item, "token", 42, "TST", 2);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("token", "0.42 TST");

    summary_item_set_i64(&item, "i64", -42);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("i64", "-42");

    summary_item_set_u64(&item, "u64", 4242);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("u64", "4242");

    Pubkey pubkey;
    explicit_bzero(&pubkey, sizeof(Pubkey));
    summary_item_set_pubkey(&item, "pubkey", &pubkey);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("pubkey", "1111111..1111111");
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagLongPubkeys) == 0);
    assert_transaction_summary_display("pubkey", "11111111111111111111111111111111");

    Pubkey alternate_pubkey = {{BYTES32_BS58_2}};
    summary_item_set_pubkey_with_alternate(&item,
                                           "pubkey",
                                           &pubkey,
                                           "alternate",
                                           &alternate_pubkey);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("pubkey", "1111111..1111111");
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagLongPubkeys) == 0);
    assert_transaction_summary_display("pubkey", "11111111111111111111111111111111");

    Hash hash;
    explicit_bzero(&hash, sizeof(Hash));
    summary_item_set_hash(&item, "hash", &hash);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("hash", "11111111111111111111111111111111");

    uint8_t string_data[] = {0x74, 0x65, 0x73, 0x74};
    SizedString sized_string = {sizeof(string_data), (char *) string_data};
    assert(summary_item_set_sized_string(&item, "sizedString", &sized_string) == 0);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("sizedString", "test");

    const char *string = "value";
    summary_item_set_string(&item, "string", string);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("string", "value");

    assert(summary_item_set_timestamp(&item, "timestamp", 42) == 0);
    assert(transaction_summary_update_display_for_item(&item, DisplayFlagNone) == 0);
    assert_transaction_summary_display("timestamp", "1970-01-01 00:00:42");
}

void test_transaction_summary_item_alternate() {
    Pubkey pubkey = {{BYTES32_BS58_3}};
    Pubkey alternate_pubkey = {{BYTES32_BS58_2}};
    const char *alternate_title = NULL;
    char alternate_text[BASE58_PUBKEY_LENGTH];
    SummaryItem *item;

    transaction_summary_reset();
    item = transaction_summary_primary_item();
    summary_item_set_pubkey(item, "pubkey", &pubkey);
    item = transaction_summary_general_item();
    summary_item_set_pubkey_with_alternate(item,
                                           "To",
                                           &pubkey,
                                           "To (token account)",
                                           &alternate_pubkey);

    assert(!transaction_summary_item_has_alternate(0));
    assert(transaction_summary_get_item_alternate(0,
                                                  &alternate_title,
                                                  alternate_text,
                                                  sizeof(alternate_text)) == -1);

    // The alternate is always given in full
    assert(transaction_summary_item_has_alternate(1));
    assert(transaction_summary_get_item_alternate(1,
                                                  &alternate_title,
                                                  alternate_text,
                                                  sizeof(alternate_text)) == 0);
    assert_string_equal(alternate_title, "To (token account)");
    assert_string_equal(alternate_text, "22222222222222222222222222222222222222222222");

    assert(transaction_summary_get_item_alternate(1, &alternate_title, alternate_text, 10) == -1);

    assert(!transaction_summary_item_has_alternate(1 + NUM_GENERAL_ITEMS + 3));
    assert(transaction_summary_get_item_alternate(1 + NUM_GENERAL_ITEMS + 3,
                                                  &alternate_title,
                                                  alternate_text,
                                                  sizeof(alternate_text)) == -1);
}

#define display_item_test_helper(item, item_index)                                          \
    do {                                                                                    \
        SummaryItem *si;                                                                    \
        assert((si = transaction_summary_##item##_item()) != NULL);                         \
        summary_item_set_u64(si, #item, 42);                                                \
        const char *value = NULL;                                                           \
        assert(transaction_summary_display_item(item_index, DisplayFlagNone, &value) == 0); \
        assert_transaction_summary_display(#item, "42");                                    \
    } while (0)

#define display_item_test_helper_general_item(general_index)                                       \
    do {                                                                                           \
        SummaryItem *si;                                                                           \
        const char *title = "general_" #general_index;                                             \
        assert((si = transaction_summary_general_item()) != NULL);                                 \
        summary_item_set_u64(si, title, 42);                                                       \
        const char *value = NULL;                                                                  \
        assert(transaction_summary_display_item(general_index + 1, DisplayFlagNone, &value) == 0); \
        assert_transaction_summary_display(title, "42");                                           \
    } while (0)

void test_transaction_summary_display_item() {
    transaction_summary_reset();

    display_item_test_helper(primary, 0);

    for (size_t i = 0; i < NUM_GENERAL_ITEMS; i++) {
        display_item_test_helper_general_item(i);
    }

    display_item_test_helper(nonce_account, 1 + NUM_GENERAL_ITEMS);
    display_item_test_helper(nonce_authority, 1 + NUM_GENERAL_ITEMS + 1);
    display_item_test_helper(fee_payer, 1 + NUM_GENERAL_ITEMS + 2);
}

// Asserts the finalized items are all u64 and that no used item follows them
static void assert_u64_kinds(size_t num_kinds) {
    enum SummaryItemKind kind;
    for (size_t k = 0; k < num_kinds; k++) {
        assert(transaction_summary_get_item_kind(k, &kind) == 0);
        assert(kind == SummaryItemU64);
    }
    if (transaction_summary_get_item_kind(num_kinds, &kind) == 0) {
        assert(kind == SummaryItemNone);
    }
}

void test_transaction_summary_can_display_all_items() {
    size_t num_kinds;
    SummaryItem *item;

    transaction_summary_reset();
    item = transaction_summary_primary_item();
    summary_item_set_u64(item, "item", 42);
    item = transaction_summary_general_item();
    summary_item_set_token_amount(item, "Amount", 1, "JUP", 6);
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(transaction_summary_can_display_all_items(num_kinds, DisplayFlagNone));

    // A decimal count this large does not fit the display buffer
    summary_item_set_token_amount(item, "Amount", 1, "JUP", 200);
    assert(!transaction_summary_can_display_all_items(num_kinds, DisplayFlagNone));

    // A date out of the calendar range of the formatter does not fit the display buffer
    summary_item_set_timestamp(item, "Lockup time", INT64_MAX);
    assert(!transaction_summary_can_display_all_items(num_kinds, DisplayFlagNone));

    // A count larger than the summary holds is refused
    assert(!transaction_summary_can_display_all_items(num_kinds + 1, DisplayFlagNone));
}

void test_transaction_summary_finalize() {
    size_t num_kinds;
    SummaryItem *item;

    transaction_summary_reset();

    // No items set fails
    assert(transaction_summary_finalize(&num_kinds) == 1);

    // Only optional items set fails
    size_t i;
    for (i = 0; i < NUM_GENERAL_ITEMS; i++) {
        item = transaction_summary_general_item();
        summary_item_set_u64(item, "item", 42);
    }
    item = transaction_summary_nonce_account_item();
    summary_item_set_u64(item, "item", 42);
    item = transaction_summary_nonce_authority_item();
    summary_item_set_u64(item, "item", 42);
    assert(transaction_summary_finalize(&num_kinds) == 1);

    // No primary set fails
    item = transaction_summary_fee_payer_item();
    summary_item_set_u64(item, "item", 42);
    assert(transaction_summary_finalize(&num_kinds) == 1);

    // Minimum items set (primary) succeeds
    transaction_summary_reset();
    item = transaction_summary_primary_item();
    summary_item_set_u64(item, "item", 42);
    num_kinds = 0;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == 1);
    assert_u64_kinds(num_kinds);

    item = transaction_summary_fee_payer_item();
    summary_item_set_u64(item, "item", 42);
    num_kinds = 0;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == 2);
    assert_u64_kinds(num_kinds);

    // Optionals still succeed and count
    for (i = 0; i < NUM_GENERAL_ITEMS; i++) {
        item = transaction_summary_general_item();
        summary_item_set_u64(item, "item", 42);
        num_kinds = 0;
        assert(transaction_summary_finalize(&num_kinds) == 0);
        assert(num_kinds == (2 + 1 + i));
        assert_u64_kinds(num_kinds);
    }

    item = transaction_summary_nonce_account_item();
    summary_item_set_u64(item, "item", 42);
    num_kinds = 0;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == (2 + NUM_GENERAL_ITEMS + 1));
    assert_u64_kinds(num_kinds);

    item = transaction_summary_nonce_authority_item();
    summary_item_set_u64(item, "item", 42);
    num_kinds = 0;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == (2 + NUM_GENERAL_ITEMS + 2));
    assert_u64_kinds(num_kinds);
}

void test_transaction_summary_overflow_fails_finalize() {
    SummaryItem *item;

    transaction_summary_reset();
    item = transaction_summary_primary_item();
    summary_item_set_u64(item, "item", 42);

    size_t num_kinds;
    assert(transaction_summary_finalize(&num_kinds) == 0);

    // Asking for an item that is not there is sticky and fails finalization
    for (size_t i = 0; i < NUM_GENERAL_ITEMS; i++) {
        item = transaction_summary_general_item();
        summary_item_set_u64(item, "item", 42);
    }
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(transaction_summary_general_item() == NULL);
    assert(transaction_summary_finalize(&num_kinds) == 1);

    // Claiming an item twice fails the same way
    transaction_summary_reset();
    item = transaction_summary_primary_item();
    summary_item_set_u64(item, "item", 42);
    assert(transaction_summary_primary_item() == NULL);
    assert(transaction_summary_finalize(&num_kinds) == 1);

    // Probing the primary item and falling back to a general one is not an overflow
    transaction_summary_reset();
    item = transaction_summary_primary_or_general_item();
    summary_item_set_u64(item, "item", 42);
    item = transaction_summary_primary_or_general_item();
    summary_item_set_u64(item, "item", 42);
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == 2);

    transaction_summary_reset();
}

void test_repro_unrecognized_format_reverse_nav_hash_corruption_bug() {
    SummaryItem *item;
    const char *primary_title = "Unrecognized";
    const char *primary_text = "format";
    const char *fee_payer_title = FEE_PAYER_TITLE;
    const char *fee_payer_text = "1111111..1111111";
    Pubkey fee_payer = {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
    const char *message_hash_title = "Message hash";
    const char *message_hash_text = "22222222222222222222222222222222222222222222";
    Hash message_hash = {{0x0f, 0x1e, 0x6b, 0x14, 0x21, 0xc0, 0x4a, 0x07, 0x04, 0x31, 0x26,
                          0x5c, 0x19, 0xc5, 0xbb, 0xee, 0x19, 0x92, 0xba, 0xe8, 0xaf, 0xd1,
                          0xcd, 0x07, 0x8e, 0xf8, 0xaf, 0x70, 0x47, 0xdc, 0x11, 0xf7}};

    transaction_summary_reset();

    item = transaction_summary_fee_payer_item();
    summary_item_set_pubkey(item, fee_payer_title, &fee_payer);
    item = transaction_summary_general_item();
    summary_item_set_hash(item, message_hash_title, &message_hash);
    item = transaction_summary_primary_item();
    summary_item_set_string(item, primary_title, primary_text);

    size_t num_kinds = 0;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == 3);

    const char *value = NULL;
    assert(transaction_summary_display_item(0, DisplayFlagNone, &value) == 0);
    assert_transaction_summary_display(primary_title, primary_text);
    assert(transaction_summary_display_item(1, DisplayFlagNone, &value) == 0);
    assert_transaction_summary_display(message_hash_title, message_hash_text);
    assert(transaction_summary_display_item(2, DisplayFlagNone, &value) == 0);
    assert_transaction_summary_display(fee_payer_title, fee_payer_text);
    assert(transaction_summary_display_item(1, DisplayFlagNone, &value) == 0);
    assert_transaction_summary_display(message_hash_title, message_hash_text);
    assert(transaction_summary_display_item(0, DisplayFlagNone, &value) == 0);
    assert_transaction_summary_display(primary_title, primary_text);
}

void test_transaction_summary_text_items() {
    const char *text = NULL;
    enum SummaryItemKind kind;
    size_t num_kinds = 0;
    SummaryItem *item;
    const uint8_t hello[] = {'h', 'e', 'l', 'l', 'o'};
    const uint8_t line_feed[] = {'a', '\n', 'b'};
    const uint8_t accented[] = {'c', 'a', 'f', 0xc3, 0xa9};
    const uint8_t invalid_utf8[] = {'a', 0xff};
    const uint8_t embedded_nul[] = {'a', 0x00, 'b'};
    const uint8_t tab[] = {'a', '\t', 'b'};
    const uint8_t delete_character[] = {'a', 0x7f};
    uint8_t long_text[100];
    memset(long_text, 'x', sizeof(long_text));

    mock_mem_reset();
    transaction_summary_reset();

    // Refused without a count, and allocated once per summary
    assert(transaction_summary_allocate_text_items(0) == -1);
    assert(transaction_summary_add_text_item("Memo", hello, sizeof(hello)) == -1);
    transaction_summary_reset();
    assert(transaction_summary_allocate_text_items(4) == 0);
    assert(transaction_summary_allocate_text_items(1) == -1);

    item = transaction_summary_primary_item();
    summary_item_set_u64(item, "primary", 42);
    item = transaction_summary_general_item();
    summary_item_set_u64(item, "general", 42);
    item = transaction_summary_fee_payer_item();
    summary_item_set_u64(item, "fee payer", 42);

    assert(transaction_summary_add_text_item("Memo", hello, sizeof(hello)) == 0);
    assert(transaction_summary_add_text_item("Memo", line_feed, sizeof(line_feed)) == 0);
    assert(transaction_summary_add_text_item("Memo", NULL, 0) == 0);
    assert(transaction_summary_add_text_item("Memo", long_text, sizeof(long_text)) == 0);
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == 7);

    // Text items come after the general items and before the fee payer
    assert(transaction_summary_get_item_kind(1, &kind) == 0);
    assert(kind == SummaryItemU64);
    assert(transaction_summary_get_item_kind(2, &kind) == 0);
    assert(kind == SummaryItemText);
    assert(transaction_summary_get_item_kind(6, &kind) == 0);
    assert(kind == SummaryItemU64);
    assert(transaction_summary_display_item(1, DisplayFlagNone, &text) == 0);
    assert_string_equal(G_transaction_summary_title, "general");
    assert(text == G_transaction_summary_text);
    assert_string_equal(text, "42");
    assert(transaction_summary_display_item(7, DisplayFlagNone, &text) == -1);

    assert(transaction_summary_display_item(2, DisplayFlagNone, &text) == 0);
    assert_string_equal(G_transaction_summary_title, "Memo");
    assert_string_equal(text, "hello");

    assert(transaction_summary_display_item(3, DisplayFlagNone, &text) == 0);
    assert_string_equal(text, "a\nb");

    assert(transaction_summary_display_item(4, DisplayFlagNone, &text) == 0);
    assert_string_equal(text, "");

    // A text longer than the display buffer is never cut, it is read from its own buffer
    assert(transaction_summary_display_item(5, DisplayFlagNone, &text) == 0);
    assert(strlen(text) == sizeof(long_text));
    assert(memcmp(text, long_text, sizeof(long_text)) == 0);
    assert(transaction_summary_can_display_all_items(num_kinds, DisplayFlagNone));

    // More texts than allocated overflow the summary
    assert(transaction_summary_add_text_item("Memo", hello, sizeof(hello)) == -1);
    assert(transaction_summary_finalize(&num_kinds) == 1);

    transaction_summary_reset();
    assert(mock_mem_outstanding() == 0);

    // Text that is not printable ASCII or line feed is refused and leaves the item unused
    assert(transaction_summary_allocate_text_items(1) == 0);
    assert(transaction_summary_add_text_item("Memo", accented, sizeof(accented)) == -1);
    assert(transaction_summary_add_text_item("Memo", invalid_utf8, sizeof(invalid_utf8)) == -1);
    assert(transaction_summary_add_text_item("Memo", embedded_nul, sizeof(embedded_nul)) == -1);
    assert(transaction_summary_add_text_item("Memo", tab, sizeof(tab)) == -1);
    assert(transaction_summary_add_text_item("Memo", delete_character, sizeof(delete_character)) ==
           -1);
    assert(transaction_summary_add_text_item("Memo", hello, sizeof(hello)) == 0);
    transaction_summary_reset();
    assert(mock_mem_outstanding() == 0);

    // A title longer than the title buffer is refused, not cut
    char long_title[TITLE_SIZE + 1];
    memset(long_title, 'T', TITLE_SIZE);
    long_title[TITLE_SIZE] = '\0';
    assert(transaction_summary_allocate_text_items(1) == 0);
    item = transaction_summary_primary_item();
    summary_item_set_u64(item, "primary", 42);
    assert(transaction_summary_add_text_item(long_title, hello, sizeof(hello)) == 0);
    assert(transaction_summary_display_item(1, DisplayFlagNone, &text) == -1);
    transaction_summary_reset();
    assert(mock_mem_outstanding() == 0);

    // Allocation failures are reported
    mock_mem_fail_after(0);
    assert(transaction_summary_allocate_text_items(1) == -1);
    mock_mem_fail_after(-1);
    assert(transaction_summary_allocate_text_items(1) == 0);
    mock_mem_fail_after(0);
    assert(transaction_summary_add_text_item("Memo", hello, sizeof(hello)) == -1);
    mock_mem_fail_after(-1);
    assert(transaction_summary_add_text_item("Memo", hello, sizeof(hello)) == 0);
    transaction_summary_reset();
    assert(mock_mem_outstanding() == 0);
}

int main() {
    RUN_TEST(test_summary_item_setters);
    RUN_TEST(test_summary_item_set_sized_string_refuses_undisplayable);
    RUN_TEST(test_summary_item_set_sized_string_longest_displayed_whole);
    RUN_TEST(test_summary_item_as_unused);

    RUN_TEST(test_transaction_summary_reset);
    RUN_TEST(test_transaction_summary_item_getters);
    RUN_TEST(test_transaction_summary_update_display_for_item);
    RUN_TEST(test_transaction_summary_display_item);
    RUN_TEST(test_transaction_summary_item_alternate);
    RUN_TEST(test_transaction_summary_can_display_all_items);
    RUN_TEST(test_transaction_summary_finalize);
    RUN_TEST(test_transaction_summary_overflow_fails_finalize);
    RUN_TEST(test_transaction_summary_text_items);

    RUN_TEST(test_repro_unrecognized_format_reverse_nav_hash_corruption_bug);

    printf("passed\n");
    return 0;
}
