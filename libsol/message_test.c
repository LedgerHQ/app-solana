#include "common_byte_strings.h"
#include "sol/parser.h"
#include "sol/print_config.h"
#include "sol/transaction_summary.h"
#include "message.c"
#include "util.h"
#include "test_utils.h"
#include <assert.h>
#include <stdio.h>

// Disable clang format for this file to keep clear buffer formatting
/* clang-format off */

void test_process_message_body_ok() {
    Pubkey accounts[] = {
        {{171, 88, 202, 32, 185, 160, 182, 116, 130, 185, 73, 48, 13, 216, 170, 71, 172, 195, 165, 123, 87, 70, 130, 219, 5, 157, 240, 187, 26, 191, 158, 218}},
        {{204, 241, 115, 109, 41, 173, 110, 48, 24, 113, 210, 213, 163, 78, 1, 112, 146, 114, 235, 220, 96, 185, 184, 85, 163, 27, 124, 48, 54, 250, 233, 54}},
        {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    };
    Blockhash blockhash = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}};
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {1, 0, 1, 3}, .pubkeys = accounts, .blockhash = &blockhash, .instructions_length = 1}, .expert_mode = true };
    uint8_t msg_body[] = {2, 2, 0, 1, 12, 2, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0};

    transaction_summary_reset();
    assert(process_message_body(msg_body, ARRAY_LEN(msg_body), &print_config) == 0);
    transaction_summary_set_fee_payer_pubkey(&print_config.header.pubkeys[0]);
    size_t num_kinds;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == 4);
}

void test_process_message_body_xfer_w_nonce_ok() {
    Pubkey accounts[] = {
        {{171, 88, 202, 32, 185, 160, 182, 116, 130, 185, 73, 48, 13, 216, 170, 71, 172, 195, 165, 123, 87, 70, 130, 219, 5, 157, 240, 187, 26, 191, 158, 218}},
        {{204, 241, 115, 109, 41, 173, 110, 48, 24, 113, 210, 213, 163, 78, 1, 112, 146, 114, 235, 220, 96, 185, 184, 85, 163, 27, 124, 48, 54, 250, 233, 54}},
        {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    };
    Blockhash blockhash = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}};
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {1, 0, 1, 3}, .pubkeys = accounts, .blockhash = &blockhash, .instructions_length = 2}, .expert_mode = true };
    uint8_t msg_body[] = {
        2, 3, 0, 1, 0, 4, 4, 0, 0, 0, // Nonce
        2, 2, 0, 1, 12, 2, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };
    transaction_summary_reset();
    assert(process_message_body(msg_body, ARRAY_LEN(msg_body), &print_config) == 0);
    transaction_summary_set_fee_payer_pubkey(&print_config.header.pubkeys[0]);
    size_t num_kinds;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == 6);
}

// Pubkeys of a SOL transfer from the fee payer, with the memo program as last account
static const Pubkey memo_test_accounts[] = {
    {{171, 88, 202, 32, 185, 160, 182, 116, 130, 185, 73, 48, 13, 216, 170, 71, 172, 195, 165, 123, 87, 70, 130, 219, 5, 157, 240, 187, 26, 191, 158, 218}},
    {{204, 241, 115, 109, 41, 173, 110, 48, 24, 113, 210, 213, 163, 78, 1, 112, 146, 114, 235, 220, 96, 185, 184, 85, 163, 27, 124, 48, 54, 250, 233, 54}},
    {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    {{PROGRAM_ID_SPL_MEMO}},
};
#define MEMO_TEST_TRANSFER_IX 2, 2, 0, 1, 12, 2, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
#define MEMO_TEST_MEMO_PROGRAM_INDEX 3

static void assert_pubkey_text(const char *text, const Pubkey *expected) {
    char expected_text[BASE58_PUBKEY_LENGTH];
    assert(encode_base58(expected, PUBKEY_SIZE, expected_text, sizeof(expected_text)) == 0);
    assert_string_equal(text, expected_text);
}

// Processes the body and returns the finalized item count, the fee payer included
static size_t process_memo_message_body(const uint8_t *msg_body, size_t msg_body_length, size_t instructions_length) {
    Blockhash blockhash = {{0}};
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {1, 0, 2, 4}, .pubkeys = memo_test_accounts, .blockhash = &blockhash, .instructions_length = instructions_length}, .expert_mode = true };
    size_t num_kinds = 0;

    transaction_summary_reset();
    assert(process_message_body(msg_body, msg_body_length, &print_config) == 0);
    assert(transaction_summary_set_fee_payer_pubkey(&print_config.header.pubkeys[0]) == 0);
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(transaction_summary_can_display_all_items(num_kinds, DisplayFlagNone));
    return num_kinds;
}

static void assert_memo_item(size_t item_index, const char *expected_title, const char *expected_memo) {
    enum SummaryItemKind kind;
    const char *text = NULL;
    assert(transaction_summary_get_item_kind(item_index, &kind) == 0);
    assert(kind == SummaryItemText);
    assert(transaction_summary_display_item(item_index, DisplayFlagNone, &text) == 0);
    assert_string_equal(G_transaction_summary_title, expected_title);
    assert_string_equal(text, expected_memo);
}

void test_process_message_body_transfer_with_memo() {
    uint8_t memo_after_transfer[] = {
        MEMO_TEST_TRANSFER_IX,
        MEMO_TEST_MEMO_PROGRAM_INDEX, 0, 5, 'h', 'e', 'l', 'l', 'o',
    };
    uint8_t memo_before_transfer[] = {
        MEMO_TEST_MEMO_PROGRAM_INDEX, 0, 5, 'h', 'e', 'l', 'l', 'o',
        MEMO_TEST_TRANSFER_IX,
    };
    uint8_t memo_with_nonce[] = {
        2, 3, 0, 1, 0, 4, 4, 0, 0, 0, // Nonce
        MEMO_TEST_TRANSFER_IX,
        MEMO_TEST_MEMO_PROGRAM_INDEX, 0, 5, 'h', 'e', 'l', 'l', 'o',
    };
    const char *value = NULL;

    mock_mem_reset();

    // The memo is displayed after the transfer items and before the fee payer
    assert(process_memo_message_body(memo_after_transfer, ARRAY_LEN(memo_after_transfer), 2) == 5);
    assert_memo_item(3, "Memo", "hello");

    assert(process_memo_message_body(memo_before_transfer, ARRAY_LEN(memo_before_transfer), 2) == 5);
    assert_memo_item(3, "Memo", "hello");

    // The nonce items are displayed after the memo
    assert(process_memo_message_body(memo_with_nonce, ARRAY_LEN(memo_with_nonce), 3) == 7);
    assert_memo_item(3, "Memo", "hello");
    assert(transaction_summary_display_item(4, DisplayFlagLongPubkeys, &value) == 0);
    assert_string_equal(G_transaction_summary_title, "Nonce account");
    assert_pubkey_text(value, &memo_test_accounts[0]);
    assert(transaction_summary_display_item(5, DisplayFlagLongPubkeys, &value) == 0);
    assert_string_equal(G_transaction_summary_title, "Nonce authority");
    assert_pubkey_text(value, &memo_test_accounts[0]);
    assert(transaction_summary_display_item(6, DisplayFlagLongPubkeys, &value) == 0);
    assert_string_equal(G_transaction_summary_title, "Fee payer");
    assert_pubkey_text(value, &memo_test_accounts[0]);

    transaction_summary_reset();
    assert(mock_mem_outstanding() == 0);
}

void test_process_message_body_transfer_with_memos() {
    uint8_t msg_body[] = {
        MEMO_TEST_MEMO_PROGRAM_INDEX, 1, 0, 5, 'f', 'i', 'r', 's', 't',
        MEMO_TEST_TRANSFER_IX,
        MEMO_TEST_MEMO_PROGRAM_INDEX, 0, 3, 'a', '\n', 'b',
        MEMO_TEST_MEMO_PROGRAM_INDEX, 0, 0,
    };

    mock_mem_reset();

    // Every memo is displayed, in transaction order
    assert(process_memo_message_body(msg_body, ARRAY_LEN(msg_body), 4) == 7);
    assert_memo_item(3, "Memo", "first");
    assert_memo_item(4, "Memo", "a\nb");
    assert_memo_item(5, "Memo (empty)", "");

    transaction_summary_reset();
    assert(mock_mem_outstanding() == 0);
}

void test_process_message_body_transfer_with_invalid_memo_fail() {
    Blockhash blockhash = {{0}};
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {1, 0, 2, 4}, .pubkeys = memo_test_accounts, .blockhash = &blockhash, .instructions_length = 2}, .expert_mode = true };
    uint8_t non_ascii_utf8[] = {
        MEMO_TEST_TRANSFER_IX,
        MEMO_TEST_MEMO_PROGRAM_INDEX, 0, 5, 'c', 'a', 'f', 0xc3, 0xa9,
    };

    mock_mem_reset();

    transaction_summary_reset();
    assert(process_message_body(non_ascii_utf8, ARRAY_LEN(non_ascii_utf8), &print_config) == -1);

    transaction_summary_reset();
    assert(mock_mem_outstanding() == 0);
}

void test_process_message_body_too_few_ix_fail() {
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {0, 0, 0, 0}, .pubkeys = NULL, .blockhash = NULL, .instructions_length = 0}, .expert_mode = true };
    assert(process_message_body(NULL, 0, &print_config) == 1);
}

// A batch of transfers larger than any supported display combination is refused by the
// display layer, not by a count guard, returning -1 and parsing no instruction.
void test_process_message_body_too_many_ix_fail() {
    Pubkey accounts[] = {
        {{171, 88, 202, 32, 185, 160, 182, 116, 130, 185, 73, 48, 13, 216, 170, 71, 172, 195, 165, 123, 87, 70, 130, 219, 5, 157, 240, 187, 26, 191, 158, 218}},
        {{204, 241, 115, 109, 41, 173, 110, 48, 24, 113, 210, 213, 163, 78, 1, 112, 146, 114, 235, 220, 96, 185, 184, 85, 163, 27, 124, 48, 54, 250, 233, 54}},
        {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    };
    Blockhash blockhash = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}};
    uint8_t xfer_ix[] = {2, 2, 0, 1, 12, 2, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0};

#define TOO_MANY_IX 7
#define XFER_IX_LEN ARRAY_LEN(xfer_ix)

    uint8_t msg_body[TOO_MANY_IX * XFER_IX_LEN];
    for (size_t i = 0; i < TOO_MANY_IX; i++) {
        uint8_t* start = msg_body + (i * XFER_IX_LEN);
        memcpy(start, xfer_ix, XFER_IX_LEN);
    }
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {1, 0, 1, 3}, .pubkeys = accounts, .blockhash = &blockhash, .instructions_length = TOO_MANY_IX}, .expert_mode = true };
    assert(process_message_body(msg_body, ARRAY_LEN(msg_body), &print_config) == -1);
}

void test_process_message_body_data_too_short_fail() {
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {0, 0, 0, 0}, .pubkeys = NULL, .blockhash = NULL, .instructions_length = 1}, .expert_mode = true };
    assert(process_message_body(NULL, 0, &print_config) == -1);
}

void test_process_message_body_data_too_long_fail() {
    Pubkey accounts[] = {
        {{171, 88, 202, 32, 185, 160, 182, 116, 130, 185, 73, 48, 13, 216, 170, 71, 172, 195, 165, 123, 87, 70, 130, 219, 5, 157, 240, 187, 26, 191, 158, 218}},
        {{204, 241, 115, 109, 41, 173, 110, 48, 24, 113, 210, 213, 163, 78, 1, 112, 146, 114, 235, 220, 96, 185, 184, 85, 163, 27, 124, 48, 54, 250, 233, 54}},
        {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    };
    Blockhash blockhash = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}};
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {1, 0, 1, 3}, .pubkeys = accounts, .blockhash = &blockhash, .instructions_length = 1}, .expert_mode = true };
    uint8_t msg_body[] = {
        2, 2, 0, 1, 12, 2, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0,
        0
    };
    assert(process_message_body(msg_body, ARRAY_LEN(msg_body), &print_config) == -1);
}

void test_process_message_body_bad_ix_account_index_fail() {
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {0, 0, 0, 1}, .pubkeys = NULL, .blockhash = NULL, .instructions_length = 1}, .expert_mode = true };
    uint8_t msg_body[] = {1, 0, 0};
    assert(process_message_body(msg_body, ARRAY_LEN(msg_body), &print_config) == -1);
}

void test_process_message_body_unknown_ix_enum_fail() {
    Pubkey accounts[] = {
        {{171, 88, 202, 32, 185, 160, 182, 116, 130, 185, 73, 48, 13, 216, 170, 71, 172, 195, 165, 123, 87, 70, 130, 219, 5, 157, 240, 187, 26, 191, 158, 218}},
        {{204, 241, 115, 109, 41, 173, 110, 48, 24, 113, 210, 213, 163, 78, 1, 112, 146, 114, 235, 220, 96, 185, 184, 85, 163, 27, 124, 48, 54, 250, 233, 54}},
        {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
    };
    Blockhash blockhash = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}};
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {1, 0, 1, 3}, .pubkeys = accounts, .blockhash = &blockhash, .instructions_length = 1}, .expert_mode = true };
    uint8_t msg_body[] = {
        2, 2, 0, 1, 12, 255, 255, 255, 255, 42, 0, 0, 0, 0, 0, 0, 0,
    };
    assert(process_message_body(msg_body, ARRAY_LEN(msg_body), &print_config) == -1);
}

void test_process_message_body_ix_with_unknown_program_id_fail() {
    Pubkey accounts[] = {
        {{171, 88, 202, 32, 185, 160, 182, 116, 130, 185, 73, 48, 13, 216, 170, 71, 172, 195, 165, 123, 87, 70, 130, 219, 5, 157, 240, 187, 26, 191, 158, 218}},
        {{204, 241, 115, 109, 41, 173, 110, 48, 24, 113, 210, 213, 163, 78, 1, 112, 146, 114, 235, 220, 96, 185, 184, 85, 163, 27, 124, 48, 54, 250, 233, 54}},
        {{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}},
    };
    Blockhash blockhash = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}};
    PrintConfig print_config = { .header = {.version = MessageVersionLegacy, .pubkeys_header = {1, 0, 1, 3}, .pubkeys = accounts, .blockhash = &blockhash, .instructions_length = 1}, .expert_mode = true };
    uint8_t msg_body[] = {
        2, 2, 0, 1, 12, 2, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0,
    };
    assert(process_message_body(msg_body, ARRAY_LEN(msg_body), &print_config) == -1);
}

static void process_message_body_and_sanity_check_with_title(const uint8_t *message,
                                                             size_t message_length,
                                                             size_t expected_fields,
                                                             const char *expected_title) {
    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = { message, message_length };
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[0];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == 0);
    transaction_summary_set_fee_payer_pubkey(&print_config.header.pubkeys[0]);

    size_t num_kinds;
    bool title_found = false;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == expected_fields);
    for (size_t i = 0; i < num_kinds; i++) {
        const char *value = NULL;
        assert(transaction_summary_display_item(i, DisplayFlagNone, &value) == 0);
        if (expected_title != NULL && strcmp(G_transaction_summary_title, expected_title) == 0) {
            title_found = true;
        }
    }
    if (expected_title != NULL) {
        assert(title_found);
    }
}

static void process_message_body_and_sanity_check(const uint8_t *message,
                                                  size_t message_length,
                                                  size_t expected_fields) {
    process_message_body_and_sanity_check_with_title(message,
                                                     message_length,
                                                     expected_fields,
                                                     NULL);
}

// Compares the value shown by the only item of the finalized summary that carries this title
static void assert_summary_item_shows(const char *title, const char *expected_text) {
    size_t num_kinds = 0;
    size_t matches = 0;

    assert(transaction_summary_finalize(&num_kinds) == 0);
    for (size_t i = 0; i < num_kinds; i++) {
        const char *value = NULL;
        assert(transaction_summary_display_item(i, DisplayFlagNone, &value) == 0);
        if (strcmp(G_transaction_summary_title, title) == 0) {
            assert_string_equal(G_transaction_summary_text, expected_text);
            matches++;
        }
    }
    assert(matches == 1);
}

// Counts the items of the finalized summary that carry this title
static size_t count_summary_items_with_title(const char *title) {
    size_t num_kinds = 0;
    size_t matches = 0;

    assert(transaction_summary_finalize(&num_kinds) == 0);
    for (size_t i = 0; i < num_kinds; i++) {
        const char *value = NULL;
        assert(transaction_summary_display_item(i, DisplayFlagNone, &value) == 0);
        if (strcmp(G_transaction_summary_title, title) == 0) {
            matches++;
        }
    }
    return matches;
}

// Processes a message with the destination format of the host and the full print of the swap
static void process_message_body_with_destination_config(const uint8_t *message,
                                                         size_t message_length,
                                                         bool user_input_is_ata_or_token_account,
                                                         bool force_full_print,
                                                         PrintConfig *print_config) {
    memset(print_config, 0, sizeof(*print_config));
    print_config->user_input_is_ata_or_token_account = user_input_is_ata_or_token_account;
    print_config->force_full_print = force_full_print;
    Parser parser = { message, message_length };
    assert(parse_message_header(&parser, &print_config->header) == 0);
    print_config->signer_pubkey = &print_config->header.pubkeys[0];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, print_config) == 0);
    transaction_summary_set_fee_payer_pubkey(&print_config->header.pubkeys[0]);
}

// Compares the full pubkey shown by the only item of the finalized summary that carries this title
static void assert_summary_item_shows_pubkey(const char *title, const Pubkey *expected) {
    size_t num_kinds = 0;
    size_t matches = 0;

    assert(transaction_summary_finalize(&num_kinds) == 0);
    for (size_t i = 0; i < num_kinds; i++) {
        const char *value = NULL;
        assert(transaction_summary_display_item(i, DisplayFlagLongPubkeys, &value) == 0);
        if (strcmp(G_transaction_summary_title, title) == 0) {
            assert_pubkey_text(G_transaction_summary_text, expected);
            matches++;
        }
    }
    assert(matches == 1);
}

// Processes a message in expert mode with the first account as signer and fee payer
static void process_message_body_in_expert_mode(const uint8_t *message,
                                                size_t message_length,
                                                PrintConfig *print_config) {
    memset(print_config, 0, sizeof(*print_config));
    print_config->expert_mode = true;
    Parser parser = { message, message_length };
    assert(parse_message_header(&parser, &print_config->header) == 0);
    print_config->signer_pubkey = &print_config->header.pubkeys[0];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, print_config) == 0);
    transaction_summary_set_fee_payer_pubkey(&print_config->header.pubkeys[0]);
}

// Compares the only item that carries this title, in full, and its alternate
static void assert_summary_item_with_alternate(const char *title,
                                               const Pubkey *expected_value,
                                               const char *expected_alternate_title,
                                               const Pubkey *expected_alternate_value) {
    size_t num_kinds = 0;
    size_t matches = 0;

    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(transaction_summary_can_display_all_items(num_kinds, DisplayFlagLongPubkeys));
    for (size_t i = 0; i < num_kinds; i++) {
        const char *value = NULL;
        assert(transaction_summary_display_item(i, DisplayFlagLongPubkeys, &value) == 0);
        if (strcmp(G_transaction_summary_title, title) == 0) {
            assert_pubkey_text(G_transaction_summary_text, expected_value);
            const char *alternate_title;
            char alternate_text[BASE58_PUBKEY_LENGTH];
            assert(transaction_summary_item_has_alternate(i));
            assert(transaction_summary_get_item_alternate(i,
                                                          &alternate_title,
                                                          alternate_text,
                                                          sizeof(alternate_text)) == 0);
            assert_string_equal(alternate_title, expected_alternate_title);
            assert_pubkey_text(alternate_text, expected_alternate_value);
            matches++;
        }
    }
    assert(matches == 1);
}

static size_t count_summary_items_with_alternate(void) {
    size_t num_kinds = 0;
    size_t matches = 0;

    assert(transaction_summary_finalize(&num_kinds) == 0);
    for (size_t i = 0; i < num_kinds; i++) {
        if (transaction_summary_item_has_alternate(i)) {
            matches++;
        }
    }
    return matches;
}

// Checks the display of a transfer whose destination owner is unknown, for both host formats
static void assert_destination_owner_unknown(const uint8_t *message,
                                             size_t message_length,
                                             size_t destination_index) {
    PrintConfig print_config;
    bool user_input_is_ata_or_token_account = false;

    for (size_t i = 0; i < 2; i++) {
        process_message_body_with_destination_config(message,
                                                     message_length,
                                                     user_input_is_ata_or_token_account,
                                                     false,
                                                     &print_config);
        size_t num_kinds = 0;
        size_t destination_matches = 0;
        size_t owner_matches = 0;
        assert(transaction_summary_finalize(&num_kinds) == 0);
        for (size_t item = 0; item < num_kinds; item++) {
            const char *value = NULL;
            assert(transaction_summary_display_item(item, DisplayFlagLongPubkeys, &value) == 0);
            if (strcmp(G_transaction_summary_title, TRANSFER_DESTINATION_ACCOUNT_TITLE) == 0) {
                assert_pubkey_text(G_transaction_summary_text,
                                   &print_config.header.pubkeys[destination_index]);
                destination_matches++;
            } else if (strcmp(G_transaction_summary_title, "To (wallet)") == 0) {
                assert_string_equal(G_transaction_summary_text, "Unknown");
                owner_matches++;
            }
            assert(strcmp(G_transaction_summary_title, "To") != 0);
            assert(!transaction_summary_item_has_alternate(item));
        }
        assert(destination_matches == 1);
        assert(owner_matches == 1);
        assert(transaction_summary_has_unknown_owner_warning());
        user_input_is_ata_or_token_account = true;
    }
}

static void process_message_body_and_expect_refusal(const uint8_t* message, size_t message_length) {
    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = { message, message_length };
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[0];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == -1);
}

static void process_message_body_and_sanity_check_for_signer(const uint8_t* message, size_t message_length, size_t signer_index, size_t expected_fields) {
    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = { message, message_length };
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[signer_index];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == 0);
    transaction_summary_set_fee_payer_pubkey(&print_config.header.pubkeys[0]);

    size_t num_kinds;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == expected_fields);
}

static void process_message_body_and_expect_refusal_for_signer(const uint8_t* message, size_t message_length, size_t signer_index) {
    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = { message, message_length };
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[signer_index];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == -1);
}

/**
 * Checks that the printer of a refused message leaves the primary item free and adds no item.
 * `expected_blind_sign_fields` counts the primary item and the items set before the printer runs:
 * the two nonce items of the nonce sentinel for a nonced message.
 */
static void process_message_body_and_expect_refusal_without_leak(const uint8_t* message, size_t message_length, size_t expected_blind_sign_fields) {
    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = { message, message_length };
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[0];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == -1);

    // Blind signing builds its screen on top of the summary of the refused message
    SummaryItem *item = transaction_summary_primary_item();
    assert(item != NULL);
    summary_item_set_string(item, "Unrecognized", "format");

    size_t num_kinds;
    assert(transaction_summary_finalize(&num_kinds) == 0);
    assert(num_kinds == expected_blind_sign_fields);
}

/**
 * Transfer 6 lamports with compute budget limit instruction
 */
void test_process_message_body_transfer_with_compute_budget_limit(){


    uint8_t message[] = {
    2, 0, 2,
    5, 21, 114, 229, 47, 44, 94, 126, 102, 188, 25, 172, 108, 211, 11, 109, 105, 110, 167, 153, 207, 230, 215, 132, 84, 42, 183, 216, 183, 254, 49, 91, 92, 151, 92, 21, 68, 212, 0, 50, 152, 29, 184, 10, 237, 93, 26, 195, 28, 41, 242, 83, 160, 179, 163, 125, 22, 218, 2, 189, 250, 180, 15, 129, 237, 121, 159, 134, 35, 112, 111, 25, 35, 23, 57, 215, 23, 85, 213, 131, 83, 179, 66, 3, 70, 50, 124, 61, 59, 195, 97, 48, 196, 191, 215, 90, 77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, 197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0, 218, 136, 223, 51, 158, 165, 31, 125, 51, 95, 141, 189, 233, 28, 179, 134, 163, 220, 32, 253, 196, 249, 160, 163, 50, 179, 54, 211, 231, 31, 42, 94, 2,
    //compute budget - unit limit
    4, 0, 5, 2,
    205, 171, 0, 0, // New compute budget limit
    //system - transfer
    3, 2, 1, 2, 12, 2, 0, 0, 0,
    6, // Transfer 6 lamports
    0, 0, 0, 0, 0, 0, 0
    };

    // A unit limit without a unit price sets no priority fee, so no fee item is shown
    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

/**
 * Transfer 6 lamports with compute budget limit and unit price instructions
 */
void test_process_message_body_transfer_with_compute_budget_limit_and_unit_price(){

    uint8_t message[] = {
        2, 0, 2,
        5, 21, 114, 229, 47, 44, 94, 126, 102, 188, 25, 172, 108, 211, 11, 109, 105, 110, 167, 153, 207, 230, 215, 132, 84, 42, 183, 216, 183, 254, 49, 91, 92, 151, 92, 21, 68, 212, 0, 50, 152, 29, 184, 10, 237, 93, 26, 195, 28, 41, 242, 83, 160, 179, 163, 125, 22, 218, 2, 189, 250, 180, 15, 129, 237, 121, 159, 134, 35, 112, 111, 25, 35, 23, 57, 215, 23, 85, 213, 131, 83, 179, 66, 3, 70, 50, 124, 61, 59, 195, 97, 48, 196, 191, 215, 90, 77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, 197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0, 218, 136, 223, 51, 158, 165, 31, 125, 51, 95, 141, 189, 233, 28, 179, 134, 163, 220, 32, 253, 196, 249, 160, 163, 50, 179, 54, 211, 231, 31, 42, 94, 3,
        //compute budget - unit limit
        4, 0, 5, 2,
        205, 171, 0, 0, // New compute budget limit
        4, 0, 9, 3,
        16, 0, 0, 0, 0, 0, 0, 0, // Unit price 16 micro-lamports
        //system - transfer
        3, 2, 1, 2, 12, 2, 0, 0, 0,
        6, // Transfer 6 lamports
        0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);

}

/*
 * Transfer 5 lamports with additional request units instruction
 * Should fail - RequestUnits is deprecated and not supported
 */
void test_process_message_body_transfer_with_request_units(){

    uint8_t message[] = {
        2, 0, 2,
        5, 21, 114, 229, 47, 44, 94, 126, 102, 188, 25, 172, 108, 211, 11, 109, 105, 110, 167, 153, 207, 230, 215, 132, 84, 42, 183, 216, 183, 254, 49, 91, 92, 151, 92, 21, 68, 212, 0, 50, 152, 29, 184, 10, 237, 93, 26, 195, 28, 41, 242, 83, 160, 179, 163, 125, 22, 218, 2, 189, 250, 180, 15, 129, 237, 190, 59, 47, 250, 178, 1, 186, 135, 5, 102, 210, 129, 210, 83, 78, 169, 121, 6, 224, 25, 147, 92, 26, 51, 146, 176, 173, 69, 99, 246, 206, 134, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, 197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0, 250, 188, 80, 35, 70, 214, 185, 174, 0, 85, 72, 57, 132, 27, 182, 217, 110, 155, 200, 108, 152, 84, 26, 168, 236, 225, 222, 143, 69, 140, 60, 201, 2,
        //compute budget - request units
        4, 0, 9, 0,
        2, 0, 0, 0, // Units = 2
        1, 0, 0, 0, // Additional fee = 1 lamport
        //system - transfer
        3, 2, 1, 2, 12, 2, 0, 0, 0,
        5, // Transfer 5 lamports
        0, 0, 0, 0, 0, 0, 0
    };

    PrintConfig print_config;
    Parser parser = { message, sizeof(message) };
    assert(parse_message_header(&parser, &print_config.header) == 0);

    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == -1);

}

void test_process_message_body_transfer_with_heap_frame(){

    uint8_t message[] = {
    2, 0, 2,
    5, 21, 114, 229, 47, 44, 94, 126, 102, 188, 25, 172, 108, 211, 11, 109, 105, 110, 167, 153, 207, 230, 215, 132, 84, 42, 183, 216, 183, 254, 49, 91, 92, 151, 92, 21, 68, 212, 0, 50, 152, 29, 184, 10, 237, 93, 26, 195, 28, 41, 242, 83, 160, 179, 163, 125, 22, 218, 2, 189, 250, 180, 15, 129, 237, 85, 241, 243, 183, 151, 207, 142, 210, 108, 198, 224, 74, 55, 239, 133, 160, 214, 5, 194, 146, 151, 245, 221, 22, 236, 240, 44, 213, 111, 1, 175, 209, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, 197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0, 8, 142, 237, 31, 151, 51, 227, 223, 112, 195, 240, 42, 185, 66, 83, 129, 10, 87, 175, 124, 84, 108, 23, 194, 79, 130, 56, 226, 197, 55, 25, 151, 2,
    //compute budget - request heap frame
    4, 0, 5, 1,
    204, 214, 90, 29,  // Bytes 0x1D 0x5A 0xD6 0xCC
    //system - transfer
    3, 2, 1, 2, 12, 2, 0, 0, 0,
    7, // Transfer 7 lamports
    0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);

}



void test_process_message_body_nonced_stake_create_with_seed() {
    uint8_t message[] = {
        2, 1, 4,
        8,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            247, 157, 35, 131, 179, 105, 135, 105, 0, 178, 6, 62, 22, 251, 47, 102, 208, 237, 66, 72, 149, 5, 127, 149, 253, 28, 66, 250, 52, 173, 30, 105,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3,
            // system - advance nonce
            6,
            3,
                2, 4, 1,
            4,
                4, 0, 0, 0,
            // system - create account with seed
            6,
            2,
                0, 3,
            124,
                3, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - initialize
            7,
            2,
                3, 5,
            116,
                0, 0, 0, 0,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 13);
}

void test_process_message_body_create_stake_account() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - initialize
            4,
            2,
                1, 2,
            116,
                0, 0, 0, 0,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 9);
}

// Create account and stake initialize targeting different accounts must be refused
void test_process_message_body_create_stake_account_account_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account, account index 1
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - initialize account index 2
            4,
            2,
                2, 1,
            116,
                0, 0, 0, 0,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal(message, sizeof(message));
}

void test_process_message_body_create_stake_account_no_lockup() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - initialize
            4,
            2,
                1, 2,
            116,
                0, 0, 0, 0,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
                BYTES32_BS58_5
    };

    process_message_body_and_sanity_check_with_title(message,
                                                     sizeof(message),
                                                     7,
                                                     "Lockup authority");
}

void test_process_message_body_nonced_stake_create_with_seed_checked() {
    uint8_t message[] = {
        3, 2, 5,
        10,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            247, 157, 35, 131, 179, 105, 135, 105, 0, 178, 6, 62, 22, 251, 47, 102, 208, 237, 66, 72, 149, 5, 127, 149, 253, 28, 66, 250, 52, 173, 30, 105,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_STAKE,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3,
            // system - advance nonce
            8,
            3,
                3, 5, 1,
            4,
                4, 0, 0, 0,
            // system - create account with seed
            8,
            2,
                0, 4,
            124,
                3, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_STAKE,
            // stake - initialize checked
            9,
            4,
                4, 6, 7, 2,
            4,
                9, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 11);
}

void test_process_message_body_create_stake_account_checked() {
    uint8_t message[] = {
        3, 1, 4,
        7,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_STAKE,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account
            5,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_STAKE,
            // stake - initialize checked
            6,
            4,
                1, 3, 4, 2,
            4,
                9, 0, 0, 0,
    };

    process_message_body_and_sanity_check(message, sizeof(message), 7); // no lockup
}

void test_process_message_body_create_nonce_account() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account
            4,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                80, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // system - initialize nonce
            4,
            3,
                1, 2, 3,
            36,
                6, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_create_nonce_account_with_seed() {
    uint8_t message[] = {
        1, 0, 3,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            133, 66, 139, 176, 93, 124, 142, 23, 153, 82, 31, 46, 236, 244, 156, 121, 7, 225, 187, 61, 33, 34, 179, 138, 134, 108, 157, 56, 213, 162, 32, 68,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account with seed
            4,
            2,
                0, 1,
            124,
                3, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                80, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // system - initialize nonce
            4,
            3,
                1, 2, 3,
            36,
                6, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    };

    process_message_body_and_sanity_check(message, sizeof(message), 7);
}

void test_process_message_body_create_vote_account() {
    uint8_t message[] = {
        2, 0, 4,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account
            4,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                147, 14, 0, 0, 0, 0, 0, 0,
                7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
            // vote - initialize
            5,
            3,
                1, 2, 3,
            101,
                0, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                50
    };

    process_message_body_and_sanity_check(message, sizeof(message), 8);
}

void test_process_message_body_create_vote_account_with_seed() {
    uint8_t message[] = {
        1, 0, 4,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            228, 28, 89, 247, 92, 128, 175, 120, 101, 30, 55, 24, 60, 143, 49, 55, 57, 67, 79, 63, 90, 198, 149, 232, 85, 165, 148, 141, 164, 223, 110, 211,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account with seed
            4,
            2,
                0, 1,
            124,
                3, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                147, 14, 0, 0, 0, 0, 0, 0,
                7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
            // vote - initialize
            5,
            3,
                1, 2, 3,
            101,
                0, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                50
    };

    process_message_body_and_sanity_check(message, sizeof(message), 10);
}

void test_process_message_body_nonce_withdraw() {
    uint8_t message[] = {
        1, 1, 3,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // system - nonce withdraw
            5,
            5,
                1, 2, 3, 4, 0,
            12,
                5, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_stake_withdraw() {
    uint8_t message[] = {
        1, 1, 3,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27, 87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // stake - withdraw
            5,
            5,
                1, 2, 3, 4, 0,
            12,
                4, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_vote_withdraw() {
    uint8_t message[] = {
        1, 1, 1,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // vote - withdraw
            3,
            3,
                1, 2, 0,
            12,
                3, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_system_nonce_authorize() {
    uint8_t message[] = {
        1, 1, 1,
        3,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // system - authorize nonce
            2,
            2,
                1, 0,
            36,
                7, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_stake_authorize_staker() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            PROGRAM_ID_STAKE,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // stake - authorize
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                0, 0, 0, 0 // staker
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_stake_authorize_withdrawer() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // stake - authorize
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_stake_authorize_withdrawer_with_custodian() {
    uint8_t message[] = {
      3, 2, 2,
      5,
          19, 144, 25, 80, 156, 114, 186, 66, 29, 241, 166, 151, 127, 235, 131, 211, 64, 194, 62, 195, 227, 161, 166, 82, 59, 204, 214, 44, 193, 158, 63, 169,
          10, 197, 71, 166, 84, 143, 238, 106, 60, 71, 210, 140, 50, 46, 5, 64, 197, 233, 184, 185, 240, 1, 189, 60, 85, 208, 255, 255, 23, 193, 128, 222,
          1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
          6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
          6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      1,
          // stake - authorize
          4,
          4,
              0, 3, 1, 2,
          40,
              1, 0, 0, 0,
              2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
              1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_stake_authorize_both() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // stake - authorize
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                0, 0, 0, 0, // staker
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_stake_authorize_staker_checked() {
    uint8_t message[] = {
        2, 1, 2,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            PROGRAM_ID_STAKE,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // stake - authorize checked
            4,
            4,
                2, 3, 0, 1,
            8,
                10, 0, 0, 0,
                0, 0, 0, 0 // staker
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_stake_authorize_withdrawer_checked() {
    uint8_t message[] = {
        2, 1, 2,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            PROGRAM_ID_STAKE,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // stake - authorize checked
            4,
            4,
                2, 3, 0, 1,
            8,
                10, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_stake_authorize_withdrawer_with_custodian_checked() {
    uint8_t message[] = {
      3, 2, 2,
      6,
          19, 144, 25, 80, 156, 114, 186, 66, 29, 241, 166, 151, 127, 235, 131, 211, 64, 194, 62, 195, 227, 161, 166, 82, 59, 204, 214, 44, 193, 158, 63, 169,
          2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
          10, 197, 71, 166, 84, 143, 238, 106, 60, 71, 210, 140, 50, 46, 5, 64, 197, 233, 184, 185, 240, 1, 189, 60, 85, 208, 255, 255, 23, 193, 128, 222,
          1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
          6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
          PROGRAM_ID_STAKE,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      1,
          // stake - authorize checked
          5,
          5,
              3, 4, 0, 1, 2,
          8,
              10, 0, 0, 0,
              1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_stake_authorize_both_checked() {
    uint8_t message[] = {
        3, 2, 2,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            PROGRAM_ID_STAKE,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // stake - authorize checked
            5,
            4,
                3, 4, 0, 1,
            8,
                10, 0, 0, 0,
                0, 0, 0, 0, // staker
            5,
            4,
                3, 4, 0, 2,
            8,
                10, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

// Two stake authorize instructions on different stake accounts are refused: the composite
// "Set stake auth" screen would show only the first account and hide the second target.
void test_process_message_body_stake_authorize_both_mismatched_accounts() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // stake - authorize staker on account index 1
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                0, 0, 0, 0, // staker
            // stake - authorize withdrawer on account index 0 (mismatch)
            3,
            3,
                0, 2, 0,
            40,
                1, 0, 0, 0,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_expect_refusal(message, sizeof(message));
}

// Same as above but for the checked authorize variant, which routes to the same
// composite printer.
void test_process_message_body_stake_authorize_both_checked_mismatched_accounts() {
    uint8_t message[] = {
        3, 2, 2,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            PROGRAM_ID_STAKE,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // stake - authorize staker checked on account index 3
            5,
            4,
                3, 4, 0, 1,
            8,
                10, 0, 0, 0,
                0, 0, 0, 0, // staker
            // stake - authorize withdrawer checked on account index 0 (mismatch)
            5,
            4,
                0, 4, 0, 2,
            8,
                10, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_expect_refusal(message, sizeof(message));
}

static const Pubkey stake_test_user = {{BYTES32_BS58_2}};
static const Pubkey stake_test_new_authority = {{BYTES32_BS58_3}};
static const Pubkey stake_test_staker = {{BYTES32_BS58_6}};
static const Pubkey stake_test_vote_account = {{BYTES32_BS58_7}};
static const Pubkey stake_test_recipient = {{BYTES32_BS58_8}};

void test_process_message_body_stake_authorize_withdrawer_checked_without_sysvars() {
    uint8_t message[] = {
        2, 1, 1,
        4,
            BYTES32_BS58_2, // user
            BYTES32_BS58_3, // new authority
            BYTES32_BS58_4, // stake account
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - authorize checked [stake, authority, new authority]
            3,
            3,
                2, 0, 1,
            8,
                10, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("New withdraw auth", &stake_test_new_authority);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
    assert(count_summary_items_with_title("Custodian") == 0);
}

void test_process_message_body_stake_authorize_withdrawer_checked_without_sysvars_unsigned_custodian() {
    uint8_t message[] = {
        2, 1, 2,
        5,
            BYTES32_BS58_2, // user
            BYTES32_BS58_3, // new authority
            BYTES32_BS58_4, // stake account
            BYTES32_BS58_5, // custodian, not a signer
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - authorize checked [stake, authority, new authority, custodian]
            4,
            4,
                2, 0, 1, 3,
            8,
                10, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("New withdraw auth", &stake_test_new_authority);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
    assert(count_summary_items_with_title("Custodian") == 0);
}

void test_process_message_body_stake_authorize_withdrawer_checked_without_sysvars_signing_custodian() {
    uint8_t message[] = {
        2, 1, 1,
        4,
            BYTES32_BS58_2, // user
            BYTES32_BS58_3, // new authority
            BYTES32_BS58_4, // stake account
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - authorize checked [stake, authority, new authority, custodian = user]
            3,
            4,
                2, 0, 1, 0,
            8,
                10, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("New withdraw auth", &stake_test_new_authority);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
    assert_summary_item_shows_pubkey("Custodian", &stake_test_user);
}

void test_process_message_body_stake_authorize_withdrawer_checked_with_sysvars_unsigned_custodian() {
    uint8_t message[] = {
        2, 1, 3,
        6,
            BYTES32_BS58_2, // user
            BYTES32_BS58_3, // new authority
            BYTES32_BS58_4, // stake account
            SYSVAR_CLOCK,
            BYTES32_BS58_5, // custodian, not a signer
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - authorize checked [stake, clock, authority, new authority, custodian]
            5,
            5,
                2, 3, 0, 1, 4,
            8,
                10, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("New withdraw auth", &stake_test_new_authority);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
    assert(count_summary_items_with_title("Custodian") == 0);
}

void test_process_message_body_stake_authorize_withdrawer_without_sysvars() {
    uint8_t message[] = {
        1, 0, 1,
        3,
            BYTES32_BS58_2, // user
            BYTES32_BS58_4, // stake account
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - authorize [stake, authority]
            2,
            2,
                1, 0,
            40,
                1, 0, 0, 0,
                BYTES32_BS58_3, // new authority
                1, 0, 0, 0 // withdrawer
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("New withdraw auth", &stake_test_new_authority);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
}

void test_process_message_body_create_stake_account_checked_without_sysvars() {
    uint8_t message[] = {
        3, 1, 3,
        6,
            BYTES32_BS58_2, // user
            BYTES32_BS58_4, // stake account
            BYTES32_BS58_3, // withdrawer
            BYTES32_BS58_6, // staker
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        2,
            // system - create account
            4,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_STAKE,
            // stake - initialize checked [stake, staker, withdrawer]
            5,
            3,
                1, 3, 2,
            4,
                9, 0, 0, 0,
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("New stake auth", &stake_test_staker);
    assert_summary_item_shows_pubkey("New withdraw auth", &stake_test_new_authority);
}

void test_process_message_body_create_stake_account_checked_without_sysvars_trailing_account() {
    uint8_t message[] = {
        3, 1, 3,
        6,
            BYTES32_BS58_2, // user
            BYTES32_BS58_4, // stake account
            BYTES32_BS58_3, // withdrawer
            BYTES32_BS58_6, // staker
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        2,
            // system - create account
            4,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_STAKE,
            // stake - initialize checked [stake, staker, withdrawer, trailing = user]
            5,
            4,
                1, 3, 2, 0,
            4,
                9, 0, 0, 0,
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("New stake auth", &stake_test_staker);
    assert_summary_item_shows_pubkey("New withdraw auth", &stake_test_new_authority);
}

void test_process_message_body_create_stake_account_without_sysvars() {
    uint8_t message[] = {
        2, 0, 2,
        4,
            BYTES32_BS58_2, // user
            BYTES32_BS58_4, // stake account
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        2,
            // system - create account
            2,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_STAKE,
            // stake - initialize [stake]
            3,
            1,
                1,
            116,
                0, 0, 0, 0,
                BYTES32_BS58_6, // staker
                BYTES32_BS58_3, // withdrawer
                0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
                BYTES32_BS58_1
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("New stake auth", &stake_test_staker);
    assert_summary_item_shows_pubkey("New withdraw auth", &stake_test_new_authority);
}

void test_process_message_body_stake_delegate_without_sysvars() {
    uint8_t message[] = {
        1, 0, 2,
        4,
            BYTES32_BS58_2, // user
            BYTES32_BS58_4, // stake account
            BYTES32_BS58_7, // vote account
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - delegate [stake, vote, authority]
            3,
            3,
                1, 2, 0,
            4,
                2, 0, 0, 0
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("Vote account", &stake_test_vote_account);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
}

void test_process_message_body_stake_withdraw_without_sysvars() {
    uint8_t message[] = {
        1, 0, 1,
        4,
            BYTES32_BS58_2, // user
            BYTES32_BS58_4, // stake account
            BYTES32_BS58_8, // recipient
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - withdraw [stake, recipient, authority]
            3,
            3,
                1, 2, 0,
            12,
                4, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("To", &stake_test_recipient);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
}

void test_process_message_body_stake_deactivate_without_sysvars() {
    uint8_t message[] = {
        1, 0, 1,
        3,
            BYTES32_BS58_2, // user
            BYTES32_BS58_4, // stake account
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - deactivate [stake, authority]
            2,
            2,
                1, 0,
            4,
                5, 0, 0, 0
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
}

void test_process_message_body_stake_merge_without_sysvars() {
    uint8_t message[] = {
        1, 0, 1,
        4,
            BYTES32_BS58_2, // user
            BYTES32_BS58_4, // destination stake account
            BYTES32_BS58_5, // source stake account
            PROGRAM_ID_STAKE,
        BYTES32_BS58_1,
        1,
            // stake - merge [destination, source, authority]
            3,
            3,
                1, 2, 0,
            4,
                7, 0, 0, 0
    };
    PrintConfig print_config;

    process_message_body_in_expert_mode(message, sizeof(message), &print_config);
    assert_summary_item_shows_pubkey("Authorized by", &stake_test_user);
}

void test_process_message_body_vote_authorize_voter() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // vote - authorize
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                0, 0, 0, 0 // voter
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_vote_authorize_withdrawer() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // vote - authorize
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_vote_authorize_both() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // vote - authorize
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                0, 0, 0, 0, // voter
            // vote - authorize
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_vote_authorize_voter_checked() {
    uint8_t message[] = {
        2, 1, 2,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // vote - authorize checked
            4,
            4,
                2, 3, 0, 1,
            8,
                7, 0, 0, 0,
                0, 0, 0, 0 // voter
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_vote_authorize_withdrawer_checked() {
    uint8_t message[] = {
        2, 1, 2,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // vote - authorize checked
            4,
            4,
                2, 3, 0, 1,
            8,
                7, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_vote_authorize_both_checked() {
    uint8_t message[] = {
        2, 1, 2,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // vote - authorize
            5,
            4,
                3, 4, 0, 1,
            8,
                7, 0, 0, 0,
                0, 0, 0, 0, // voter
            // vote - authorize
            5,
            4,
                3, 4, 0, 2,
            8,
                7, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

// Two vote authorize instructions on different vote accounts are refused: the composite
// "Set vote auth" screen would show only the first account and hide the second target.
void test_process_message_body_vote_authorize_both_mismatched_accounts() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // vote - authorize voter on account index 1
            3,
            3,
                1, 2, 0,
            40,
                1, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                0, 0, 0, 0, // voter
            // vote - authorize withdrawer on account index 0 (mismatch)
            3,
            3,
                0, 2, 0,
            40,
                1, 0, 0, 0,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_expect_refusal(message, sizeof(message));
}

// Same as above but for the checked authorize variant, which routes to the same
// composite printer.
void test_process_message_body_vote_authorize_both_checked_mismatched_accounts() {
    uint8_t message[] = {
        2, 1, 2,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // vote - authorize voter checked on account index 3
            5,
            4,
                3, 4, 0, 1,
            8,
                7, 0, 0, 0,
                0, 0, 0, 0, // voter
            // vote - authorize withdrawer checked on account index 0 (mismatch)
            5,
            4,
                0, 4, 0, 2,
            8,
                7, 0, 0, 0,
                1, 0, 0, 0 // withdrawer
    };

    process_message_body_and_expect_refusal(message, sizeof(message));
}

void test_process_message_body_vote_update_validator_id_with_trailing_data() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // vote - update node
            3,
            3,
                1, 2, 0,
            36,
                4, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    };

    process_message_body_and_expect_refusal(message, sizeof(message));
}

void test_process_message_body_vote_update_node_v1_0_8() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            // vote - update node
            3,
            3,
                1, 2, 0,
            4,
                4, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);

    Pubkey expected_node = {{
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    }};
    char bs58_expected[BASE58_PUBKEY_LENGTH];
    encode_base58(&expected_node, sizeof(expected_node), bs58_expected, sizeof(bs58_expected));
    char expected[SUMMARY_LENGTH + 2 + SUMMARY_LENGTH + 1];
    print_summary(bs58_expected, expected, sizeof(expected), SUMMARY_LENGTH, SUMMARY_LENGTH);

    const char *value = NULL;
    transaction_summary_display_item(1, DisplayFlagNone, &value); // node id
    assert_string_equal(G_transaction_summary_text, expected);
}

void test_process_message_body_vote_update_commission() {
    uint8_t message[] = {
        2, 1, 1,
        3,
            19, 144, 25, 80, 156, 114, 186, 66, 29, 241, 166, 151, 127, 235, 131, 211, 64, 194, 62, 195, 227, 161, 166, 82, 59, 204, 214, 44, 193, 158, 63, 169,
            10, 197, 71, 166, 84, 143, 238, 106, 60, 71, 210, 140, 50, 46, 5, 64, 197, 233, 184, 185, 240, 1, 189, 60, 85, 208, 255, 255, 23, 193, 128, 222,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            2,
            2,
                0, 1,
            5,
                5, 0, 0, 0,
                42
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_stake_delegate() {
    uint8_t message[] = {
        2, 1, 5,
        7,
            226, 227, 159, 49, 174, 54, 249, 204, 163, 243, 214, 226, 72, 231, 254, 47, 54, 154, 232, 93, 76, 4, 41, 84, 228, 188, 210, 93, 163, 211, 181, 118,
            147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27, 87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
            6, 161, 216, 23, 165, 2, 5, 11, 104, 7, 145, 230, 206, 109, 184, 142, 30, 91, 113, 80, 246, 31, 198, 121, 10, 78, 180, 209, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            6,
            6,
                0, 2, 3, 4, 5, 1,
            4,
                2, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_stake_delegate_with_nonce() {
    uint8_t message[] = {
        1, 1, 7,
        10,
            147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            226, 227, 159, 49, 174, 54, 249, 204, 163, 243, 214, 226, 72, 231, 254, 47, 54, 154, 232, 93, 76, 4, 41, 84, 228, 188, 210, 93, 163, 211, 181, 118,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27, 87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
            6, 161, 216, 23, 165, 2, 5, 11, 104, 7, 145, 230, 206, 109, 184, 142, 30, 91, 113, 80, 246, 31, 198, 121, 10, 78, 180, 209, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            8,
            3,
                1, 3, 0,
            4,
                4, 0, 0, 0,

            9,
            6,
                2, 4, 5, 6, 7, 0,
            4,
                2, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

void test_process_message_body_create_stake_account_and_delegate() {
    uint8_t message[] = {
        3, 1, 7,
        10,
            226, 227, 159, 49, 174, 54, 249, 204, 163, 243, 214, 226, 72, 231, 254, 47, 54, 154, 232, 93, 76, 4, 41, 84, 228, 188, 210, 93, 163, 211, 181, 118,
            147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27, 87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
            6, 161, 216, 23, 165, 2, 5, 11, 104, 7, 145, 230, 206, 109, 184, 142, 30, 91, 113, 80, 246, 31, 198, 121, 10, 78, 180, 209, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3,
            // system create account
            8,
            2,
                1, 0,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake initialize
            9,
            2,
                0, 3,
            116,
                0, 0, 0, 0,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake delegate
            9,
            6,
                0, 4, 5, 6, 7, 2,
            4,
                2, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 11);
}

void test_process_message_body_create_stake_with_seed_account_and_delegate() {
    uint8_t message[] = {
        2, 0, 7,
        10,
            226, 227, 159, 49, 174, 54, 249, 204, 163, 243, 214, 226, 72, 231, 254, 47, 54, 154, 232, 93, 76, 4, 41, 84, 228, 188, 210, 93, 163, 211, 181, 118,
            147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
            160, 209, 181, 140, 74, 150, 96, 248, 38, 191, 49, 248, 172, 163, 99, 167, 79, 223, 32, 215, 58, 177, 147, 143, 129, 151, 59, 99, 20, 145, 156, 145,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27, 87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
            6, 161, 216, 23, 165, 2, 5, 11, 104, 7, 145, 230, 206, 109, 184, 142, 30, 91, 113, 80, 246, 31, 198, 121, 10, 78, 180, 209, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3,
            // system create account with seed
            8,
            3,
                1, 2, 1,
            124,
                3, 0, 0, 0,
                147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake initialize
            9,
            2,
                2, 3,
            116,
                0, 0, 0, 0,
                148, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake delegate
            9,
            6,
                2, 4, 5, 6, 7, 1,
            4,
                2, 0, 0, 0
    };
    process_message_body_and_sanity_check(message, sizeof(message), 13);
}

/**
 * The composite fills every general summary item on its own, so the priority fee item the
 * dispatcher appends afterwards needs a slot of its own.
 */
void test_process_message_body_create_stake_with_seed_account_and_delegate_and_compute_budget() {
    uint8_t message[] = {
        2, 0, 8,
        11,
            226, 227, 159, 49, 174, 54, 249, 204, 163, 243, 214, 226, 72, 231, 254, 47, 54, 154, 232, 93, 76, 4, 41, 84, 228, 188, 210, 93, 163, 211, 181, 118,
            147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
            160, 209, 181, 140, 74, 150, 96, 248, 38, 191, 49, 248, 172, 163, 99, 167, 79, 223, 32, 215, 58, 177, 147, 143, 129, 151, 59, 99, 20, 145, 156, 145,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27, 87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
            6, 161, 216, 23, 165, 2, 5, 11, 104, 7, 145, 230, 206, 109, 184, 142, 30, 91, 113, 80, 246, 31, 198, 121, 10, 78, 180, 209, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, 197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        4,
            // compute budget - unit price
            10,
            0,
            9,
                3,
                16, 0, 0, 0, 0, 0, 0, 0,
            // system create account with seed
            8,
            3,
                1, 2, 1,
            124,
                3, 0, 0, 0,
                147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake initialize
            9,
            2,
                2, 3,
            116,
                0, 0, 0, 0,
                148, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake delegate
            9,
            6,
                2, 4, 5, 6, 7, 1,
            4,
                2, 0, 0, 0
    };
    process_message_body_and_sanity_check(message, sizeof(message), 14);
}

void test_process_message_body_stake_deactivate() {
    uint8_t message[] = {
        1, 1, 2,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            3,
            3,
                1, 2, 0,
            4,
                5, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 3);
}

void test_process_message_body_stake_set_lockup() {
    uint8_t message[] = {
        1, 1, 1,
        3,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            2,
            2,
                1, 0,
            55,
                6, 0, 0, 0,
                1,
                    1, 0, 0, 0, 0, 0, 0, 0,
                1,
                    2, 0, 0, 0, 0, 0, 0, 0,
                1,
                    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    };

    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

void test_process_message_body_stake_set_lockup_checked() {
    uint8_t message[] = {
        2, 1, 1,
        4,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1,
            3,
            3,
                2, 0, 1,
            22,
                12, 0, 0, 0,
                1,
                    1, 0, 0, 0, 0, 0, 0, 0,
                1,
                    2, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

// Using a nonce here to test worst case instruction usage as well
void test_process_message_body_stake_split_with_nonce_v1_1() {
    uint8_t message[] = {
        3, 1, 3,
        8,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        4,
            // system - advance nonce
            6,
            3,
                3, 5, 1,
            4,
                4, 0, 0, 0,
            // system - allocate
            6,
            1,
                1,
            12,
                8, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
            // system - assign
            6,
            1,
                1,
            36,
                1, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            7,
            3,
                4, 1, 2,
            12,
                3, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 7);
}

// Using a nonce here to test worst case instruction usage as well
void test_process_message_body_stake_split_with_nonce_v1_2() {
    uint8_t message[] = {
        3, 1, 3,
        8,
            10, 197, 71, 166, 84, 143, 238, 106, 60, 71, 210, 140, 50, 46, 5, 64, 197, 233, 184, 185, 240, 1, 189, 60, 85, 208, 255, 255, 23, 193, 128, 222,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            19, 144, 25, 80, 156, 114, 186, 66, 29, 241, 166, 151, 127, 235, 131, 211, 64, 194, 62, 195, 227, 161, 166, 82, 59, 204, 214, 44, 193, 158, 63, 169,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3,
            // system - advance nonce
            6,
            3,
                3, 5, 2,
            4,
                4, 0, 0, 0,
            // system - create account
            6,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            7,
            3,
                4, 1, 0,
            12,
                3, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 9);
}

void test_process_message_body_stake_split_with_seed_v1_1() {
    uint8_t message[] = {
        1, 1, 2,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            247, 157, 35, 131, 179, 105, 135, 105, 0, 178, 6, 62, 22, 251, 47, 102, 208, 237, 66, 72, 149, 5, 127, 149, 253, 28, 66, 250, 52, 173, 30, 105,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - allocate with seed
            3,
            2,
                1, 0,
            116,
                9, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                    200, 0, 0, 0, 0, 0, 0, 0,
                    6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 7);
}

void test_process_message_body_stake_split_with_seed_v1_1_nul_seed() {
    uint8_t message[] = {
        1, 1, 2,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            247, 157, 35, 131, 179, 105, 135, 105, 0, 178, 6, 62, 22, 251, 47, 102, 208, 237, 66, 72, 149, 5, 127, 149, 253, 28, 66, 250, 52, 173, 30, 105,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - allocate with seed
            3,
            2,
                1, 0,
            116,
                9, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 0, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                    200, 0, 0, 0, 0, 0, 0, 0,
                    6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    PrintConfig print_config = {0};
    Parser parser = { message, sizeof(message) };
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[0];

    print_config.expert_mode = true;
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) != 0);

    // Only the expert review shows the seed of the split destination
    print_config.expert_mode = false;
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == 0);
}

void test_process_message_body_stake_split_with_seed_v1_2() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            19, 144, 25, 80, 156, 114, 186, 66, 29, 241, 166, 151, 127, 235, 131, 211, 64, 194, 62, 195, 227, 161, 166, 82, 59, 204, 214, 44, 193, 158, 63, 169,
            10, 197, 71, 166, 84, 143, 238, 106, 60, 71, 210, 140, 50, 46, 5, 64, 197, 233, 184, 185, 240, 1, 189, 60, 85, 208, 255, 255, 23, 193, 128, 222,
            92, 85, 182, 94, 208, 4, 87, 44, 2, 143, 234, 65, 18, 230, 233, 103, 90, 98, 237, 101, 221, 207, 74, 86, 79, 234, 250, 9, 124, 242, 40, 212,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // system - create account with seed
        2,
        3,
            2, 1, 2,
        124,
            3, 0, 0, 0,
            10, 197, 71, 166, 84, 143, 238, 106, 60, 71, 210, 140, 50, 46, 5, 64, 197, 233, 184, 185, 240, 1, 189, 60, 85, 208, 255, 255, 23, 193, 128, 222,
            32, 0, 0, 0, 0, 0, 0, 0,
                115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                0, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        // stake - split
        4,
        3,
            0, 2, 1,
        12,
            3, 0, 0, 0,
            42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 9);
}

void test_process_message_body_stake_split_v1_2_funded() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        2,
            // system - create account
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0, 128, 213, 34, 0, 0, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189,
                254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 7);
}

void test_process_message_body_stake_split_v1_3() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        4,
            // system - transfer
            3,
            2,
                0, 1,
            12,
                2, 0, 0, 0, 64, 66, 15, 0, 0, 0, 0, 0,
            // system - allocate
            3,
            1,
                1,
            12,
                8, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0,
            // system - assign
            3,
            1,
                1,
            36,
                1, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192,
                0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 7);
}

void test_process_message_body_stake_split_with_seed_v1_3() {
    uint8_t message[] = {
        1, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        3,
            // system - transfer
            3,
            2,
                0, 1,
            12,
                2, 0, 0, 0, 64, 66, 15, 0, 0, 0, 0, 0,
            // system - allocate with seed
            3,
            2,
                1, 0,
            116,
                9, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 32, 0, 0, 0, 0, 0, 0, 0, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 200, 0, 0, 0, 0, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189,
                254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_sanity_check(message, sizeof(message), 9);
}

void test_process_message_body_stake_split_v1_3_transfer_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        4,
            // system - transfer
            3,
            2,
                0, 2,
            12,
                2, 0, 0, 0, 64, 66, 15, 0, 0, 0, 0, 0,
            // system - allocate
            3,
            1,
                1,
            12,
                8, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0,
            // system - assign
            3,
            1,
                1,
            36,
                1, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192,
                0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_stake_split_with_seed_v1_3_transfer_mismatch_fail() {
    uint8_t message[] = {
        1, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        3,
            // system - transfer
            3,
            2,
                0, 2,
            12,
                2, 0, 0, 0, 64, 66, 15, 0, 0, 0, 0, 0,
            // system - allocate with seed
            3,
            2,
                1, 0,
            116,
                9, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 32, 0, 0, 0, 0, 0, 0, 0, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 200, 0, 0, 0, 0, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189,
                254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_stake_split_v1_2_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        2,
            // system - create account
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

// The created account must be the one the split names, or the composite hides a deposit
void test_process_message_body_stake_split_v1_2_destination_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 2,
        6,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, // account the deposit really lands in
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        2,
            // system - create account, depositing 1 SOL in an account the split never names
            4,
            2,
                0, 3,
            52,
                0, 0, 0, 0, 0, 202, 154, 59, 0, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42,
                152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            5,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_stake_split_with_seed_v1_2_account_mismatch_fail() {
    uint8_t message[] = {
        1, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        2,
            // system - create account with seed
            3,
            2,
                0, 2,
            124,
                3, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 32, 0, 0, 0, 0, 0, 0, 0, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 0, 0, 0, 0, 0, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0, 6, 161, 216, 23,
                145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_stake_split_with_seed_v1_1_owner_mismatch_fail() {
    uint8_t message[] = {
        1, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        2,
            // system - allocate with seed
            3,
            2,
                1, 0,
            116,
                9, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 32, 0, 0, 0, 0, 0, 0, 0, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_stake_split_v1_1_allocate_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 3,
        7,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer and nonce authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, // nonce account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0, // sysvar recent blockhashes
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        4,
            // system - advance nonce
            4,
            3,
                3, 6, 0,
            4,
                4, 0, 0, 0,
            // system - allocate
            4,
            1,
                2,
            12,
                8, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0,
            // system - assign
            4,
            1,
                1,
            36,
                1, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192,
                0, 0, 0, 0,
            // stake - split
            5,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 3);
}

// The assigned account must be the one the split names, the allocate leg alone is not enough
void test_process_message_body_stake_split_v1_1_assign_account_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 3,
        7,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer and nonce authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, // nonce account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0, // sysvar recent blockhashes
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        4,
            // system - advance nonce
            4,
            3,
                3, 6, 0,
            4,
                4, 0, 0, 0,
            // system - allocate
            4,
            1,
                1,
            12,
                8, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0,
            // system - assign, handing the payer wallet to the Stake program
            4,
            1,
                0,
            36,
                1, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192,
                0, 0, 0, 0,
            // stake - split
            5,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 3);
}

// The split destination must be handed to the Stake program, not to an arbitrary one
void test_process_message_body_stake_split_v1_1_assign_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        3,
            // system - allocate, on the displayed destination
            3,
            1,
                1,
            12,
                8, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0,
            // system - assign, to an attacker program instead of the Stake program
            3,
            1,
                1,
            36,
                1, 0, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_stake_split_v1_1_destination_is_fee_payer_fail() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        3,
            // system - allocate
            3,
            1,
                0,
            12,
                8, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0,
            // system - assign
            3,
            1,
                0,
            36,
                1, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192,
                0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 0, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

// The split destination must not be the key that signs this request. The fee payer is a
// different account here, so only the signer clause of the bind can refuse this message
void test_process_message_body_stake_split_v1_1_destination_is_signer_fail() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        3,
            // system - allocate
            3,
            1,
                1,
            12,
                8, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0,
            // system - assign
            3,
            1,
                1,
            36,
                1, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192,
                0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    // The very same message is clear signed when the destination is somebody else's account
    process_message_body_and_sanity_check_for_signer(message, sizeof(message), 0, 5);
    process_message_body_and_expect_refusal_for_signer(message, sizeof(message), 1);
}

// The device does not check the seed derivation, so the seeded branches bind the destination
// like the branches without a seed. The fee payer is a different account in the three messages
// that follow, so only the signer clause of the bind can refuse them
void test_process_message_body_stake_split_with_seed_v1_1_destination_is_signer_fail() {
    uint8_t message[] = {
        1, 1, 2,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250, // payer, base and split authority
            247, 157, 35, 131, 179, 105, 135, 105, 0, 178, 6, 62, 22, 251, 47, 102, 208, 237, 66, 72, 149, 5, 127, 149, 253, 28, 66, 250, 52, 173, 30, 105, // split destination
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        2,
            // system - allocate with seed
            3,
            2,
                1, 0,
            116,
                9, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                    200, 0, 0, 0, 0, 0, 0, 0,
                    6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    // The very same message is clear signed when the destination is somebody else's account
    process_message_body_and_sanity_check_for_signer(message, sizeof(message), 0, 7);
    process_message_body_and_expect_refusal_for_signer(message, sizeof(message), 1);
}

void test_process_message_body_stake_split_with_seed_v1_2_destination_is_signer_fail() {
    uint8_t message[] = {
        2, 0, 2,
        5,
            19, 144, 25, 80, 156, 114, 186, 66, 29, 241, 166, 151, 127, 235, 131, 211, 64, 194, 62, 195, 227, 161, 166, 82, 59, 204, 214, 44, 193, 158, 63, 169, // payer and source stake account
            10, 197, 71, 166, 84, 143, 238, 106, 60, 71, 210, 140, 50, 46, 5, 64, 197, 233, 184, 185, 240, 1, 189, 60, 85, 208, 255, 255, 23, 193, 128, 222, // funder, base and split authority
            92, 85, 182, 94, 208, 4, 87, 44, 2, 143, 234, 65, 18, 230, 233, 103, 90, 98, 237, 101, 221, 207, 74, 86, 79, 234, 250, 9, 124, 242, 40, 212, // split destination
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        2,
            // system - create account with seed
            3,
            2,
                1, 2,
            124,
                3, 0, 0, 0,
                10, 197, 71, 166, 84, 143, 238, 106, 60, 71, 210, 140, 50, 46, 5, 64, 197, 233, 184, 185, 240, 1, 189, 60, 85, 208, 255, 255, 23, 193, 128, 222,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                    0, 0, 0, 0, 0, 0, 0, 0,
                    200, 0, 0, 0, 0, 0, 0, 0,
                    6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                0, 2, 1,
            12,
                3, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0
    };

    // The very same message is clear signed when the destination is somebody else's account
    process_message_body_and_sanity_check_for_signer(message, sizeof(message), 0, 9);
    process_message_body_and_expect_refusal_for_signer(message, sizeof(message), 2);
}

void test_process_message_body_stake_split_with_seed_v1_3_destination_is_signer_fail() {
    uint8_t message[] = {
        1, 0, 2,
        5,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // payer, funder, base and split authority
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // split destination
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // source stake account
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // system program
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0, // stake program
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // blockhash
        3,
            // system - transfer
            3,
            2,
                0, 1,
            12,
                2, 0, 0, 0, 64, 66, 15, 0, 0, 0, 0, 0,
            // system - allocate with seed
            3,
            2,
                1, 0,
            116,
                9, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 32, 0, 0, 0, 0, 0, 0, 0, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 200, 0, 0, 0, 0, 0, 0, 0, 6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189,
                254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // stake - split
            4,
            3,
                2, 1, 0,
            12,
                3, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0
    };

    // The very same message is clear signed when the destination is somebody else's account
    process_message_body_and_sanity_check_for_signer(message, sizeof(message), 0, 9);
    process_message_body_and_expect_refusal_for_signer(message, sizeof(message), 1);
}

// The created account must be handed to the program that initializes it
void test_process_message_body_create_stake_account_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake - initialize
            4,
            2,
                1, 2,
            116,
                0, 0, 0, 0,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_create_stake_account_with_seed_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 1, 4,
        8,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            247, 157, 35, 131, 179, 105, 135, 105, 0, 178, 6, 62, 22, 251, 47, 102, 208, 237, 66, 72, 149, 5, 127, 149, 253, 28, 66, 250, 52, 173, 30, 105,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3,
            // system - advance nonce
            6,
            3,
                2, 4, 1,
            4,
                4, 0, 0, 0,
            // system - create account with seed
            6,
            2,
                0, 3,
            124,
                3, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake - initialize
            7,
            2,
                3, 5,
            116,
                0, 0, 0, 0,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 3);
}

void test_process_message_body_create_stake_account_and_delegate_owner_mismatch_fail() {
    uint8_t message[] = {
        3, 1, 7,
        10,
            226, 227, 159, 49, 174, 54, 249, 204, 163, 243, 214, 226, 72, 231, 254, 47, 54, 154, 232, 93, 76, 4, 41, 84, 228, 188, 210, 93, 163, 211, 181, 118,
            147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27, 87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
            6, 161, 216, 23, 165, 2, 5, 11, 104, 7, 145, 230, 206, 109, 184, 142, 30, 91, 113, 80, 246, 31, 198, 121, 10, 78, 180, 209, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3,
            // system create account
            8,
            2,
                1, 0,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake initialize
            9,
            2,
                0, 3,
            116,
                0, 0, 0, 0,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake delegate
            9,
            6,
                0, 4, 5, 6, 7, 2,
            4,
                2, 0, 0, 0
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_create_stake_account_with_seed_and_delegate_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 7,
        10,
            226, 227, 159, 49, 174, 54, 249, 204, 163, 243, 214, 226, 72, 231, 254, 47, 54, 154, 232, 93, 76, 4, 41, 84, 228, 188, 210, 93, 163, 211, 181, 118,
            147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
            160, 209, 181, 140, 74, 150, 96, 248, 38, 191, 49, 248, 172, 163, 99, 167, 79, 223, 32, 215, 58, 177, 147, 143, 129, 151, 59, 99, 20, 145, 156, 145,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            6, 167, 213, 23, 25, 53, 132, 208, 254, 237, 155, 179, 67, 29, 19, 32, 107, 229, 68, 40, 27, 87, 184, 86, 108, 197, 55, 95, 244, 0, 0, 0,
            6, 161, 216, 23, 165, 2, 5, 11, 104, 7, 145, 230, 206, 109, 184, 142, 30, 91, 113, 80, 246, 31, 198, 121, 10, 78, 180, 209, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3,
            // system create account with seed
            8,
            3,
                1, 2, 1,
            124,
                3, 0, 0, 0,
                147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                200, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake initialize
            9,
            2,
                2, 3,
            116,
                0, 0, 0, 0,
                148, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                147, 11, 169, 119, 49, 240, 218, 2, 64, 0, 238, 67, 133, 163, 239, 139, 225, 13, 87, 18, 112, 254, 144, 118, 171, 151, 140, 122, 64, 17, 230, 66,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // stake delegate
            9,
            6,
                2, 4, 5, 6, 7, 1,
            4,
                2, 0, 0, 0
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_create_nonce_account_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account
            4,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                80, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // system - initialize nonce
            4,
            3,
                1, 2, 3,
            36,
                6, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_create_nonce_account_with_seed_owner_mismatch_fail() {
    uint8_t message[] = {
        1, 0, 3,
        5,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            133, 66, 139, 176, 93, 124, 142, 23, 153, 82, 31, 46, 236, 244, 156, 121, 7, 225, 187, 61, 33, 34, 179, 138, 134, 108, 157, 56, 213, 162, 32, 68,
            6, 167, 213, 23, 25, 44, 86, 142, 224, 138, 132, 95, 115, 210, 151, 136, 207, 3, 92, 49, 69, 178, 26, 179, 68, 216, 6, 46, 169, 64, 0, 0,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account with seed
            4,
            2,
                0, 1,
            124,
                3, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                80, 0, 0, 0, 0, 0, 0, 0,
                6, 161, 216, 23, 145, 55, 84, 42, 152, 52, 55, 189, 254, 42, 122, 178, 85, 127, 83, 92, 138, 120, 114, 43, 104, 164, 157, 192, 0, 0, 0, 0,
            // system - initialize nonce
            4,
            3,
                1, 2, 3,
            36,
                6, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_create_vote_account_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 4,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            112, 173, 25, 161, 89, 143, 220, 223, 128, 33, 149, 41, 12, 152, 202, 202, 203, 163, 182, 246, 158, 15, 22, 77, 171, 71, 63, 249, 10, 117, 172, 52,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account
            4,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                42, 0, 0, 0, 0, 0, 0, 0,
                147, 14, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // vote - initialize
            5,
            3,
                1, 2, 3,
            101,
                0, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                50
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_create_vote_account_with_seed_owner_mismatch_fail() {
    uint8_t message[] = {
        1, 0, 4,
        6,
            18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
            228, 28, 89, 247, 92, 128, 175, 120, 101, 30, 55, 24, 60, 143, 49, 55, 57, 67, 79, 63, 90, 198, 149, 232, 85, 165, 148, 141, 164, 223, 110, 211,
            6, 167, 213, 23, 25, 44, 92, 81, 33, 140, 201, 76, 61, 74, 241, 127, 88, 218, 238, 8, 155, 161, 253, 68, 227, 219, 217, 138, 0, 0, 0, 0,
            6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            7, 97, 72, 29, 53, 116, 116, 187, 124, 77, 118, 36, 235, 211, 189, 179, 216, 53, 94, 115, 209, 16, 67, 252, 13, 163, 83, 128, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        2,
            // system - create account with seed
            4,
            2,
                0, 1,
            124,
                3, 0, 0, 0,
                18, 67, 85, 168, 124, 173, 88, 142, 77, 171, 80, 178, 8, 218, 230, 68, 85, 231, 39, 54, 184, 42, 162, 85, 172, 139, 54, 173, 194, 7, 64, 250,
                32, 0, 0, 0, 0, 0, 0, 0,
                    115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100, 115, 101, 101, 100,
                42, 0, 0, 0, 0, 0, 0, 0,
                147, 14, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            // vote - initialize
            5,
            3,
                1, 2, 3,
            101,
                0, 0, 0, 0,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
                3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                50
    };

    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_stake_merge() {
    uint8_t message[] = {
        0x01, 0x00, 0x03,
        0x06,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40,
                0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xa7, 0xd5, 0x17, 0x18, 0xc7, 0x74, 0xc9, 0x28, 0x56, 0x63, 0x98, 0x69, 0x1d, 0x5e, 0xb6,
                0x8b, 0x5e, 0xb8, 0xa3, 0x9b, 0x4b, 0x6d, 0x5c, 0x73, 0x55, 0x5b, 0x21, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xa7, 0xd5, 0x17, 0x19, 0x35, 0x84, 0xd0, 0xfe, 0xed, 0x9b, 0xb3, 0x43, 0x1d, 0x13, 0x20,
                0x6b, 0xe5, 0x44, 0x28, 0x1b, 0x57, 0xb8, 0x56, 0x6c, 0xc5, 0x37, 0x5f, 0xf4, 0x00, 0x00, 0x00,
            0x06, 0xa1, 0xd8, 0x17, 0x91, 0x37, 0x54, 0x2a, 0x98, 0x34, 0x37, 0xbd, 0xfe, 0x2a, 0x7a, 0xb2,
                0x55, 0x7f, 0x53, 0x5c, 0x8a, 0x78, 0x72, 0x2b, 0x68, 0xa4, 0x9d, 0xc0, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
            // stake - merge
            0x05,
            0x05,
                0x01, 0x02, 0x03, 0x04, 0x00,
            0x04,
                0x07, 0x00, 0x00, 0x00,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

#define BLOCKHASH       BYTES32_BS58_1
#define MINT_ACCOUNT    BYTES32_BS58_2
#define TOKEN_ACCOUNT   BYTES32_BS58_3
#define OWNER_ACCOUNT   BYTES32_BS58_4
#define MULTISIG_ACCOUNT    OWNER_ACCOUNT
#define SIGNER1         BYTES32_BS58_5
#define SIGNER2         BYTES32_BS58_6
#define SIGNER3         BYTES32_BS58_7
#define DEST_ACCOUNT    BYTES32_BS58_8
#define DELEGATE        DEST_ACCOUNT
#define NEW_OWNER       DEST_ACCOUNT

void test_process_message_body_spl_token_create_token() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            OWNER_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        2,
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                88, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_SPL_TOKEN,
            4,
            2,
                1, 2,
            35,
                0,
                9,
                OWNER_ACCOUNT,
                0
    };
    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

void test_process_message_body_spl_token_2022_create_token() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            OWNER_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN_2022,
        BLOCKHASH,
        2,
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                88, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_SPL_TOKEN_2022,
            4,
            2,
                1, 2,
            35,
                0,
                9,
                OWNER_ACCOUNT,
                0
    };
    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

void test_process_message_body_spl_token_create_token_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            OWNER_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        2,
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                88, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_SPL_TOKEN_2022,
            4,
            2,
                1, 2,
            35,
                0,
                9,
                OWNER_ACCOUNT,
                0
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_2022_create_token_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            OWNER_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN_2022,
        BLOCKHASH,
        2,
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                88, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_SPL_TOKEN,
            4,
            2,
                1, 2,
            35,
                0,
                9,
                OWNER_ACCOUNT,
                0
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_create_token_foreign_owner_fail() {
    uint8_t message[] = {
        2, 0, 3,
        5,
            OWNER_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        2,
            3,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                88, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_STAKE,
            4,
            2,
                1, 2,
            35,
                0,
                9,
                OWNER_ACCOUNT,
                0
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_create_account() {
    uint8_t message[] = {
        0x02, 0x00, 0x03,
        0x06,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        0x02,
            // SystemCreateAccount
            0x04,
            0x02,
                0x00, 0x01,
            0x34,
                0x00, 0x00, 0x00, 0x00,
                0x80, 0x56, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                PROGRAM_ID_SPL_TOKEN,
            // SplTokenInitializeAccount
            0x05,
            0x04,
                0x01, 0x02, 0x00, 0x03,
            0x01,
                0x01,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

void test_process_message_body_spl_token_create_account2() {
    uint8_t message[] = {
        0x02, 0x00, 0x04,
        0x06,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        0x02,
            // SystemCreateAccount
            0x04,
            0x02,
                0x00, 0x01,
            0x34,
                0x00, 0x00, 0x00, 0x00,
                0x80, 0x56, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                PROGRAM_ID_SPL_TOKEN,
            // SplTokenInitializeAccount
            0x05,
            0x03,
                0x01, 0x02, 0x00,
            0x21,
                0x10,
                OWNER_ACCOUNT,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

void test_process_message_body_spl_token_2022_create_account() {
    uint8_t message[] = {
        0x02, 0x00, 0x03,
        0x06,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN_2022,
        BLOCKHASH,
        0x02,
            // SystemCreateAccount
            0x04,
            0x02,
                0x00, 0x01,
            0x34,
                0x00, 0x00, 0x00, 0x00,
                0x80, 0x56, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                PROGRAM_ID_SPL_TOKEN_2022,
            // SplTokenInitializeAccount
            0x05,
            0x04,
                0x01, 0x02, 0x00, 0x03,
            0x01,
                0x01,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

void test_process_message_body_spl_token_create_account_owner_mismatch_fail() {
    uint8_t message[] = {
        0x02, 0x00, 0x03,
        0x06,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        0x02,
            // SystemCreateAccount
            0x04,
            0x02,
                0x00, 0x01,
            0x34,
                0x00, 0x00, 0x00, 0x00,
                0x80, 0x56, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                PROGRAM_ID_SPL_TOKEN_2022,
            // SplTokenInitializeAccount
            0x05,
            0x04,
                0x01, 0x02, 0x00, 0x03,
            0x01,
                0x01,
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_2022_create_account_owner_mismatch_fail() {
    uint8_t message[] = {
        0x02, 0x00, 0x03,
        0x06,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN_2022,
        BLOCKHASH,
        0x02,
            // SystemCreateAccount
            0x04,
            0x02,
                0x00, 0x01,
            0x34,
                0x00, 0x00, 0x00, 0x00,
                0x80, 0x56, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                PROGRAM_ID_SPL_TOKEN,
            // SplTokenInitializeAccount
            0x05,
            0x04,
                0x01, 0x02, 0x00, 0x03,
            0x01,
                0x01,
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_create_account_foreign_owner_fail() {
    uint8_t message[] = {
        0x02, 0x00, 0x03,
        0x06,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        0x02,
            // SystemCreateAccount
            0x04,
            0x02,
                0x00, 0x01,
            0x34,
                0x00, 0x00, 0x00, 0x00,
                0x80, 0x56, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                PROGRAM_ID_STAKE,
            // SplTokenInitializeAccount
            0x05,
            0x04,
                0x01, 0x02, 0x00, 0x03,
            0x01,
                0x01,
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_create_multisig() {
    uint8_t message[] = {
        2, 0, 5,
        8,
            OWNER_ACCOUNT,
            MULTISIG_ACCOUNT,
            SIGNER1,
            SIGNER2,
            SIGNER3,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        2,
            // SystemCreateAccount
            6,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                40, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_SPL_TOKEN,
            // SplTokenInitializeMultisig
            7,
            5,
                1, 5, 2, 3, 4,
            2,
                2,
                2
    };
    process_message_body_and_sanity_check(message, sizeof(message), 8);
}

void test_process_message_body_spl_token_2022_create_multisig() {
    uint8_t message[] = {
        2, 0, 5,
        8,
            OWNER_ACCOUNT,
            MULTISIG_ACCOUNT,
            SIGNER1,
            SIGNER2,
            SIGNER3,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN_2022,
        BLOCKHASH,
        2,
            // SystemCreateAccount
            6,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                40, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_SPL_TOKEN_2022,
            // SplTokenInitializeMultisig
            7,
            5,
                1, 5, 2, 3, 4,
            2,
                2,
                2
    };
    process_message_body_and_sanity_check(message, sizeof(message), 8);
}

void test_process_message_body_spl_token_create_multisig_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 5,
        8,
            OWNER_ACCOUNT,
            MULTISIG_ACCOUNT,
            SIGNER1,
            SIGNER2,
            SIGNER3,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        2,
            // SystemCreateAccount
            6,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                40, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_SPL_TOKEN_2022,
            // SplTokenInitializeMultisig
            7,
            5,
                1, 5, 2, 3, 4,
            2,
                2,
                2
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_2022_create_multisig_owner_mismatch_fail() {
    uint8_t message[] = {
        2, 0, 5,
        8,
            OWNER_ACCOUNT,
            MULTISIG_ACCOUNT,
            SIGNER1,
            SIGNER2,
            SIGNER3,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN_2022,
        BLOCKHASH,
        2,
            // SystemCreateAccount
            6,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                40, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_SPL_TOKEN,
            // SplTokenInitializeMultisig
            7,
            5,
                1, 5, 2, 3, 4,
            2,
                2,
                2
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_create_multisig_foreign_owner_fail() {
    uint8_t message[] = {
        2, 0, 5,
        8,
            OWNER_ACCOUNT,
            MULTISIG_ACCOUNT,
            SIGNER1,
            SIGNER2,
            SIGNER3,
            SYSVAR_RENT,
            PROGRAM_ID_SYSTEM,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        2,
            // SystemCreateAccount
            6,
            2,
                0, 1,
            52,
                0, 0, 0, 0,
                245, 1, 0, 0, 0, 0, 0, 0,
                40, 0, 0, 0, 0, 0, 0, 0,
                PROGRAM_ID_STAKE,
            // SplTokenInitializeMultisig
            7,
            5,
                1, 5, 2, 3, 4,
            2,
                2,
                2
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_token_transfer() {
    uint8_t message[] = {
        1, 0, 2,
        5,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            DEST_ACCOUNT,
            MINT_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        1,
            4,
            4,
                1, 3, 2, 0,
            10,
                12,
                42, 0, 0, 0, 0, 0, 0, 0,
                9
    };
    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

static const uint8_t G_spl_token_transfer_message[] = {
    1, 0, 2,
    5,
        OWNER_ACCOUNT,
        TOKEN_ACCOUNT,
        DEST_ACCOUNT,
        MINT_ACCOUNT,
        PROGRAM_ID_SPL_TOKEN,
    BLOCKHASH,
    1,
        4,
        4,
            1, 3, 2, 0,
        10,
            12,
            42, 0, 0, 0, 0, 0, 0, 0,
            9
};
#define SPL_TOKEN_TRANSFER_DESTINATION_INDEX 2

void test_process_message_body_spl_token_transfer_owner_with_token_account_alternate() {
    PrintConfig print_config;
    process_message_body_with_destination_config(G_spl_token_transfer_message,
                                                 sizeof(G_spl_token_transfer_message),
                                                 false,
                                                 false,
                                                 &print_config);
    assert_summary_item_with_alternate(
        "To",
        &G_mock_trusted_owner,
        "Token account",
        &print_config.header.pubkeys[SPL_TOKEN_TRANSFER_DESTINATION_INDEX]);
    assert(count_summary_items_with_title(TRANSFER_DESTINATION_ACCOUNT_TITLE) == 0);
}

void test_process_message_body_spl_token_transfer_token_account_with_owner_alternate() {
    PrintConfig print_config;
    process_message_body_with_destination_config(G_spl_token_transfer_message,
                                                 sizeof(G_spl_token_transfer_message),
                                                 true,
                                                 false,
                                                 &print_config);
    assert_summary_item_with_alternate(
        TRANSFER_DESTINATION_ACCOUNT_TITLE,
        &print_config.header.pubkeys[SPL_TOKEN_TRANSFER_DESTINATION_INDEX],
        "Account owner",
        &G_mock_trusted_owner);
    assert(count_summary_items_with_title("To") == 0);
}

// The swap flow compares each destination address with Exchange, so they stay two items
void test_process_message_body_spl_token_transfer_full_print_has_no_alternate() {
    PrintConfig print_config;
    process_message_body_with_destination_config(G_spl_token_transfer_message,
                                                 sizeof(G_spl_token_transfer_message),
                                                 false,
                                                 true,
                                                 &print_config);
    assert(count_summary_items_with_title("To") == 1);
    assert(count_summary_items_with_title(TRANSFER_DESTINATION_ACCOUNT_TITLE) == 1);
    assert(count_summary_items_with_alternate() == 0);
}

void test_process_message_body_spl_token_transfer_without_trusted_name_unknown_owner() {
    G_mock_trusted_info_received = false;
    assert_destination_owner_unknown(G_spl_token_transfer_message,
                                     sizeof(G_spl_token_transfer_message),
                                     SPL_TOKEN_TRANSFER_DESTINATION_INDEX);
    G_mock_trusted_info_received = true;
}

void test_process_message_body_spl_token_transfer_with_trusted_name_has_no_unknown_owner_warning() {
    PrintConfig print_config;
    process_message_body_with_destination_config(G_spl_token_transfer_message,
                                                 sizeof(G_spl_token_transfer_message),
                                                 false,
                                                 false,
                                                 &print_config);
    assert(!transaction_summary_has_unknown_owner_warning());
    assert(count_summary_items_with_title("To (wallet)") == 0);
}

void test_process_message_body_spl_token_approve() {
    uint8_t message[] = {
        1, 0, 2,
        5,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            DEST_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        1,
            4,
            4,
                1, 2, 3, 0,
            10,
                13,
                42, 0, 0, 0, 0, 0, 0, 0,
                9
    };
    process_message_body_and_sanity_check(message, sizeof(message), 6);
}

void test_process_message_body_spl_token_revoke() {
    uint8_t message[] = {
        1, 0, 2,
        3,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        1,
            2,
            2,
                1, 0,
            1,
                5
    };
    process_message_body_and_sanity_check(message, sizeof(message), 3);
}

void test_process_message_body_spl_token_set_authority() {
    uint8_t message[] = {
        1, 0, 1,
        3,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        1,
            2,
            2,
                1, 0,
            35,
                6,
                2,
                1,
                    NEW_OWNER
    };
    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_spl_token_mint_to() {
    uint8_t message[] = {
        1, 0, 0,
        4,
            OWNER_ACCOUNT,
            MINT_ACCOUNT,
            TOKEN_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        1,
            3,
            3,
                1, 2, 0,
            10,
                14,
                42, 0, 0, 0, 0, 0, 0, 0,
                9
    };
    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_spl_token_burn() {
    uint8_t message[] = {
        1, 0, 0,
        4,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        1,
            3,
            3,
                1, 2, 0,
            10,
                15,
                42, 0, 0, 0, 0, 0, 0, 0,
                9
    };
    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

void test_process_message_body_spl_token_close_account() {
    uint8_t message[] = {
        0x01, 0x00, 0x01,
        0x03,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        0x01,
            // SplTokenCloseAccount
            0x02,
            0x03,
                0x01, 0x00, 0x00,
            0x01,
                0x09,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_spl_token_freeze_account() {
    uint8_t message[] = {
        1, 0, 2,
        4,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        1,
            3,
            3,
                1, 2, 0,
            1,
                10
    };
    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_spl_token_thaw_account() {
    uint8_t message[] = {
        1, 0, 2,
        4,
            OWNER_ACCOUNT,
            TOKEN_ACCOUNT,
            MINT_ACCOUNT,
            PROGRAM_ID_SPL_TOKEN,
        BLOCKHASH,
        1,
            3,
            3,
                1, 2, 0,
            1,
                11
    };
    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

void test_process_message_body_spl_associated_token_create() {
    uint8_t message[] = {
        0x01, 0x00, 0x05,
        0x06,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
            // SPL Associated Token Account -- Create
            0x05,
            0x06,
                0x00, 0x01, 0x00, 0x02, 0x03, 0x04,
            0x00,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

// ATA Create with explicit discriminator byte 0x00
void test_process_message_body_spl_associated_token_create_explicit() {
    uint8_t message[] = {
        0x01, 0x00, 0x05,
        0x06,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
            0x05,
            0x06,
                0x00, 0x01, 0x00, 0x02, 0x03, 0x04,
            0x01,
                0x00,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

// ATA CreateIdempotent (discriminator 0x01)
void test_process_message_body_spl_associated_token_create_idempotent() {
    uint8_t message[] = {
        0x01, 0x00, 0x05,
        0x06,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
            0x05,
            0x06,
                0x00, 0x01, 0x00, 0x02, 0x03, 0x04,
            0x01,
                0x01,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

// ATA RecoverNested (discriminator 0x02) must be rejected
void test_process_message_body_spl_associated_token_recover_nested_fail() {
    uint8_t message[] = {
        0x01, 0x00, 0x05,
        0x06,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
            0x05,
            0x06,
                0x00, 0x01, 0x00, 0x02, 0x03, 0x04,
            0x01,
                0x02,
    };
    PrintConfig print_config = {0};
    Parser parser = { message, sizeof(message) };
    assert(parse_message_header(&parser, &print_config.header) == 0);
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == -1);
}

// ATA instruction with trailing data must be rejected
void test_process_message_body_spl_associated_token_trailing_data_fail() {
    uint8_t message[] = {
        0x01, 0x00, 0x05,
        0x06,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
            0x05,
            0x06,
                0x00, 0x01, 0x00, 0x02, 0x03, 0x04,
            0x02,
                0x00, 0x00,
    };
    PrintConfig print_config = {0};
    Parser parser = { message, sizeof(message) };
    assert(parse_message_header(&parser, &print_config.header) == 0);
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == -1);
}

// old version of ata create that accessed the rent sysvar via account load
void test_process_message_body_spl_associated_token_create_deprecated() {
    uint8_t message[] = {
        0x01, 0x00, 0x05,
        0x07,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x5c, 0x51, 0x21, 0x8c, 0xc9, 0x4c, 0x3d, 0x4a, 0xf1, 0x7f, 0x58, 0xda, 0xee, 0x08, 0x9b, 0xa1, 0xfd, 0x44, 0xe3, 0xdb, 0xd9, 0x8a, 0x00, 0x00, 0x00, 0x00,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
            // SPL Associated Token Account -- Create
            0x06,
            0x07,
                0x00, 0x01, 0x00, 0x02, 0x03, 0x04, 0x05,
            0x00,
    };
    process_message_body_and_sanity_check(message, sizeof(message), 5);
}

static const uint8_t G_ata_create_with_transfer_message[] = {
        0x02, 0x00, 0x05,
        0x09,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x48, 0xc9, 0xf2, 0x50, 0xac, 0xb4, 0xe8, 0xfe, 0x45, 0x0a, 0x51, 0xe1, 0x9d, 0x74, 0x9a, 0xee, 0x98, 0x66, 0x51, 0x19, 0x55, 0x43, 0xb4, 0xe6, 0x0d, 0x52, 0x26, 0x61, 0xed, 0x62, 0x71, 0x26,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x5c, 0x51, 0x21, 0x8c, 0xc9, 0x4c, 0x3d, 0x4a, 0xf1, 0x7f, 0x58, 0xda, 0xee, 0x08, 0x9b, 0xa1, 0xfd, 0x44, 0xe3, 0xdb, 0xd9, 0x8a, 0x00, 0x00, 0x00, 0x00,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
            0x08,
            0x07,
                0x01, 0x03, 0x00, 0x04, 0x05, 0x06, 0x07,
            0x00,

            0x06,
            0x04,
                0x02, 0x04, 0x03, 0x00,
            0x0a,
                0x0c,
                0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x09
};

void test_process_message_body_spl_associated_token_create_with_transfer() {
    process_message_body_and_sanity_check(G_ata_create_with_transfer_message,
                                          sizeof(G_ata_create_with_transfer_message),
                                          9);

    // The rent of the created account is named as such, and it is not counted as a fee
    assert_summary_item_shows("Funded with min", "0.00203928 SOL");
    assert(count_summary_items_with_title("Max priority fees") == 0);
}

// A message may create the account it sends from rather than the one it sends to
static const uint8_t G_ata_create_source_with_transfer_message[] = {
        0x02, 0x00, 0x05,
        0x09,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x48, 0xc9, 0xf2, 0x50, 0xac, 0xb4, 0xe8, 0xfe, 0x45, 0x0a, 0x51, 0xe1, 0x9d, 0x74, 0x9a, 0xee, 0x98, 0x66, 0x51, 0x19, 0x55, 0x43, 0xb4, 0xe6, 0x0d, 0x52, 0x26, 0x61, 0xed, 0x62, 0x71, 0x26,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x5c, 0x51, 0x21, 0x8c, 0xc9, 0x4c, 0x3d, 0x4a, 0xf1, 0x7f, 0x58, 0xda, 0xee, 0x08, 0x9b, 0xa1, 0xfd, 0x44, 0xe3, 0xdb, 0xd9, 0x8a, 0x00, 0x00, 0x00, 0x00,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
            // SPL ATA create
            0x08,
            0x07,
                0x01, 0x02, 0x00, 0x04, 0x05, 0x06, 0x07,
            0x00,
            // SPL Token transfer checked
            0x06,
            0x04,
                0x02, 0x04, 0x03, 0x00,
            0x0a,
                0x0c,
                0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x09
};

void test_process_message_body_spl_associated_token_create_source_account_with_transfer() {
    process_message_body_and_sanity_check(G_ata_create_source_with_transfer_message,
                                          sizeof(G_ata_create_source_with_transfer_message),
                                          9);
}

// The created account binds the destination to its owner when no trusted name is received
void test_process_message_body_spl_associated_token_create_with_transfer_without_trusted_name() {
    G_mock_trusted_info_received = false;
    process_message_body_and_sanity_check(G_ata_create_with_transfer_message,
                                          sizeof(G_ata_create_with_transfer_message),
                                          9);
    assert_summary_item_shows("To", "j3Z2xMf..qivNnDT");
    G_mock_trusted_info_received = true;
}

#define ATA_CREATE_WITH_TRANSFER_OWNER_INDEX       0
#define ATA_CREATE_WITH_TRANSFER_DESTINATION_INDEX 3

void test_process_message_body_spl_associated_token_create_with_transfer_owner_alternates() {
    PrintConfig print_config;
    G_mock_trusted_info_received = false;

    process_message_body_with_destination_config(G_ata_create_with_transfer_message,
                                                 sizeof(G_ata_create_with_transfer_message),
                                                 false,
                                                 false,
                                                 &print_config);
    assert_summary_item_with_alternate(
        "To",
        &print_config.header.pubkeys[ATA_CREATE_WITH_TRANSFER_OWNER_INDEX],
        "Token account",
        &print_config.header.pubkeys[ATA_CREATE_WITH_TRANSFER_DESTINATION_INDEX]);

    process_message_body_with_destination_config(G_ata_create_with_transfer_message,
                                                 sizeof(G_ata_create_with_transfer_message),
                                                 true,
                                                 false,
                                                 &print_config);
    assert_summary_item_with_alternate(
        TRANSFER_DESTINATION_ACCOUNT_TITLE,
        &print_config.header.pubkeys[ATA_CREATE_WITH_TRANSFER_DESTINATION_INDEX],
        "Account owner",
        &print_config.header.pubkeys[ATA_CREATE_WITH_TRANSFER_OWNER_INDEX]);

    G_mock_trusted_info_received = true;
}

#define ATA_CREATE_SOURCE_WITH_TRANSFER_DESTINATION_INDEX 3

// The created account is the source, so it does not give the owner of the destination
void test_process_message_body_spl_associated_token_create_source_with_transfer_without_trusted_name_unknown_owner() {
    G_mock_trusted_info_received = false;
    assert_destination_owner_unknown(G_ata_create_source_with_transfer_message,
                                     sizeof(G_ata_create_source_with_transfer_message),
                                     ATA_CREATE_SOURCE_WITH_TRANSFER_DESTINATION_INDEX);
    G_mock_trusted_info_received = true;
}

void test_process_message_body_spl_associated_token_create_with_transfer_ata_mismatch_fail() {
    G_mock_trusted_info_received = false;
    G_mock_associated_token_address_valid = false;
    process_message_body_and_expect_refusal(G_ata_create_with_transfer_message,
                                            sizeof(G_ata_create_with_transfer_message));
    G_mock_associated_token_address_valid = true;
    G_mock_trusted_info_received = true;
}

void test_process_message_body_spl_associated_token_create_with_transfer_mint_mismatch_fail() {
    uint8_t message[] = {
        0x02, 0x00, 0x05,
        0x09,
            0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
            0x48, 0xc9, 0xf2, 0x50, 0xac, 0xb4, 0xe8, 0xfe, 0x45, 0x0a, 0x51, 0xe1, 0x9d, 0x74, 0x9a, 0xee, 0x98, 0x66, 0x51, 0x19, 0x55, 0x43, 0xb4, 0xe6, 0x0d, 0x52, 0x26, 0x61, 0xed, 0x62, 0x71, 0x26,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
            0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x5c, 0x51, 0x21, 0x8c, 0xc9, 0x4c, 0x3d, 0x4a, 0xf1, 0x7f, 0x58, 0xda, 0xee, 0x08, 0x9b, 0xa1, 0xfd, 0x44, 0xe3, 0xdb, 0xd9, 0x8a, 0x00, 0x00, 0x00, 0x00,
            0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
            // SPL ATA create
            0x08,
            0x07,
                0x01, 0x03, 0x00, 0x01, 0x05, 0x06, 0x07,
            0x00,
            // SPL Token transfer checked
            0x06,
            0x04,
                0x02, 0x04, 0x03, 0x00,
            0x0a,
                0x0c,
                0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x09
    };
    process_message_body_and_expect_refusal_without_leak(message, sizeof(message), 1);
}

void test_process_message_body_spl_associated_token_create_with_transfer_and_assert_owner() {
    uint8_t message[] = {
            0x01, 0x00, 0x07,
            0x0a,
                0x0a, 0xc5, 0x47, 0xa6, 0x54, 0x8f, 0xee, 0x6a, 0x3c, 0x47, 0xd2, 0x8c, 0x32, 0x2e, 0x05, 0x40, 0xc5, 0xe9, 0xb8, 0xb9, 0xf0, 0x01, 0xbd, 0x3c, 0x55, 0xd0, 0xff, 0xff, 0x17, 0xc1, 0x80, 0xde,
                0x48, 0xc9, 0xf2, 0x50, 0xac, 0xb4, 0xe8, 0xfe, 0x45, 0x0a, 0x51, 0xe1, 0x9d, 0x74, 0x9a, 0xee, 0x98, 0x66, 0x51, 0x19, 0x55, 0x43, 0xb4, 0xe6, 0x0d, 0x52, 0x26, 0x61, 0xed, 0x62, 0x71, 0x26,
                0x1d, 0x30, 0x63, 0xde, 0x69, 0x0b, 0xcd, 0xbe, 0x38, 0xec, 0x74, 0x44, 0x99, 0x23, 0x20, 0x25, 0xc1, 0xad, 0x64, 0x92, 0x6e, 0xd5, 0x6c, 0x69, 0xa5, 0xe3, 0x10, 0x34, 0x41, 0x19, 0xcb, 0x57,
                0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
                0x06, 0xa7, 0xd5, 0x17, 0x19, 0x2c, 0x5c, 0x51, 0x21, 0x8c, 0xc9, 0x4c, 0x3d, 0x4a, 0xf1, 0x7f, 0x58, 0xda, 0xee, 0x08, 0x9b, 0xa1, 0xfd, 0x44, 0xe3, 0xdb, 0xd9, 0x8a, 0x00, 0x00, 0x00, 0x00,
                0x31, 0xca, 0xdc, 0xe2, 0xaa, 0x36, 0xec, 0x04, 0x60, 0x46, 0x83, 0xea, 0xa6, 0xf1, 0x36, 0x2c, 0x32, 0x9e, 0x11, 0x91, 0x04, 0x28, 0x42, 0xa0, 0x4e, 0x09, 0xb8, 0x2b, 0x75, 0x9f, 0xb3, 0x24,
                0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03,
                // Serum Assert Owner check
                0x08,
                0x01,
                    0x03,
                0x20,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                // SPL ATA create
                0x09,
                0x07,
                    0x00, 0x01, 0x03, 0x04, 0x05, 0x06, 0x07,
                0x00,
                // SPL Token transfer checked
                0x06,
                0x04,
                    0x02, 0x04, 0x01, 0x00,
                0x0a,
                    0x0c,
                    0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x09
    };
    process_message_body_and_sanity_check(message, sizeof(message), 9);
}

/* clang-format on */

#define TEST_PAYER                                                                                \
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,     \
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, \
        0x11, 0x11
#define TEST_RECIPIENT                                                                            \
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,     \
        0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, \
        0x22, 0x22
#define TEST_SYSTEM_PROGRAM \
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
#define TEST_COMPUTE_BUDGET                                                                     \
    3, 6, 70, 111, 229, 33, 23, 50, 255, 236, 173, 186, 114, 195, 155, 231, 188, 140, 229, 187, \
        197, 247, 18, 107, 44, 67, 155, 58, 64, 0, 0, 0
#define TEST_BLOCKHASH                                                                            \
    0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,     \
        0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, \
        0xEE, 0xEE
#define TEST_SPL_MEMO                                                                             \
    0x05, 0x4a, 0x53, 0x5a, 0x99, 0x29, 0x21, 0x06, 0x4d, 0x24, 0xe8, 0x71, 0x60, 0xda, 0x38,     \
        0x7c, 0x7c, 0x35, 0xb5, 0xdd, 0xbc, 0x92, 0xbb, 0x81, 0xe4, 0x1f, 0xa8, 0x40, 0x41, 0x05, \
        0x44, 0x8d

// V1 transfer of 6 lamports with a priority fee of 1000000 lamports in the message config
void test_process_message_body_v1_transfer_with_priority_fee() {
    uint8_t message[] = {
        0x81,
        1,
        0,
        1,
        3,
        0,
        0,
        0,  // config mask: priority fee
        TEST_BLOCKHASH,
        1,  // instructions
        3,  // addresses
        TEST_PAYER,
        TEST_RECIPIENT,
        TEST_SYSTEM_PROGRAM,
        0x40,
        0x42,
        0x0F,
        0,
        0,
        0,
        0,
        0,  // priority fee 1000000 lamports
        2,
        2,
        12,
        0,  // system program, 2 accounts, 12 data bytes
        0,
        1,
        2,
        0,
        0,
        0,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
        0  // transfer 6 lamports
    };

    process_message_body_and_sanity_check_with_title(message, sizeof(message), 5, "Priority fees");
    transaction_summary_reset();
    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = {message, sizeof(message)};
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[0];
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == 0);
    assert_summary_item_shows("Priority fees", "0.001 SOL");
}

// V1 transfer without a priority fee shows no priority fee
void test_process_message_body_v1_transfer_without_priority_fee() {
    uint8_t message[] = {
        0x81,
        1,
        0,
        1,
        0,
        0,
        0,
        0,  // config mask: none
        TEST_BLOCKHASH,
        1,  // instructions
        3,  // addresses
        TEST_PAYER,
        TEST_RECIPIENT,
        TEST_SYSTEM_PROGRAM,
        2,
        2,
        12,
        0,  // system program, 2 accounts, 12 data bytes
        0,
        1,
        2,
        0,
        0,
        0,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
        0  // transfer 6 lamports
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
}

// V1 ComputeBudget unit price and limit instructions have no effect: they are not shown and give
// no priority fee
void test_process_message_body_v1_compute_budget_instructions_have_no_effect() {
    uint8_t message[] = {
        0x81,
        1,
        0,
        2,
        0,
        0,
        0,
        0,  // config mask: none
        TEST_BLOCKHASH,
        3,  // instructions
        4,  // addresses
        TEST_PAYER,
        TEST_RECIPIENT,
        TEST_SYSTEM_PROGRAM,
        TEST_COMPUTE_BUDGET,
        3,
        0,
        5,
        0,  // ComputeBudget, 0 accounts, 5 data bytes
        3,
        0,
        9,
        0,  // ComputeBudget, 0 accounts, 9 data bytes
        2,
        2,
        12,
        0,  // system program, 2 accounts, 12 data bytes
        2,
        0x40,
        0x0D,
        0x03,
        0,  // unit limit 200000
        3,
        0x40,
        0x42,
        0x0F,
        0,
        0,
        0,
        0,
        0,  // unit price 1000000 micro-lamports
        0,
        1,
        2,
        0,
        0,
        0,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
        0  // transfer 6 lamports
    };

    process_message_body_and_sanity_check(message, sizeof(message), 4);
    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = {message, sizeof(message)};
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[0];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == 0);
    assert(count_summary_items_with_title("Priority fees") == 0);
}

// V1 ComputeBudget instruction with invalid data is accepted, the priority fee comes from the
// config
void test_process_message_body_v1_invalid_compute_budget_data_accepted() {
    uint8_t message[] = {
        0x81,
        1,
        0,
        2,
        3,
        0,
        0,
        0,  // config mask: priority fee
        TEST_BLOCKHASH,
        2,  // instructions
        4,  // addresses
        TEST_PAYER,
        TEST_RECIPIENT,
        TEST_SYSTEM_PROGRAM,
        TEST_COMPUTE_BUDGET,
        0x40,
        0x42,
        0x0F,
        0,
        0,
        0,
        0,
        0,  // priority fee 1000000 lamports
        3,
        0,
        1,
        0,  // ComputeBudget, 0 accounts, 1 data byte
        2,
        2,
        12,
        0,     // system program, 2 accounts, 12 data bytes
        0xFF,  // no ComputeBudget instruction has this kind
        0,
        1,
        2,
        0,
        0,
        0,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
        0  // transfer 6 lamports
    };

    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = {message, sizeof(message)};
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[0];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == 0);
    assert_summary_item_shows("Priority fees", "0.001 SOL");
}

// V1 instruction account index past the address list is refused
void test_process_message_body_v1_account_index_out_of_range_fail() {
    uint8_t message[] = {
        0x81,
        1,
        0,
        1,
        0,
        0,
        0,
        0,  // config mask: none
        TEST_BLOCKHASH,
        1,  // instructions
        3,  // addresses
        TEST_PAYER,
        TEST_RECIPIENT,
        TEST_SYSTEM_PROGRAM,
        2,
        2,
        12,
        0,  // system program, 2 accounts, 12 data bytes
        0,
        3,  // index 3 is past the 3 addresses
        2,
        0,
        0,
        0,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
        0  // transfer 6 lamports
    };

    process_message_body_and_expect_refusal(message, sizeof(message));
}

// Legacy transfer with a unit price and 4 memos: without a unit limit, the estimated limit counts
// every instruction of the message, also the memos
void test_process_message_body_priority_fee_counts_every_instruction() {
    uint8_t message[] = {
        1,
        0,
        3,
        5,  // addresses
        TEST_PAYER,
        TEST_RECIPIENT,
        TEST_SYSTEM_PROGRAM,
        TEST_COMPUTE_BUDGET,
        TEST_SPL_MEMO,
        TEST_BLOCKHASH,
        6,  // instructions
        3,
        0,
        9,  // ComputeBudget, 0 accounts, 9 data bytes
        3,
        0x40,
        0x42,
        0x0F,
        0,
        0,
        0,
        0,
        0,  // unit price 1000000 micro-lamports
        2,
        2,
        0,
        1,
        12,  // system program, 2 accounts, 12 data bytes
        2,
        0,
        0,
        0,
        6,
        0,
        0,
        0,
        0,
        0,
        0,
        0,  // transfer 6 lamports
        4,
        0,
        1,
        'a',  // memo
        4,
        0,
        1,
        'b',  // memo
        4,
        0,
        1,
        'c',  // memo
        4,
        0,
        1,
        'd',  // memo
    };

    PrintConfig print_config = {0};
    print_config.expert_mode = true;
    Parser parser = {message, sizeof(message)};
    assert(parse_message_header(&parser, &print_config.header) == 0);
    print_config.signer_pubkey = &print_config.header.pubkeys[0];
    transaction_summary_reset();
    assert(process_message_body(parser.buffer, parser.buffer_length, &print_config) == 0);
    // 6 instructions x 200000 compute units x 1000000 micro-lamports
    assert_summary_item_shows("Max priority fees", "0.0012 SOL");
}

int main() {
    RUN_TEST(test_process_message_body_spl_associated_token_create_with_transfer_and_assert_owner);
    RUN_TEST(test_process_message_body_spl_associated_token_create_with_transfer);
    RUN_TEST(test_process_message_body_spl_associated_token_create_source_account_with_transfer);
    RUN_TEST(
        test_process_message_body_spl_associated_token_create_with_transfer_mint_mismatch_fail);
    RUN_TEST(
        test_process_message_body_spl_associated_token_create_with_transfer_without_trusted_name);
    RUN_TEST(test_process_message_body_spl_associated_token_create_with_transfer_owner_alternates);
    RUN_TEST(
        test_process_message_body_spl_associated_token_create_source_with_transfer_without_trusted_name_unknown_owner);
    RUN_TEST(test_process_message_body_spl_associated_token_create_with_transfer_ata_mismatch_fail);
    RUN_TEST(test_process_message_body_spl_associated_token_create);
    RUN_TEST(test_process_message_body_spl_associated_token_create_explicit);
    RUN_TEST(test_process_message_body_spl_associated_token_create_idempotent);
    RUN_TEST(test_process_message_body_spl_associated_token_recover_nested_fail);
    RUN_TEST(test_process_message_body_spl_associated_token_trailing_data_fail);
    RUN_TEST(test_process_message_body_spl_token_create_token);
    RUN_TEST(test_process_message_body_spl_token_create_account);
    RUN_TEST(test_process_message_body_spl_token_create_account2);
    RUN_TEST(test_process_message_body_spl_token_create_multisig);
    RUN_TEST(test_process_message_body_spl_token_2022_create_token);
    RUN_TEST(test_process_message_body_spl_token_2022_create_account);
    RUN_TEST(test_process_message_body_spl_token_2022_create_multisig);
    RUN_TEST(test_process_message_body_spl_token_create_token_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_spl_token_create_account_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_spl_token_create_multisig_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_spl_token_2022_create_token_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_spl_token_2022_create_account_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_spl_token_2022_create_multisig_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_spl_token_create_token_foreign_owner_fail);
    RUN_TEST(test_process_message_body_spl_token_create_account_foreign_owner_fail);
    RUN_TEST(test_process_message_body_spl_token_create_multisig_foreign_owner_fail);
    RUN_TEST(test_process_message_body_spl_token_transfer);
    RUN_TEST(test_process_message_body_spl_token_transfer_owner_with_token_account_alternate);
    RUN_TEST(test_process_message_body_spl_token_transfer_token_account_with_owner_alternate);
    RUN_TEST(test_process_message_body_spl_token_transfer_full_print_has_no_alternate);
    RUN_TEST(test_process_message_body_spl_token_transfer_without_trusted_name_unknown_owner);
    RUN_TEST(
        test_process_message_body_spl_token_transfer_with_trusted_name_has_no_unknown_owner_warning);
    RUN_TEST(test_process_message_body_spl_token_approve);
    RUN_TEST(test_process_message_body_spl_token_revoke);
    RUN_TEST(test_process_message_body_spl_token_set_authority);
    RUN_TEST(test_process_message_body_spl_token_mint_to);
    RUN_TEST(test_process_message_body_spl_token_burn);
    RUN_TEST(test_process_message_body_spl_token_close_account);
    RUN_TEST(test_process_message_body_spl_token_freeze_account);
    RUN_TEST(test_process_message_body_spl_token_thaw_account);
    RUN_TEST(test_process_message_body_ok);
    RUN_TEST(test_process_message_body_too_few_ix_fail);
    RUN_TEST(test_process_message_body_too_many_ix_fail);
    RUN_TEST(test_process_message_body_data_too_short_fail);
    RUN_TEST(test_process_message_body_data_too_long_fail);
    RUN_TEST(test_process_message_body_bad_ix_account_index_fail);
    RUN_TEST(test_process_message_body_unknown_ix_enum_fail);
    RUN_TEST(test_process_message_body_ix_with_unknown_program_id_fail);
    RUN_TEST(test_process_message_body_xfer_w_nonce_ok);
    RUN_TEST(test_process_message_body_nonced_stake_create_with_seed);
    RUN_TEST(test_process_message_body_create_stake_account);
    RUN_TEST(test_process_message_body_create_stake_account_account_mismatch_fail);
    RUN_TEST(test_process_message_body_create_stake_account_no_lockup);
    RUN_TEST(test_process_message_body_nonced_stake_create_with_seed_checked);
    RUN_TEST(test_process_message_body_create_stake_account_checked);
    RUN_TEST(test_process_message_body_create_nonce_account_with_seed);
    RUN_TEST(test_process_message_body_create_nonce_account);
    RUN_TEST(test_process_message_body_create_vote_account_with_seed);
    RUN_TEST(test_process_message_body_create_vote_account);
    RUN_TEST(test_process_message_body_nonce_withdraw);
    RUN_TEST(test_process_message_body_stake_withdraw);
    RUN_TEST(test_process_message_body_vote_withdraw);
    RUN_TEST(test_process_message_body_system_nonce_authorize);
    RUN_TEST(test_process_message_body_stake_authorize_staker);
    RUN_TEST(test_process_message_body_stake_authorize_withdrawer);
    RUN_TEST(test_process_message_body_stake_authorize_withdrawer_with_custodian);
    RUN_TEST(test_process_message_body_stake_authorize_both);
    RUN_TEST(test_process_message_body_stake_authorize_staker_checked);
    RUN_TEST(test_process_message_body_stake_authorize_withdrawer_checked);
    RUN_TEST(test_process_message_body_stake_authorize_withdrawer_with_custodian_checked);
    RUN_TEST(test_process_message_body_stake_authorize_both_checked);
    RUN_TEST(test_process_message_body_stake_authorize_both_mismatched_accounts);
    RUN_TEST(test_process_message_body_stake_authorize_both_checked_mismatched_accounts);
    RUN_TEST(test_process_message_body_stake_authorize_withdrawer_checked_without_sysvars);
    RUN_TEST(
        test_process_message_body_stake_authorize_withdrawer_checked_without_sysvars_unsigned_custodian);
    RUN_TEST(
        test_process_message_body_stake_authorize_withdrawer_checked_without_sysvars_signing_custodian);
    RUN_TEST(
        test_process_message_body_stake_authorize_withdrawer_checked_with_sysvars_unsigned_custodian);
    RUN_TEST(test_process_message_body_stake_authorize_withdrawer_without_sysvars);
    RUN_TEST(test_process_message_body_create_stake_account_checked_without_sysvars);
    RUN_TEST(
        test_process_message_body_create_stake_account_checked_without_sysvars_trailing_account);
    RUN_TEST(test_process_message_body_create_stake_account_without_sysvars);
    RUN_TEST(test_process_message_body_stake_delegate_without_sysvars);
    RUN_TEST(test_process_message_body_stake_withdraw_without_sysvars);
    RUN_TEST(test_process_message_body_stake_deactivate_without_sysvars);
    RUN_TEST(test_process_message_body_stake_merge_without_sysvars);
    RUN_TEST(test_process_message_body_vote_authorize_voter);
    RUN_TEST(test_process_message_body_vote_authorize_withdrawer);
    RUN_TEST(test_process_message_body_vote_authorize_both);
    RUN_TEST(test_process_message_body_vote_authorize_voter_checked);
    RUN_TEST(test_process_message_body_vote_authorize_withdrawer_checked);
    RUN_TEST(test_process_message_body_vote_authorize_both_checked);
    RUN_TEST(test_process_message_body_vote_authorize_both_mismatched_accounts);
    RUN_TEST(test_process_message_body_vote_authorize_both_checked_mismatched_accounts);
    RUN_TEST(test_process_message_body_vote_update_commission);
    RUN_TEST(test_process_message_body_vote_update_validator_id_with_trailing_data);
    RUN_TEST(test_process_message_body_vote_update_node_v1_0_8);
    RUN_TEST(test_process_message_body_stake_delegate);
    RUN_TEST(test_process_message_body_stake_delegate_with_nonce);
    RUN_TEST(test_process_message_body_create_stake_account_and_delegate);
    RUN_TEST(test_process_message_body_create_stake_with_seed_account_and_delegate);
    RUN_TEST(
        test_process_message_body_create_stake_with_seed_account_and_delegate_and_compute_budget);
    RUN_TEST(test_process_message_body_stake_deactivate);
    RUN_TEST(test_process_message_body_stake_set_lockup);
    RUN_TEST(test_process_message_body_stake_set_lockup_checked);
    RUN_TEST(test_process_message_body_stake_split_with_nonce_v1_1);
    RUN_TEST(test_process_message_body_stake_split_with_nonce_v1_2);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_1);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_1_nul_seed);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_2);
    RUN_TEST(test_process_message_body_stake_split_v1_2_funded);
    RUN_TEST(test_process_message_body_stake_split_v1_3);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_3);
    RUN_TEST(test_process_message_body_stake_split_v1_1_allocate_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_split_v1_1_assign_account_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_split_v1_1_assign_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_split_v1_1_destination_is_fee_payer_fail);
    RUN_TEST(test_process_message_body_stake_split_v1_1_destination_is_signer_fail);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_1_destination_is_signer_fail);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_2_destination_is_signer_fail);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_3_destination_is_signer_fail);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_1_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_split_v1_2_destination_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_split_v1_2_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_2_account_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_split_v1_3_transfer_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_split_with_seed_v1_3_transfer_mismatch_fail);
    RUN_TEST(test_process_message_body_stake_merge);
    RUN_TEST(test_process_message_body_create_stake_account_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_create_stake_account_with_seed_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_create_stake_account_and_delegate_owner_mismatch_fail);
    RUN_TEST(
        test_process_message_body_create_stake_account_with_seed_and_delegate_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_create_nonce_account_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_create_nonce_account_with_seed_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_create_vote_account_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_create_vote_account_with_seed_owner_mismatch_fail);
    RUN_TEST(test_process_message_body_transfer_with_compute_budget_limit);
    RUN_TEST(test_process_message_body_transfer_with_compute_budget_limit_and_unit_price);
    RUN_TEST(test_process_message_body_transfer_with_request_units);
    RUN_TEST(test_process_message_body_transfer_with_heap_frame);
    RUN_TEST(test_process_message_body_v1_transfer_with_priority_fee);
    RUN_TEST(test_process_message_body_v1_transfer_without_priority_fee);
    RUN_TEST(test_process_message_body_v1_compute_budget_instructions_have_no_effect);
    RUN_TEST(test_process_message_body_v1_invalid_compute_budget_data_accepted);
    RUN_TEST(test_process_message_body_v1_account_index_out_of_range_fail);
    RUN_TEST(test_process_message_body_priority_fee_counts_every_instruction);
    RUN_TEST(test_process_message_body_transfer_with_memo);
    RUN_TEST(test_process_message_body_transfer_with_memos);
    RUN_TEST(test_process_message_body_transfer_with_invalid_memo_fail);

    printf("passed\n");
    return 0;
}
