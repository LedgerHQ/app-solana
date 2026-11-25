#include "utils.h"
#include "handle_swap_sign_transaction.h"
#include "swap_error_code_helpers.h"

#include "sol/parser.h"
#include "sol/printer.h"
#include "sol/print_config.h"
#include "sol/message.h"
#include "sol/transaction_summary.h"
#include "compute_budget_instruction.h"
#include "spl_token_instruction.h"
#include "trusted_info.h"
#include "dynamic_token_info.h"
#include "ed25519_helpers.h"
#include "handle_provide_gating_descriptor.h"

#include "handle_sign_message.h"
#include "ui_api.h"
#include "io.h"
#include "reply.h"

static bool summary_title_is_fee(const char *title) {
    bool is_fee = (strcmp(title, PRIORITY_FEE_TITLE_MAXIMUM) == 0) ||
                  (strcmp(title, PRIORITY_FEE_TITLE_EXACT) == 0);
    PRINTF("summary_title_is_fee: '%s' is_fee=%d\n", title, is_fee);
    return is_fee;
}

// Accept amount + recipient (+ fees)
static bool check_swap_validity_native(size_t num_summary_steps) {
    bool amount_ok = false;
    bool recipient_ok = false;
    uint8_t expected_steps = 2;

    // Accept base step number + optional fee step
    if (num_summary_steps != expected_steps && num_summary_steps != expected_steps + 1) {
        PRINTF("%d steps expected for transaction in swap context, not %u\n",
               expected_steps,
               num_summary_steps);
        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                    SWAP_EC_ERROR_WRONG_METHOD,
                                    SWAP_EC_APP_GENERIC,
                                    "%d steps expected, got %u",
                                    expected_steps,
                                    num_summary_steps);
    }

    for (size_t i = 0; i < num_summary_steps; ++i) {
        SummaryItemKind_t kind;
        const char *value = NULL;
        if (transaction_summary_get_item_kind(i, &kind) != 0) {
            PRINTF("Failed to get the kind of summary item %u\n", i);
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_INTERNAL,
                                   SWAP_EC_APP_GENERIC);
        }
        if (transaction_summary_display_item(i, DisplayFlagNone | DisplayFlagLongPubkeys, &value) !=
            0) {
            PRINTF("Failed to display summary item %u\n", i);
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_INTERNAL,
                                   SWAP_EC_APP_GENERIC);
        }
        PRINTF("Item (%d) '%s', '%s'\n", kind, G_transaction_summary_title, value);
        switch (kind) {
            case SummaryItemAmount:
                if (summary_title_is_fee(G_transaction_summary_title)) {
                    if (!check_swap_fee(G_transaction_summary_text)) {
                        PRINTF("check_swap_fee failed\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_WRONG_FEES,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Fee mismatch: %s",
                                                    G_transaction_summary_text);
                    }
                } else if (strcmp(G_transaction_summary_title, "Amount") == 0) {
                    if (!check_swap_amount(G_transaction_summary_text)) {
                        PRINTF("check_swap_amount failed\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_WRONG_AMOUNT,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Amount mismatch: %s",
                                                    G_transaction_summary_text);
                    }
                } else {
                    PRINTF("Refused title '%s', expecting '%s'\n",
                           G_transaction_summary_title,
                           "Amount");
                    send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                SWAP_EC_ERROR_WRONG_AMOUNT,
                                                SWAP_EC_APP_GENERIC,
                                                "Unexpected amount title: %s",
                                                G_transaction_summary_title);
                }
                amount_ok = true;
                break;

            case SummaryItemPubkey:
                if (strcmp(G_transaction_summary_title, "To") != 0) {
                    PRINTF("Refused title '%s', expecting '%s'\n",
                           G_transaction_summary_title,
                           "To");
                    send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                SWAP_EC_ERROR_WRONG_DESTINATION,
                                                SWAP_EC_APP_GENERIC,
                                                "Unexpected pubkey title: %s",
                                                G_transaction_summary_title);
                }
                if (!check_swap_recipient(G_transaction_summary_text)) {
                    PRINTF("check_swap_recipient failed\n");
                    send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                SWAP_EC_ERROR_WRONG_DESTINATION,
                                                SWAP_EC_APP_GENERIC,
                                                "Recipient mismatch: %s",
                                                G_transaction_summary_text);
                }
                recipient_ok = true;
                break;

            default:
                PRINTF("Refused kind '%u'\n", kind);
                send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                            SWAP_EC_ERROR_WRONG_METHOD,
                                            SWAP_EC_APP_GENERIC,
                                            "Unexpected summary kind: %u",
                                            kind);
        }
    }
    if (!amount_ok || !recipient_ok) {
        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                    SWAP_EC_ERROR_WRONG_METHOD,
                                    SWAP_EC_APP_GENERIC,
                                    "Missing fields: amount=%d recipient=%d",
                                    amount_ok,
                                    recipient_ok);
    }

    // Reaching here means all checks passed
    return true;
}

// Binds the debited token account to the canonical ATA of the signer and the validated mint
static bool check_swap_source_token_account(size_t item_index, bool is_token_2022) {
    const Pubkey *source_account = NULL;
    if (transaction_summary_get_item_pubkey(item_index, &source_account) != 0) {
        PRINTF("Failed to read the source token account of item %u\n", item_index);
        return false;
    }

    // An SPL transfer also accepts a delegate as authority, so the device key alone does not prove
    // ownership of the debited account. The ATA derivation does.
    if (!is_signer_associated_token_address(G_command.derivation_path,
                                            G_command.derivation_path_length,
                                            g_trusted_info->mint_address,
                                            source_account->data,
                                            is_token_2022)) {
        PRINTF("Source token account is not the canonical ATA of the signer\n");
        return false;
    }

    PRINTF("Source token account validated\n");
    return true;
}

// Accept token amount + SOL recipient + mint + from + ATA recipient (+ fees)
static bool check_swap_validity_token(size_t num_summary_steps, bool is_token_2022) {
    bool amount_ok = false;
    bool mint_ok = false;
    bool source_ata_ok = false;
    bool dest_ata_ok = false;
    bool dest_sol_address_ok = false;
    bool create_token_account_received = false;
    // Only the fees are summed and compared with the fee validated by Exchange
    uint64_t sol_spent = 0;

    if (!is_trusted_info_received()) {
        PRINTF("Trusted info is required for a SPL transfer\n");
        send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                               SWAP_EC_ERROR_GENERIC,
                               SWAP_EC_APP_TRUSTED_INFO_MISSING);
    }
    if (!validate_associated_token_address(g_trusted_info->owner_address.data,
                                           g_trusted_info->mint_address,
                                           g_trusted_info->token_address,
                                           is_token_2022)) {
        PRINTF("Failed to validate ATA\n");
        send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                               SWAP_EC_ERROR_GENERIC,
                               SWAP_EC_APP_ATA_VALIDATION_FAILED);
    }

    for (size_t i = 0; i < num_summary_steps; ++i) {
        SummaryItemKind_t kind;
        const char *value = NULL;
        if (transaction_summary_get_item_kind(i, &kind) != 0) {
            PRINTF("Failed to get the kind of summary item %u\n", i);
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_INTERNAL,
                                   SWAP_EC_APP_GENERIC);
        }
        if (transaction_summary_display_item(i, DisplayFlagNone | DisplayFlagLongPubkeys, &value) !=
            0) {
            PRINTF("Failed to display summary item %u\n", i);
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_INTERNAL,
                                   SWAP_EC_APP_GENERIC);
        }
        PRINTF("Item (%d) '%s', '%s'\n", kind, G_transaction_summary_title, value);
        switch (kind) {
            case SummaryItemTokenAmount:
                if (strcmp(G_transaction_summary_title, "Amount") != 0) {
                    PRINTF("Refused title '%s', expecting '%s'\n",
                           G_transaction_summary_title,
                           "Amount");
                    send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                SWAP_EC_ERROR_WRONG_METHOD,
                                                SWAP_EC_APP_GENERIC,
                                                "Unexpected token amount title: %s",
                                                G_transaction_summary_title);
                }
                if (!check_swap_amount(G_transaction_summary_text)) {
                    PRINTF("check_swap_amount failed\n");
                    send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                SWAP_EC_ERROR_WRONG_AMOUNT,
                                                SWAP_EC_APP_GENERIC,
                                                "Token amount mismatch: %s",
                                                G_transaction_summary_text);
                }
                if (amount_ok) {
                    PRINTF("We have already parsed an amount, refusing signing multiple\n");
                    send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                           SWAP_EC_ERROR_WRONG_METHOD,
                                           SWAP_EC_APP_DUPLICATE_AMOUNT);
                }
                amount_ok = true;
                break;

            case SummaryItemAmount: {
                if (!summary_title_is_fee(G_transaction_summary_title) &&
                    strcmp(G_transaction_summary_title, "Funded with min") != 0) {
                    PRINTF("Refusing non fee amount in token swap context\n");
                    send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                SWAP_EC_ERROR_WRONG_METHOD,
                                                SWAP_EC_APP_GENERIC,
                                                "Non-fee amount in token swap: %s",
                                                G_transaction_summary_title);
                }
                if (summary_title_is_fee(G_transaction_summary_title)) {
                    uint64_t lamports = 0;
                    if (transaction_summary_get_item_amount(i, &lamports) != 0) {
                        PRINTF("Failed to read the lamports of the SOL amount\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_GENERIC,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Unreadable SOL amount: %s",
                                                    G_transaction_summary_title);
                    }
                    if (sol_spent > UINT64_MAX - lamports) {
                        PRINTF("Overflow while adding the SOL amounts of the transaction\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_WRONG_FEES,
                                                    SWAP_EC_APP_GENERIC,
                                                    "SOL amounts overflow at: %s",
                                                    G_transaction_summary_title);
                    }
                    sol_spent += lamports;
                } else {
                    // The rent is not summed: the lamports per byte rate is a network value the
                    // application cannot read
                    PRINTF("Not summing the rent of the created account\n");
                }
                break;
            }

            case SummaryItemPubkey:
                if (strcmp(G_transaction_summary_title, "Create token acct") == 0) {
                    if (strcmp(g_trusted_info->encoded_token_address, G_transaction_summary_text) !=
                        0) {
                        PRINTF("Create ATA address does not match with address in descriptor\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_WRONG_METHOD,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Create ATA address mismatch: %s",
                                                    G_transaction_summary_text);
                    }
                    create_token_account_received = true;
                } else if (strcmp(G_transaction_summary_title, "For") == 0) {
                    if (!create_token_account_received) {
                        PRINTF("'For' received out of create_token_account context\n");
                        send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                               SWAP_EC_ERROR_WRONG_METHOD,
                                               SWAP_EC_APP_UNEXPECTED_TOKEN_CONTEXT);
                    }
                    break;
                } else if (strcmp(G_transaction_summary_title, "Funded by") == 0) {
                    if (!create_token_account_received) {
                        PRINTF("'Funded by' received out of create_token_account context\n");
                        send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                               SWAP_EC_ERROR_WRONG_METHOD,
                                               SWAP_EC_APP_UNEXPECTED_TOKEN_CONTEXT);
                    }
                    break;
                } else if (strcmp(G_transaction_summary_title, "Token address") == 0) {
                    // MINT
                    if (strcmp(g_trusted_info->encoded_mint_address, G_transaction_summary_text) !=
                        0) {
                        // This case should never happen because this is already checked at TX
                        // parsing
                        PRINTF("Mint address does not match with mint address in descriptor\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_GENERIC,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Mint address mismatch: %s",
                                                    G_transaction_summary_text);
                    }
                    mint_ok = true;
                } else if (strcmp(G_transaction_summary_title, "From (token account)") == 0) {
                    if (!check_swap_source_token_account(i, is_token_2022)) {
                        PRINTF("check_swap_source_token_account failed\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_GENERIC,
                                                    SWAP_EC_APP_SOURCE_ATA_VALIDATION_FAILED,
                                                    "Source token account mismatch: %s",
                                                    G_transaction_summary_text);
                    }
                    source_ata_ok = true;
                } else if (strcmp(G_transaction_summary_title,
                                  TRANSFER_DESTINATION_ACCOUNT_TITLE) == 0) {
                    // Destination ATA
                    if (strcmp(g_trusted_info->encoded_token_address, G_transaction_summary_text) !=
                        0) {
                        // This case should never happen because this is already checked at TX
                        // parsing
                        PRINTF("Dest ATA address does not match with ATA in descriptor\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_WRONG_DESTINATION,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Dest ATA mismatch: %s",
                                                    G_transaction_summary_text);
                    }
                    dest_ata_ok = true;
                } else if (strcmp(G_transaction_summary_title, TRANSFER_DESTINATION_OWNER_TITLE) ==
                           0) {
                    PRINTF("Check the destination owner\n");
                    if (dest_sol_address_ok) {
                        PRINTF("Second destination owner item refused\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_WRONG_METHOD,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Duplicate token recipient: %s",
                                                    G_transaction_summary_text);
                    }
                    if (strcmp(g_trusted_info->encoded_owner_address, G_transaction_summary_text) !=
                        0) {
                        // This case should never happen because this is already checked at TX
                        // parsing
                        PRINTF("Dest SOL address does not match with SOL address in descriptor\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_WRONG_DESTINATION,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Dest SOL address mismatch: %s",
                                                    G_transaction_summary_text);
                    }
                    if (!check_swap_recipient(G_transaction_summary_text)) {
                        PRINTF("check_swap_recipient failed\n");
                        send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                    SWAP_EC_ERROR_WRONG_DESTINATION,
                                                    SWAP_EC_APP_GENERIC,
                                                    "Token recipient mismatch: %s",
                                                    G_transaction_summary_text);
                    }
                    dest_sol_address_ok = true;
                } else {
                    PRINTF("Refused pubkey title '%s'\n", G_transaction_summary_title);
                    send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                                SWAP_EC_ERROR_WRONG_METHOD,
                                                SWAP_EC_APP_GENERIC,
                                                "Unexpected pubkey title: %s",
                                                G_transaction_summary_title);
                }
                break;

            default:
                PRINTF("Refused kind '%u'\n", kind);
                send_swap_error_with_string(ApduReplySolanaSummaryFinalizeFailed,
                                            SWAP_EC_ERROR_WRONG_METHOD,
                                            SWAP_EC_APP_GENERIC,
                                            "Unexpected token summary kind: %u",
                                            kind);
        }
    }

    // All expected elements should have been received and validated
    PRINTF(
        "amount_ok = %d\nmint_ok = %d\nsource_ata_ok = %d\ndest_ata_ok = %d\n"
        "dest_sol_address_ok = %d\n",
        amount_ok,
        mint_ok,
        source_ata_ok,
        dest_ata_ok,
        dest_sol_address_ok);
    if (!amount_ok || !mint_ok || !source_ata_ok || !dest_ata_ok || !dest_sol_address_ok) {
        send_swap_error_with_string(
            ApduReplySolanaSummaryFinalizeFailed,
            SWAP_EC_ERROR_GENERIC,
            SWAP_EC_APP_GENERIC,
            "Missing token fields: amount=%d mint=%d src_ata=%d ata=%d sol_addr=%d",
            amount_ok,
            mint_ok,
            source_ata_ok,
            dest_ata_ok,
            dest_sol_address_ok);
    }

    // The summed fees must fit in the fee validated by Exchange
    if (!check_swap_fee_raw_less_or_equal(sol_spent)) {
        PRINTF("check_swap_fee_raw_less_or_equal failed on the SOL spent\n");
        send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                               SWAP_EC_ERROR_WRONG_FEES,
                               SWAP_EC_APP_GENERIC);
    }

    // Reaching here means all checks passed
    return true;
}

static bool check_swap_validity(size_t num_summary_steps) {
    if (!is_swap_extra_id_supported()) {
        PRINTF("Invalid or unknown swap protocol\n");
        send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                               SWAP_EC_ERROR_CROSSCHAIN_WRONG_MODE,
                               SWAP_EC_APP_INVALID_SWAP_PROTOCOL);
    }

    if (is_token_transaction()) {
        bool is_token_2022;
        transaction_summary_get_is_token_2022_transfer(&is_token_2022);
        if (is_token_2022) {
            bool unknonw_transfer_fees;
            bool has_transfer_hook;
            transaction_summary_get_token_warnings(&unknonw_transfer_fees, &has_transfer_hook);
            if (unknonw_transfer_fees) {
                PRINTF(
                    "TransferChecked refused in swap context, TransferCheckedWithFees required\n");
                send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                       SWAP_EC_ERROR_WRONG_METHOD,
                                       SWAP_EC_APP_TRANSFER_CHECKED_WITH_FEES_REQUIRED);
            }
            if (has_transfer_hook) {
                PRINTF("Transaction with transfer hook refused\n");
                send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                       SWAP_EC_ERROR_WRONG_METHOD,
                                       SWAP_EC_APP_TRANSFER_HOOK_REFUSED);
            }
        }
        return check_swap_validity_token(num_summary_steps, is_token_2022);
    } else {
        return check_swap_validity_native(num_summary_steps);
    }
}

// Safe wrapper around signing
static void __attribute__((noreturn)) swap_finalize(void) {
    if (G_swap_response_ready) {
        // Safety against trying to make the app sign multiple TX
        // This code should never be triggered as the app is supposed to exit after
        // sending the signed transaction
        PRINTF("Safety against double signing triggered\n");
        os_sched_exit(-1);
    } else {
        // We will quit the app after this transaction
        PRINTF("Swap response is ready, the app will quit after the next send\n");
        G_swap_response_ready = true;
    }

    PRINTF("Valid swap transaction received, signing and replying it\n");
    int tx_len = set_result_sign_message();
    if (tx_len <= 0) {
        // Unrealistic case but let's handle it gracefully just in case
        PRINTF("set_result_sign_message failed, sending error\n");
        send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                               SWAP_EC_ERROR_INTERNAL,
                               SWAP_EC_APP_GENERIC);
    }
    io_send_response_pointer(G_io_apdu_buffer, tx_len, ApduReplySuccess);

    // Unreachable, io_send_response_pointer should have returned to Exchange
    os_sched_exit(-1);
}

static int handle_sign_message_ui(size_t num_summary_steps) {
    PRINTF("num_summary_steps=%u\n", num_summary_steps);
    // If we are in swap context, do not redisplay the message data
    // Instead, ensure they are identical with what was previously displayed
    if (G_called_from_swap) {
        if (G_command.is_preview_mode) {
            // Should have been caught at instruction parsing step but let's be safe
            PRINTF("Preview mode not supported in swap context\n");
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_WRONG_METHOD,
                                   SWAP_EC_APP_PREVIEW_NOT_SUPPORTED);
        }

        if (check_swap_validity(num_summary_steps)) {
            PRINTF("Swap transaction summary validated successfully\n");
            // Reaching here means validation passed
            swap_finalize();
        }
        // check_swap_validity exits back to Exchange on error so this code is unreachable in theory
        os_sched_exit(-1);
    } else {
        // The review callback cannot report an error, so it exits the application on a
        // format failure. Refuse the transaction here instead.
        if (!transaction_summary_can_display_all_items(num_summary_steps, review_display_flags())) {
            PRINTF("Error a summary item cannot be displayed\n");
            return ApduReplySolanaSummaryFinalizeFailed;
        }
        // We have been started from the dashboard, prompt the UI to the user as usual
        start_sign_message_ui(num_summary_steps);
        return 0;
    }
}

int handle_sign_message_parse_message(void) {
    if ((G_command.instruction != InsDeprecatedSignMessage &&
         G_command.instruction != InsSignMessage &&
         G_command.instruction != InsSignMessagePreview) ||
        G_command.state != ApduStatePayloadComplete) {
        return reply_sw(ApduReplySdkInvalidParameter);
    }
    // Handle the transaction message signing
    Parser parser = {G_command.message, G_command.message_length};
    PrintConfig print_config;
    // In swap context, the summary is not shown but compared with the trusted Exchange values,
    // so the expert items are not necessary
    print_config.expert_mode = (N_storage.settings.display_mode == DisplayModeExpert) &&
                               !G_called_from_swap;
    print_config.signer_pubkey = NULL;
    print_config.user_input_is_ata_or_token_account = G_command.user_input_is_ata_or_token_account;
    // Prints the items that the swap checks need, whatever the expert mode
    print_config.force_full_print = G_called_from_swap;
    MessageHeader *header = &print_config.header;
    size_t signer_index;

    if (message_has_unsupported_version(G_command.message, G_command.message_length)) {
        PRINTF("Unsupported message version\n");
        if (G_called_from_swap) {
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_GENERIC,
                                   SWAP_EC_APP_UNSUPPORTED_MESSAGE_VERSION);
            // Unreachable
        } else {
            return reply_sw(ApduReplySolanaUnsupportedMessageVersion);
        }
    }

    if (parse_message_header(&parser, header) != 0) {
        PRINTF("Invalid Solana message header\n");
        if (G_called_from_swap) {
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_GENERIC,
                                   SWAP_EC_APP_INVALID_MESSAGE);
            // Unreachable
        } else {
            return reply_sw(ApduReplySolanaInvalidMessage);
        }
    }

    // Ensure the requested signer is present in the header
    if (scan_header_for_signer(G_command.derivation_path,
                               G_command.derivation_path_length,
                               &signer_index,
                               header) != 0) {
        PRINTF("scan_header_for_signer failed\n");
        if (G_called_from_swap) {
            PRINTF("Refuse the transaction and return to Exchange\n");
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_GENERIC,
                                   SWAP_EC_APP_INVALID_MESSAGE);
        } else {
            return reply_sw(ApduReplySolanaInvalidMessageHeader);
        }
    }
    print_config.signer_pubkey = &header->pubkeys[signer_index];

    if (G_command.non_confirm) {
        // UI confirmation is not optional for message signing.
        PRINTF("G_command.non_confirm refused\n");
        if (G_called_from_swap) {
            PRINTF("Refuse the transaction and return to Exchange\n");
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_WRONG_METHOD,
                                   SWAP_EC_APP_GENERIC);
        } else {
            return reply_sw(ApduReplySdkNotSupported);
        }
    }

    // Set the transaction summary
    transaction_summary_reset();

    size_t num_summary_steps = 0;
    bool is_summary_usable = false;
    if (process_message_body(parser.buffer, parser.buffer_length, &print_config) != 0) {
        PRINTF("Message not processed\n");
    } else if (transaction_summary_finalize(&num_summary_steps) != 0) {
        PRINTF("Error transaction_summary_finalize failed\n");
        if (G_called_from_swap) {
            PRINTF("Refuse the transaction and return to Exchange\n");
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_INTERNAL,
                                   SWAP_EC_APP_GENERIC);
        } else {
            return reply_sw(ApduReplySolanaSummaryFinalizeFailed);
        }
    } else if (G_called_from_swap) {
        PRINTF("Swap context, the summary is checked and not displayed\n");
        is_summary_usable = true;
    } else if (!is_transaction_summary_reviewable(num_summary_steps)) {
        PRINTF("The review cannot show the full summary, blind signing is necessary\n");
    } else {
        PRINTF("Message processed and reviewable\n");
        is_summary_usable = true;
    }

    if (is_summary_usable) {
        // Clear signing UI OR Swap bypass
        int ret = handle_sign_message_ui(num_summary_steps);
        if (ret != 0) {
            return reply_sw(ret);
        }
        // If handle_sign_message_ui returned 0, it means it has started the UI and will send
        // the response async later, we just return here.
        return 0;
    } else {
        // Summary not usable, throw if blind signing is not enabled or in swap context
        if (G_called_from_swap) {
            PRINTF("Refuse to process blind transaction in swap context\n");
            send_swap_error_simple(ApduReplySolanaSummaryFinalizeFailed,
                                   SWAP_EC_ERROR_WRONG_METHOD,
                                   SWAP_EC_APP_BLIND_SIGNING_REFUSED);
            // Unreachable
        } else if (N_storage.settings.allow_blind_sign != BlindSignEnabled) {
            PRINTF("Blind signing is not enabled\n");
            // Prompt the BS error + suggest settings change. We delegate this to UI module
            start_blind_sign_error_ui();
            return reply_sw(ApduReplySdkNotSupported);
        } else {
            // Blind sign allowed. Prepare UI items content.
            // A refused message may have left items behind, start from a clean state
            transaction_summary_reset();
            transaction_summary_set_blind_signing(true);

            // Re-add the extension warning the reset above cleared
            if (message_print_extension_warning() != 0) {
                PRINTF("Failed to re-add the extension warning\n");
                return reply_sw(ApduReplySolanaSummaryFinalizeFailed);
            }

            SummaryItem *item = transaction_summary_primary_item();
            summary_item_set_string(item, "Unrecognized", "format");

            cx_hash_sha256(G_command.message,
                           G_command.message_length,
                           (uint8_t *) &G_command.message_hash,
                           HASH_LENGTH);

            item = transaction_summary_general_item();
            summary_item_set_hash(item, "Message Hash", &G_command.message_hash);

            // Add fee payer to summary if needed
            const Pubkey *fee_payer = &header->pubkeys[0];
            if (print_config_show_authority(&print_config, fee_payer)) {
                PRINTF("Adding fee payer to displayable info\n");
                transaction_summary_set_fee_payer_pubkey(fee_payer);
            }

            if (apply_gating_descriptor(header, parser.buffer, parser.buffer_length) != 0) {
                PRINTF("The gating descriptor does not apply to this transaction\n");
                return reply_sw(ApduReplySolanaGatingDescriptorMismatch);
            }

            if (transaction_summary_finalize(&num_summary_steps) != 0) {
                PRINTF("Error transaction_summary_finalize failed for the blind signing summary\n");
                return reply_sw(ApduReplySolanaSummaryFinalizeFailed);
            }

            // Call the blind sign UI we prepared above
            int ret = handle_sign_message_ui(num_summary_steps);
            if (ret != 0) {
                return reply_sw(ret);
            }
            // If handle_sign_message_ui returned 0, it means it has started the UI and will
            // send the response async later, we just return here.
            return 0;
        }
    }
}
