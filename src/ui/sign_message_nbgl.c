#include "apdu.h"
#include "cs_display_renderer.h"
#include "cs_transaction.h"
#include "dynamic_token_info.h"
#include "glyphs.h"
#include "handle_sign_message.h"
#include "handle_sign_message_preview.h"
#include "handle_sign_offchain_message.h"
#include "handle_provide_gating_descriptor.h"
#include "io.h"
#include "reply.h"
#include "main_std_app.h"
#include "nbgl_use_case.h"
#include "nbgl_fonts.h"
#include "nbgl_layout.h"
#include "sol/message.h"
#include "sol/parser.h"
#include "sol/print_config.h"
#include "sol/printer.h"
#include "sol/transaction_summary.h"
#include "trusted_info.h"
#include "ui_api.h"
#include "utils.h"

#ifdef HAVE_TX_CHECK
#include "handle_provide_transaction_check.h"
#endif

// Content of the review flow
static nbgl_contentTagValueList_t G_content;
// Pair that the NBGL callback returns
static nbgl_layoutTagValue_t G_current_pair;
// Used to differentiate between message and transaction review
static nbgl_operationType_t G_operation_type;
// Set when the review shows the message text itself instead of its hash
static bool G_is_clear_signed_message;

// The page index of the review flow is 8 bits wide. Stay below that range and keep
// headroom for the extra pages the flow adds when it substitutes "...".
#define MAX_REVIEW_TEXT_PAGES 200

#ifdef SCREEN_SIZE_WALLET
// A long value goes to the details flow, which fills NB_MAX_LINES_IN_DETAILS lines per page
#define REVIEW_TEXT_FONT           SMALL_REGULAR_FONT
#define REVIEW_TEXT_LINES_PER_PAGE NB_MAX_LINES_IN_DETAILS
#else
// A long value is split inside its own step, where the first line carries the tag
#define REVIEW_TEXT_FONT           BAGL_FONT_OPEN_SANS_REGULAR_11px_1bpp
#define REVIEW_TEXT_LINES_PER_PAGE (NB_MAX_LINES - 1)
#endif

#ifdef SCREEN_SIZE_WALLET
// Title page and signature page
#define REVIEW_FRAME_PAGES 2
#else
// Title page, approve page and reject page
#define REVIEW_FRAME_PAGES 3
#endif

// A pair never takes more than one page, and the review page counter is 8 bits wide
#define MAX_REVIEW_PAIRS (UINT8_MAX - REVIEW_FRAME_PAGES)

// We will display at most 4 items on a Stax review screen
#define MAX_SIMULTANEOUS_DISPLAYED_SLOTS NB_MAX_DISPLAYED_PAIRS_IN_REVIEW
typedef struct dynamic_slot_s {
    char title[sizeof(G_transaction_summary_title)];
    char text[sizeof(G_transaction_summary_text)];
    char alternate_text[BASE58_PUBKEY_LENGTH];
    nbgl_contentTagValue_t alias_pair;
    nbgl_contentTagValueList_t alias_list;
    nbgl_contentValueExt_t alias_extension;
} dynamic_slot_t;
static dynamic_slot_t displayed_slots[MAX_SIMULTANEOUS_DISPLAYED_SLOTS];

// NBGL library has to know how many steps will be displayed
static size_t G_transaction_steps_number;

static nbgl_warning_t G_warning;
static nbgl_preludeDetails_t G_gating_prelude;
static nbgl_genericDetails_t G_gating_details;

// Returns true when the review flow can reach every part of the text.
bool is_text_reviewable(const char *text) {
    if (text == NULL) {
        PRINTF("is_text_reviewable: NULL text\n");
        return false;
    }

    // Measure and paginate with the font, width and wrapping of the review. The line count is
    // 16 bits, so it holds a text the 8 bits page index could not reach.
    uint16_t lines_number = nbgl_getTextNbLinesInWidth(REVIEW_TEXT_FONT,
                                                       text,
                                                       AVAILABLE_WIDTH,
                                                       true);
    uint16_t pages_number = (lines_number + REVIEW_TEXT_LINES_PER_PAGE - 1) /
                            REVIEW_TEXT_LINES_PER_PAGE;
    PRINTF("lines_number=%d pages_number=%d\n", lines_number, pages_number);

    return (pages_number <= MAX_REVIEW_TEXT_PAGES);
}

static bool is_summary_item_reviewable(size_t index) {
    SummaryItemKind_t kind;
    const char *value = NULL;
    bool is_reviewable = false;
    if (transaction_summary_get_item_kind(index, &kind) != 0) {
        PRINTF("No summary item at index %u\n", index);
    } else if (kind != SummaryItemText) {
        PRINTF("Summary item %u is kind %d, not a text\n", index, kind);
        is_reviewable = true;
    } else if (transaction_summary_display_item(index, review_display_flags(), &value) != 0) {
        PRINTF("Summary text item %u cannot be displayed\n", index);
    } else {
        is_reviewable = is_text_reviewable(value);
        PRINTF("Summary text item %u is_reviewable=%d\n", index, is_reviewable);
    }
    return is_reviewable;
}

bool is_transaction_summary_reviewable(size_t num_summary_steps) {
    PRINTF("num_summary_steps=%u\n", num_summary_steps);
    bool is_reviewable = (num_summary_steps <= MAX_REVIEW_PAIRS);
    if (!is_reviewable) {
        PRINTF("%u summary items exceed the %u review pairs\n",
               num_summary_steps,
               MAX_REVIEW_PAIRS);
    }
    for (size_t index = 0; is_reviewable && index < num_summary_steps; index++) {
        is_reviewable = is_summary_item_reviewable(index);
    }
    return is_reviewable;
}

// Display flags the review applies to every summary item it shows
enum DisplayFlags review_display_flags(void) {
    if (N_storage.settings.pubkey_display == PubkeyDisplayLong) {
        PRINTF("Review displays long pubkeys\n");
        return DisplayFlagLongPubkeys;
    } else {
        PRINTF("Review displays shortened pubkeys\n");
        return DisplayFlagNone;
    }
}

// Makes the current pair clickable, its page shows the alternate of the summary item at index
static void set_review_pair_alternate(uint8_t index, uint8_t slot) {
    const char *alternate_title = NULL;

    explicit_bzero(&displayed_slots[slot].alias_pair, sizeof(displayed_slots[slot].alias_pair));
    explicit_bzero(&displayed_slots[slot].alias_list, sizeof(displayed_slots[slot].alias_list));
    explicit_bzero(&displayed_slots[slot].alias_extension,
                   sizeof(displayed_slots[slot].alias_extension));
    if (transaction_summary_get_item_alternate(index,
                                               &alternate_title,
                                               displayed_slots[slot].alternate_text,
                                               sizeof(displayed_slots[slot].alternate_text)) != 0) {
        // The flow refused every alternate it cannot format before it started the review
        PRINTF("Fatal: transaction_summary_get_item_alternate failed for index %d\n", index);
        app_exit();
    }
    PRINTF("Pair %d is clickable, alternate '%s'\n", index, alternate_title);

    displayed_slots[slot].alias_pair.item = alternate_title;
    displayed_slots[slot].alias_pair.value = displayed_slots[slot].alternate_text;
    displayed_slots[slot].alias_list.pairs = &displayed_slots[slot].alias_pair;
    displayed_slots[slot].alias_list.nbPairs = 1;
    displayed_slots[slot].alias_list.wrapping = true;
    displayed_slots[slot].alias_extension.aliasType = TAG_VALUE_LIST_ALIAS;
    displayed_slots[slot].alias_extension.tagValuelist = &displayed_slots[slot].alias_list;
    G_current_pair.aliasValue = 1;
    G_current_pair.extension = &displayed_slots[slot].alias_extension;
}

// NBGL callback that returns the pair at index. G_current_pair points at values stored in
// displayed_slots, so at most ARRAY_COUNT(displayed_slots) values show at the same time.
static nbgl_contentTagValue_t *get_review_pair(uint8_t index) {
    PRINTF("get_review_pair index = %d\n", index);
    explicit_bzero(&G_current_pair, sizeof(G_current_pair));
    // We use a rotating access to the displayed_slots buffers to ensure there
    // is no overwrite by adjacent indexes
    uint8_t slot = index % ARRAY_COUNT(displayed_slots);
    // Final step is special for clear signed messages
    if (index == G_transaction_steps_number - 1 && G_operation_type == TYPE_MESSAGE &&
        G_is_clear_signed_message) {
        // For clear signed offchain messages, the last step points directly to the message
        // text to avoid truncation by the slot buffer and allow displaying long messages.
        strlcpy(displayed_slots[slot].title, "Message", sizeof(displayed_slots[slot].title));
        // G_command.message_text_start is NULL terminated by construct.
        G_current_pair.value = G_command.message_text_start;
    } else {
        // NBGL gives the pair callback no way to report an error, so the flow refused every
        // item it cannot format before it started the review
        SummaryItemKind_t kind;
        const char *value = NULL;
        if (transaction_summary_get_item_kind(index, &kind) != 0) {
            PRINTF("Fatal: transaction_summary_get_item_kind failed for index %d\n", index);
            app_exit();
        }
        if (transaction_summary_display_item(index, review_display_flags(), &value) != 0) {
            PRINTF("Fatal: transaction_summary_display_item failed for index %d\n", index);
            app_exit();
        }
        memcpy(&displayed_slots[slot].title,
               &G_transaction_summary_title,
               sizeof(displayed_slots[slot].title));
        if (kind == SummaryItemText) {
            // The text outgrows the slot buffer, the pair points to the summary text instead
            PRINTF("Text item at index %d points to the summary text\n", index);
            G_current_pair.value = value;
        } else {
            PRINTF("Item at index %d is copied in slot %d\n", index, slot);
            memcpy(&displayed_slots[slot].text,
                   &G_transaction_summary_text,
                   sizeof(displayed_slots[slot].text));
            G_current_pair.value = displayed_slots[slot].text;
            if (transaction_summary_item_has_alternate(index)) {
                set_review_pair_alternate(index, slot);
            }
        }
    }

    G_current_pair.item = displayed_slots[slot].title;
    return &G_current_pair;
}

static nbgl_reviewStatusType_t get_status_type(bool accepted) {
    // Solana "offchain message" is what we call "messages" in Ledger UI
    // Solana "onchain message" is what we call "transactions" in Ledger UI
    bool is_message = (G_operation_type == TYPE_MESSAGE);
    if (accepted) {
        return is_message ? STATUS_TYPE_MESSAGE_SIGNED : STATUS_TYPE_TRANSACTION_SIGNED;
    } else {
        return is_message ? STATUS_TYPE_MESSAGE_REJECTED : STATUS_TYPE_TRANSACTION_REJECTED;
    }
}

static void reset_signing_context(void) {
    // The preview fingerprint stays for the delayed sign.
    cs_session_reset();
    reset_trusted_info();
    reset_dynamic_token_info();
#ifdef HAVE_TX_CHECK
    clear_transaction_check();
#endif
    reset_gating_descriptor();
}

void ui_signing_review_choice(bool confirm) {
    // Refusal
    if (!confirm) {
        PRINTF("Review refused\n");
        // Each branch resets before its reply, so an error reply finds no session to abandon
        reset_signing_context();
        reply_sw(ApduReplyUserRefusal);
        nbgl_useCaseReviewStatus(get_status_type(false), ui_idle);
    } else if (G_command.is_preview_mode) {
        // Preview flows: arm the fingerprint for delayed signing
        int ret;
        if (cs_transaction_get() != NULL) {
            PRINTF("Arming the clear signing preview fingerprint\n");
            ret = store_cs_preview_fingerprint();
        } else {
            PRINTF("Arming the preview fingerprint\n");
            ret = store_preview_fingerprint(G_command.message,
                                            G_command.message_length,
                                            G_command.derivation_path,
                                            G_command.derivation_path_length);
        }
        reset_signing_context();
        if (ret == 0) {
            reply_sw(ApduReplySuccess);
            nbgl_useCaseSpinner("Signing");
        } else {
            PRINTF("Fingerprint storage failed\n");
            reply_sw(ApduReplySolanaInvalidMessage);
            nbgl_useCaseReviewStatus(get_status_type(false), ui_idle);
        }
    } else {
        // Direct sign
        int tx = set_result_sign_message();
        reset_signing_context();
        if (tx <= 0) {
            PRINTF("set_result_sign_message failed\n");
            reply_sw(ApduReplySdkException);
            nbgl_useCaseReviewStatus(get_status_type(false), ui_idle);
        } else {
            reply_data(G_io_apdu_buffer, tx, ApduReplySuccess);
            nbgl_useCaseReviewStatus(get_status_type(true), ui_idle);
        }
    }
}

// Init the base elements of the UI flow common for message and offchain message
// signing
static void init_review_content(nbgl_opType_t operation_type,
                                size_t num_summary_steps,
                                bool is_clear_signed_message) {
    G_operation_type = operation_type;
    G_transaction_steps_number = num_summary_steps;
    G_is_clear_signed_message = is_clear_signed_message;

    G_content.nbMaxLinesForValue = 0;
    G_content.smallCaseForValue = false;
    G_content.wrapping = true;
    G_content.pairs = NULL;  // to indicate that callback should be used
    G_content.callback = get_review_pair;
    G_content.startIndex = 0;
    G_content.nbPairs = G_transaction_steps_number;
}

// Returns the appropriate confirmation text based on warning bits.
static const char *maybe_warning_confirmation(const char *default_confirmation) {
    static char text[64];

    if (default_confirmation == NULL) {
        return NULL;
    }
    int written = snprintf(text,
                           sizeof(text),
                           "%s %s",
                           nbgl_useCaseGetSignPrefix(&G_warning),
                           default_confirmation);
    LEDGER_ASSERT((written > 0) && ((size_t) written < sizeof(text)), "Confirmation truncated");
    return text;
}

void ui_reset_gating_screen(void) {
    PRINTF("ui_reset_gating_screen\n");
    G_warning.prelude = NULL;
    explicit_bzero(&G_gating_prelude, sizeof(G_gating_prelude));
    explicit_bzero(&G_gating_details, sizeof(G_gating_details));
}

// Adds the gated signing warning, and the gating screen when the stored descriptor asks for it
static void set_gating_warning(void) {
    PRINTF("Adding the gated signing warning\n");
    G_warning.predefinedSet |= SET_BIT(GATED_SIGNING_WARN);
    if (G_gating_descriptor == NULL || !G_gating_descriptor->show_screen) {
        PRINTF("No gating screen for this review\n");
    } else {
        PRINTF("Adding the gating screen\n");
        ui_reset_gating_screen();
        G_gating_details.title = "Discover safer signing";
#ifdef SCREEN_SIZE_WALLET
        G_gating_details.type = QRCODE_WARNING;
        G_gating_details.qrCode.url = G_gating_descriptor->tiny_url;
        G_gating_details.qrCode.text1 = G_gating_descriptor->tiny_url;
        G_gating_details.qrCode.text2 = "Discover a safer way to sign your transactions";
        G_gating_details.qrCode.centered = true;
#endif
        G_gating_prelude.icon = &LARGE_LEDGER_ICON;
#ifdef SCREEN_SIZE_WALLET
        G_gating_prelude.title = "There is a safer\nway to sign";
        G_gating_prelude.description = G_gating_descriptor->intro_message;
#else
        G_gating_prelude.title = "\bA safer way exists:";
        G_gating_prelude.description = G_gating_descriptor->tiny_url;
#endif
        G_gating_prelude.buttonText = "Learn more";
        G_gating_prelude.footerText = "Continue to blind signing";
        G_gating_prelude.details = &G_gating_details;
        G_warning.prelude = &G_gating_prelude;
    }
}

static void start_blind_signing_ui(const char *review_title, const char *confirmation_text) {
    G_warning.predefinedSet |= SET_BIT(BLIND_SIGNING_WARN);
    if (G_operation_type == TYPE_TRANSACTION) {
        set_gating_warning();
    }
#ifdef HAVE_TX_CHECK
    if (G_operation_type == TYPE_TRANSACTION) {
        PRINTF("Applying transaction check report to blind signing review\n");
        apply_transaction_check_report(&G_warning,
                                       G_command.message,
                                       G_command.message_length,
                                       G_command.derivation_path,
                                       G_command.derivation_path_length);
    }
#endif
    nbgl_useCaseAdvancedReview(G_operation_type,
                               &G_content,
                               &ICON_SIGN_MENU,
                               review_title,
                               NULL,
                               maybe_warning_confirmation(confirmation_text),
                               NULL,
                               &G_warning,
                               ui_signing_review_choice);
}

// This function handles post warnings UI for both onchain and offchain message
// signing
static void start_message_signing_review(void) {
#ifdef HAVE_TX_CHECK
    if (G_operation_type == TYPE_TRANSACTION) {
        PRINTF("Applying transaction check report to transaction review\n");
        apply_transaction_check_report(&G_warning,
                                       G_command.message,
                                       G_command.message_length,
                                       G_command.derivation_path,
                                       G_command.derivation_path_length);
    }
#endif
    const char *review_title = NULL;
    // On Nano devices we display only the default "Sign transaction?"
    // We forward NULL to let NBGL handle it
    const char *confirmation_text = NULL;
    const nbgl_icon_details_t *icon;

    if (G_operation_type == TYPE_TRANSACTION) {
        icon = &ICON_SIGN_MENU;
        transaction_type_t transaction_type;
        transaction_summary_get_transaction_type(&transaction_type);
        PRINTF("transaction_type = %d\n", transaction_type);
        switch (transaction_type) {
            case TRANSACTION_TYPE_SOL_TRANSFER:
                review_title = "Review transaction to send SOL";
#ifdef SCREEN_SIZE_WALLET
                confirmation_text = "transaction to send SOL?";
#endif
                break;
            case TRANSACTION_TYPE_SPL_TRANSFER:
                review_title = "Review transaction to send tokens";
#ifdef SCREEN_SIZE_WALLET
                confirmation_text = "transaction to send tokens?";
#endif
                break;
            case TRANSACTION_TYPE_SOL_STAKING:
                review_title = "Review transaction to delegate stake";
#ifdef SCREEN_SIZE_WALLET
                confirmation_text = "transaction to delegate stake?";
#endif
                break;
            case TRANSACTION_TYPE_SOL_DEACTIVATE_STAKE:
                review_title = "Review transaction to deactivate stake";
#ifdef SCREEN_SIZE_WALLET
                confirmation_text = "transaction to deactivate stake?";
#endif
                break;
            case TRANSACTION_TYPE_SOL_ACTIVATE_STAKE:
                review_title = "Review transaction to activate stake";
#ifdef SCREEN_SIZE_WALLET
                confirmation_text = "transaction to activate stake?";
#endif
                break;
            case TRANSACTION_TYPE_SOL_WITHDRAW:
                review_title = "Review transaction to withdraw SOL";
#ifdef SCREEN_SIZE_WALLET
                confirmation_text = "transaction to withdraw SOL?";
#endif
                break;
            case TRANSACTION_TYPE_BLIND_SIGNING:
                G_warning.predefinedSet |= SET_BIT(BLIND_SIGNING_WARN);
                review_title = "Review transaction";
#ifdef SCREEN_SIZE_WALLET
                confirmation_text = "transaction?";
#else
                confirmation_text = "transaction";
#endif
                break;
            case TRANSACTION_TYPE_OTHER:
            default:
                review_title = "Review transaction";
#ifdef SCREEN_SIZE_WALLET
                confirmation_text = "transaction?";
#endif
                break;
        }
    } else {
        // Offchain message signing
        icon = &ICON_REVIEW;
        review_title = "Review message";
#ifdef SCREEN_SIZE_WALLET
        confirmation_text = "message?";
#endif
    }

    nbgl_useCaseAdvancedReview(G_operation_type,
                               &G_content,
                               icon,
                               review_title,
                               NULL,
                               maybe_warning_confirmation(confirmation_text),
                               NULL,
                               &G_warning,
                               ui_signing_review_choice);
}

// Token warnings, in the order the user is shown them before the review
typedef enum token_warning_e {
    TOKEN_WARNING_UNKNOWN_OWNER = 0,
    TOKEN_WARNING_TRANSFER_HOOK,
    TOKEN_WARNING_TRANSFER_FEE,
    TOKEN_WARNING_COUNT,
} token_warning_t;

static token_warning_t G_next_token_warning;

static bool is_token_warning_active(token_warning_t token_warning) {
    bool fee_warning;
    bool hook_warning;
    bool active = false;

    transaction_summary_get_token_warnings(&fee_warning, &hook_warning);
    switch (token_warning) {
        case TOKEN_WARNING_UNKNOWN_OWNER:
            active = transaction_summary_has_unknown_owner_warning();
            break;
        case TOKEN_WARNING_TRANSFER_HOOK:
            active = hook_warning;
            break;
        case TOKEN_WARNING_TRANSFER_FEE:
            active = fee_warning;
            break;
        case TOKEN_WARNING_COUNT:
        default:
            PRINTF("Unknown token warning %d\n", token_warning);
            break;
    }
    PRINTF("Token warning %d active=%d\n", token_warning, active);
    return active;
}

static void show_next_token_warning(void);

static void on_token_warning_choice(bool cancel) {
    if (cancel) {
        PRINTF("Token warning %d refused\n", G_next_token_warning);
        ui_signing_review_choice(false);
    } else {
        PRINTF("Token warning %d accepted\n", G_next_token_warning);
        G_next_token_warning++;
        show_next_token_warning();
    }
}

// Shows the next active token warning, or the review once the user accepted all of them
static void show_next_token_warning(void) {
    while (G_next_token_warning < TOKEN_WARNING_COUNT &&
           !is_token_warning_active(G_next_token_warning)) {
        G_next_token_warning++;
    }

    if (G_next_token_warning == TOKEN_WARNING_COUNT) {
        PRINTF("No token warning left, start the review\n");
        start_message_signing_review();
    } else {
        const char *warning_title = NULL;
        const char *warning_text = NULL;
        switch (G_next_token_warning) {
            case TOKEN_WARNING_UNKNOWN_OWNER:
                PRINTF("Show the unknown owner warning\n");
                warning_title = "Destination token account owner unknown";
#ifdef SCREEN_SIZE_WALLET
                warning_text =
                    "This transaction sends tokens to a token account whose owner cannot be "
                    "displayed.";
#else
                // The Nano repeats the title on one line above each page of text and cuts out its
                // middle, so the full title is shown alone
                PRINTF("No description for the unknown owner warning on Nano\n");
#endif
                break;
            case TOKEN_WARNING_TRANSFER_HOOK:
                PRINTF("Show the transfer hook warning\n");
                warning_title = "Transfer Hook";
                warning_text =
                    "This transaction invokes a custom program. It may lead to "
                    "unexpected "
                    "behaviour.";
                break;
            case TOKEN_WARNING_TRANSFER_FEE:
                PRINTF("Show the transfer fee warning\n");
#ifdef SCREEN_SIZE_WALLET
                warning_title = "Token Extensions cannot be verified";
#else
                // The Nano title holds one line, and the SDK appends a page counter to it before
                // it cuts the middle out. The full wording would lose its negation on screen.
                warning_title = "Extra fees";
#endif
                warning_text =
                    "A token in this transaction may contain Transfer Fee "
                    "extension which would "
                    "lead "
                    "to additional fees upon broadcast.";
                break;
            case TOKEN_WARNING_COUNT:
            default:
                PRINTF("Unknown token warning %d\n", G_next_token_warning);
                break;
        }
        if (warning_title == NULL) {
            PRINTF("No title for token warning %d, refuse the transaction\n", G_next_token_warning);
            ui_signing_review_choice(false);
        } else {
            nbgl_useCaseChoice(&ICON_WARNING,
                               warning_title,
                               warning_text,
                               "Back to safety",
                               "Continue anyway",
                               on_token_warning_choice);
        }
    }
}

void start_sign_message_ui(size_t num_summary_steps) {
    explicit_bzero(&G_warning, sizeof(nbgl_warning_t));
    init_review_content(TYPE_TRANSACTION, num_summary_steps, false);

    if (transaction_summary_is_blind_signing()) {
        start_blind_signing_ui("Review transaction", "transaction?");
    } else {
        G_next_token_warning = TOKEN_WARNING_UNKNOWN_OWNER;
        show_next_token_warning();
    }
}

void start_sign_offchain_message_ui(bool is_clear_signable,
                                    bool is_ascii,
                                    size_t num_summary_steps) {
    explicit_bzero(&G_warning, sizeof(nbgl_warning_t));
    init_review_content(TYPE_MESSAGE, num_summary_steps, is_clear_signable);

    if (is_clear_signable) {
        PRINTF("Clear signing the message text\n");
        start_message_signing_review();
    } else if (!is_ascii) {
        PRINTF("Non-ASCII message, blind signing required\n");
        start_blind_signing_ui("Review UTF-8 message", "UTF-8 message");
    } else {
        PRINTF("Message text out of review reach, blind signing required\n");
        start_blind_signing_ui("Review message", "message");
    }
}

#ifdef SCREEN_SIZE_WALLET
static void ui_error_blind_signing_choice(bool confirm) {
    if (confirm) {
        ui_settings();
    } else {
        ui_idle();
    }
}
#endif

void start_blind_sign_error_ui(void) {
#ifdef SCREEN_SIZE_WALLET
    nbgl_useCaseChoice(&ICON_WARNING,
                       "This transaction cannot be clear-signed",
                       "Enable blind signing in the settings to sign this transaction.",
                       "Go to settings",
                       "Reject transaction",
                       ui_error_blind_signing_choice);
#else
    nbgl_useCaseAction(&ICON_WARNING, "Blind signing must\nbe enabled in\nsettings", NULL, ui_idle);
#endif
}

void ui_transaction_modal(bool is_success) {
    if (is_success) {
        nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_SIGNED, ui_idle);
    } else {
        nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_REJECTED, ui_idle);
    }
}

void ui_transaction_cancelled(void) {
    PRINTF("Showing transaction cancelled status\n");
    nbgl_useCaseStatus("Transaction cancelled", false, ui_idle);
}

void ui_clear_signing_processing(void) {
    PRINTF("Showing clear signing processing spinner\n");
    nbgl_useCaseSpinner("Processing");
}

// Function called by NBGL to get the pair indexed by "index" for the generic
// clear signing review. The flat index is translated into the proper
// instruction/field from the hierarchical renderer data.
static nbgl_contentTagValue_t *cs_get_review_pair(uint8_t index) {
    PRINTF("cs_get_review_pair index=%d\n", index);
    cs_display_flat_element_t flat;
    if (cs_display_renderer_flat_element(index, &flat) != 0) {
        PRINTF("cs_get_review_pair: flat element failed at index %d\n", index);
        app_exit();
    }
    explicit_bzero(&G_current_pair, sizeof(G_current_pair));
    G_current_pair.item = flat.title;
    G_current_pair.value = flat.value;
    G_current_pair.centeredInfo = flat.centered_info;
    G_current_pair.forcePageStart = flat.force_page_start;
    return &G_current_pair;
}

int ui_clear_signing_review(void) {
    size_t flat_count = cs_display_renderer_flat_count();
    PRINTF("ui_clear_signing_review: %d flat elements\n", (int) flat_count);

    // Too many pairs wrap the page counter: the review would stop short of the transaction
    // and still offer the Sign button
    if (flat_count > MAX_REVIEW_PAIRS) {
        PRINTF("ui_clear_signing_review: %d elements exceed the %d NBGL can display\n",
               (int) flat_count,
               MAX_REVIEW_PAIRS);
        return -1;
    }

    // A value too long for its own page counter would be reviewed in part only
    for (size_t index = 0; index < flat_count; index++) {
        cs_display_flat_element_t flat;
        if (cs_display_renderer_flat_element(index, &flat) != 0) {
            PRINTF("ui_clear_signing_review: flat element failed at index %u\n", (unsigned) index);
            return -1;
        }
        if (!is_text_reviewable(flat.value)) {
            PRINTF("ui_clear_signing_review: value of element %u is out of review reach\n",
                   (unsigned) index);
            return -1;
        }
    }

    const cs_transaction_t *cs_transaction = cs_transaction_get();
    if (cs_transaction == NULL) {
        PRINTF("ui_clear_signing_review: no captured transaction\n");
        return -1;
    }

    explicit_bzero(&G_warning, sizeof(nbgl_warning_t));
#ifdef HAVE_TX_CHECK
    PRINTF("Applying transaction check report to clear signing review\n");
    // The prompt APDU carries no payload: the report is validated against the transaction
    // and the derivation path captured when the session opened.
    apply_transaction_check_report(&G_warning,
                                   cs_transaction->transaction,
                                   cs_transaction->transaction_size,
                                   cs_transaction->derivation_path,
                                   cs_transaction->derivation_path_length);
#endif
    init_review_content(TYPE_TRANSACTION, flat_count, false);
    G_content.callback = cs_get_review_pair;

    size_t instruction_count = cs_display_renderer_instruction_count();

    if (instruction_count == 1) {
        const cs_display_instruction_t *instruction = cs_display_renderer_instruction(0);
        static char review_title[96];
        static char finish_title[128];
        int written;
        written = snprintf(review_title,
                           sizeof(review_title),
                           "Review transaction to %s",
                           instruction->intent);
        if (written < 0 || (size_t) written >= sizeof(review_title)) {
            PRINTF("review_title truncated: intent '%s' too long\n", instruction->intent);
            return -1;
        }
        written = snprintf(finish_title,
                           sizeof(finish_title),
                           "%s transaction to %s?",
                           nbgl_useCaseGetSignPrefix(&G_warning),
                           instruction->intent);
        if (written < 0 || (size_t) written >= sizeof(finish_title)) {
            PRINTF("finish_title truncated: intent '%s' too long\n", instruction->intent);
            return -1;
        }
        nbgl_useCaseAdvancedReview(TYPE_TRANSACTION,
                                   &G_content,
                                   &ICON_SIGN_MENU,
                                   review_title,
                                   NULL,
#ifdef SCREEN_SIZE_WALLET
                                   finish_title,
#else
                                   NULL,
#endif
                                   NULL,
                                   &G_warning,
                                   ui_signing_review_choice);
    } else {
        nbgl_useCaseAdvancedReview(TYPE_TRANSACTION,
                                   &G_content,
                                   &ICON_SIGN_MENU,
                                   "Review transaction",
                                   NULL,
#ifdef SCREEN_SIZE_WALLET
                                   maybe_warning_confirmation("transaction on the Solana network?"),
#else
                                   NULL,
#endif
                                   NULL,
                                   &G_warning,
                                   ui_signing_review_choice);
    }
    return 0;
}
