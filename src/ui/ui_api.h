#pragma once

#include "os.h"
#include "sol/transaction_summary.h"

#if defined(TARGET_NANOX) || defined(TARGET_NANOS2)
#define ICON_HOME      C_home_solana_14px
#define ICON_SIGN_MENU C_home_solana_white_14px
#define ICON_WARNING   C_icon_warning
#define ICON_REVIEW    C_icon_certificate
#elif defined(TARGET_STAX) || defined(TARGET_FLEX)
#define ICON_HOME      C_home_solana_64px
#define ICON_SIGN_MENU C_home_solana_64px
#define ICON_WARNING   C_Warning_64px
#define ICON_REVIEW    C_Review_64px
#elif defined(TARGET_APEX_P)
#define ICON_HOME      C_home_solana_48px
#define ICON_SIGN_MENU C_home_solana_48px
#define ICON_WARNING   C_Warning_48px
#define ICON_REVIEW    C_Review_48px
#endif

void ui_idle(void);

void ui_settings(void);

void ui_get_public_key(void);

void start_blind_sign_error_ui(void);

void start_sign_message_ui(size_t num_summary_steps);

void start_blind_sign_tx_ui(size_t num_summary_steps);

// Detaches the gating screen from the review before its descriptor is freed
void ui_reset_gating_screen(void);

bool is_text_reviewable(const char *text);

bool is_transaction_summary_reviewable(size_t num_summary_steps);

enum DisplayFlags review_display_flags(void);

void start_sign_offchain_message_ui(bool is_clear_signable,
                                    bool is_ascii,
                                    size_t num_summary_steps);

int ui_clear_signing_review(void);

void ui_signing_review_choice(bool confirm);

void ui_transaction_modal(bool is_success);

void ui_transaction_cancelled(void);

void ui_clear_signing_processing(void);
