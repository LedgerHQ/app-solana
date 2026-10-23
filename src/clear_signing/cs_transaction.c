#include <os.h>
#include <string.h>

#include "cs_transaction.h"
#include "cs_instruction_template.h"
#include "cs_display_renderer.h"
#include "cs_enum_cache.h"
#include "cs_token_account_cache.h"
#include "cs_trusted_name_cache.h"
#include "cs_alt_cache.h"
#include "idl_pool.h"
#include "apdu.h"
#include "app_mem_utils.h"
#include "handle_get_challenge.h"
#include "ui_api.h"

static cs_transaction_t *G_cs_transaction;

void cs_session_clear(void) {
    PRINTF("cs_session_clear: dropping session data and rolling the challenge\n");
    cs_transaction_reset();
    roll_challenge();
}

void cs_session_reset(void) {
    PRINTF("cs_session_reset: returning to IDLE\n");
    cs_session_clear();
    G_cs_session_state = CS_SESSION_IDLE;
}

void cs_session_abandon(cs_abandon_reason_t reason) {
    PRINTF("cs_session_abandon: state=%d reason=%d\n", G_cs_session_state, reason);
    // The processing spinner is on screen for as long as a session is active
    if (G_cs_session_state != CS_SESSION_IDLE) {
        switch (reason) {
            case CS_ABANDON_ERROR:
                PRINTF("Active session abandoned on error, showing rejection\n");
                ui_transaction_modal(false);
                break;
            case CS_ABANDON_CANCEL:
                PRINTF("Active session abandoned by an unrelated APDU, showing cancellation\n");
                ui_transaction_cancelled();
                break;
            default:
                PRINTF("Unexpected abandon reason %d\n", reason);
                break;
        }
    } else {
        PRINTF("No active session to abandon\n");
    }
    cs_session_reset();
}

int cs_check_state(cs_session_state_t expected) {
    if (G_cs_session_state != expected) {
        PRINTF("cs state: expected %d, got %d\n", expected, G_cs_session_state);
        return ApduReplySolanaClearSigningInvalidState;
    }
    return 0;
}

void cs_transaction_reset(void) {
    cs_display_renderer_reset();
    cs_instruction_template_table_reset();
    cs_enum_cache_reset();
    cs_token_account_cache_reset();
    cs_trusted_name_cache_reset();
    cs_alt_cache_reset();
    idl_pool_reset();
    if (G_cs_transaction != NULL) {
        if (G_cs_transaction->transaction != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &G_cs_transaction->transaction);
        }
        APP_MEM_FREE_AND_NULL((void **) &G_cs_transaction);
    }
}

int cs_transaction_begin(const uint8_t *transaction,
                         size_t transaction_size,
                         const uint32_t *derivation_path,
                         uint32_t derivation_path_length) {
    // A begin builds from a cleared context; an existing one is a scheduling error.
    if (G_cs_transaction != NULL) {
        PRINTF("cs_transaction_begin: context already allocated, refusing to begin\n");
        return -1;
    }

    if (transaction == NULL || transaction_size == 0) {
        PRINTF("cs_transaction_begin: empty transaction\n");
        return -1;
    }

    if (derivation_path == NULL || derivation_path_length == 0 ||
        derivation_path_length > MAX_BIP32_PATH_LENGTH) {
        PRINTF("cs_transaction_begin: invalid derivation path\n");
        return -1;
    }

    if (!APP_MEM_CALLOC((void **) &G_cs_transaction, sizeof(cs_transaction_t))) {
        PRINTF("cs_transaction_begin: context allocation failed\n");
        return -1;
    }

    G_cs_transaction->transaction = APP_MEM_ALLOC(transaction_size);
    if (G_cs_transaction->transaction == NULL) {
        PRINTF("cs_transaction_begin: transaction copy allocation failed\n");
        return -1;
    }

    memcpy(G_cs_transaction->transaction, transaction, transaction_size);
    G_cs_transaction->transaction_size = transaction_size;
    memcpy(G_cs_transaction->derivation_path,
           derivation_path,
           derivation_path_length * sizeof(uint32_t));
    G_cs_transaction->derivation_path_length = derivation_path_length;
    return 0;
}

const cs_transaction_t *cs_transaction_get(void) {
    return G_cs_transaction;
}
