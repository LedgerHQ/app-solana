#include "handle_provide_transaction_check.h"

#ifdef HAVE_TX_CHECK

#include <os.h>
#include <stdint.h>
#include <string.h>

#include "apdu.h"
#include "globals.h"
#include "io.h"
#include "utils.h"
#include "ui_api.h"
#include "reply.h"
#include "transaction_check_entrypoints.h"

// Shortest base58 encoding of a public key: one '1' per leading zero byte
#define BASE58_PUBKEY_MIN_LENGTH PUBKEY_LENGTH

typedef struct signer_s {
    const uint32_t *derivation_path;
    uint32_t derivation_path_length;
} signer_t;

static int reply_opt_in_state(bool enabled) {
    PRINTF("Opt-in reply: enabled=%d\n", enabled);
    G_io_apdu_buffer[0] = enabled;
    return reply_data(G_io_apdu_buffer, sizeof(G_io_apdu_buffer[0]), ApduReplySuccess);
}

void clear_transaction_check(void) {
    PRINTF("Clearing the Transaction Check report\n");
    tx_check_clear();
}

static int handle_transaction_check_descriptor(const buffer_t *payload) {
    int ret;
    tx_check_status_t status = tx_check_provide_descriptor(payload);

    PRINTF("Transaction Check descriptor status=%d\n", status);
    switch (status) {
        case TX_CHECK_SUCCESS:
            PRINTF("Transaction Check descriptor stored\n");
            ret = reply_sw(ApduReplySuccess);
            break;
        case TX_CHECK_DISABLED:
            PRINTF("Error: Transaction Check is disabled\n");
            ret = reply_sw(ApduReplySdkNotSupported);
            break;
        case TX_CHECK_NOT_ALLOWED:
            PRINTF("Error: Transaction Check descriptor not allowed in this state\n");
            ret = reply_sw(ApduReplySdkNotSupported);
            break;
        case TX_CHECK_INVALID_SIGNATURE:
            PRINTF("Error: Transaction Check descriptor signature rejected\n");
            ret = reply_sw(ApduReplySolanaInvalidTransactionCheck);
            break;
        case TX_CHECK_INVALID_DESCRIPTOR:
            PRINTF("Error: invalid Transaction Check descriptor\n");
            ret = reply_sw(ApduReplySolanaInvalidTransactionCheck);
            break;
        case TX_CHECK_PENDING:
        default:
            PRINTF("Error: unexpected Transaction Check descriptor status %d\n", status);
            ret = reply_sw(ApduReplySdkException);
            break;
    }
    return ret;
}

int handle_provide_transaction_check(void) {
    uint8_t p1 = G_io_apdu_buffer[OFFSET_P1];
    buffer_t payload = {.ptr = G_command.message, .size = G_command.message_length};

    switch (p1) {
        case 0x00:
            return handle_transaction_check_descriptor(&payload);
        case 0x01:
            // Opt-in request: one byte 00
            if ((payload.size != 1) || (payload.ptr[0] != 0x00)) {
                PRINTF("Error: invalid opt-in payload\n");
                return reply_sw(ApduReplySdkInvalidParameter);
            }
            return handle_transaction_check_opt_in();
        default:
            PRINTF("Error: unknown P1 %d for Transaction Check\n", p1);
            return reply_sw(ApduReplySdkInvalidParameter);
    }
}

void apply_transaction_check_report(nbgl_warning_t *warning,
                                    const uint8_t *message,
                                    size_t message_size,
                                    const uint32_t *derivation_path,
                                    uint32_t derivation_path_length) {
    uint8_t tx_hash[HASH_LENGTH];
    signer_t signer = {.derivation_path = derivation_path,
                       .derivation_path_length = derivation_path_length};
    tx_check_context_t context = {.type = TRANSACTION_CHECK_TYPE_TRANSACTION, .app_data = &signer};

    PRINTF("[TX CHECK] apply report on %u-byte message, %u path elements\n",
           message_size,
           derivation_path_length);

    if ((message != NULL) && (message_size != 0) && (derivation_path != NULL) &&
        (derivation_path_length != 0)) {
        size_t hash_length = cx_hash_sha256(message, message_size, tx_hash, HASH_LENGTH);
        LEDGER_ASSERT(hash_length == HASH_LENGTH, "Transaction hash failed");
        context.tx_hash = tx_hash;
    } else {
        PRINTF("[TX CHECK] No transaction to validate the report against\n");
    }
    tx_check_apply_report(warning, &context);
}

int handle_transaction_check_opt_in(void) {
    int ret;
    tx_check_status_t status = tx_check_opt_in(true);

    PRINTF("Transaction Check opt-in status=%d\n", status);
    switch (status) {
        case TX_CHECK_PENDING:
            PRINTF("Opt-in screen displayed, the reply comes after the user choice\n");
            ret = 0;
            break;
        case TX_CHECK_SUCCESS:
            PRINTF("Transaction Check already opted in\n");
            ret = reply_opt_in_state(N_storage.settings.tx_check_enable);
            break;
        case TX_CHECK_DISABLED:
        case TX_CHECK_NOT_ALLOWED:
        case TX_CHECK_INVALID_SIGNATURE:
        case TX_CHECK_INVALID_DESCRIPTOR:
        default:
            PRINTF("Error: unexpected Transaction Check opt-in status %d\n", status);
            ret = reply_sw(ApduReplySdkException);
            break;
    }
    return ret;
}

// Functions called by the SDK Transaction Check feature

bool handle_check_tx_report(const tlv_transaction_check_out_t *descriptor) {
    // No typed data on Solana
    if ((descriptor->type != TRANSACTION_CHECK_TYPE_TRANSACTION) ||
        descriptor->domain_hash_received) {
        PRINTF("Error: only transaction reports are supported\n");
        return false;
    }
    if ((descriptor->address.size < BASE58_PUBKEY_MIN_LENGTH) ||
        (descriptor->address.size >= BASE58_PUBKEY_LENGTH)) {
        PRINTF("Error: invalid address size %u\n", descriptor->address.size);
        return false;
    }
    return true;
}

bool handle_check_tx_report_signer(const uint8_t *address,
                                   size_t address_length,
                                   const tx_check_context_t *context) {
    const signer_t *signer = context->app_data;
    uint8_t signer_pubkey[PUBKEY_LENGTH];
    char signer_base58[BASE58_PUBKEY_LENGTH];

    // Address is the base58 encoding of the signer public key
    cx_err_t cx_err = get_public_key(signer_pubkey,
                                     signer->derivation_path,
                                     signer->derivation_path_length);
    if (cx_err != CX_OK) {
        PRINTF("[TX CHECK] Unable to derive public key, err=%d\n", cx_err);
        return false;
    }
    if (encode_base58(signer_pubkey, PUBKEY_LENGTH, signer_base58, sizeof(signer_base58)) != 0) {
        PRINTF("[TX CHECK] encode_base58 failed\n");
        return false;
    }
    if ((address_length != strlen(signer_base58)) ||
        (memcmp(address, signer_base58, address_length) != 0)) {
        PRINTF("[TX CHECK] ADDRESS mismatch: %.*s != %s\n", address_length, address, signer_base58);
        return false;
    }
    return true;
}

bool handle_check_tx_report_chain_id(bool chain_id_received,
                                     uint64_t chain_id,
                                     const tx_check_context_t *context) {
    UNUSED(context);
    // Mainnet-only: the device can't bind a message to a network, so a devnet/testnet
    // report could downgrade the risk of a mainnet transaction.
    if (!chain_id_received || (chain_id != SOLANA_CHAIN_ID_MAINNET)) {
        PRINTF("[TX CHECK] Non-mainnet chain_id rejected\n");
        return false;
    }
    return true;
}

bool handle_tx_check_get_setting(tx_check_setting_t setting) {
    switch (setting) {
        case TX_CHECK_SETTING_OPT_IN:
            return N_storage.settings.tx_check_opt_in;
        case TX_CHECK_SETTING_ENABLE:
            return N_storage.settings.tx_check_enable;
        default:
            PRINTF("[TX CHECK] Unknown setting %d\n", setting);
            return false;
    }
}

void handle_tx_check_set_setting(tx_check_setting_t setting, bool value) {
    uint8_t new_value = value;

    switch (setting) {
        case TX_CHECK_SETTING_OPT_IN:
            PRINTF("Writing Transaction Check opt-in setting=%d\n", new_value);
            nvm_write((void *) &N_storage.settings.tx_check_opt_in, &new_value, sizeof(new_value));
            break;
        case TX_CHECK_SETTING_ENABLE:
            PRINTF("Writing Transaction Check enable setting=%d\n", new_value);
            nvm_write((void *) &N_storage.settings.tx_check_enable, &new_value, sizeof(new_value));
            break;
        default:
            PRINTF("Error: unknown Transaction Check setting %d\n", setting);
            break;
    }
}

bool handle_tx_check_is_idle(void) {
    PRINTF("Clear signing session state=%d\n", G_cs_session_state);
    return G_cs_session_state == CS_SESSION_IDLE;
}

void handle_tx_check_opt_in_response(bool enabled) {
    PRINTF("User answered the opt-in request\n");
    reply_opt_in_state(enabled);
}

void finalize_ui_tx_check_opt_in(bool response_expected) {
    if (response_expected) {
        PRINTF("Opt-in flow started by an APDU, back to the home screen\n");
        ui_idle();
    } else {
        PRINTF("Opt-in flow started from the settings, back to the settings\n");
        ui_settings();
    }
}

#endif  // HAVE_TX_CHECK
