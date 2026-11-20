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

// Signer of the message bound to the report, forwarded to the entrypoints
typedef struct signer_s {
    const uint32_t *derivation_path;
    uint32_t derivation_path_length;
} signer_t;

/**
 * @brief Reply to an opt-in request with the 1-byte enable state.
 *
 * @param[in] enabled Transaction Check enable state
 * @return Result of the reply sent
 */
static int reply_opt_in_state(bool enabled) {
    G_io_apdu_buffer[0] = enabled;
    return reply_data(G_io_apdu_buffer, sizeof(G_io_apdu_buffer[0]), ApduReplySuccess);
}

/**
 * @brief Erase the stored Transaction Check report.
 */
void clear_transaction_check(void) {
    tx_check_clear();
}

/**
 * @brief Handle the Transaction Check APDU: descriptor (P1 0x00) or opt-in request (P1 0x01).
 *
 * @return Result of the reply sent, 0 when the reply is deferred
 */
int handle_provide_transaction_check(void) {
    uint8_t p1 = G_io_apdu_buffer[OFFSET_P1];
    buffer_t payload = {.ptr = G_command.message, .size = G_command.message_length};

    switch (p1) {
        case 0x00:
            // TX check data payload
            switch (tx_check_provide_descriptor(&payload)) {
                case TX_CHECK_SUCCESS:
                    return reply_sw(ApduReplySuccess);
                case TX_CHECK_DISABLED:
                    PRINTF("Error: Transaction Check is disabled\n");
                    return reply_sw(ApduReplySdkNotSupported);
                case TX_CHECK_NOT_ALLOWED:
                    // Same status word as a descriptor received in a swap
                    return reply_sw(ApduReplySdkNotSupported);
                case TX_CHECK_INVALID_SIGNATURE:
                case TX_CHECK_INVALID_DESCRIPTOR:
                default:
                    return reply_sw(ApduReplySolanaInvalidTransactionCheck);
            }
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

/**
 * @brief Bind the received report to the message being signed and fill the review warning.
 *
 * @param[in,out] warning                Review warning
 * @param[in]     message                Message being signed
 * @param[in]     message_size           Message size
 * @param[in]     derivation_path        Signer derivation path
 * @param[in]     derivation_path_length Number of derivation path elements
 */
void apply_transaction_check_report(nbgl_warning_t *warning,
                                    const uint8_t *message,
                                    size_t message_size,
                                    const uint32_t *derivation_path,
                                    uint32_t derivation_path_length) {
    uint8_t tx_hash[HASH_LENGTH];
    signer_t signer = {.derivation_path = derivation_path,
                       .derivation_path_length = derivation_path_length};
    tx_check_context_t ctx = {.type = TRANSACTION_CHECK_TYPE_TRANSACTION, .app_data = &signer};

    PRINTF("[TX CHECK] apply report on %u-byte message, %u path elements\n",
           message_size,
           derivation_path_length);

    if ((message != NULL) && (message_size != 0) && (derivation_path != NULL) &&
        (derivation_path_length != 0)) {
        // tx_hash: SHA-256 of the raw transaction message
        size_t hash_length = cx_hash_sha256(message, message_size, tx_hash, HASH_LENGTH);
        LEDGER_ASSERT(hash_length == HASH_LENGTH, "Transaction hash failed");
        ctx.tx_hash = tx_hash;
    } else {
        PRINTF("[TX CHECK] No transaction to validate the report against\n");
    }
    tx_check_apply_report(warning, &ctx);
}

/**
 * @brief Handle an opt-in request: reply at once, or once the user has chosen.
 *
 * @return Result of the reply sent, 0 when the reply is deferred
 */
int handle_transaction_check_opt_in(void) {
    switch (tx_check_opt_in(true)) {
        case TX_CHECK_PENDING:
            // Replied from handle_tx_check_opt_in_response() once the user has chosen
            return 0;
        case TX_CHECK_SUCCESS:
            PRINTF("Transaction Checks already opted in\n");
            return reply_opt_in_state(N_storage.settings.tx_check_enable);
        case TX_CHECK_NOT_ALLOWED:
        default:
            // Same status word as an opt-in request received in a swap
            return reply_sw(ApduReplySdkNotSupported);
    }
}

// =============================================================================
// SDK Transaction Check entrypoints
// =============================================================================

/**
 * @brief Check the Solana fields of a received descriptor: transactions only, signed by a
 *        base58 public key.
 *
 * @param[in] descriptor Parsed descriptor
 * @return true to store the descriptor
 */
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

/**
 * @brief Check that the report address is the base58 public key of the signer.
 *
 * @param[in] address     Address received in the descriptor
 * @param[in] address_len Address length
 * @param[in] ctx         Operation being signed, holding the signer derivation path
 * @return true if the address is the signer
 */
bool handle_check_tx_report_signer(const uint8_t *address,
                                   size_t address_len,
                                   const tx_check_context_t *ctx) {
    const signer_t *signer = ctx->app_data;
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
    if ((address_len != strlen(signer_base58)) ||
        (memcmp(address, signer_base58, address_len) != 0)) {
        PRINTF("[TX CHECK] ADDRESS mismatch: %.*s != %s\n", address_len, address, signer_base58);
        return false;
    }
    return true;
}

/**
 * @brief Accept only reports for Solana mainnet.
 *
 * @param[in] chain_id_received Whether the descriptor holds a chain ID
 * @param[in] chain_id          Chain ID of the descriptor
 * @param[in] ctx               Operation being signed (unused)
 * @return true if the report applies to mainnet
 */
bool handle_check_tx_report_chain_id(bool chain_id_received,
                                     uint64_t chain_id,
                                     const tx_check_context_t *ctx) {
    UNUSED(ctx);
    // Mainnet-only: the device can't bind a message to a network, so a devnet/testnet
    // report could downgrade the risk of a mainnet transaction.
    if (!chain_id_received || (chain_id != SOLANA_CHAIN_ID_MAINNET)) {
        PRINTF("[TX CHECK] Non-mainnet chain_id rejected\n");
        return false;
    }
    return true;
}

/**
 * @brief Read a Transaction Check setting from the NVM storage.
 *
 * @param[in] setting Setting to read
 * @return Setting value
 */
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

/**
 * @brief Write a Transaction Check setting to the NVM storage, if its value changes.
 *
 * @param[in] setting Setting to write
 * @param[in] value   New value
 */
void handle_tx_check_set_setting(tx_check_setting_t setting, bool value) {
    const volatile uint8_t *stored = NULL;
    uint8_t new_value = value;

    switch (setting) {
        case TX_CHECK_SETTING_OPT_IN:
            stored = &N_storage.settings.tx_check_opt_in;
            break;
        case TX_CHECK_SETTING_ENABLE:
            stored = &N_storage.settings.tx_check_enable;
            break;
        default:
            PRINTF("[TX CHECK] Unknown setting %d\n", setting);
            return;
    }
    if (*stored != new_value) {
        nvm_write((void *) stored, &new_value, sizeof(new_value));
    }
}

/**
 * @brief Tell whether no clear signing session is in progress.
 *
 * @return true if the opt-in screen can be displayed
 */
bool handle_tx_check_is_idle(void) {
    return G_cs_session_state == CS_SESSION_IDLE;
}

/**
 * @brief Reply to an opt-in request with the 1-byte enable state.
 *
 * @param[in] enabled Transaction Check enable state
 */
void handle_tx_check_opt_in_response(bool enabled) {
    reply_opt_in_state(enabled);
}

/**
 * @brief Leave the opt-in flow, to the home screen or back to the settings.
 *
 * @param[in] response_expected Whether the flow was started by an APDU
 */
void finalize_ui_tx_check_opt_in(bool response_expected) {
    if (response_expected) {
        ui_idle();
    } else {
        ui_settings();
    }
}

#endif  // HAVE_TX_CHECK
