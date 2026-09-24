#include <os.h>
#include <stdint.h>
#include <string.h>

#include "handle_provide_trusted_name.h"
#include "apdu.h"
#include "globals.h"
#include "io.h"
#include "cs_transaction.h"
#include "cs_trusted_name_cache.h"
#include "tlv_use_case_trusted_name.h"

#include "sol/printer.h"
#include "sol/pubkey.h"
#include "reply.h"

// Chain id carried by a Solana mainnet trusted-name descriptor.
#define SOLANA_CHAIN_ID 900

// Serialization version the clear-signing spec mandates for TRUSTED_NAME. The SDK use case
// accepts every version it knows, so the one this app reads is pinned here.
#define TRUSTED_NAME_STRUCT_VERSION 2

// Returns true when the application version is higher than NOT_VALID_AFTER
static bool is_trusted_name_expired(const tlv_trusted_name_out_t *tlv_output) {
    bool expired = false;
    if (!tlv_output->not_valid_after_received) {
        PRINTF("Trusted name has no expiry\n");
    } else {
        PRINTF("Trusted name not valid after %u.%u.%u, application is %u.%u.%u\n",
               tlv_output->not_valid_after.major,
               tlv_output->not_valid_after.minor,
               tlv_output->not_valid_after.patch,
               MAJOR_VERSION,
               MINOR_VERSION,
               PATCH_VERSION);
        if (tlv_output->not_valid_after.major != MAJOR_VERSION) {
            PRINTF("Expiry decided by major version\n");
            expired = tlv_output->not_valid_after.major < MAJOR_VERSION;
        } else if (tlv_output->not_valid_after.minor != MINOR_VERSION) {
            PRINTF("Expiry decided by minor version\n");
            expired = tlv_output->not_valid_after.minor < MINOR_VERSION;
        } else {
            PRINTF("Expiry decided by patch version\n");
            expired = tlv_output->not_valid_after.patch < PATCH_VERSION;
        }
    }
    PRINTF("expired=%d\n", expired);
    return expired;
}

static int handle_provide_trusted_name_internal(void) {
    tlv_trusted_name_out_t tlv_output = {0};

    buffer_t payload = {.ptr = G_command.message, .size = G_command.message_length};

    // Parses the TLV and verifies the descriptor signature against the PKI.
    if (tlv_use_case_trusted_name(&payload, &tlv_output) != TLV_TRUSTED_NAME_SUCCESS) {
        PRINTF("tlv_use_case_trusted_name failed\n");
        return -1;
    }

    if (tlv_output.version != TRUSTED_NAME_STRUCT_VERSION) {
        PRINTF("Error: trusted name struct version %d, expected %d\n",
               tlv_output.version,
               TRUSTED_NAME_STRUCT_VERSION);
        return -1;
    }

    if (is_trusted_name_expired(&tlv_output)) {
        PRINTF("Error: expired trusted name\n");
        return -1;
    }

    if (tlv_output.trusted_name_type != TLV_TRUSTED_NAME_TYPE_SMART_CONTRACT &&
        tlv_output.trusted_name_type != TLV_TRUSTED_NAME_TYPE_TOKEN) {
        PRINTF("Error: unsupported name type %d\n", tlv_output.trusted_name_type);
        return -1;
    }

    // CAL assets are static, so no challenge is checked.
    if (tlv_output.trusted_name_source != TLV_TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST) {
        PRINTF("Error: unsupported name source %d\n", tlv_output.trusted_name_source);
        return -1;
    }

    if (tlv_output.chain_id != SOLANA_CHAIN_ID) {
        PRINTF("Error: unexpected chain id %llu\n", tlv_output.chain_id);
        return -1;
    }

    // The address is a raw Solana public key, not base58.
    if (tlv_output.address.size != PUBKEY_SIZE) {
        PRINTF("Error: unexpected address size %u\n", (unsigned) tlv_output.address.size);
        return -1;
    }

    if (tlv_output.trusted_name.size == 0) {
        PRINTF("Error: empty trusted name\n");
        return -1;
    }

    // The name is displayed verbatim; require printable ASCII.
    for (uint16_t i = 0; i < tlv_output.trusted_name.size; i++) {
        if (tlv_output.trusted_name.ptr[i] < 0x20 || tlv_output.trusted_name.ptr[i] > 0x7E) {
            PRINTF("Error: non-printable byte 0x%02x in trusted name\n",
                   tlv_output.trusted_name.ptr[i]);
            return -1;
        }
    }

    // The cache terminates its own copy, so the descriptor's bytes go straight in.
    if (cs_trusted_name_cache_add((const uint8_t *) tlv_output.address.ptr,
                                  (const char *) tlv_output.trusted_name.ptr,
                                  tlv_output.trusted_name.size,
                                  tlv_output.trusted_name_type) != 0) {
        PRINTF("cs_trusted_name_cache_add failed\n");
        return -1;
    }

    PRINTF("=== TRUSTED NAME ===\n");
    PRINTF("name    = %.*s\n", tlv_output.trusted_name.size, tlv_output.trusted_name.ptr);
    PRINTF("type    = %d\n", tlv_output.trusted_name_type);
    PRINTF("source  = %d\n", tlv_output.trusted_name_source);
    PRINTF("address = %.*H\n", PUBKEY_SIZE, tlv_output.address.ptr);
    return 0;
}

int handle_provide_trusted_name(void) {
    PRINTF("handle_provide_trusted_name\n");

    int state_err = cs_check_state(CS_SESSION_STREAMING);
    if (state_err != 0) {
        return reply_sw(state_err);
    }

    if (handle_provide_trusted_name_internal() != 0) {
        return reply_sw(ApduReplySolanaInvalidTrustedName);
    }
    return reply_sw(ApduReplySuccess);
}
