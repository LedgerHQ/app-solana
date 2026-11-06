#include "os.h"
#include "trusted_info.h"
#include "ed25519_helpers.h"

bool is_trusted_info_received(void) {
    bool received = (g_trusted_info != NULL && g_trusted_info->received);
    PRINTF("is_trusted_info_received=%d\n", received);
    return received;
}

bool check_ata_against_trusted_info(const uint8_t src_account[PUBKEY_LENGTH],
                                    const uint8_t mint_account[PUBKEY_LENGTH],
                                    const uint8_t dest_account[PUBKEY_LENGTH],
                                    bool is_token_2022) {
    // Here we will check the content of the SPL transaction against the received descriptor
    if (!is_trusted_info_received()) {
        PRINTF("Descriptor info is required for a SPL transfer\n");
        return false;
    }

    PRINTF("=== TX INFO ===\n");
    if (src_account != NULL) {
        // We have no use of src_account here for computation but this log is useful.
        PRINTF("src_account           = %.*H\n", PUBKEY_LENGTH, src_account);
    }
    PRINTF("mint_account          = %.*H\n", PUBKEY_LENGTH, mint_account);
    PRINTF("dest_account          = %.*H\n", PUBKEY_LENGTH, dest_account);

    PRINTF("=== TRUSTED INFO ===\n");
    PRINTF("encoded_owner_address = %s\n", g_trusted_info->encoded_owner_address);
    PRINTF("owner_address         = %.*H\n", PUBKEY_LENGTH, g_trusted_info->owner_address.data);
    PRINTF("encoded_token_address = %s\n", g_trusted_info->encoded_token_address);
    PRINTF("token_address         = %.*H\n", PUBKEY_LENGTH, g_trusted_info->token_address);
    PRINTF("encoded_mint_address  = %s\n", g_trusted_info->encoded_mint_address);
    PRINTF("mint_address          = %.*H\n", PUBKEY_LENGTH, g_trusted_info->mint_address);

    if (memcmp(g_trusted_info->mint_address, mint_account, PUBKEY_LENGTH) != 0) {
        PRINTF("Mint address does not match with mint address in descriptor\n");
        return false;
    }

    if (memcmp(g_trusted_info->token_address, dest_account, PUBKEY_LENGTH) != 0) {
        PRINTF("Token address does not match with token address in descriptor\n");
        return false;
    }

    // dest_account must derive from the trusted owner address and the mint
    if (!validate_associated_token_address(g_trusted_info->owner_address.data,
                                           mint_account,
                                           dest_account,
                                           is_token_2022)) {
        return false;
    }

    return true;
}

int get_trusted_owner(const Pubkey **owner) {
    if (!is_trusted_info_received()) {
        PRINTF("No trusted info, no trusted owner\n");
        return -1;
    }

    PRINTF("trusted owner=%s\n", g_trusted_info->encoded_owner_address);
    *owner = &g_trusted_info->owner_address;
    return 0;
}
