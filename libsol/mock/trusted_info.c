#include "os.h"
#include "trusted_info.h"

bool G_mock_trusted_info_received = true;

bool is_trusted_info_received(void) {
    PRINTF("Mock is_trusted_info_received=%d\n", G_mock_trusted_info_received);
    return G_mock_trusted_info_received;
}

bool check_ata_against_trusted_info(const uint8_t src_account[PUBKEY_LENGTH],
                                    const uint8_t mint_account[PUBKEY_LENGTH],
                                    const uint8_t dest_account[PUBKEY_LENGTH],
                                    bool is_token_2022) {
    (void) src_account;
    (void) mint_account;
    (void) dest_account;
    (void) is_token_2022;
    PRINTF("Mock check_ata_against_trusted_info accepts\n");
    return true;
}

const Pubkey G_mock_trusted_owner = {{
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
    0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
}};

int get_trusted_owner(const Pubkey **owner) {
    PRINTF("Mock get_trusted_owner\n");
    *owner = &G_mock_trusted_owner;
    return 0;
}
