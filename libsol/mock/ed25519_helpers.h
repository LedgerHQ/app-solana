#pragma once

#include "sol/printer.h"

extern bool G_mock_associated_token_address_valid;

bool validate_associated_token_address(const uint8_t owner_account[PUBKEY_LENGTH],
                                       const uint8_t mint_account[PUBKEY_LENGTH],
                                       const uint8_t provided_ata[PUBKEY_LENGTH],
                                       bool is_token_2022);
