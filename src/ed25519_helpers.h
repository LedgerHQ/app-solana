#pragma once

#include "sol/printer.h"

// Derive the canonical associated token address of (owner, token program, mint).
// Returns -1 when the derivation fails.
int derive_canonical_associated_token_address(const uint8_t owner_account[PUBKEY_LENGTH],
                                              const uint8_t mint_account[PUBKEY_LENGTH],
                                              bool is_token_2022,
                                              uint8_t derived_ata[PUBKEY_LENGTH]);

// Whether the provided address is the canonical associated token address of the owner
// for the mint, under the given token program.
bool validate_associated_token_address(const uint8_t owner_account[PUBKEY_LENGTH],
                                       const uint8_t mint_account[PUBKEY_LENGTH],
                                       const uint8_t provided_ata[PUBKEY_LENGTH],
                                       bool is_token_2022);
