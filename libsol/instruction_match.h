#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sol/parser.h"
#include "sol/pubkey.h"

// Returns true when one top-level instruction calls the program and its data starts with the
// discriminator. An empty discriminator matches every instruction of the program.
bool message_has_matching_instruction(const MessageHeader *header,
                                      const uint8_t *instructions_section,
                                      size_t instructions_section_length,
                                      const Pubkey *program_id,
                                      const uint8_t *discriminator,
                                      size_t discriminator_length);
