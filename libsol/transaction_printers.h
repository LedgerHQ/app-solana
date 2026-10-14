#pragma once

#include "sol/print_config.h"

// `instructions_section` is the part of the message that follows the header
int print_transaction(const PrintConfig *print_config,
                      const uint8_t *instructions_section,
                      size_t instructions_section_length,
                      InstructionInfo *const *infos,
                      size_t infos_length);

int print_spl_token_extension_warning();