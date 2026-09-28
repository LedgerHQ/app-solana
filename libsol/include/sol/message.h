#pragma once

#include "parser.h"
#include "print_config.h"

int process_message_body(const uint8_t *message_body,
                         size_t message_body_length,
                         const PrintConfig *print_config);

int process_message_body_with_descriptor(const uint8_t *message_body,
                                         size_t message_body_length,
                                         const PrintConfig *print_config);

int message_print_extension_warning();
