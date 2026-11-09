#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sol/parser.h"
#include "sol/pubkey.h"

#define GATING_DISCRIMINATOR_MAX_LENGTH 32
#define GATING_INTRO_MESSAGE_MAX_LENGTH 100
#define GATING_TINY_URL_MAX_LENGTH      30

typedef struct gating_descriptor_s {
    Pubkey program_id;
    uint8_t discriminator[GATING_DISCRIMINATOR_MAX_LENGTH];
    size_t discriminator_length;
    char intro_message[GATING_INTRO_MESSAGE_MAX_LENGTH + 1];
    char tiny_url[GATING_TINY_URL_MAX_LENGTH + 1];
    bool show_screen;
} gating_descriptor_t;

// NULL when the host sent no valid gating descriptor
extern gating_descriptor_t *G_gating_descriptor;

int handle_provide_gating_descriptor(void);

void reset_gating_descriptor(void);

// Returns -1 when a gating descriptor is stored and no instruction of the message matches it.
// On a match, decides whether the review shows the gating screen.
int apply_gating_descriptor(const MessageHeader *header,
                            const uint8_t *instructions_section,
                            size_t instructions_section_length);
