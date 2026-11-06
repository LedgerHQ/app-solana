#include <string.h>

#include "os_print.h"
#include "instruction_match.h"

static bool instruction_matches(const Instruction *instruction,
                                const MessageHeader *header,
                                const Pubkey *program_id,
                                const uint8_t *discriminator,
                                size_t discriminator_length) {
    bool matches = false;
    if (instruction->program_id_index >= header->pubkeys_header.pubkeys_length) {
        PRINTF("Program id index %u is not in the static account keys\n",
               instruction->program_id_index);
    } else if (!pubkeys_equal(&header->pubkeys[instruction->program_id_index], program_id)) {
        PRINTF("Instruction calls another program\n");
    } else if (instruction->data_length < discriminator_length) {
        PRINTF("Instruction data length %u is shorter than the discriminator\n",
               instruction->data_length);
    } else if (discriminator_length > 0 &&
               memcmp(instruction->data, discriminator, discriminator_length) != 0) {
        PRINTF("Instruction data does not start with the discriminator\n");
    } else {
        PRINTF("Instruction matches\n");
        matches = true;
    }
    return matches;
}

bool message_has_matching_instruction(const MessageHeader *header,
                                      const uint8_t *instructions_section,
                                      size_t instructions_section_length,
                                      const Pubkey *program_id,
                                      const uint8_t *discriminator,
                                      size_t discriminator_length) {
    PRINTF("Looking for an instruction of program %.*H\n", PUBKEY_SIZE, program_id->data);
    PRINTF("discriminator=%.*H\n", discriminator_length, discriminator);

    bool found = false;
    InstructionIterator iterator;
    instruction_iterator_init(&iterator, header, instructions_section, instructions_section_length);
    for (size_t index = 0; index < header->instructions_length && !found; index++) {
        Instruction instruction;
        if (instruction_iterator_next(&iterator, &instruction) != 0) {
            PRINTF("Instruction %u is malformed\n", index);
            return false;
        }
        PRINTF("Examining instruction %u\n", index);
        found = instruction_matches(&instruction,
                                    header,
                                    program_id,
                                    discriminator,
                                    discriminator_length);
    }
    PRINTF("found=%d\n", found);
    return found;
}
