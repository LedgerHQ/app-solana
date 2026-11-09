#include "instruction_match.c"
#include "test_utils.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define FEE_PAYER_BYTE 0x01
#define PROGRAM_A_BYTE 0xAA
#define PROGRAM_B_BYTE 0xBB
#define PROGRAM_A      1
#define PROGRAM_B      2

// Legacy message with the static keys [fee payer, program A, program B]
static size_t build_message(uint8_t *buffer,
                            uint8_t instruction_count,
                            const uint8_t *instructions,
                            size_t instructions_length) {
    size_t offset = 0;
    buffer[offset++] = 1;
    buffer[offset++] = 0;
    buffer[offset++] = 2;
    buffer[offset++] = 3;
    memset(buffer + offset, FEE_PAYER_BYTE, PUBKEY_SIZE);
    offset += PUBKEY_SIZE;
    memset(buffer + offset, PROGRAM_A_BYTE, PUBKEY_SIZE);
    offset += PUBKEY_SIZE;
    memset(buffer + offset, PROGRAM_B_BYTE, PUBKEY_SIZE);
    offset += PUBKEY_SIZE;
    memset(buffer + offset, 0x00, BLOCKHASH_SIZE);
    offset += BLOCKHASH_SIZE;
    buffer[offset++] = instruction_count;
    memcpy(buffer + offset, instructions, instructions_length);
    return offset + instructions_length;
}

static bool match(uint8_t instruction_count,
                  const uint8_t *instructions,
                  size_t instructions_length,
                  uint8_t program_byte,
                  const uint8_t *discriminator,
                  size_t discriminator_length) {
    uint8_t message[512];
    size_t message_length = build_message(message,
                                          instruction_count,
                                          instructions,
                                          instructions_length);
    Parser parser = {message, message_length};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);
    Pubkey program_id;
    memset(program_id.data, program_byte, PUBKEY_SIZE);
    return message_has_matching_instruction(&header,
                                            parser.buffer,
                                            parser.buffer_length,
                                            &program_id,
                                            discriminator,
                                            discriminator_length);
}

void test_program_only_match() {
    uint8_t instructions[] = {PROGRAM_A, 0, 2, 0x07, 0x08};
    assert(match(1, instructions, sizeof(instructions), PROGRAM_A_BYTE, NULL, 0));
}

void test_program_only_match_without_data() {
    uint8_t instructions[] = {PROGRAM_A, 0, 0};
    assert(match(1, instructions, sizeof(instructions), PROGRAM_A_BYTE, NULL, 0));
}

void test_discriminator_match() {
    uint8_t instructions[] = {PROGRAM_A, 0, 5, 0x02, 0x00, 0x00, 0x00, 0x55};
    uint8_t discriminator[] = {0x02, 0x00, 0x00, 0x00};
    assert(match(1,
                 instructions,
                 sizeof(instructions),
                 PROGRAM_A_BYTE,
                 discriminator,
                 sizeof(discriminator)));
}

void test_discriminator_match_whole_data() {
    uint8_t instructions[] = {PROGRAM_A, 0, 1, 0x09};
    uint8_t discriminator[] = {0x09};
    assert(match(1,
                 instructions,
                 sizeof(instructions),
                 PROGRAM_A_BYTE,
                 discriminator,
                 sizeof(discriminator)));
}

void test_discriminator_mismatch() {
    uint8_t instructions[] = {PROGRAM_A, 0, 5, 0x02, 0x00, 0x00, 0x00, 0x55};
    uint8_t discriminator[] = {0x03, 0x00, 0x00, 0x00};
    assert(!match(1,
                  instructions,
                  sizeof(instructions),
                  PROGRAM_A_BYTE,
                  discriminator,
                  sizeof(discriminator)));
}

void test_data_shorter_than_discriminator() {
    uint8_t instructions[] = {PROGRAM_A, 0, 1, 0x02};
    uint8_t discriminator[] = {0x02, 0x00};
    assert(!match(1,
                  instructions,
                  sizeof(instructions),
                  PROGRAM_A_BYTE,
                  discriminator,
                  sizeof(discriminator)));
}

void test_discriminator_on_other_program() {
    uint8_t instructions[] = {PROGRAM_B, 0, 1, 0x02};
    uint8_t discriminator[] = {0x02};
    assert(!match(1,
                  instructions,
                  sizeof(instructions),
                  PROGRAM_A_BYTE,
                  discriminator,
                  sizeof(discriminator)));
}

void test_program_absent() {
    uint8_t instructions[] = {PROGRAM_B, 0, 1, 0x02, PROGRAM_B, 0, 0};
    assert(!match(2, instructions, sizeof(instructions), PROGRAM_A_BYTE, NULL, 0));
}

void test_fee_payer_is_not_a_program() {
    uint8_t instructions[] = {PROGRAM_B, 0, 0};
    assert(!match(1, instructions, sizeof(instructions), FEE_PAYER_BYTE, NULL, 0));
}

void test_match_on_second_instruction() {
    uint8_t instructions[] = {PROGRAM_B, 0, 1, 0x02, PROGRAM_A, 1, 0, 2, 0x02, 0x01};
    uint8_t discriminator[] = {0x02, 0x01};
    assert(match(2,
                 instructions,
                 sizeof(instructions),
                 PROGRAM_A_BYTE,
                 discriminator,
                 sizeof(discriminator)));
}

void test_match_among_other_programs() {
    uint8_t instructions[] = {PROGRAM_B, 0, 0, PROGRAM_A, 0, 1, 0x04, PROGRAM_B, 0, 0};
    uint8_t discriminator[] = {0x04};
    assert(match(3,
                 instructions,
                 sizeof(instructions),
                 PROGRAM_A_BYTE,
                 discriminator,
                 sizeof(discriminator)));
}

void test_program_index_out_of_static_keys() {
    uint8_t instructions[] = {7, 0, 0};
    assert(!match(1, instructions, sizeof(instructions), PROGRAM_A_BYTE, NULL, 0));
}

void test_malformed_instruction() {
    uint8_t instructions[] = {PROGRAM_B, 0, 0, PROGRAM_A, 0, 4, 0x01};
    assert(!match(2, instructions, sizeof(instructions), PROGRAM_A_BYTE, NULL, 0));
}

void test_missing_instruction() {
    uint8_t instructions[] = {PROGRAM_B, 0, 0};
    assert(!match(2, instructions, sizeof(instructions), PROGRAM_A_BYTE, NULL, 0));
}

int main() {
    RUN_TEST(test_program_only_match);
    RUN_TEST(test_program_only_match_without_data);
    RUN_TEST(test_discriminator_match);
    RUN_TEST(test_discriminator_match_whole_data);
    RUN_TEST(test_discriminator_mismatch);
    RUN_TEST(test_data_shorter_than_discriminator);
    RUN_TEST(test_discriminator_on_other_program);
    RUN_TEST(test_program_absent);
    RUN_TEST(test_fee_payer_is_not_a_program);
    RUN_TEST(test_match_on_second_instruction);
    RUN_TEST(test_match_among_other_programs);
    RUN_TEST(test_program_index_out_of_static_keys);
    RUN_TEST(test_malformed_instruction);
    RUN_TEST(test_missing_instruction);

    printf("passed\n");
    return 0;
}
