#include "vote_instruction.c"
#include "test_utils.h"
#include <assert.h>
#include <stdio.h>

void test_parse_vote_instruction_kind() {
    enum VoteInstructionKind kind;
    uint8_t buf[] = {0, 0, 0, 0};
    Parser parser = {buf, ARRAY_LEN(buf)};
    assert(parse_vote_instruction_kind(&parser, &kind) == 0);
    assert(kind == VoteInitialize);

    buf[0] = 1;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 0);
    assert(kind == VoteAuthorize);

    buf[0] = 2;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 0);
    assert(kind == VoteVote);

    buf[0] = 3;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 0);
    assert(kind == VoteWithdraw);

    buf[0] = 4;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 0);
    assert(kind == VoteUpdateValidatorId);

    buf[0] = 5;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 0);
    assert(kind == VoteUpdateCommission);

    buf[0] = 6;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 0);
    assert(kind == VoteSwitchVote);

    buf[0] = 7;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 0);
    assert(kind == VoteAuthorizeChecked);

    // Fail the first unused enum value to be sure this test gets updated
    buf[0] = 8;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 1);

    // Should always fail
    buf[0] = 255;
    buf[1] = 255;
    buf[2] = 255;
    buf[3] = 255;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_instruction_kind(&parser, &kind) == 1);
}

void test_parse_vote_authorize_enum() {
    enum VoteAuthorize authorize;
    uint8_t buf[] = {0, 0, 0, 0};
    Parser parser = {buf, ARRAY_LEN(buf)};
    assert(parse_vote_authorize(&parser, &authorize) == 0);
    assert(authorize == VoteAuthorizeVoter);

    buf[0] = 1;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_authorize(&parser, &authorize) == 0);
    assert(authorize == VoteAuthorizeWithdrawer);

    // Fail the first unused enum value to be sure this test gets updated
    buf[0] = 2;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_authorize(&parser, &authorize) == 1);

    // Should always fail
    buf[0] = 255;
    buf[1] = 255;
    buf[2] = 255;
    buf[3] = 255;
    parser.buffer = buf;
    parser.buffer_length = ARRAY_LEN(buf);
    assert(parse_vote_authorize(&parser, &authorize) == 1);
}

void test_parse_vote_update_validator_id_uses_account() {
    PRINTF("Test vote update validator ID uses account\n");
    Pubkey pubkeys[] = {
        {{1}},
        {{2}},
        {{3}},
    };
    uint8_t accounts[] = {0, 1, 2};
    uint8_t data[] = {VoteUpdateValidatorId, 0, 0, 0};
    Instruction instruction = {
        .accounts = accounts,
        .accounts_length = ARRAY_LEN(accounts),
        .data = data,
        .data_length = ARRAY_LEN(data),
    };
    MessageHeader header = {
        .pubkeys = pubkeys,
    };
    VoteInfo info = {0};

    assert(parse_vote_instructions(&instruction, &header, &info) == 0);
    assert(info.kind == VoteUpdateValidatorId);
    assert(info.update_validator_id.account == &pubkeys[0]);
    assert(info.update_validator_id.new_validator_id == &pubkeys[1]);
    assert(info.update_validator_id.authority == &pubkeys[2]);
}

void test_parse_vote_update_validator_id_rejects_missing_accounts() {
    PRINTF("Test vote update validator ID rejects missing accounts\n");
    Pubkey pubkeys[] = {
        {{1}},
        {{2}},
        {{3}},
    };
    uint8_t accounts[] = {0, 1, 2};
    uint8_t data[] = {VoteUpdateValidatorId, 0, 0, 0};
    Instruction instruction = {
        .accounts = accounts,
        .data = data,
        .data_length = ARRAY_LEN(data),
    };
    MessageHeader header = {
        .pubkeys = pubkeys,
    };
    VoteInfo info = {0};

    for (size_t accounts_length = 0; accounts_length < ARRAY_LEN(accounts); accounts_length++) {
        instruction.accounts_length = accounts_length;
        assert(parse_vote_instructions(&instruction, &header, &info) == 1);
    }
}

void test_parse_vote_update_validator_id_rejects_trailing_data() {
    PRINTF("Test vote update validator ID rejects trailing data\n");
    Pubkey pubkeys[] = {
        {{1}},
        {{2}},
        {{3}},
    };
    uint8_t accounts[] = {0, 1, 2};
    uint8_t data_with_pubkey[sizeof(uint32_t) + sizeof(Pubkey)] = {
        VoteUpdateValidatorId,
        0,
        0,
        0,
    };
    uint8_t data_with_one_trailing_byte[] = {VoteUpdateValidatorId, 0, 0, 0, 4};
    Instruction instruction = {
        .accounts = accounts,
        .accounts_length = ARRAY_LEN(accounts),
        .data = data_with_pubkey,
        .data_length = ARRAY_LEN(data_with_pubkey),
    };
    MessageHeader header = {
        .pubkeys = pubkeys,
    };
    VoteInfo info = {0};

    memset(&data_with_pubkey[sizeof(uint32_t)], 4, sizeof(Pubkey));
    assert(parse_vote_instructions(&instruction, &header, &info) == 1);

    instruction.data = data_with_one_trailing_byte;
    instruction.data_length = ARRAY_LEN(data_with_one_trailing_byte);
    assert(parse_vote_instructions(&instruction, &header, &info) == 1);
}

int main() {
    RUN_TEST(test_parse_vote_instruction_kind);
    RUN_TEST(test_parse_vote_authorize_enum);
    RUN_TEST(test_parse_vote_update_validator_id_uses_account);
    RUN_TEST(test_parse_vote_update_validator_id_rejects_missing_accounts);
    RUN_TEST(test_parse_vote_update_validator_id_rejects_trailing_data);

    printf("passed\n");
    return 0;
}
