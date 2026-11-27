#include "common_byte_strings.h"
#include "instruction.h"
#include "spl_token2022_instruction.c"
#include "spl_token2022_instruction.h"
#include "test_utils.h"
#include <stdio.h>
#include <assert.h>
#include <stdint.h>
#include "util.h"

/*
 * This file is almost a copy of the spl_token_instruction_test.c file.
 * It's main purpose is to test the compatibility of spl_token2022 instructions.
 */

#define BLOCKHASH        BYTES32_BS58_1
#define MINT_ACCOUNT     BYTES32_BS58_2
#define TOKEN_ACCOUNT    BYTES32_BS58_3
#define OWNER_ACCOUNT    BYTES32_BS58_4
#define MULTISIG_ACCOUNT OWNER_ACCOUNT
#define SIGNER1          BYTES32_BS58_5
#define SIGNER2          BYTES32_BS58_6
#define SIGNER3          BYTES32_BS58_7
#define DEST_ACCOUNT     BYTES32_BS58_8
#define DELEGATE         DEST_ACCOUNT
#define NEW_OWNER        DEST_ACCOUNT

void test_parse_spl_token_create_token() {
    uint8_t message[] = {2,
                         0,
                         3,
                         5,
                         OWNER_ACCOUNT,
                         MINT_ACCOUNT,
                         SYSVAR_RENT,
                         PROGRAM_ID_SYSTEM,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         2,
                         3,
                         2,
                         0,
                         1,
                         52,
                         0,
                         0,
                         0,
                         0,
                         245,
                         1,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         88,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         4,
                         2,
                         1,
                         2,
                         35,
                         0,
                         9,
                         OWNER_ACCOUNT,
                         0};

    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SystemCreateAccount (ignored)
    assert(instruction_validate(&instruction, &header) == 0);
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenInitializeMint
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(InitializeMint));

    const SplTokenInitializeMintInfo *init_mint = &info.initialize_mint;

    const Pubkey mint_account = {{MINT_ACCOUNT}};
    assert_pubkey_equal(init_mint->mint_account, &mint_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(init_mint->mint_authority, &owner);

    assert(init_mint->decimals == 9);

    assert(init_mint->freeze_authority == NULL);
}

void test_parse_spl_token_create_account() {
    uint8_t message[] = {
        0x02,
        0x00,
        0x03,
        0x06,
        OWNER_ACCOUNT,
        TOKEN_ACCOUNT,
        MINT_ACCOUNT,
        SYSVAR_RENT,
        PROGRAM_ID_SYSTEM,
        PROGRAM_ID_SPL_TOKEN_2022,
        BLOCKHASH,
        0x02,
        // SystemCreateAccount
        0x04,
        0x02,
        0x00,
        0x01,
        0x34,
        0x00,
        0x00,
        0x00,
        0x00,
        0x80,
        0x56,
        0x1a,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x78,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        PROGRAM_ID_SPL_TOKEN_2022,
        // SplToken2022InitializeAccount
        0x05,
        0x04,
        0x01,
        0x02,
        0x00,
        0x03,
        0x01,
        0x01,
    };

    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SystemCreateAccount (ignored)
    assert(instruction_validate(&instruction, &header) == 0);
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenInitializeAccount
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(InitializeAccount));
    const SplTokenInitializeAccountInfo *init_acc = &info.initialize_account;

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(init_acc->token_account, &token_account);

    const Pubkey mint_account = {{MINT_ACCOUNT}};
    assert_pubkey_equal(init_acc->mint_account, &mint_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(init_acc->owner, &owner);
}

void test_parse_spl_token_create_account2() {
    uint8_t message[] = {0x02,
                         0x00,
                         0x04,
                         0x06,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         MINT_ACCOUNT,
                         SYSVAR_RENT,
                         PROGRAM_ID_SYSTEM,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         0x02,
                         // SystemCreateAccount
                         0x04,
                         0x02,
                         0x00,
                         0x01,
                         0x34,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x80,
                         0x56,
                         0x1a,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x78,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         0x00,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         // SplTokenInitializeAccount2
                         0x05,
                         0x03,
                         0x01,
                         0x02,
                         0x03,
                         0x21,
                         0x10,
                         OWNER_ACCOUNT};

    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SystemCreateAccount (ignored)
    assert(instruction_validate(&instruction, &header) == 0);
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenInitializeAccount2
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(InitializeAccount2));
    const SplTokenInitializeAccountInfo *init_acc = &info.initialize_account;

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(init_acc->token_account, &token_account);

    const Pubkey mint_account = {{MINT_ACCOUNT}};
    assert_pubkey_equal(init_acc->mint_account, &mint_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(init_acc->owner, &owner);
}

void test_parse_spl_token_create_multisig() {
    uint8_t message[] = {2,
                         0,
                         5,
                         8,
                         OWNER_ACCOUNT,
                         MULTISIG_ACCOUNT,
                         SYSVAR_RENT,
                         SIGNER1,
                         SIGNER2,
                         SIGNER3,
                         PROGRAM_ID_SYSTEM,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         2,
                         // SystemCreateAccount
                         6,
                         2,
                         0,
                         1,
                         52,
                         0,
                         0,
                         0,
                         0,
                         245,
                         1,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         40,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         // SplTokenInitializeMultisig
                         7,
                         5,
                         1,
                         2,
                         3,
                         4,
                         5,
                         2,
                         2,
                         2};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SystemCreateAccount (ignored)
    assert(instruction_validate(&instruction, &header) == 0);
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenInitializeMultisig
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(InitializeMultisig));
    const SplTokenInitializeMultisigInfo *init_ms = &info.initialize_multisig;

    assert(init_ms->body.m == 2);

    const Pubkey multisig_account = {{MULTISIG_ACCOUNT}};
    assert_pubkey_equal(init_ms->multisig_account, &multisig_account);

    assert(init_ms->signers.count == 3);
    const Pubkey signer1 = {{SIGNER1}};
    assert_pubkey_equal(init_ms->signers.accounts[0], &signer1);
    const Pubkey signer2 = {{SIGNER2}};
    assert_pubkey_equal(init_ms->signers.accounts[1], &signer2);
    const Pubkey signer3 = {{SIGNER3}};
    assert_pubkey_equal(init_ms->signers.accounts[2], &signer3);
}

void test_parse_spl_token_transfer() {
    uint8_t message[] = {1,
                         0,
                         2,
                         5,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         DEST_ACCOUNT,
                         MINT_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         1,
                         4,
                         4,
                         1,
                         3,
                         2,
                         0,
                         10,
                         12,
                         42,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         9};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenTransfer2
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(TransferChecked));
    const SplTokenTransferInfo *tr_info = &info.transfer;

    assert(tr_info->body.amount == 42);
    assert(tr_info->body.decimals == 9);

    const Pubkey src_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(tr_info->src_account, &src_account);

    const Pubkey dest_account = {{DEST_ACCOUNT}};
    assert_pubkey_equal(tr_info->dest_account, &dest_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(tr_info->sign.single.signer, &owner);

    const Pubkey mint_account = {{MINT_ACCOUNT}};
    assert_pubkey_equal(tr_info->mint_account, &mint_account);
}

// Checks a Token-2022 transfer whose account list needs more than one length byte still reports
// its trailing hook accounts
void test_parse_spl_token2022_transfer_hook_long_account_list() {
    enum { HOOK_ACCOUNTS_LENGTH = 256 };
    uint8_t message_prefix[] = {1,
                                0,
                                2,
                                5,
                                OWNER_ACCOUNT,
                                TOKEN_ACCOUNT,
                                DEST_ACCOUNT,
                                MINT_ACCOUNT,
                                PROGRAM_ID_SPL_TOKEN_2022,
                                BLOCKHASH,
                                1,
                                4,
                                // 260 accounts, encoded as a two byte shortvec length
                                0x84,
                                0x02,
                                1,
                                3,
                                2,
                                0};
    uint8_t message_suffix[] = {10, 12, 42, 0, 0, 0, 0, 0, 0, 0, 9};

    uint8_t message[sizeof(message_prefix) + HOOK_ACCOUNTS_LENGTH + sizeof(message_suffix)];
    memcpy(message, message_prefix, sizeof(message_prefix));
    // All trailing accounts point at the read only mint so none of them counts as a signer
    memset(message + sizeof(message_prefix), 3, HOOK_ACCOUNTS_LENGTH);
    memcpy(message + sizeof(message_prefix) + HOOK_ACCOUNTS_LENGTH,
           message_suffix,
           sizeof(message_suffix));

    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);
    assert(instruction.accounts_length == 4 + HOOK_ACCOUNTS_LENGTH);
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(TransferChecked));
    assert(info.transfer.sign.kind == SplTokenSignKindSingle);
    assert(info.transfer.is_transfer_checked_with_hook);
}

// Builds a Token-2022 TransferChecked message from the given instruction account indices, then runs
// the SPL token parser on it. Index 5 is the unsigned multisig owner, index 1 a signer, index 6 an
// unsigned account.
static int parse_multisig_transfer_with(const uint8_t *instruction_accounts,
                                        uint8_t instruction_accounts_length,
                                        SplTokenInfo *info) {
    enum { MAX_INSTRUCTION_ACCOUNTS = 8 };
    uint8_t message_prefix[] = {2,
                                1,
                                4,
                                8,
                                SIGNER1,
                                SIGNER2,
                                TOKEN_ACCOUNT,
                                DEST_ACCOUNT,
                                MINT_ACCOUNT,
                                MULTISIG_ACCOUNT,
                                SIGNER3,
                                PROGRAM_ID_SPL_TOKEN_2022,
                                BLOCKHASH,
                                1,
                                7,
                                instruction_accounts_length};
    uint8_t message_suffix[] = {10, 12, 42, 0, 0, 0, 0, 0, 0, 0, 9};

    assert(instruction_accounts_length <= MAX_INSTRUCTION_ACCOUNTS);
    // info points into the message, so the message must stay valid after the return
    static uint8_t
        message[sizeof(message_prefix) + MAX_INSTRUCTION_ACCOUNTS + sizeof(message_suffix)];
    memcpy(message, message_prefix, sizeof(message_prefix));
    memcpy(message + sizeof(message_prefix), instruction_accounts, instruction_accounts_length);
    memcpy(message + sizeof(message_prefix) + instruction_accounts_length,
           message_suffix,
           sizeof(message_suffix));
    size_t message_length = sizeof(message_prefix) + instruction_accounts_length +
                            sizeof(message_suffix);

    Parser parser = {message, message_length};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);
    assert(instruction_validate(&instruction, &header) == 0);

    bool ignore_instruction_info;
    return parse_spl_token_instructions(&instruction, &header, info, &ignore_instruction_info);
}

// Checks a Token-2022 multisig transfer reads its signers right after the multisig owner, and is
// refused when an unsigned account comes first
void test_parse_spl_token2022_transfer_multisig_first_signer() {
    SplTokenInfo info;

    const uint8_t signer_first_accounts[] = {2, 4, 3, 5, 1, 6};
    assert(parse_multisig_transfer_with(signer_first_accounts,
                                        ARRAY_LEN(signer_first_accounts),
                                        &info) == 0);
    assert(info.kind == SplTokenKind(TransferChecked));
    assert(info.transfer.sign.kind == SplTokenSignKindMulti);
    assert(info.transfer.sign.multi.signers.count == 1);
    const Pubkey signer2 = {{SIGNER2}};
    assert_pubkey_equal(info.transfer.sign.multi.signers.accounts[0], &signer2);
    assert(info.transfer.is_transfer_checked_with_hook);

    // The unsigned account can be the hook validation account, which never signs
    const uint8_t unsigned_first_accounts[] = {2, 4, 3, 5, 6, 1};
    assert(parse_multisig_transfer_with(unsigned_first_accounts,
                                        ARRAY_LEN(unsigned_first_accounts),
                                        &info) != 0);
}

// Checks a Token-2022 multisig transfer is refused when the signer accounts outnumber the multisig
// limit, including when their count wraps a byte wide counter
void test_parse_spl_token2022_transfer_multisig_signers_overflow() {
    enum { EXTRA_SIGNER_ACCOUNTS_LENGTH = 256 };
    uint8_t message_prefix[] = {1,
                                0,
                                2,
                                5,
                                OWNER_ACCOUNT,
                                TOKEN_ACCOUNT,
                                DEST_ACCOUNT,
                                MINT_ACCOUNT,
                                PROGRAM_ID_SPL_TOKEN_2022,
                                BLOCKHASH,
                                1,
                                4,
                                // 261 accounts, encoded as a two byte shortvec length
                                0x85,
                                0x02,
                                1,
                                3,
                                2,
                                // A read only account here opens the multi signer path
                                3,
                                // First signer of the multisig
                                0};
    uint8_t message_suffix[] = {10, 12, 42, 0, 0, 0, 0, 0, 0, 0, 9};

    uint8_t message[sizeof(message_prefix) + EXTRA_SIGNER_ACCOUNTS_LENGTH + sizeof(message_suffix)];
    memcpy(message, message_prefix, sizeof(message_prefix));
    // Every trailing account is the owner, the only signer, so each one grows the signers count
    memset(message + sizeof(message_prefix), 0, EXTRA_SIGNER_ACCOUNTS_LENGTH);
    memcpy(message + sizeof(message_prefix) + EXTRA_SIGNER_ACCOUNTS_LENGTH,
           message_suffix,
           sizeof(message_suffix));

    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);
    assert(instruction.accounts_length == 5 + EXTRA_SIGNER_ACCOUNTS_LENGTH);
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    // 257 signers wrap a byte wide counter back to 1, which would slip under Token_MAX_SIGNERS
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) !=
           0);
}

void test_parse_spl_token_approve() {
    uint8_t message[] = {1,
                         0,
                         2,
                         4,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         DEST_ACCOUNT,
                         BLOCKHASH,
                         1,
                         2,
                         4,
                         1,
                         2,
                         3,
                         0,
                         10,
                         13,
                         42,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         9};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenApprove2
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(ApproveChecked));
    const SplTokenApproveInfo *ap_info = &info.approve;

    assert(ap_info->body.amount == 42);
    assert(ap_info->body.decimals == 9);

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(ap_info->token_account, &token_account);

    const Pubkey delegate = {{DELEGATE}};
    assert_pubkey_equal(ap_info->delegate, &delegate);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(ap_info->sign.single.signer, &owner);

    const Pubkey mint_account = {{PROGRAM_ID_SPL_TOKEN_2022}};
    assert_pubkey_equal(ap_info->mint_account, &mint_account);
}

void test_parse_spl_token_revoke() {
    uint8_t message[] = {1,
                         0,
                         2,
                         3,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         1,
                         2,
                         2,
                         1,
                         0,
                         1,
                         5};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenRevoke
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(Revoke));
    const SplTokenRevokeInfo *re_info = &info.revoke;

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(re_info->token_account, &token_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(re_info->sign.single.signer, &owner);
}

void test_parse_spl_token_set_authority() {
    uint8_t message[] = {1,
                         0,
                         1,
                         3,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         1,
                         2,
                         2,
                         1,
                         0,
                         35,
                         6,
                         2,
                         1,
                         NEW_OWNER};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenSetAuthority
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(SetAuthority));
    const SplTokenSetAuthorityInfo *so_info = &info.set_owner;

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(so_info->account, &token_account);

    assert(so_info->authority_type == Token_AuthorityType_AccountOwner);

    const Pubkey new_owner = {{NEW_OWNER}};
    assert_pubkey_equal(so_info->new_authority, &new_owner);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(so_info->sign.single.signer, &owner);
}

void test_parse_spl_token_mint_to() {
    uint8_t message[] = {1,
                         0,
                         0,
                         3,
                         OWNER_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         TOKEN_ACCOUNT,
                         BLOCKHASH,
                         1,
                         1,
                         3,
                         1,
                         2,
                         0,
                         10,
                         14,
                         42,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         9};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenMintTo2
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(MintToChecked));
    const SplTokenMintToInfo *mt_info = &info.mint_to;

    assert(mt_info->body.amount == 42);
    assert(mt_info->body.decimals == 9);

    const Pubkey mint_account = {{PROGRAM_ID_SPL_TOKEN_2022}};
    assert_pubkey_equal(mt_info->mint_account, &mint_account);

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(mt_info->token_account, &token_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(mt_info->sign.single.signer, &owner);
}

void test_parse_spl_token_burn() {
    uint8_t message[] = {1,
                         0,
                         0,
                         4,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         MINT_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         1,
                         3,
                         3,
                         1,
                         2,
                         0,
                         10,
                         15,
                         42,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         0,
                         9};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenBurn
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(BurnChecked));
    const SplTokenBurnInfo *bn_info = &info.burn;

    assert(bn_info->body.amount == 42);
    assert(bn_info->body.decimals == 9);

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(bn_info->token_account, &token_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(bn_info->sign.single.signer, &owner);

    const Pubkey mint_account = {{MINT_ACCOUNT}};
    assert_pubkey_equal(bn_info->mint_account, &mint_account);
}

void test_parse_spl_token_close_account() {
    uint8_t message[] = {
        0x01,
        0x00,
        0x01,
        0x03,
        OWNER_ACCOUNT,
        TOKEN_ACCOUNT,
        PROGRAM_ID_SPL_TOKEN_2022,
        BLOCKHASH,
        0x01,
        // SplTokenCloseAccount
        0x02,
        0x03,
        0x01,
        0x00,
        0x00,
        0x01,
        0x09,
    };
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenCloseAccount
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(CloseAccount));
    const SplTokenCloseAccountInfo *close_acc = &info.close_account;

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(close_acc->token_account, &token_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(close_acc->dest_account, &owner);

    assert_pubkey_equal(close_acc->sign.single.signer, &owner);
}

void test_parse_spl_token_freeze_account() {
    uint8_t message[] = {1,
                         0,
                         2,
                         4,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         MINT_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         1,
                         3,
                         3,
                         1,
                         2,
                         0,
                         1,
                         10};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenFreezeAccount
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(FreezeAccount));
    const SplTokenFreezeAccountInfo *freeze_account = &info.freeze_account;

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(freeze_account->token_account, &token_account);

    const Pubkey mint_account = {{MINT_ACCOUNT}};
    assert_pubkey_equal(freeze_account->mint_account, &mint_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(freeze_account->sign.single.signer, &owner);
}

void test_parse_spl_token_thaw_account() {
    uint8_t message[] = {1,
                         0,
                         2,
                         4,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         MINT_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         1,
                         3,
                         3,
                         1,
                         2,
                         0,
                         1,
                         11};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenThawAccount
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(ThawAccount));
    const SplTokenThawAccountInfo *thaw_account = &info.thaw_account;

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(thaw_account->token_account, &token_account);

    const Pubkey mint_account = {{MINT_ACCOUNT}};
    assert_pubkey_equal(thaw_account->mint_account, &mint_account);

    const Pubkey owner = {{OWNER_ACCOUNT}};
    assert_pubkey_equal(thaw_account->sign.single.signer, &owner);
}

void test_parse_spl_token_sync_native() {
    uint8_t message[] = {1,
                         0,
                         1,
                         3,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         1,
                         2,
                         1,
                         1,
                         1,
                         17};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);  // SplTokenSyncNative
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info;
    bool ignore_instruction_info;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(info.kind == SplTokenKind(SyncNative));
    const SplTokenSyncNativeInfo *sync_native = &info.sync_native;

    const Pubkey token_account = {{TOKEN_ACCOUNT}};
    assert_pubkey_equal(sync_native->token_account, &token_account);
}

static void check_extension_warns_and_is_hidden(uint8_t extension_kind) {
    uint8_t message[] = {1,
                         0,
                         2,
                         4,
                         OWNER_ACCOUNT,
                         TOKEN_ACCOUNT,
                         MINT_ACCOUNT,
                         PROGRAM_ID_SPL_TOKEN_2022,
                         BLOCKHASH,
                         1,
                         3,
                         3,
                         1,
                         2,
                         0,
                         1,
                         extension_kind};
    Parser parser = {message, sizeof(message)};
    MessageHeader header;
    assert(parse_message_header(&parser, &header) == 0);

    Instruction instruction;
    assert(parse_instruction(&parser, &instruction) == 0);
    assert(instruction_validate(&instruction, &header) == 0);

    SplTokenInfo info = {0};
    bool ignore_instruction_info = false;
    assert(parse_spl_token_instructions(&instruction, &header, &info, &ignore_instruction_info) ==
           0);
    assert(parser.buffer_length == 0);

    assert(ignore_instruction_info == true);
    assert(info.generate_extension_warning == true);
}

void test_parse_spl_token2022_undecoded_extensions_warn() {
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(DefaultAccountStateExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(InterestBearingMintExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(CpiGuardExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(MetadataPointerExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(GroupPointerExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(GroupMemberPointerExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(ConfidentialTransferExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(MemoTransferExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(TransferHookExtension));
    check_extension_warns_and_is_hidden(SplTokenExtensionKind(ConfidentialTransferFeeExtension));
}

int main() {
    RUN_TEST(test_parse_spl_token_create_token);
    RUN_TEST(test_parse_spl_token_create_account);
    RUN_TEST(test_parse_spl_token_create_account2);
    RUN_TEST(test_parse_spl_token_create_multisig);
    RUN_TEST(test_parse_spl_token_transfer);
    RUN_TEST(test_parse_spl_token2022_transfer_hook_long_account_list);
    RUN_TEST(test_parse_spl_token2022_transfer_multisig_first_signer);
    RUN_TEST(test_parse_spl_token2022_transfer_multisig_signers_overflow);
    RUN_TEST(test_parse_spl_token_approve);
    RUN_TEST(test_parse_spl_token_revoke);
    RUN_TEST(test_parse_spl_token_set_authority);
    RUN_TEST(test_parse_spl_token_mint_to);
    RUN_TEST(test_parse_spl_token_burn);
    RUN_TEST(test_parse_spl_token_close_account);
    RUN_TEST(test_parse_spl_token_freeze_account);
    RUN_TEST(test_parse_spl_token_thaw_account);
    RUN_TEST(test_parse_spl_token_sync_native);
    RUN_TEST(test_parse_spl_token2022_undecoded_extensions_warn);

    printf("passed\n");
    return 0;
}
