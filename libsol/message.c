#include "os.h"
#include "instruction.h"
#include "sol/parser.h"
#include "sol/message.h"
#include "sol/print_config.h"
#include "spl_associated_token_account_instruction.h"
#include "spl_token_instruction.h"
#include "system_instruction.h"
#include "stake_instruction.h"
#include "vote_instruction.h"
#include "transaction_printers.h"
#include "util.h"
#include "compute_budget_instruction.h"
#include "trusted_info.h"
#include "ed25519_helpers.h"
#include <string.h>

#include "app_mem_utils.h"

static void debug_print_header(const MessageHeader *header) {
    PRINTF("version = %d\n", header->version);
    PRINTF("instructions_length = %u\n", header->instructions_length);
    PRINTF("num_required_signatures = %d\n", header->pubkeys_header.num_required_signatures);
    PRINTF("num_readonly_signed_accounts = %d\n",
           header->pubkeys_header.num_readonly_signed_accounts);
    PRINTF("num_readonly_unsigned_accounts = %d\n",
           header->pubkeys_header.num_readonly_unsigned_accounts);
    PRINTF("pubkeys_length = %d\n", header->pubkeys_header.pubkeys_length);
    if (header->pubkeys != NULL) {
        for (uint16_t i = 0; i < header->pubkeys_header.pubkeys_length; ++i) {
            PRINTF("pubkeys[%d] = %.*H\n", i, PUBKEY_SIZE, header->pubkeys[i].data);
        }
    }
}

static int parse_validate_and_debug_instruction_accounts(InstructionIterator *iterator,
                                                         Instruction *instruction,
                                                         const MessageHeader *header) {
    if (instruction_iterator_next(iterator, instruction) != 0) {
        PRINTF("Error in instruction_iterator_next\n");
        return -1;
    }
    if (instruction_validate(instruction, header) != 0) {
        PRINTF("Error in instruction_validate\n");
        return -1;
    }
    // accounts_length is a compact-u16 and can exceed 255, a uint8_t index would wrap
    for (size_t i = 0; i < instruction->accounts_length; ++i) {
        PRINTF("accounts[%u] = pubkeys[%d] = %.*H\n",
               i,
               instruction->accounts[i],
               PUBKEY_SIZE,
               header->pubkeys[instruction->accounts[i]].data);
    }
    return 0;
}

// Set while parsing the last processed message
static bool G_generate_extension_warning;

int message_print_extension_warning() {
    int ret = 0;

    if (G_generate_extension_warning) {
        PRINTF("Print the token extension warning\n");
        ret = print_spl_token_extension_warning();
    } else {
        PRINTF("No token extension warning to print\n");
    }

    return ret;
}

static const SplAssociatedTokenAccountCreateInfo *find_destination_ata_creation(
    const SplTokenTransferInfo *transfer,
    const InstructionInfo *instruction_info,
    size_t instruction_count) {
    const SplAssociatedTokenAccountCreateInfo *creation = NULL;
    for (size_t i = 0; creation == NULL && i < instruction_count; i++) {
        if (instruction_info[i].kind == ProgramIdSplAssociatedTokenAccount &&
            pubkeys_equal(instruction_info[i].spl_associated_token_account.create.address,
                          transfer->dest_account) &&
            pubkeys_equal(instruction_info[i].spl_associated_token_account.create.mint,
                          transfer->mint_account)) {
            PRINTF("ATA creation of the destination found in instruction %u\n", i);
            creation = &instruction_info[i].spl_associated_token_account.create;
        }
    }
    if (creation == NULL) {
        PRINTF("No ATA creation of the destination in the message\n");
    }
    return creation;
}

// Verifies and stores the owner of the transfer destination
static int bind_transfer_destination_owner(SplTokenTransferInfo *transfer,
                                           bool is_token2022_kind,
                                           const InstructionInfo *instruction_info,
                                           size_t instruction_count) {
    if (is_trusted_info_received()) {
        PRINTF("Bind the transfer destination with the trusted name\n");
        if (!check_ata_against_trusted_info(transfer->src_account->data,
                                            transfer->mint_account->data,
                                            transfer->dest_account->data,
                                            is_token2022_kind)) {
            PRINTF("check_ata_against_trusted_info failed\n");
            return -1;
        }
        if (get_trusted_owner(&transfer->destination_owner) != 0) {
            PRINTF("get_trusted_owner failed\n");
            return -1;
        }
        PRINTF("destination_owner=%.*H\n", PUBKEY_SIZE, transfer->destination_owner->data);
        transfer->destination_owner_state = SplTokenDestinationOwnerKnown;
    } else {
        PRINTF("No trusted name, bind the transfer destination with an ATA creation\n");
        const SplAssociatedTokenAccountCreateInfo *creation = find_destination_ata_creation(
            transfer,
            instruction_info,
            instruction_count);
        if (creation == NULL) {
            PRINTF("No trusted name and no ATA creation, the destination owner is unknown\n");
            transfer->destination_owner_state = SplTokenDestinationOwnerUnknown;
        } else {
            PRINTF("created_destination_owner=%.*H\n", PUBKEY_SIZE, creation->owner->data);
            if (!validate_associated_token_address(creation->owner->data,
                                                   transfer->mint_account->data,
                                                   transfer->dest_account->data,
                                                   is_token2022_kind)) {
                PRINTF("The destination is not the ATA of the created account owner\n");
                return -1;
            }
            transfer->destination_owner = creation->owner;
            transfer->destination_owner_state = SplTokenDestinationOwnerKnown;
        }
    }
    return 0;
}

static int bind_transfer_destination_owners(InstructionInfo *instruction_info,
                                            size_t instruction_count) {
    for (size_t i = 0; i < instruction_count; i++) {
        if (instruction_info[i].kind == ProgramIdSplToken &&
            instruction_info[i].spl_token.is_transfer) {
            PRINTF("Bind the destination owner of the transfer in instruction %u\n", i);
            if (bind_transfer_destination_owner(&instruction_info[i].spl_token.transfer,
                                                instruction_info[i].spl_token.is_token2022_kind,
                                                instruction_info,
                                                instruction_count) != 0) {
                PRINTF("bind_transfer_destination_owner failed for instruction %u\n", i);
                return -1;
            }
        }
    }
    return 0;
}

// Adds one text item per memo, in transaction order
static int print_memo_instructions(const InstructionInfo *instruction_info,
                                   size_t instructions_length) {
    size_t memo_count = 0;
    for (size_t i = 0; i < instructions_length; i++) {
        if (instruction_info[i].kind == ProgramIdSplMemo) {
            memo_count++;
        }
    }
    PRINTF("memo_count=%u\n", memo_count);

    if (memo_count == 0) {
        PRINTF("No memo to print\n");
    } else {
        if (transaction_summary_allocate_text_items(memo_count) != 0) {
            PRINTF("Error allocating the memo items\n");
            return -1;
        }
        for (size_t i = 0; i < instructions_length; i++) {
            if (instruction_info[i].kind == ProgramIdSplMemo) {
                PRINTF("Printing memo of instruction %u\n", i);
                if (print_spl_memo_info(&instruction_info[i].spl_memo) != 0) {
                    PRINTF("Error printing memo of instruction %u\n", i);
                    return -1;
                }
            }
        }
    }
    return 0;
}

// Inner worker: the instruction buffers are caller-owned (allocated and freed by
// process_message_body), sized to the transaction's instruction count.
static int process_message_body_inner(const uint8_t *message_body,
                                      size_t message_body_length,
                                      const PrintConfig *print_config,
                                      InstructionInfo *instruction_info,
                                      InstructionInfo **display_instruction_info) {
    const MessageHeader *header = &print_config->header;

    size_t display_instruction_count = 0;

    InstructionIterator iterator;
    instruction_iterator_init(&iterator, header, message_body, message_body_length);
    for (size_t ins_idx = 0; ins_idx < header->instructions_length; ins_idx++) {
        Instruction instruction;
        // Refuse ALT-loaded accounts because the screen must show each account pubkey
        if (parse_validate_and_debug_instruction_accounts(&iterator, &instruction, header) != 0) {
            PRINTF("Error in parse_validate_and_debug_instruction_accounts for ins %d\n",
                   (int) ins_idx);
            return -1;
        }

        InstructionInfo *info = &instruction_info[ins_idx];
        bool ignore_instruction_info = false;
        enum ProgramId program_id = instruction_program_id(&instruction, header);
        switch (program_id) {
            case ProgramIdSerumAssertOwner: {
                // Serum assert-owner only has one instruction and we ignore it
                PRINTF("Instruction uses program ProgramIdSerumAssertOwner\n");
                info->kind = program_id;
                break;
            }
            case ProgramIdSplAssociatedTokenAccount: {
                PRINTF("Instruction uses program ProgramIdSplAssociatedTokenAccount\n");
                if (parse_spl_associated_token_account_instructions(
                        &instruction,
                        header,
                        &info->spl_associated_token_account) == 0) {
                    info->kind = program_id;
                }
                break;
            }
            case ProgramIdSplMemo: {
                PRINTF("Instruction uses program ProgramIdSplMemo\n");
                parse_spl_memo_instruction(&instruction, &info->spl_memo);
                info->kind = program_id;
                break;
            }
            case ProgramIdSplToken:
                PRINTF("Instruction uses program ProgramIdSplToken\n");
                if (parse_spl_token_instructions(&instruction,
                                                 header,
                                                 &info->spl_token,
                                                 &ignore_instruction_info) == 0) {
                    info->kind = program_id;
                    G_generate_extension_warning |= info->spl_token.generate_extension_warning;
                }
                break;
            case ProgramIdSystem: {
                PRINTF("Instruction uses program ProgramIdSystem\n");
                if (parse_system_instructions(&instruction, header, &info->system) == 0) {
                    info->kind = program_id;
                }
                break;
            }
            case ProgramIdStake: {
                PRINTF("Instruction uses program ProgramIdStake\n");
                if (parse_stake_instructions(&instruction, header, &info->stake) == 0) {
                    info->kind = program_id;
                }
                break;
            }
            case ProgramIdVote: {
                PRINTF("Instruction uses program ProgramIdVote\n");
                if (parse_vote_instructions(&instruction, header, &info->vote) == 0) {
                    info->kind = program_id;
                }
                break;
            }
            case ProgramIdComputeBudget: {
                PRINTF("Instruction uses program ProgramIdComputeBudget\n");
                if (header->version == MessageVersion1) {
                    // The runtime reads the V1 settings from the message config and runs this
                    // instruction as a no-op, whatever its data
                    PRINTF("ComputeBudget instruction has no effect in a V1 message\n");
                    info->kind = program_id;
                    ignore_instruction_info = true;
                } else if (parse_compute_budget_instructions(&instruction, &info->compute_budget) ==
                           0) {
                    info->kind = program_id;
                } else {
                    PRINTF("Malformed ComputeBudget instruction\n");
                }
                break;
            }
            case ProgramIdUnknown:
                PRINTF("Instruction uses program ProgramIdUnknown\n");
                break;
        }

        // Bump info to display count if applicable
        if (!ignore_instruction_info) {
            switch (info->kind) {
                case ProgramIdSplAssociatedTokenAccount:
                case ProgramIdSplToken:
                case ProgramIdSystem:
                case ProgramIdStake:
                case ProgramIdVote:
                case ProgramIdComputeBudget:
                case ProgramIdUnknown:
                    PRINTF("Registered info %d to display in slot %u\n",
                           info->kind,
                           display_instruction_count);
                    display_instruction_info[display_instruction_count++] = info;
                    break;
                case ProgramIdSerumAssertOwner:
                    PRINTF("Serum assert owner is not displayed\n");
                    break;
                // Printed after the transaction, the instruction combinations do not include it
                case ProgramIdSplMemo:
                    PRINTF("Memo of instruction %u printed after the transaction\n", ins_idx);
                    break;
            }
        }
    }

    size_t alt_table_count;
    BAIL_IF(instruction_iterator_finish(&iterator, &alt_table_count));
    BAIL_IF(alt_table_count > 0);

    // If we don't know about all the instructions, bail
    for (size_t i = 0; i < header->instructions_length; i++) {
        if (instruction_info[i].kind == ProgramIdUnknown) {
            PRINTF("Unknown program id for instruction n %u\n", i);
            return -1;
        }
    }

    if (bind_transfer_destination_owners(instruction_info, header->instructions_length) != 0) {
        PRINTF("bind_transfer_destination_owners failed\n");
        return -1;
    }

    BAIL_IF(message_print_extension_warning());
    if (print_transaction(print_config, display_instruction_info, display_instruction_count) != 0) {
        PRINTF("print_transaction failed\n");
        return -1;
    }

    if (print_memo_instructions(instruction_info, header->instructions_length) != 0) {
        PRINTF("print_memo_instructions failed\n");
        return -1;
    }

    return 0;
}

int process_message_body(const uint8_t *message_body,
                         size_t message_body_length,
                         const PrintConfig *print_config) {
    const MessageHeader *header = &print_config->header;
    debug_print_header(header);

    // Clear before the first refusal path, the blind signing screen reads it back
    G_generate_extension_warning = false;

    if (message_body == NULL && message_body_length != 0) {
        PRINTF("Error: NULL message body with length %u\n", message_body_length);
        return -1;
    }

    BAIL_IF(header->instructions_length == 0);

    // Size the instruction buffers to the real count; bounded by the wire
    // transaction and the pool, no arbitrary cap.
    InstructionInfo *instruction_info = NULL;
    InstructionInfo **display_instruction_info = NULL;
    int status = -1;
    if (APP_MEM_CALLOC((void **) &instruction_info,
                       header->instructions_length * sizeof(*instruction_info)) &&
        APP_MEM_CALLOC((void **) &display_instruction_info,
                       header->instructions_length * sizeof(*display_instruction_info))) {
        status = process_message_body_inner(message_body,
                                            message_body_length,
                                            print_config,
                                            instruction_info,
                                            display_instruction_info);
    } else {
        PRINTF("process_message_body: instruction buffer allocation failed\n");
    }

    if (display_instruction_info != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &display_instruction_info);
    }
    if (instruction_info != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &instruction_info);
    }
    return status;
}
