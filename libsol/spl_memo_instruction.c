#include "os.h"
#include "common_byte_strings.h"
#include "sol/parser.h"
#include "sol/transaction_summary.h"
#include "spl_memo_instruction.h"

const Pubkey spl_memo_program_id = {{PROGRAM_ID_SPL_MEMO}};

void parse_spl_memo_instruction(const Instruction *instruction, SplMemoInfo *info) {
    PRINTF("memo=%.*H\n", instruction->data_length, instruction->data);
    info->memo = instruction->data;
    info->memo_length = instruction->data_length;
}

int print_spl_memo_info(const SplMemoInfo *info) {
    PRINTF("Print memo of length %u\n", info->memo_length);
    const char *title = NULL;
    if (info->memo_length == 0) {
        PRINTF("Empty memo\n");
        title = "Memo (empty)";
    } else {
        PRINTF("Non empty memo\n");
        title = "Memo";
    }
    if (transaction_summary_add_text_item(title, info->memo, info->memo_length) != 0) {
        PRINTF("Error adding the memo text item\n");
        return -1;
    }
    return 0;
}
