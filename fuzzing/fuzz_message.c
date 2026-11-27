#include <string.h>

#include "os.h"
#include "sol/message.h"
#include "sol/parser.h"
#include "sol/transaction_summary.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    Parser parser = {Data, Size};
    PrintConfig print_config;
    MessageHeader *header = &print_config.header;

    memset(&print_config, 0, sizeof(print_config));
    print_config.expert_mode = true;

    if (parse_message_header(&parser, header)) {
        PRINTF("Not a valid Solana message header\n");
        return 0;
    }
    // Production requires the Ledger signer in the message, the first signer stands for it
    if (header->pubkeys_header.num_required_signatures == 0) {
        PRINTF("Message has no signer\n");
        return 0;
    }
    print_config.signer_pubkey = &header->pubkeys[0];
    transaction_summary_reset();
    process_message_body(parser.buffer, parser.buffer_length, &print_config);

    transaction_summary_set_fee_payer_pubkey(&header->pubkeys[0]);

    size_t num_summary_steps = 0;
    transaction_summary_finalize(&num_summary_steps);
    PRINTF("num_summary_steps=%u\n", num_summary_steps);

    for (size_t i = 0; i < num_summary_steps; i++) {
        const char *value = NULL;
        transaction_summary_display_item(i, DisplayFlagLongPubkeys, &value);
    }

    // Frees the summary allocations, so each input ends with no live allocation
    transaction_summary_reset();
    return 0;
}
