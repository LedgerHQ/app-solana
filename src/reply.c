#include "reply.h"

#include <os.h>
#include "io.h"
#include "apdu.h"
#include "clear_signing/cs_transaction.h"
#include "handle_sign_message_preview.h"
#include "trusted_info.h"
#include "dynamic_token_info.h"
#include "handle_provide_gating_descriptor.h"
#include "sol/transaction_summary.h"
#ifdef HAVE_TX_CHECK
#include "handle_provide_transaction_check.h"
#endif

static void pre_send_teardown(uint16_t sw) {
    // A success reply to an intermediate chunk keeps the buffer for the next chunk
    if (sw != ApduReplySuccess || G_command.state != ApduStatePayloadInProgress) {
        apdu_free_message(&G_command);
        // The summary describes the released message
        transaction_summary_reset();
    }
    if (sw != ApduReplySuccess) {
        PRINTF("reply error 0x%04x: abandoning signing session\n", sw);
        cs_session_abandon(CS_ABANDON_ERROR);
        reset_trusted_info();
        reset_dynamic_token_info();
#ifdef HAVE_TX_CHECK
        clear_transaction_check();
#endif
        reset_gating_descriptor();
        abandon_delayed_signing();
    }
}

int reply_sw(uint16_t sw) {
    pre_send_teardown(sw);
    return io_send_sw(sw);
}

int reply_data(const uint8_t *rdata, size_t rdata_len, uint16_t sw) {
    pre_send_teardown(sw);
    return io_send_response_pointer(rdata, rdata_len, sw);
}
