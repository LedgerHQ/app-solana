#pragma once

#include <stdint.h>
#include <stddef.h>

// Send a reply after freeing the command buffer. An error reply also clears all signing state.
// Use these instead of the raw SDK io_send_* functions.
int reply_sw(uint16_t sw);
int reply_data(const uint8_t *rdata, size_t rdata_len, uint16_t sw);
