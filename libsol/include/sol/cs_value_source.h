#pragma once

// Clear-signing VALUE sub-TLV source types — spec/device/tlv_structs.md §VALUE.
// Determines where a display field's value comes from at resolution time.

// Defined in libsol, although it is a TLV value, because the walker in libsol receives it.

enum cs_value_source {
    CS_VALUE_SOURCE_ARGUMENT_PATH = 0x00,
    CS_VALUE_SOURCE_ACCOUNT_PATH = 0x01,
    CS_VALUE_SOURCE_CONSTANT = 0x02,
};
