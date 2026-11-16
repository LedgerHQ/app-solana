#pragma once

// SHA-256 over the substructures (PROVIDE INSTRUCTION SUBSTRUCTURE, 0x25) of one instruction
// template, compared with the target hash of its INSTRUCTION_INFO descriptor (0x24).
// Each substructure enters the hash as SUBSTRUCT_TYPE (uint8) || TLV length (uint32, big-endian)
// || TLV, the same framing as the CAL tooling, so the hash commits to the type and to the bounds
// of each substructure. Templates are streamed one after the other, so one module-global context
// serves all of them. The context is owned here and there is nothing to free.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cx.h"

// Substructure kinds: the first payload byte of PROVIDE INSTRUCTION SUBSTRUCTURE (0x25), also
// in the SUBSTRUCT_TYPE field of the TLV. Each value enters the hash, so it must match the CAL.
enum substructure_type {
    SUBSTRUCTURE_TYPE_DISPLAY_FIELD = 0x00,
    SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT = 0x01,
    SUBSTRUCTURE_TYPE_HIDE_RULE = 0x02,
    SUBSTRUCTURE_TYPE_ACCOUNT_RESET = 0x03,
};

// Start a fresh accumulation committed to `target_hash` (the SHA-256 the signed
// INSTRUCTION_INFO descriptor expects over its substructures). Discards any
// in-progress accumulation.
void cs_substructure_begin(const uint8_t target_hash[CX_SHA256_SIZE]);

// Folds one whole substructure into the running digest, framed with its type and its length.
// tlv must be the complete reassembled TLV, because its length enters the digest. Returns 0, or
// -1 and folds nothing when no accumulation is live.
int cs_substructure_add(uint8_t substructure_type, const uint8_t *tlv, size_t tlv_size);

// Writes to *complete whether the running digest matches the target. The running context is
// cloned before finalization, so this can be polled repeatedly. Returns 0, or -1 and leaves
// *complete untouched when no accumulation is live.
int cs_substructure_check_complete(bool *complete);

// Drop any in-progress accumulation and return to the inactive state.
void cs_substructure_reset(void);
