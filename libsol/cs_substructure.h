#pragma once

// Clear-signing substructure hash accumulator.
//
// An INSTRUCTION_INFO descriptor (PROVIDE INSTRUCTION INFO, 0x24) commits to the
// set of substructure TLVs that will follow it (PROVIDE INSTRUCTION SUBSTRUCTURE,
// 0x25) by carrying their SHA-256 as a single target digest. This module owns the
// running SHA-256 over the received substructures and reports when that running
// digest reaches the committed target.
//
// Each substructure is folded in framed, as
//     SUBSTRUCT_TYPE (uint8) || TLV length (uint32, big-endian) || TLV
// so the digest commits to where each substructure begins and ends, and to its
// type, and not only to the bytes they concatenate to. The CAL tooling that
// computes the target digest uses the same framing byte for byte.
//
// Templates are streamed strictly sequentially: a 0x24 opens a template, its
// 0x25 substructures fill it, then the next 0x24 opens the next. Only one
// accumulation is ever live, so a single module-global context backs all
// templates. The context is owned here; there is nothing to free.
//
// Lifecycle:
//   cs_substructure_begin()  at each 0x24, after the target digest is extracted
//   cs_substructure_add()    at each 0x25, over one whole substructure
//   cs_substructure_check_complete() polled after each add to latch the template
//   cs_substructure_reset()  at session teardown

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cx.h"

// Substructure kinds, as carried by the first payload byte of a PROVIDE INSTRUCTION
// SUBSTRUCTURE (0x25) APDU and, redundantly, by the SUBSTRUCT_TYPE constant field of
// the substructure TLV itself. The value is folded into the target digest, so it must
// stay in step with the CAL tooling that computes that digest.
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

// Fold one whole substructure into the running digest, framed with its type and
// its length. `tlv` must be the complete reassembled substructure TLV, since the
// length that enters the digest is the one passed here. Calling this without a
// live accumulation is a caller-sequencing breach: returns -1 and folds nothing
// rather than silently dropping the data. Returns 0 on success.
int cs_substructure_add(uint8_t substructure_type, const uint8_t *tlv, size_t tlv_size);

// Compare the running digest against the committed target, writing the verdict
// to `*complete`. The running context is cloned and finalized, never consumed,
// so this may be polled repeatedly. Calling this without a live accumulation is
// a caller-sequencing breach: returns -1 and leaves `*complete` untouched.
// Returns 0 on success.
int cs_substructure_check_complete(bool *complete);

// Drop any in-progress accumulation and return to the inactive state.
void cs_substructure_reset(void);
