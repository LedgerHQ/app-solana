#pragma once

// ACCOUNT_SCHEMA: the account-shape commitment carried by INSTRUCTION_INFO
// (tag 0x0C, spec/device/tlv_structs.md#account_schema).
//
// INSTRUCTION_INFO binds a template to a program id, a discriminator and the
// argument schema, but says nothing about the account list every ACCOUNT_PATH
// indexes into. ACCOUNT_SCHEMA closes that gap by committing to the only
// projection of the account list a Solana message carries: the slot count and,
// per slot, the is_signer / is_writable privilege bits.
//
// The commitment is one-sided. The CAL generator derives lower bounds only
// (COUNT_MIN, REQUIRED) because a Codama account node states what an
// instruction requires, never what a message may contain. Both directions stay
// expressible on the wire.
//
// The field is optional: a template without it is unconstrained.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sol/parser.h"

// Constraint applied to one privilege axis of one slot. Two of these pack into
// a nibble: bits 0-1 carry SIGNER, bits 2-3 carry WRITABLE.
enum cs_account_constraint {
    CS_ACCOUNT_CONSTRAINT_FORBIDDEN = 0,  // refuse when the message carries the privilege
    CS_ACCOUNT_CONSTRAINT_EITHER = 1,     // no constraint
    CS_ACCOUNT_CONSTRAINT_REQUIRED = 2,   // refuse when the message lacks the privilege
    CS_ACCOUNT_CONSTRAINT_RESERVED = 3,   // refused at ingest
};

// COUNT_MAX sentinel: the on-chain account count has no upper bound.
#define CS_ACCOUNT_COUNT_UNBOUNDED 0xFF

// Wire header preceding SLOT_MASK: COUNT_MIN, COUNT_MAX, SLOT_COUNT, REMAINING_POLICY.
#define CS_ACCOUNT_SCHEMA_HEADER_SIZE 4

// The constraint pair applying to one slot.
typedef struct cs_account_constraint_pair_s {
    uint8_t signer;    // enum cs_account_constraint
    uint8_t writable;  // enum cs_account_constraint
} cs_account_constraint_pair_t;

// A decoded ACCOUNT_SCHEMA payload. `slot_mask` holds one constraint nibble per
// declared slot, two per byte, and is owned by this struct.
typedef struct cs_account_schema_s {
    uint8_t count_min;
    uint8_t count_max;         // CS_ACCOUNT_COUNT_UNBOUNDED when unbounded
    uint8_t slot_count;        // K, the number of declared slots
    uint8_t remaining_policy;  // constraint nibble judging slots at or past K
    uint8_t *slot_mask;        // heap, sized to (slot_count + 1) / 2, owned here
} cs_account_schema_t;

// Decode an ACCOUNT_SCHEMA payload into `out`, allocating its SLOT_MASK copy.
// Refuses a payload shorter than the header, a SLOT_MASK whose length is not
// exactly ceil(SLOT_COUNT / 2), a non-zero unused nibble (the REMAINING_POLICY
// high nibble, or the trailing one of an odd SLOT_COUNT), and any nibble
// carrying the reserved constraint value. `out` is written only
// on success, so the caller releases a previous decode before calling again.
// Returns 0, or -1 on a malformed payload or an allocation failure.
int cs_account_schema_decode(const uint8_t *payload, size_t size, cs_account_schema_t *out);

// Release the SLOT_MASK copy and return the schema to the empty state.
void cs_account_schema_free(cs_account_schema_t *schema);

// Write into `out` the constraint pair judging `slot`: its own nibble while
// `slot` is below SLOT_COUNT, REMAINING_POLICY past it. Returns 0, -1 on a NULL
// parameter, in which case `out` is left untouched.
int cs_account_schema_slot_constraint(const cs_account_schema_t *schema,
                                      size_t slot,
                                      cs_account_constraint_pair_t *out);

// Whether one transaction instruction fits its template's commitment: the
// account count lies within COUNT_MIN / COUNT_MAX and every slot satisfies its
// constraint nibble. Both privilege axes are read per slot index off the
// message header and the ALT index sections, so no satellite descriptor is
// needed. `alt_writable_count` comes from message_alt_writable_count().
bool cs_account_schema_matches(const cs_account_schema_t *schema,
                               const MessageHeader *header,
                               const Instruction *instruction,
                               size_t alt_writable_count);
