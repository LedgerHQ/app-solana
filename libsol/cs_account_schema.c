// ACCOUNT_SCHEMA decoding and enforcement. See cs_account_schema.h.

#include <string.h>

#include "cs_account_schema.h"
#include "app_mem_utils.h"
#include "os_print.h"

// Both axes of one nibble, extracted with the bit layout of the spec table.
static void unpack_nibble(uint8_t nibble, cs_account_constraint_pair_t *out) {
    out->signer = nibble & 0x03;
    out->writable = (nibble >> 2) & 0x03;
    PRINTF("unpack_nibble: nibble=%d signer=%d writable=%d\n", nibble, out->signer, out->writable);
}

// Whether both axes of a nibble carry a defined constraint. The reserved value
// has no meaning, so a descriptor using it is refused rather than read as
// "no constraint", which would let a host switch the commitment off.
static bool nibble_is_defined(uint8_t nibble) {
    cs_account_constraint_pair_t pair;
    unpack_nibble(nibble, &pair);
    if (pair.signer == CS_ACCOUNT_CONSTRAINT_RESERVED) {
        PRINTF("nibble_is_defined: reserved SIGNER constraint\n");
        return false;
    }
    if (pair.writable == CS_ACCOUNT_CONSTRAINT_RESERVED) {
        PRINTF("nibble_is_defined: reserved WRITABLE constraint\n");
        return false;
    }
    return true;
}

// Read slot `slot` out of a raw SLOT_MASK: the low nibble of byte slot / 2 for
// an even slot, the high nibble for an odd one.
static uint8_t mask_nibble(const uint8_t *slot_mask, size_t slot) {
    uint8_t byte = slot_mask[slot / 2];
    uint8_t nibble;
    if ((slot % 2) == 0) {
        nibble = byte & 0x0F;
    } else {
        nibble = byte >> 4;
    }
    return nibble;
}

int cs_account_schema_decode(const uint8_t *payload, size_t size, cs_account_schema_t *out) {
    PRINTF("cs_account_schema_decode: size=%d\n", (int) size);
    if (payload == NULL || out == NULL) {
        PRINTF("cs_account_schema_decode: NULL parameter\n");
        return -1;
    }
    if (size < CS_ACCOUNT_SCHEMA_HEADER_SIZE) {
        PRINTF("cs_account_schema_decode: payload is %d bytes, header needs %d\n",
               (int) size,
               CS_ACCOUNT_SCHEMA_HEADER_SIZE);
        return -1;
    }

    uint8_t slot_count = payload[2];
    // Only the low nibble of the REMAINING_POLICY byte carries the constraint, so the
    // high one is unused and must be zero, exactly like the SLOT_MASK padding nibble.
    if ((payload[3] >> 4) != 0) {
        PRINTF("cs_account_schema_decode: REMAINING_POLICY high nibble is not zero\n");
        return -1;
    }
    uint8_t remaining_policy = payload[3];
    const uint8_t *mask = payload + CS_ACCOUNT_SCHEMA_HEADER_SIZE;
    size_t mask_size = size - CS_ACCOUNT_SCHEMA_HEADER_SIZE;
    size_t expected_mask_size = ((size_t) slot_count + 1) / 2;
    if (mask_size != expected_mask_size) {
        PRINTF("cs_account_schema_decode: SLOT_MASK is %d bytes, expected %d for SLOT_COUNT=%d\n",
               (int) mask_size,
               (int) expected_mask_size,
               slot_count);
        return -1;
    }
    // SLOT_COUNT delimits the declared slots, so an odd count leaves one unused
    // nibble that the spec requires to be zero.
    if ((slot_count % 2) == 1 && (mask[mask_size - 1] >> 4) != 0) {
        PRINTF("cs_account_schema_decode: trailing SLOT_MASK nibble is not zero\n");
        return -1;
    }
    if (!nibble_is_defined(remaining_policy)) {
        PRINTF("cs_account_schema_decode: REMAINING_POLICY refused\n");
        return -1;
    }
    for (size_t slot = 0; slot < slot_count; slot++) {
        if (!nibble_is_defined(mask_nibble(mask, slot))) {
            PRINTF("cs_account_schema_decode: slot %d constraint refused\n", (int) slot);
            return -1;
        }
    }

    // Every field is validated, so the output can now be committed.
    memset(out, 0, sizeof(*out));
    if (expected_mask_size > 0) {
        if (!APP_MEM_CALLOC((void **) &out->slot_mask, expected_mask_size)) {
            PRINTF("cs_account_schema_decode: SLOT_MASK allocation failed (%d bytes)\n",
                   (int) expected_mask_size);
            return -1;
        }
        memcpy(out->slot_mask, mask, expected_mask_size);
    }
    out->count_min = payload[0];
    out->count_max = payload[1];
    out->slot_count = slot_count;
    out->remaining_policy = remaining_policy;
    PRINTF("cs_account_schema_decode: count_min=%d count_max=%d slot_count=%d remaining=%d\n",
           out->count_min,
           out->count_max,
           out->slot_count,
           out->remaining_policy);
    return 0;
}

void cs_account_schema_free(cs_account_schema_t *schema) {
    if (schema == NULL) {
        PRINTF("cs_account_schema_free: nothing to free\n");
        return;
    }
    if (schema->slot_mask != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &schema->slot_mask);
    }
    memset(schema, 0, sizeof(*schema));
    PRINTF("cs_account_schema_free: schema released\n");
}

int cs_account_schema_slot_constraint(const cs_account_schema_t *schema,
                                      size_t slot,
                                      cs_account_constraint_pair_t *out) {
    if (schema == NULL || out == NULL) {
        PRINTF("cs_account_schema_slot_constraint: NULL parameter\n");
        return -1;
    }
    if (slot < schema->slot_count) {
        PRINTF("cs_account_schema_slot_constraint: slot %d is declared\n", (int) slot);
        unpack_nibble(mask_nibble(schema->slot_mask, slot), out);
    } else {
        PRINTF("cs_account_schema_slot_constraint: slot %d judged by REMAINING_POLICY\n",
               (int) slot);
        unpack_nibble(schema->remaining_policy, out);
    }
    return 0;
}

// Whether the privilege the message carries satisfies one constraint axis.
static bool constraint_holds(uint8_t constraint, bool privilege_present) {
    bool holds;
    switch (constraint) {
        case CS_ACCOUNT_CONSTRAINT_FORBIDDEN:
            holds = !privilege_present;
            break;
        case CS_ACCOUNT_CONSTRAINT_EITHER:
            holds = true;
            break;
        case CS_ACCOUNT_CONSTRAINT_REQUIRED:
            holds = privilege_present;
            break;
        default:
            // Ingest refuses the reserved value, so no stored schema reaches here.
            PRINTF("constraint_holds: undefined constraint %d\n", constraint);
            holds = false;
            break;
    }
    return holds;
}

bool cs_account_schema_matches(const cs_account_schema_t *schema,
                               const MessageHeader *header,
                               const Instruction *instruction,
                               size_t alt_writable_count) {
    if (schema == NULL || header == NULL || instruction == NULL) {
        PRINTF("cs_account_schema_matches: NULL parameter\n");
        return false;
    }
    PRINTF("cs_account_schema_matches: accounts_length=%d\n", (int) instruction->accounts_length);
    if (instruction->accounts_length < schema->count_min) {
        PRINTF("cs_account_schema_matches: account count %d below COUNT_MIN %d\n",
               (int) instruction->accounts_length,
               schema->count_min);
        return false;
    }
    if (schema->count_max != CS_ACCOUNT_COUNT_UNBOUNDED &&
        instruction->accounts_length > schema->count_max) {
        PRINTF("cs_account_schema_matches: account count %d above COUNT_MAX %d\n",
               (int) instruction->accounts_length,
               schema->count_max);
        return false;
    }

    for (size_t slot = 0; slot < instruction->accounts_length; slot++) {
        cs_account_constraint_pair_t constraint;
        if (cs_account_schema_slot_constraint(schema, slot, &constraint) != 0) {
            PRINTF("cs_account_schema_matches: no constraint for slot %d\n", (int) slot);
            return false;
        }
        // Both axes are read per slot index: the leading static keys sign, and the
        // writable blocks of the static and ALT-loaded ranges settle writability.
        bool is_signer = pubkey_index_is_signer(header, instruction->accounts[slot]);
        bool is_writable = pubkey_index_is_writable(header,
                                                    alt_writable_count,
                                                    instruction->accounts[slot]);
        if (!constraint_holds(constraint.signer, is_signer)) {
            PRINTF("cs_account_schema_matches: slot %d signer=%d fails constraint %d\n",
                   (int) slot,
                   is_signer,
                   constraint.signer);
            return false;
        }
        if (!constraint_holds(constraint.writable, is_writable)) {
            PRINTF("cs_account_schema_matches: slot %d writable=%d fails constraint %d\n",
                   (int) slot,
                   is_writable,
                   constraint.writable);
            return false;
        }
    }
    PRINTF("cs_account_schema_matches: instruction fits the commitment\n");
    return true;
}
