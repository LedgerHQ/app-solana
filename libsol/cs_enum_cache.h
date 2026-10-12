#pragma once

// Heap cache of the signed ENUM_VARIANT descriptors (PROVIDE ENUM VARIANT, 0x26), keyed by
// (program_id, enum_id, variant_index) as the signature binds them. The IDL walker reads it to
// decode an IDL_KIND_ENUM entry. Allocated on first add, released on reset, kept for the session.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sol/pubkey.h"

// VariantPayloadKind enum (spec/device/tlv_structs.md ENUM_VARIANT).
// Selects how the walker advances past a variant's payload.
typedef enum cs_variant_payload_kind_e {
    CS_VARIANT_PAYLOAD_EMPTY = 0x00,
    CS_VARIANT_PAYLOAD_INLINE = 0x02,
    CS_VARIANT_PAYLOAD_RAW_SIZE = 0x03,
} cs_variant_payload_kind_t;

// One cached enum variant descriptor, exposed only once fully stored. payload_kind selects the
// valid union member (none for EMPTY). enum_id, variant_name and the INLINE bytes are heap
// buffers sized to their exact length and owned by this entry.
typedef struct cs_enum_variant_s {
    // Enum key
    uint8_t program_id[PUBKEY_SIZE];
    uint8_t *enum_id;
    size_t enum_id_len;
    uint16_t variant_index;
    // Enum content, NUL-terminated.
    char *variant_name;
    cs_variant_payload_kind_t payload_kind;
    union {
        // CS_VARIANT_PAYLOAD_INLINE: the self-contained inline type descriptor the
        // walker decodes. `bytes` is heap-allocated to `size`, owned by this entry.
        struct {
            uint8_t *bytes;
            uint16_t size;
        } inline_descriptor;
        // CS_VARIANT_PAYLOAD_RAW_SIZE: opaque payload byte count to skip.
        uint16_t raw_size;
        // CS_VARIANT_PAYLOAD_EMPTY: nothing.
    } payload;
} cs_enum_variant_t;

// Stores a copy of one variant descriptor keyed by (program_id, enum_id, variant_index), with
// variant_name NUL-terminated. variant_name can be NULL with a zero length. payload holds the raw
// wire bytes for payload_kind: empty for EMPTY, the inline descriptor for INLINE, the 2-byte
// big-endian count for RAW_SIZE. Returns 0, or -1 when an allocation fails, enum_id is empty,
// the payload does not match the kind, or the key already exists.
int cs_enum_cache_add(const uint8_t program_id[PUBKEY_SIZE],
                      const uint8_t *enum_id,
                      size_t enum_id_len,
                      uint16_t variant_index,
                      const char *variant_name,
                      size_t variant_name_len,
                      uint8_t payload_kind,
                      const uint8_t *payload,
                      size_t payload_size);

// Find the cached variant matching the (program_id, enum_id, variant_index)
// triple. Returns NULL when no descriptor was provided for that variant.
const cs_enum_variant_t *cs_enum_cache_find(const uint8_t program_id[PUBKEY_SIZE],
                                            const uint8_t *enum_id,
                                            size_t enum_id_len,
                                            uint16_t variant_index);

size_t cs_enum_cache_count(void);

// Release the cache, returning to the empty state. Safe when none allocated.
void cs_enum_cache_reset(void);
