#include "idl_kinds.h"
#include "os_print.h"

// The fixed-width IDL integer kinds, with the byte width and the signedness of each.
static const struct {
    uint8_t kind;
    uint8_t width;
    bool is_signed;
} G_idl_integer_kinds[] = {
    {IDL_KIND_U8, 1, false},
    {IDL_KIND_U16, 2, false},
    {IDL_KIND_U32, 4, false},
    {IDL_KIND_U64, 8, false},
    {IDL_KIND_U128, 16, false},
    {IDL_KIND_I8, 1, true},
    {IDL_KIND_I16, 2, true},
    {IDL_KIND_I32, 4, true},
    {IDL_KIND_I64, 8, true},
    {IDL_KIND_I128, 16, true},
};

#define IDL_INTEGER_KIND_COUNT (sizeof(G_idl_integer_kinds) / sizeof(*G_idl_integer_kinds))

// Whether table entry `i` is an unsigned kind a uint64_t can hold.
static bool is_u64_decodable_entry(size_t i) {
    return !G_idl_integer_kinds[i].is_signed && G_idl_integer_kinds[i].width <= sizeof(uint64_t);
}

int idl_unsigned_kind_width(uint8_t kind, size_t *out_width) {
    // Answers two questions at once: a kind this lookup refuses is one no amount may use,
    // which is why callers validating a leaf can ignore the width they get back.
    bool found = false;
    for (size_t i = 0; i < IDL_INTEGER_KIND_COUNT && !found; i++) {
        if (G_idl_integer_kinds[i].kind == kind && is_u64_decodable_entry(i)) {
            *out_width = G_idl_integer_kinds[i].width;
            found = true;
        }
    }
    if (!found) {
        PRINTF("idl_unsigned_kind_width: kind %d is not an unsigned integer\n", kind);
        return -1;
    }
    PRINTF("idl_unsigned_kind_width: kind=%d width=%u\n", kind, *out_width);
    return 0;
}

int idl_unsigned_kind_for_width(size_t width, uint8_t *out_kind) {
    // The reverse lookup, for a number embedded in a descriptor with no kind of its own,
    // where the byte count is the only thing that says how wide it is.
    bool found = false;
    for (size_t i = 0; i < IDL_INTEGER_KIND_COUNT && !found; i++) {
        if (G_idl_integer_kinds[i].width == width && is_u64_decodable_entry(i)) {
            *out_kind = G_idl_integer_kinds[i].kind;
            found = true;
        }
    }
    if (!found) {
        PRINTF("idl_unsigned_kind_for_width: %u bytes is not an integer width\n", width);
        return -1;
    }
    PRINTF("idl_unsigned_kind_for_width: width=%u kind=%d\n", width, *out_kind);
    return 0;
}

int idl_decode_unsigned_le(const uint8_t *bytes, size_t size, uint8_t kind, uint64_t *out) {
    // The kind fixes the width, not the byte count: a leaf may sit inside a longer buffer, so
    // only the first `width` bytes belong to this number.
    size_t width = 0;
    if (idl_unsigned_kind_width(kind, &width) != 0) {
        PRINTF("idl_decode_unsigned_le: unsupported kind=%d\n", kind);
        return -1;
    }
    if (bytes == NULL || size < width) {
        PRINTF("idl_decode_unsigned_le: truncated (size=%u width=%u)\n", size, width);
        return -1;
    }
    *out = 0;
    for (size_t i = 0; i < width; i++) {
        *out |= (uint64_t) bytes[i] << (8 * i);
    }
    PRINTF("idl_decode_unsigned_le: kind=%d width=%u\n", kind, width);
    return 0;
}

// Find the width and signedness of a fixed-width integer kind. Returns 0, -1 when the kind is
// not one.
static int integer_kind_layout(uint8_t kind, size_t *out_width, bool *out_is_signed) {
    bool found = false;
    for (size_t i = 0; i < IDL_INTEGER_KIND_COUNT && !found; i++) {
        if (G_idl_integer_kinds[i].kind == kind) {
            *out_width = G_idl_integer_kinds[i].width;
            *out_is_signed = G_idl_integer_kinds[i].is_signed;
            found = true;
        }
    }
    if (!found) {
        PRINTF("integer_kind_layout: kind %d is not a fixed-width integer\n", kind);
        return -1;
    }
    PRINTF("integer_kind_layout: kind=%d width=%u signed=%d\n", kind, *out_width, *out_is_signed);
    return 0;
}

// Read a fixed-width little-endian integer whose value is 0 to UINT8_MAX. Returns 0, -1.
static int decode_fixed_integer_le_u8(const uint8_t *bytes,
                                      size_t size,
                                      uint8_t kind,
                                      uint8_t *out) {
    size_t width = 0;
    bool is_signed = false;
    if (integer_kind_layout(kind, &width, &is_signed) != 0) {
        PRINTF("decode_fixed_integer_le_u8: unsupported kind=%d\n", kind);
        return -1;
    }
    if (bytes == NULL || size < width) {
        PRINTF("decode_fixed_integer_le_u8: truncated (size=%u width=%u)\n", size, width);
        return -1;
    }
    // Any set byte above the first is a value over UINT8_MAX or, for a signed kind, a negative
    // value, so the first byte alone holds every accepted value.
    for (size_t i = 1; i < width; i++) {
        if (bytes[i] != 0) {
            PRINTF("decode_fixed_integer_le_u8: byte %u is set, value out of range\n", i);
            return -1;
        }
    }
    if (is_signed && width == 1 && bytes[0] > INT8_MAX) {
        PRINTF("decode_fixed_integer_le_u8: negative I8 value\n");
        return -1;
    }
    *out = bytes[0];
    PRINTF("decode_fixed_integer_le_u8: kind=%d value=%d\n", kind, *out);
    return 0;
}

int idl_decode_short_u16(const uint8_t *bytes,
                         size_t size,
                         uint64_t *out_value,
                         size_t *out_consumed) {
    // 7 bits per byte, the high bit set on every byte but the last, at most 3 bytes.
    uint64_t value = 0;
    bool complete = false;
    size_t consumed = 0;
    while (consumed < 3 && !complete) {
        if (bytes == NULL || consumed >= size) {
            PRINTF("idl_decode_short_u16: truncated at byte %u (size=%u)\n", consumed, size);
            return -1;
        }
        value |= (uint64_t) (bytes[consumed] & 0x7F) << (7 * consumed);
        complete = (bytes[consumed] & 0x80) == 0;
        consumed++;
    }
    *out_value = value;
    *out_consumed = consumed;
    PRINTF("idl_decode_short_u16: value=%llu consumed=%u\n", value, consumed);
    return 0;
}

// Read a ShortU16 varint whose value is 0 to UINT8_MAX. Returns 0, -1.
static int decode_short_u16_u8(const uint8_t *bytes, size_t size, uint8_t *out) {
    uint64_t value = 0;
    size_t consumed = 0;
    if (idl_decode_short_u16(bytes, size, &value, &consumed) != 0) {
        PRINTF("decode_short_u16_u8: varint refused\n");
        return -1;
    }
    if (value > UINT8_MAX) {
        PRINTF("decode_short_u16_u8: value %llu out of range\n", value);
        return -1;
    }
    *out = (uint8_t) value;
    PRINTF("decode_short_u16_u8: value=%d\n", *out);
    return 0;
}

int idl_decode_integer_le_u8(const uint8_t *bytes, size_t size, uint8_t kind, uint8_t *out) {
    int status;
    if (kind == IDL_KIND_SHORT_U16) {
        PRINTF("idl_decode_integer_le_u8: ShortU16 varint\n");
        status = decode_short_u16_u8(bytes, size, out);
    } else {
        PRINTF("idl_decode_integer_le_u8: fixed-width kind=%d\n", kind);
        status = decode_fixed_integer_le_u8(bytes, size, kind, out);
    }
    if (status != 0) {
        PRINTF("idl_decode_integer_le_u8: kind=%d refused\n", kind);
        return -1;
    }
    return 0;
}

int idl_decode_constant_le_u8(const uint8_t *payload, size_t size, uint8_t *out) {
    uint8_t kind = 0;
    if (idl_unsigned_kind_for_width(size, &kind) != 0) {
        PRINTF("idl_decode_constant_le_u8: %u bytes is not an integer width\n", size);
        return -1;
    }
    if (idl_decode_integer_le_u8(payload, size, kind, out) != 0) {
        PRINTF("idl_decode_constant_le_u8: constant refused\n");
        return -1;
    }
    PRINTF("idl_decode_constant_le_u8: value=%d\n", *out);
    return 0;
}

size_t idl_kind_step_width(uint8_t parent_kind, uint8_t disc_kind) {
    switch (parent_kind) {
        case IDL_KIND_ARRAY_FIXED:
        case IDL_KIND_ARRAY_PREFIXED:
        case IDL_KIND_ARRAY_REMAINDER:
            return 2;
        case IDL_KIND_STRUCT:
        case IDL_KIND_TUPLE:
        case IDL_KIND_OPTION_DYNAMIC:
        case IDL_KIND_OPTION_FIXED:
        case IDL_KIND_OPTION_ZEROABLE:
        case IDL_KIND_OPTION_REMAINDER:
        case IDL_KIND_HIDDEN_PREFIX:
        case IDL_KIND_HIDDEN_SUFFIX:
            return 1;
        case IDL_KIND_ENUM:
            // The step is the variant index, written at the width of the discriminator's
            // numeric type. SHORT_U16 encodes a u16 over a variable number of data bytes,
            // so it carries no data width of its own but still steps as two.
            if (disc_kind == IDL_KIND_SHORT_U16) {
                return 2;
            } else if (disc_kind == IDL_KIND_U8) {
                return 1;
            } else if (disc_kind == IDL_KIND_U16) {
                return 2;
            } else if (disc_kind == IDL_KIND_U32) {
                return 4;
            } else if (disc_kind == IDL_KIND_U64) {
                return 8;
            } else {
                PRINTF("idl_kind_step_width: ENUM disc_kind %d carries no step\n", disc_kind);
                return 0;
            }
        default:
            PRINTF("idl_kind_step_width: parent kind %d contributes no step\n", parent_kind);
            return 0;
    }
}

bool idl_kind_emits_value(uint8_t kind) {
    switch (kind) {
        case IDL_KIND_U8:
        case IDL_KIND_U16:
        case IDL_KIND_U32:
        case IDL_KIND_U64:
        case IDL_KIND_U128:
        case IDL_KIND_I8:
        case IDL_KIND_I16:
        case IDL_KIND_I32:
        case IDL_KIND_I64:
        case IDL_KIND_I128:
        case IDL_KIND_F32:
        case IDL_KIND_F64:
        case IDL_KIND_SHORT_U16:
        case IDL_KIND_BOOL_U8:
        case IDL_KIND_BOOL_U16:
        case IDL_KIND_BOOL_U32:
        case IDL_KIND_PUBKEY_32:
        case IDL_KIND_BYTES_FIXED:
        case IDL_KIND_STRING_FIXED:
        case IDL_KIND_STRING_PREFIXED:
        case IDL_KIND_BYTES_REMAINDER:
        // An enum is a leaf and a container at once: a path stopping here names the
        // discriminator, whose value is the selected variant's name.
        case IDL_KIND_ENUM:
            return true;
        default:
            PRINTF("idl_kind_emits_value: kind %d emits nothing\n", kind);
            return false;
    }
}

bool idl_kind_decides_own_contents(uint8_t kind) {
    PRINTF("idl_kind_decides_own_contents: testing kind %d\n", kind);
    switch (kind) {
        case IDL_KIND_ARRAY_FIXED:
        case IDL_KIND_ARRAY_PREFIXED:
        case IDL_KIND_ARRAY_REMAINDER:
        case IDL_KIND_OPTION_DYNAMIC:
        case IDL_KIND_OPTION_FIXED:
        case IDL_KIND_OPTION_ZEROABLE:
        case IDL_KIND_OPTION_REMAINDER:
        case IDL_KIND_ENUM:
            return true;
        default:
            // A STRUCT, a TUPLE and a HIDDEN_* wrapper always walk every child they
            // declare, so nothing below one of them can go missing on its own.
            return false;
    }
}

bool idl_kind_is_host_counted_array(uint8_t kind) {
    if (kind == IDL_KIND_ARRAY_PREFIXED || kind == IDL_KIND_ARRAY_REMAINDER) {
        PRINTF("idl_kind_is_host_counted_array: kind %d reads its count from the data\n", kind);
        return true;
    }
    return false;
}

bool idl_kind_is_array(uint8_t kind) {
    if (kind == IDL_KIND_ARRAY_FIXED || kind == IDL_KIND_ARRAY_PREFIXED ||
        kind == IDL_KIND_ARRAY_REMAINDER) {
        PRINTF("idl_kind_is_array: kind %d is an array\n", kind);
        return true;
    }
    return false;
}
