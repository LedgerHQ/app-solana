#include "idl_kinds.h"
#include "os_print.h"

// The IDL kinds an amount may be read from, and the byte width of each.
//
// Amounts are unsigned and at most 64 bits: anything signed or wider is a number the
// decoders cannot produce. Both directions are answered from this one table, so a decoder,
// a descriptor validator and a width inference cannot come to disagree about which kinds
// qualify.
static const struct {
    uint8_t kind;
    uint8_t width;
} G_idl_unsigned_kinds[] = {
    {IDL_KIND_U8, 1},
    {IDL_KIND_U16, 2},
    {IDL_KIND_U32, 4},
    {IDL_KIND_U64, 8},
};

int idl_unsigned_kind_width(uint8_t kind, size_t *out_width) {
    // Answers two questions at once: a kind absent from the table is one no amount may use,
    // which is why callers validating a leaf can ignore the width they get back.
    for (size_t i = 0; i < sizeof(G_idl_unsigned_kinds) / sizeof(*G_idl_unsigned_kinds); i++) {
        if (G_idl_unsigned_kinds[i].kind == kind) {
            *out_width = G_idl_unsigned_kinds[i].width;
            PRINTF("idl_unsigned_kind_width: kind=%d width=%d\n",
                   kind,
                   G_idl_unsigned_kinds[i].width);
            return 0;
        }
    }
    PRINTF("idl_unsigned_kind_width: kind %d is not an unsigned integer\n", kind);
    return -1;
}

int idl_unsigned_kind_for_width(size_t width, uint8_t *out_kind) {
    // The reverse lookup, for a number embedded in a descriptor with no kind of its own,
    // where the byte count is the only thing that says how wide it is.
    for (size_t i = 0; i < sizeof(G_idl_unsigned_kinds) / sizeof(*G_idl_unsigned_kinds); i++) {
        if (G_idl_unsigned_kinds[i].width == width) {
            *out_kind = G_idl_unsigned_kinds[i].kind;
            PRINTF("idl_unsigned_kind_for_width: width=%d kind=%d\n",
                   (int) width,
                   G_idl_unsigned_kinds[i].kind);
            return 0;
        }
    }
    PRINTF("idl_unsigned_kind_for_width: %d bytes is not an integer width\n", (int) width);
    return -1;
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
