#include <string.h>
#include <stdio.h>

#include "cs_display_renderer.h"
#include "cs_instruction_template.h"
#include "app_mem_utils.h"
#include "idl_kinds.h"
#include "sol/printer.h"
#include "sol/pubkey.h"
#include "sol/string_utils.h"
#include "print_float.h"
#include "util.h"
#include "os_print.h"
#include "dynamic_token_info.h"
#include "cs_trusted_name_cache.h"
#include "system_instruction.h"
#include "stake_instruction.h"
#include "vote_instruction.h"
#include "spl_token_instruction.h"
#include "spl_token2022_instruction.h"
#include "spl_associated_token_account_instruction.h"
#include "compute_budget_instruction.h"

#define CS_FIELD_CAP_STEP       8
#define CS_INSTRUCTION_CAP_STEP 4

typedef struct cs_display_renderer_table_s {
    cs_display_instruction_t *instructions;
    size_t instruction_count;
    size_t instruction_capacity;
    cs_display_transaction_fields_t transaction_fields;
} cs_display_renderer_table_t;

static cs_display_renderer_table_t G_cs_display_renderer;

// Buffer sizes, NUL included, of the renderings that have a fixed maximum length.
// CS_NUMBER_TEXT_SIZE fits a signed 128-bit integer, the widest of all number kinds and floats.
#define CS_UINT64_TEXT_SIZE   (20 + 1)
#define CS_NUMBER_TEXT_SIZE   (1 + 39 + 1)
#define CS_BOOL_TEXT_SIZE     (sizeof("False"))
#define CS_EMPTY_TEXT_SIZE    (sizeof("<empty>"))
#define CS_DATETIME_TEXT_SIZE (sizeof("YYYY-MM-DDThh:mm:ss+00:00"))
// "HH:MM:SS", where HH is a u64 of seconds divided by 3600, with at least two digits.
#define CS_DURATION_TEXT_SIZE (CS_UINT64_TEXT_SIZE + sizeof(":MM:SS"))

// Bytes print_token_amount can write for `decimals` scaling, before any symbol: the widest
// u64, a decimal point, and the zero padding a large scale forces.
#define CS_SCALED_AMOUNT_TEXT_SIZE(decimals) (CS_UINT64_TEXT_SIZE + 1 + (size_t) (decimals) + 1)

// Larger of two capacities, so a formatter that can take either of two shapes gets a buffer
// fitting both.
static size_t larger_capacity(size_t left, size_t right) {
    if (left > right) {
        return left;
    }
    return right;
}

// Bytes base58 needs for `byte_count` raw bytes, plus the NUL.
static size_t base58_capacity(size_t byte_count) {
    // log(256)/log(58) is under 1.38, so 138/100 bounds the digit count.
    return (byte_count * 138) / 100 + 2;
}

// Whether the leaf is a 32-byte public key.
static bool leaf_is_pubkey(const idl_resolved_leaf_t *leaf) {
    if (leaf->value == NULL) {
        PRINTF("leaf_is_pubkey: leaf carries no value\n");
        return false;
    }
    if (leaf->kind != IDL_KIND_PUBKEY_32) {
        PRINTF("leaf_is_pubkey: kind 0x%02x is not a public key\n", leaf->kind);
        return false;
    }
    if (leaf->value_size != PUBKEY_SIZE) {
        PRINTF("leaf_is_pubkey: value_size=%u is not 32\n", (unsigned) leaf->value_size);
        return false;
    }
    return true;
}

// Bytes the trusted name cached for a 32-byte address needs, or 0 when the address has no
// cached name or the leaf is not an address.
static size_t trusted_name_capacity(const idl_resolved_leaf_t *leaf) {
    if (!leaf_is_pubkey(leaf)) {
        PRINTF("trusted_name_capacity: leaf is no address, no name to size\n");
        return 0;
    }
    const cs_trusted_name_t *entry = cs_trusted_name_cache_find(leaf->value);
    if (entry == NULL) {
        return 0;
    }
    return strlen(entry->name) + 1;
}

// Bytes `encoding` needs to render `in_len` raw bytes.
static size_t encoded_capacity(uint8_t encoding, size_t in_len) {
    switch (encoding) {
        case CS_STRING_ENCODING_ASCII:
        case CS_STRING_ENCODING_UTF8:
            return in_len + 1;

        case CS_STRING_ENCODING_BASE58:
            return base58_capacity(in_len);

        case CS_STRING_ENCODING_BASE64:
            return 4 * ((in_len + 2) / 3) + 1;

        case CS_STRING_ENCODING_HEX:
            return 2 * in_len + 1;

        default:
            PRINTF("encoded_capacity: unsupported encoding %d\n", encoding);
            return 0;
    }
}

// Bytes format_leaf needs for this leaf, judged from its kind and byte count.
static size_t leaf_render_capacity(const idl_resolved_leaf_t *leaf) {
    if (leaf->value == NULL || leaf->value_size == 0) {
        return CS_EMPTY_TEXT_SIZE;
    }
    switch (leaf->kind) {
        case IDL_KIND_U8:
        case IDL_KIND_U16:
        case IDL_KIND_U32:
        case IDL_KIND_U64:
        case IDL_KIND_SHORT_U16:
        case IDL_KIND_I8:
        case IDL_KIND_I16:
        case IDL_KIND_I32:
        case IDL_KIND_I64:
        case IDL_KIND_F32:
        case IDL_KIND_F64:
        case IDL_KIND_U128:
        case IDL_KIND_I128:
            return CS_NUMBER_TEXT_SIZE;

        case IDL_KIND_BOOL_U8:
        case IDL_KIND_BOOL_U16:
        case IDL_KIND_BOOL_U32:
            return CS_BOOL_TEXT_SIZE;

        case IDL_KIND_PUBKEY_32:
            return base58_capacity(PUBKEY_SIZE);

        case IDL_KIND_ENUM:
            return leaf->value_size + 1;

        case IDL_KIND_BYTES_FIXED:
        case IDL_KIND_BYTES_REMAINDER:
        case IDL_KIND_STRING_FIXED:
        case IDL_KIND_STRING_PREFIXED:
            PRINTF("leaf_render_capacity: kind %d is text or bytes, not a scalar\n", leaf->kind);
            return 0;

        default:
            PRINTF("leaf_render_capacity: unsupported kind %d\n", leaf->kind);
            return 0;
    }
}

// Buffer size of a scaled amount with its optional symbol, or of max_label when it is longer.
static size_t amount_render_capacity(uint8_t decimals, const char *symbol, const char *max_label) {
    size_t needed = CS_SCALED_AMOUNT_TEXT_SIZE(decimals);
    if (symbol != NULL) {
        // print_token_amount separates the number and the symbol with one space.
        needed += 1 + strlen(symbol);
    }
    if (max_label != NULL) {
        needed = larger_capacity(needed, strlen(max_label) + 1);
    }
    return needed;
}

// Bytes a PARAM_STRING needs.
static size_t string_render_capacity(const cs_format_string_t *string,
                                     const idl_resolved_leaf_t *leaf) {
    // Without a slice the whole encoding is shown; a slice can only select part of it, so the
    // unsliced size bounds both.
    size_t needed = encoded_capacity(string->encoding, leaf->value_size);
    // A fixed-size window holding padding only renders as the empty marker, which is longer
    // than the text a short window could hold.
    if (needed > 0 && leaf->kind == IDL_KIND_STRING_FIXED) {
        needed = larger_capacity(needed, CS_EMPTY_TEXT_SIZE);
    }
    return needed;
}

// Grow a rendered field array by one step.
static int ensure_field_capacity(cs_rendered_field_t **fields, size_t count, size_t *capacity) {
    if (count < *capacity) {
        return 0;
    }
    if (*capacity == 0) {
        cs_rendered_field_t *initial = NULL;
        if (!APP_MEM_CALLOC((void **) &initial, CS_FIELD_CAP_STEP * sizeof(*initial))) {
            PRINTF("ensure_field_capacity: allocation failed\n");
            return -1;
        }
        *fields = initial;
        *capacity = CS_FIELD_CAP_STEP;
    } else {
        size_t new_capacity = *capacity + CS_FIELD_CAP_STEP;
        cs_rendered_field_t *grown = APP_MEM_REALLOC(*fields, new_capacity * sizeof(*grown));
        if (grown == NULL) {
            PRINTF("ensure_field_capacity: growth failed\n");
            return -1;
        }
        *fields = grown;
        *capacity = new_capacity;
    }
    return 0;
}

// Ensure the instruction array can hold one more entry.
static int ensure_instruction_capacity(void) {
    if (G_cs_display_renderer.instruction_count < G_cs_display_renderer.instruction_capacity) {
        return 0;
    }
    if (G_cs_display_renderer.instruction_capacity == 0) {
        cs_display_instruction_t *initial = NULL;
        if (!APP_MEM_CALLOC((void **) &initial, CS_INSTRUCTION_CAP_STEP * sizeof(*initial))) {
            PRINTF("ensure_instruction_capacity: allocation failed\n");
            return -1;
        }
        G_cs_display_renderer.instructions = initial;
        G_cs_display_renderer.instruction_capacity = CS_INSTRUCTION_CAP_STEP;
    } else {
        size_t new_capacity = G_cs_display_renderer.instruction_capacity + CS_INSTRUCTION_CAP_STEP;
        cs_display_instruction_t *grown = APP_MEM_REALLOC(G_cs_display_renderer.instructions,
                                                          new_capacity * sizeof(*grown));
        if (grown == NULL) {
            PRINTF("ensure_instruction_capacity: growth failed\n");
            return -1;
        }
        G_cs_display_renderer.instructions = grown;
        G_cs_display_renderer.instruction_capacity = new_capacity;
    }
    return 0;
}

// Allocate and return a new instruction entry in the table.
static cs_display_instruction_t *append_instruction(void) {
    if (ensure_instruction_capacity() != 0) {
        return NULL;
    }
    // A reserved capacity implies a live table; refuse rather than index a null base.
    if (G_cs_display_renderer.instructions == NULL) {
        PRINTF("append_instruction: instruction table missing after reservation\n");
        return NULL;
    }
    cs_display_instruction_t
        *instruction = &G_cs_display_renderer.instructions[G_cs_display_renderer.instruction_count];
    explicit_bzero(instruction, sizeof(*instruction));
    G_cs_display_renderer.instruction_count++;
    PRINTF("append_instruction: index=%u\n",
           (unsigned) (G_cs_display_renderer.instruction_count - 1));
    return instruction;
}

static cs_rendered_field_t *append_instruction_field(cs_display_instruction_t *instruction) {
    if (ensure_field_capacity(&instruction->fields,
                              instruction->field_count,
                              &instruction->field_capacity) != 0) {
        return NULL;
    }
    cs_rendered_field_t *field = &instruction->fields[instruction->field_count];
    explicit_bzero(field, sizeof(*field));
    instruction->field_count++;
    return field;
}

static cs_rendered_field_t *append_transaction_field(void) {
    cs_display_transaction_fields_t *txn = &G_cs_display_renderer.transaction_fields;
    if (ensure_field_capacity(&txn->fields, txn->field_count, &txn->field_capacity) != 0) {
        return NULL;
    }
    cs_rendered_field_t *field = &txn->fields[txn->field_count];
    explicit_bzero(field, sizeof(*field));
    txn->field_count++;
    return field;
}

// Free a single rendered field's strings.
static void free_rendered_field(cs_rendered_field_t *field) {
    APP_MEM_FREE_AND_NULL((void **) &field->title);
    APP_MEM_FREE_AND_NULL((void **) &field->value);
}

// Free a rendered field array and its strings.
static void free_rendered_fields(cs_rendered_field_t **fields, size_t count) {
    if (*fields == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free_rendered_field(&(*fields)[i]);
    }
    APP_MEM_FREE_AND_NULL((void **) fields);
}

void cs_display_renderer_reset(void) {
    PRINTF("cs_display_renderer_reset\n");
    for (size_t i = 0; i < G_cs_display_renderer.instruction_count; i++) {
        cs_display_instruction_t *instruction = &G_cs_display_renderer.instructions[i];
        APP_MEM_FREE_AND_NULL((void **) &instruction->program);
        free_rendered_fields(&instruction->fields, instruction->field_count);
    }
    if (G_cs_display_renderer.instructions != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &G_cs_display_renderer.instructions);
    }
    G_cs_display_renderer.instruction_count = 0;
    G_cs_display_renderer.instruction_capacity = 0;

    free_rendered_fields(&G_cs_display_renderer.transaction_fields.fields,
                         G_cs_display_renderer.transaction_fields.field_count);
    G_cs_display_renderer.transaction_fields.field_count = 0;
    G_cs_display_renderer.transaction_fields.field_capacity = 0;
}

// Shrink a formatted working buffer to its string length and return the fitted
// buffer. On failure the working buffer is freed and NULL returned.
static char *shrink_render_buffer(char *buffer) {
    size_t fitted_size = strlen(buffer) + 1;
    char *fitted = APP_MEM_REALLOC(buffer, fitted_size);
    if (fitted == NULL) {
        PRINTF("shrink_render_buffer: shrink to %u bytes failed\n", (unsigned) fitted_size);
        APP_MEM_FREE_AND_NULL((void **) &buffer);
        return NULL;
    }
    PRINTF("shrink_render_buffer: %u bytes: %s\n", (unsigned) fitted_size, fitted);
    return fitted;
}

// Copy a NUL-terminated string into a freshly sized heap buffer.
static char *duplicate_string(const char *source) {
    size_t size = strlen(source) + 1;
    char *copy = NULL;
    if (!APP_MEM_CALLOC((void **) &copy, size)) {
        PRINTF("duplicate_string: allocation of %u bytes failed\n", (unsigned) size);
        return NULL;
    }
    memcpy(copy, source, size);
    return copy;
}

// Read a little-endian signed integer from leaf bytes, sign-extended to i64.
// Returns 0 on success, -1 on unsupported kind or truncation.
static int read_leaf_i64(const idl_resolved_leaf_t *leaf, int64_t *out) {
    size_t width = 0;

    switch (leaf->kind) {
        case IDL_KIND_I8:
            width = 1;
            break;
        case IDL_KIND_I16:
            width = 2;
            break;
        case IDL_KIND_I32:
            width = 4;
            break;
        case IDL_KIND_I64:
            width = 8;
            break;
        default:
            PRINTF("read_leaf_i64: unsupported kind=%d\n", leaf->kind);
            return -1;
    }

    if (leaf->value_size < width) {
        PRINTF("read_leaf_i64: value truncated (size=%u < width=%u)\n",
               (unsigned) leaf->value_size,
               (unsigned) width);
        return -1;
    }

    uint64_t raw = 0;
    for (size_t i = 0; i < width; i++) {
        raw |= (uint64_t) leaf->value[i] << (8 * i);
    }
    // Sign-extend from the width's top bit for kinds narrower than 64 bits.
    if (width < 8 && (raw & ((uint64_t) 1 << (width * 8 - 1))) != 0) {
        raw |= ~(((uint64_t) 1 << (width * 8)) - 1);
    }
    *out = (int64_t) raw;
    return 0;
}

// Format a single resolved leaf into the value buffer based on its kind.
// Returns 0 on success, -1 on failure.
static int format_leaf(const idl_resolved_leaf_t *leaf, char *value_out, size_t value_out_size) {
    if (leaf->value == NULL || leaf->value_size == 0) {
        strlcpy(value_out, "<empty>", value_out_size);
        return 0;
    }

    switch (leaf->kind) {
        case IDL_KIND_U8:
            if (leaf->value_size < 1) {
                PRINTF("format_leaf: u8 truncated\n");
                return -1;
            }
            print_u64(leaf->value[0], value_out, value_out_size);
            return 0;

        case IDL_KIND_U16:
            if (leaf->value_size < 2) {
                PRINTF("format_leaf: u16 truncated\n");
                return -1;
            }
            print_u64((uint64_t) (leaf->value[0] | (leaf->value[1] << 8)),
                      value_out,
                      value_out_size);
            return 0;

        case IDL_KIND_U32:
            if (leaf->value_size < 4) {
                PRINTF("format_leaf: u32 truncated\n");
                return -1;
            }
            // Each byte is cast to u64 before shifting: without it value[3]<<24 sets bit 31 of an
            // int, and the u64 cast then sign-extends into bits 32-63 for values >= 0x80000000.
            print_u64((uint64_t) leaf->value[0] | ((uint64_t) leaf->value[1] << 8) |
                          ((uint64_t) leaf->value[2] << 16) | ((uint64_t) leaf->value[3] << 24),
                      value_out,
                      value_out_size);
            return 0;

        case IDL_KIND_U64:
            if (leaf->value_size < 8) {
                PRINTF("format_leaf: u64 truncated\n");
                return -1;
            }
            print_u64((uint64_t) leaf->value[0] | ((uint64_t) leaf->value[1] << 8) |
                          ((uint64_t) leaf->value[2] << 16) | ((uint64_t) leaf->value[3] << 24) |
                          ((uint64_t) leaf->value[4] << 32) | ((uint64_t) leaf->value[5] << 40) |
                          ((uint64_t) leaf->value[6] << 48) | ((uint64_t) leaf->value[7] << 56),
                      value_out,
                      value_out_size);
            return 0;

        case IDL_KIND_U128:
            if (leaf->value_size < 16) {
                PRINTF("format_leaf: u128 truncated\n");
                return -1;
            }
            if (print_u128(leaf->value, value_out, value_out_size) != 0) {
                PRINTF("format_leaf: print_u128 failed\n");
                return -1;
            }
            return 0;

        case IDL_KIND_I8:
        case IDL_KIND_I16:
        case IDL_KIND_I32:
        case IDL_KIND_I64: {
            int64_t signed_value;
            if (read_leaf_i64(leaf, &signed_value) != 0) {
                PRINTF("format_leaf: signed read failed\n");
                return -1;
            }
            if (print_i64(signed_value, value_out, value_out_size) != 0) {
                PRINTF("format_leaf: print_i64 failed\n");
                return -1;
            }
            return 0;
        }

        case IDL_KIND_I128:
            if (leaf->value_size < 16) {
                PRINTF("format_leaf: i128 truncated\n");
                return -1;
            }
            if (print_i128(leaf->value, value_out, value_out_size) != 0) {
                PRINTF("format_leaf: print_i128 failed\n");
                return -1;
            }
            return 0;

        case IDL_KIND_SHORT_U16: {
            // The leaf carries the raw compact-u16 varint bytes; re-decode them.
            uint64_t decoded = 0;
            size_t consumed = 0;
            if (idl_decode_short_u16(leaf->value, leaf->value_size, &decoded, &consumed) != 0) {
                PRINTF("format_leaf: short_u16 varint refused\n");
                return -1;
            }
            if (print_u64(decoded, value_out, value_out_size) != 0) {
                PRINTF("format_leaf: short_u16 print_u64 failed\n");
                return -1;
            }
            return 0;
        }

        case IDL_KIND_BOOL_U8:
        case IDL_KIND_BOOL_U16:
        case IDL_KIND_BOOL_U32: {
            size_t width;
            if (leaf->kind == IDL_KIND_BOOL_U8) {
                width = 1;
            } else if (leaf->kind == IDL_KIND_BOOL_U16) {
                width = 2;
            } else {
                width = 4;
            }
            if (leaf->value_size < width) {
                PRINTF("format_leaf: bool truncated\n");
                return -1;
            }
            bool is_true = false;
            for (size_t i = 0; i < width; i++) {
                if (leaf->value[i] != 0) {
                    is_true = true;
                    break;
                }
            }
            if (is_true) {
                strlcpy(value_out, "True", value_out_size);
            } else {
                strlcpy(value_out, "False", value_out_size);
            }
            return 0;
        }

        case IDL_KIND_F32:
            if (leaf->value_size < 4) {
                PRINTF("format_leaf: f32 truncated\n");
                return -1;
            }
            if (print_f32(leaf->value, value_out, value_out_size) != 0) {
                PRINTF("format_leaf: print_f32 failed\n");
                return -1;
            }
            return 0;

        case IDL_KIND_F64:
            if (leaf->value_size < 8) {
                PRINTF("format_leaf: f64 truncated\n");
                return -1;
            }
            if (print_f64(leaf->value, value_out, value_out_size) != 0) {
                PRINTF("format_leaf: print_f64 failed\n");
                return -1;
            }
            return 0;

        case IDL_KIND_PUBKEY_32:
            if (leaf->value_size < PUBKEY_SIZE) {
                PRINTF("format_leaf: pubkey truncated\n");
                return -1;
            }
            if (encode_base58(leaf->value, PUBKEY_SIZE, value_out, value_out_size) != 0) {
                PRINTF("format_leaf: base58 encode failed\n");
                return -1;
            }
            return 0;

        case IDL_KIND_ENUM: {
            // The value is the selected variant name, from the signed ENUM_VARIANT descriptor.
            // Refuse rather than truncate: a shortened value would misrepresent what is signed.
            if (leaf->value_size >= value_out_size) {
                PRINTF(
                    "format_leaf: enum name (%u) does not fit buffer "
                    "(%u)\n",
                    (unsigned) leaf->value_size,
                    (unsigned) value_out_size);
                return -1;
            }
            memcpy(value_out, leaf->value, leaf->value_size);
            value_out[leaf->value_size] = '\0';
            return 0;
        }

        case IDL_KIND_BYTES_FIXED:
        case IDL_KIND_BYTES_REMAINDER:
        case IDL_KIND_STRING_FIXED:
        case IDL_KIND_STRING_PREFIXED:
            // Only PARAM_STRING can show these kinds: it binds an encoding to the value and
            // validates it. The resolved leaf does not carry the encoding, which is in the type
            // pool, and a C string copy would hide all bytes after a host-chosen NUL.
            PRINTF("format_leaf: kind %d is text or bytes, needs PARAM_STRING\n", leaf->kind);
            return -1;

        default:
            PRINTF("format_leaf: unsupported kind %d\n", leaf->kind);
            return -1;
    }
}

// True when `value` equals the maximum of the leaf's unsigned IDL number type.
static bool leaf_at_unsigned_max(uint8_t kind, uint64_t value) {
    switch (kind) {
        case IDL_KIND_U8:
            return value == UINT8_MAX;
        case IDL_KIND_U16:
            return value == UINT16_MAX;
        case IDL_KIND_U32:
            return value == UINT32_MAX;
        case IDL_KIND_U64:
            return value == UINT64_MAX;
        default:
            return false;
    }
}

static int render_max_label(const char *max_label, char *value_out, size_t value_out_size) {
    if (strlen(max_label) >= value_out_size) {
        PRINTF("render_max_label: label does not fit buffer (%u)\n", (unsigned) value_out_size);
        return -1;
    }
    strlcpy(value_out, max_label, value_out_size);
    return 0;
}

// PARAM_AMOUNT: numeric value with fixed decimal scaling, or the MAX_LABEL sentinel when the
// figure is at the maximum of the field's own leaf type `field_leaf_kind`.
static int format_amount(const idl_resolved_leaf_t *leaf,
                         const cs_format_amount_t *fmt,
                         uint8_t field_leaf_kind,
                         char *value_out,
                         size_t value_out_size) {
    uint64_t amount;
    if (idl_decode_unsigned_le(leaf->value, leaf->value_size, leaf->kind, &amount) != 0) {
        PRINTF("format_amount: unsupported leaf kind %d\n", leaf->kind);
        return -1;
    }

    int status;
    if (fmt->max_label != NULL && leaf_at_unsigned_max(field_leaf_kind, amount)) {
        PRINTF("format_amount: value at the maximum of kind %d, label rendered\n", field_leaf_kind);
        status = render_max_label(fmt->max_label, value_out, value_out_size);
    } else {
        PRINTF("format_amount: figure rendered, field_leaf_kind=%d\n", field_leaf_kind);
        status = print_token_amount(amount, NULL, fmt->decimals, value_out, value_out_size);
        if (status != 0) {
            PRINTF("format_amount: print_token_amount failed\n");
            status = -1;
        }
    }
    return status;
}

// Resolve the ticker and decimal scaling of a PARAM_TOKEN_AMOUNT, per spec "Token amount
// metadata resolution": the mint's TOKEN_INFO supplies both, an explicit DECIMALS overrides the
// magnitude. Returns -1 on an unknown mint_source, when the descriptor names a mint the walk
// never resolved, or when it declares DECIMALS the instruction does not hold.
static int resolve_token_display(const cs_format_token_amount_t *fmt,
                                 const uint8_t *mint_pubkey,
                                 const cs_field_decimals_t *decimals,
                                 const char **symbol_out,
                                 uint8_t *magnitude_out) {
    if (fmt->has_decimals && !decimals->is_known) {
        PRINTF("resolve_token_display: declared decimals are unknown\n");
        return -1;
    }
    switch (fmt->mint_source) {
        case CS_TOKEN_MINT_NATIVE:
            PRINTF("resolve_token_display: native SOL\n");
            *symbol_out = "SOL";
            *magnitude_out = SOL_DECIMALS;
            return 0;

        case CS_TOKEN_MINT_NONE:
            *symbol_out = NULL;
            *magnitude_out = 0;
            if (fmt->has_decimals) {
                *magnitude_out = decimals->value;
            }
            PRINTF("resolve_token_display: no mint, bare render decimals=%d\n", *magnitude_out);
            return 0;

        case CS_TOKEN_MINT_ACCOUNT_INDEX:
        case CS_TOKEN_MINT_CONSTANT: {
            // finalize resolves referenced mints; a NULL here is an upstream bug.
            if (mint_pubkey == NULL) {
                PRINTF("resolve_token_display: mint_source %d has no resolved mint\n",
                       fmt->mint_source);
                return -1;
            }
            // A descriptor names the mint, never the token program that will move it, so the
            // lookup keys on the mint alone and Token-2022 metadata resolves.
            const char *symbol = get_token_symbol_by_mint(mint_pubkey);
            int magnitude = get_token_magnitude_by_mint(mint_pubkey);
            PRINTF("resolve_token_display: registry symbol=%s magnitude=%d\n",
                   symbol == NULL ? "(none)" : symbol,
                   magnitude);
            if (fmt->has_decimals) {
                magnitude = decimals->value;
                PRINTF("resolve_token_display: decimals overridden to %d\n", magnitude);
            }
            if (magnitude < 0) {
                // No metadata for this mint: the spec degrades the display rather than the
                // amount, so the raw integer is shown against an unnamed ticker.
                PRINTF("resolve_token_display: mint unknown, ticker=???\n");
                symbol = "???";
                magnitude = 0;
            }
            *symbol_out = symbol;
            *magnitude_out = (uint8_t) magnitude;
            return 0;
        }

        default:
            PRINTF("resolve_token_display: unknown mint_source %d\n", fmt->mint_source);
            return -1;
    }
}

// PARAM_TOKEN_AMOUNT: renders a raw amount with the ticker and decimal scaling implied by the
// descriptor's mint_source, or the MAX_LABEL sentinel when the figure is at the maximum of the
// field's own leaf type `field_leaf_kind`.
static int format_token_amount(const idl_resolved_leaf_t *leaf,
                               const cs_format_token_amount_t *fmt,
                               const uint8_t *mint_pubkey,
                               const cs_field_decimals_t *decimals,
                               uint8_t field_leaf_kind,
                               char *value_out,
                               size_t value_out_size) {
    uint64_t amount;
    if (idl_decode_unsigned_le(leaf->value, leaf->value_size, leaf->kind, &amount) != 0) {
        PRINTF("format_token_amount: unsupported leaf kind %d\n", leaf->kind);
        return -1;
    }
    // Resolved before the MAX_LABEL branch, so a label never stands in for a refused token.
    const char *symbol;
    uint8_t magnitude;
    if (resolve_token_display(fmt, mint_pubkey, decimals, &symbol, &magnitude) != 0) {
        PRINTF("format_token_amount: token display refused\n");
        return -1;
    }

    int status;
    if (fmt->max_label != NULL && leaf_at_unsigned_max(field_leaf_kind, amount)) {
        PRINTF("format_token_amount: value at the maximum of kind %d, label rendered\n",
               field_leaf_kind);
        status = render_max_label(fmt->max_label, value_out, value_out_size);
    } else {
        PRINTF("format_token_amount: figure rendered, field_leaf_kind=%d\n", field_leaf_kind);
        status = print_token_amount(amount, symbol, magnitude, value_out, value_out_size);
        if (status != 0) {
            PRINTF("format_token_amount: print_token_amount failed\n");
            status = -1;
        }
    }
    return status;
}

// Write the cached name for a 32-byte address leaf that the descriptor's allow-lists permit.
static bool resolve_trusted_name(const idl_resolved_leaf_t *leaf,
                                 const cs_format_trusted_name_t *format,
                                 char *value_out,
                                 size_t value_out_size) {
    if (!leaf_is_pubkey(leaf)) {
        PRINTF("resolve_trusted_name: leaf is no address, no name looked up\n");
        return false;
    }
    const cs_trusted_name_t *entry = cs_trusted_name_cache_find(leaf->value);
    if (entry == NULL) {
        return false;
    }
    // Every cached name comes from the crypto asset list, so the descriptor's SOURCES
    // allow-list is satisfied by that source alone.
    if ((format->allowed_sources_mask &
         (cs_trusted_name_mask_t) (1 << CS_TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST)) == 0) {
        PRINTF("resolve_trusted_name: crypto asset list source not permitted\n");
        return false;
    }
    bool type_allowed = (entry->type < CS_TRUSTED_NAME_MASK_BITS) &&
                        ((format->allowed_types_mask &
                          (cs_trusted_name_mask_t) (1 << entry->type)) != 0);
    if (type_allowed) {
        // A shortened name would name a different thing than the address resolves to, so a
        // name that does not fit is left unrendered and the address is shown instead.
        if (strlen(entry->name) >= value_out_size) {
            PRINTF("resolve_trusted_name: name does not fit buffer (%u)\n",
                   (unsigned) value_out_size);
            return false;
        }
        strlcpy(value_out, entry->name, value_out_size);
        PRINTF("resolve_trusted_name: resolved name=%s\n", value_out);
        return true;
    }
    return false;
}

// ACCOUNT_PATH: full base58 address.
static int format_account(const idl_resolved_leaf_t *leaf, char *value_out, size_t value_out_size) {
    if (!leaf_is_pubkey(leaf)) {
        PRINTF("format_account: leaf is no address\n");
        return -1;
    }
    if (encode_base58(leaf->value, PUBKEY_SIZE, value_out, value_out_size) != 0) {
        PRINTF("format_account: base58 encode failed\n");
        return -1;
    }
    return 0;
}

// PARAM_TRUSTED_NAME: show the cached name for the address leaf, or its base58 address
// when no permitted name exists.
static int format_trusted_name(const idl_resolved_leaf_t *leaf,
                               const cs_format_trusted_name_t *format,
                               char *value_out,
                               size_t value_out_size) {
    if (!leaf_is_pubkey(leaf)) {
        PRINTF("format_trusted_name: leaf is no address\n");
        return -1;
    }

    if (resolve_trusted_name(leaf, format, value_out, value_out_size)) {
        return 0;
    } else {
        PRINTF("format_trusted_name: no permitted name, rendering the address\n");
        return format_account(leaf, value_out, value_out_size);
    }
}

// An account address: the cached trusted name its allow-lists permit, else the
// base58 address.
static int format_account_named(const idl_resolved_leaf_t *leaf,
                                const cs_format_trusted_name_t *format,
                                char *value_out,
                                size_t value_out_size) {
    if (resolve_trusted_name(leaf, format, value_out, value_out_size)) {
        return 0;
    } else {
        return format_account(leaf, value_out, value_out_size);
    }
}

static bool is_signed_int_kind(uint8_t kind) {
    return kind == IDL_KIND_I8 || kind == IDL_KIND_I16 || kind == IDL_KIND_I32 ||
           kind == IDL_KIND_I64;
}

// PARAM_DURATION: a numeric value of seconds rendered as "HH:MM:SS".
static int format_duration(const idl_resolved_leaf_t *leaf,
                           char *value_out,
                           size_t value_out_size) {
    uint64_t total_seconds;
    uint64_t hours;
    uint32_t minutes;
    uint32_t seconds;
    char hours_str[21];
    int written;

    if (is_signed_int_kind(leaf->kind)) {
        int64_t signed_seconds;
        if (read_leaf_i64(leaf, &signed_seconds) != 0) {
            PRINTF("format_duration: signed read failed\n");
            return -1;
        }
        if (signed_seconds < 0) {
            PRINTF("format_duration: negative duration %lld\n", signed_seconds);
            return -1;
        }
        total_seconds = (uint64_t) signed_seconds;
    } else {
        if (idl_decode_unsigned_le(leaf->value, leaf->value_size, leaf->kind, &total_seconds) !=
            0) {
            PRINTF("format_duration: unsupported leaf kind %d\n", leaf->kind);
            return -1;
        }
    }
    hours = total_seconds / 3600;
    minutes = (uint32_t) ((total_seconds % 3600) / 60);
    seconds = (uint32_t) (total_seconds % 60);
    if (print_u64(hours, hours_str, sizeof(hours_str)) != 0) {
        PRINTF("format_duration: print_u64 failed\n");
        return -1;
    }
    const char *hours_pad = "";
    if (strlen(hours_str) < 2) {
        hours_pad = "0";
    }
    written = snprintf(value_out,
                       value_out_size,
                       "%s%s:%02u:%02u",
                       hours_pad,
                       hours_str,
                       minutes,
                       seconds);
    if (written < 0 || (size_t) written >= value_out_size) {
        PRINTF("format_duration: output does not fit\n");
        return -1;
    }
    PRINTF("format_duration: rendered value=%s\n", value_out);
    return 0;
}

// PARAM_DATETIME: a numeric value of ticks rendered as the ISO 8601 UTC form.
static int format_datetime(const idl_resolved_leaf_t *leaf,
                           uint32_t ticks_per_second,
                           char *value_out,
                           size_t value_out_size) {
    int64_t ticks;
    int64_t unix_seconds;
    char timestamp[CS_DATETIME_TEXT_SIZE];
    char *separator;
    int written;

    if (ticks_per_second == 0) {
        PRINTF("format_datetime: ticks_per_second is zero\n");
        return -1;
    }
    if (is_signed_int_kind(leaf->kind)) {
        if (read_leaf_i64(leaf, &ticks) != 0) {
            PRINTF("format_datetime: signed read failed\n");
            return -1;
        }
    } else {
        uint64_t unsigned_ticks;
        if (idl_decode_unsigned_le(leaf->value, leaf->value_size, leaf->kind, &unsigned_ticks) !=
            0) {
            PRINTF("format_datetime: unsupported leaf kind %d\n", leaf->kind);
            return -1;
        }
        if (unsigned_ticks > (uint64_t) INT64_MAX) {
            PRINTF("format_datetime: unsigned value out of range\n");
            return -1;
        }
        ticks = (int64_t) unsigned_ticks;
    }
    unix_seconds = ticks / (int64_t) ticks_per_second;
    if (print_timestamp(unix_seconds, timestamp, sizeof(timestamp)) != 0) {
        PRINTF("format_datetime: print_timestamp failed\n");
        return -1;
    }
    // print_timestamp renders "YYYY-MM-DD hh:mm:ss"; split at its single space
    // to reassemble the ISO 8601 form with a 'T' separator and an explicit UTC
    // offset.
    separator = strchr(timestamp, ' ');
    if (separator == NULL) {
        PRINTF("format_datetime: missing date-time separator\n");
        return -1;
    }
    *separator = '\0';
    written = snprintf(value_out, value_out_size, "%sT%s+00:00", timestamp, separator + 1);
    if (written < 0 || (size_t) written >= value_out_size) {
        PRINTF("format_datetime: output does not fit\n");
        return -1;
    }
    PRINTF("format_datetime: rendered value=%s\n", value_out);
    return 0;
}

// PARAM_UNIT: a numeric value scaled by decimals with a symbol affixed.
static int format_unit(const idl_resolved_leaf_t *leaf,
                       const cs_format_unit_t *unit,
                       char *value_out,
                       size_t value_out_size) {
    int status;

    if (is_signed_int_kind(leaf->kind)) {
        int64_t signed_value;
        if (read_leaf_i64(leaf, &signed_value) != 0) {
            PRINTF("format_unit: signed read failed\n");
            return -1;
        }
        status = print_signed_token_amount(signed_value,
                                           NULL,
                                           unit->decimals,
                                           value_out,
                                           value_out_size);
    } else {
        uint64_t amount;
        if (idl_decode_unsigned_le(leaf->value, leaf->value_size, leaf->kind, &amount) != 0) {
            PRINTF("format_unit: unsupported leaf kind %d\n", leaf->kind);
            return -1;
        }
        status = print_token_amount(amount, NULL, unit->decimals, value_out, value_out_size);
    }
    if (status != 0) {
        PRINTF("format_unit: amount print failed\n");
        return -1;
    }

    if (unit->symbol != NULL) {
        // value_out was sized for the number plus the symbol, so the symbol is placed over the
        // rendered number rather than into a buffer of its own.
        size_t number_len = strlen(value_out);  // counts the sign a negative value wrote
        size_t symbol_len = strlen(unit->symbol);
        // One separating space, and the NUL.
        if (number_len + 1 + symbol_len + 1 > value_out_size) {
            PRINTF("format_unit: output does not fit (%u)\n", (unsigned) value_out_size);
            return -1;
        }
        if (unit->prefix) {
            // Open a gap at the front for "symbol " without a second rendering of the number.
            memmove(value_out + symbol_len + 1, value_out, number_len + 1);
            memcpy(value_out, unit->symbol, symbol_len);
            value_out[symbol_len] = ' ';
        } else {
            value_out[number_len] = ' ';
            memcpy(value_out + number_len + 1, unit->symbol, symbol_len);
            value_out[number_len + 1 + symbol_len] = '\0';
        }
    }
    PRINTF("format_unit: rendered value=%s\n", value_out);
    return 0;
}

// Encode raw bytes according to the string encoding.
static int encode_string_bytes(uint8_t encoding,
                               const uint8_t *in,
                               size_t in_len,
                               char *out,
                               size_t out_size) {
    switch (encoding) {
        // Both text encodings draw from the same repertoire and substitute everything else,
        // so the bytes a host sends reach the screen the same way under either one.
        case CS_STRING_ENCODING_ASCII:
        case CS_STRING_ENCODING_UTF8:
            return encode_text(in, in_len, out, out_size);

        case CS_STRING_ENCODING_BASE58:
            if (encode_base58(in, in_len, out, out_size) != 0) {
                PRINTF("encode_string_bytes: base58 encode failed\n");
                return -1;
            }
            return (int) strlen(out);

        case CS_STRING_ENCODING_BASE64:
            return encode_base64(in, in_len, out, out_size);

        case CS_STRING_ENCODING_HEX:
            return encode_hex(in, in_len, out, out_size);

        default:
            PRINTF("encode_string_bytes: unsupported encoding %d\n", encoding);
            return -1;
    }
}

// Compute the [start, len) window over a sequence.
static int compute_string_slice(const cs_format_string_t *string,
                                size_t total_len,
                                size_t *start_out,
                                size_t *len_out) {
    if (string->slice_kind == CS_SLICE_KIND_BOUNDED) {
        size_t start = string->slice_start;
        size_t end = string->slice.bounded.end;
        if (end > total_len) {
            end = total_len;
        }
        if (end < start) {
            PRINTF(
                "compute_string_slice: bounded window [%u,%u) invalid "
                "for length %u\n",
                (unsigned) start,
                (unsigned) end,
                (unsigned) total_len);
            return -1;
        }
        *start_out = start;
        *len_out = end - start;
    } else if (string->slice_kind == CS_SLICE_KIND_SIZED) {
        size_t size = string->slice.sized.size;
        if (string->slice.sized.reversed) {
            if (size > total_len) {
                PRINTF(
                    "compute_string_slice: sized reversed size %u "
                    "exceeds length %u\n",
                    (unsigned) size,
                    (unsigned) total_len);
                return -1;
            }
            *start_out = total_len - size;
            *len_out = size;
        } else {
            size_t start = string->slice_start;
            if (start > total_len || size > total_len - start) {
                PRINTF(
                    "compute_string_slice: sized window start=%u "
                    "size=%u exceeds length %u\n",
                    (unsigned) start,
                    (unsigned) size,
                    (unsigned) total_len);
                return -1;
            }
            *start_out = start;
            *len_out = size;
        }
    } else {
        PRINTF("compute_string_slice: unsupported slice_kind %d\n", string->slice_kind);
        return -1;
    }
    // An empty window over a value that has bytes means the descriptor window and the
    // transaction length disagree. Refuse it, so that the value does not show as an empty field.
    if (*len_out == 0) {
        PRINTF("compute_string_slice: window selects no unit of the %u available\n",
               (unsigned) total_len);
        return -1;
    }
    return 0;
}

// Encode the whole leaf, then keep only the slice window, in place. This works because the
// caller sized value_out for the unsliced encoding, and a window is never longer than its text.
static int format_formatted_slice(const idl_resolved_leaf_t *leaf,
                                  const cs_format_string_t *string,
                                  char *value_out,
                                  size_t value_out_size) {
    int encoded_len = encode_string_bytes(string->encoding,
                                          leaf->value,
                                          leaf->value_size,
                                          value_out,
                                          value_out_size);
    if (encoded_len < 0) {
        PRINTF("format_formatted_slice: encode failed\n");
        return -1;
    }
    size_t start;
    size_t len;
    if (compute_string_slice(string, (size_t) encoded_len, &start, &len) != 0) {
        PRINTF("format_formatted_slice: slice computation failed\n");
        return -1;
    }
    PRINTF("format_formatted_slice: start=%u len=%u of encoded=%d\n",
           (unsigned) start,
           (unsigned) len,
           encoded_len);
    memmove(value_out, value_out + start, len);
    value_out[len] = '\0';
    return 0;
}

// Take the slice window over the raw bytes, then encode only that window.
static int format_source_slice(const idl_resolved_leaf_t *leaf,
                               const cs_format_string_t *string,
                               char *value_out,
                               size_t value_out_size) {
    size_t start;
    size_t len;
    if (compute_string_slice(string, leaf->value_size, &start, &len) != 0) {
        PRINTF("format_source_slice: slice computation failed\n");
        return -1;
    }
    PRINTF("format_source_slice: start=%u len=%u encoding=%d\n",
           (unsigned) start,
           (unsigned) len,
           string->encoding);
    if (encode_string_bytes(string->encoding, leaf->value + start, len, value_out, value_out_size) <
        0) {
        PRINTF("format_source_slice: encode failed\n");
        return -1;
    }
    return 0;
}

// Byte count of a fixed-size string once its trailing NUL padding is removed.
static size_t text_size_without_padding(const idl_resolved_leaf_t *leaf) {
    size_t size = leaf->value_size;
    while (size > 0 && leaf->value[size - 1] == 0) {
        size--;
    }
    PRINTF("text_size_without_padding: %u bytes of %u are text\n",
           (unsigned) size,
           (unsigned) leaf->value_size);
    return size;
}

// Whether the rendering holds a character a reviewer can see. Spaces and control bytes draw
// the same picture as an empty row, which would present signed bytes as an absence.
static bool text_is_visible(const char *text) {
    for (size_t i = 0; text[i] != '\0'; i++) {
        if ((uint8_t) text[i] > 0x20 && (uint8_t) text[i] != 0x7F) {
            return true;
        }
    }
    PRINTF("text_is_visible: rendering holds no visible character\n");
    return false;
}

// Whether the encoding reads the bytes as characters rather than re-spelling them.
static bool encoding_is_text(uint8_t encoding) {
    if (encoding == CS_STRING_ENCODING_ASCII || encoding == CS_STRING_ENCODING_UTF8) {
        return true;
    }
    PRINTF("encoding_is_text: encoding %d re-spells the bytes\n", encoding);
    return false;
}

// PARAM_STRING: render leaf bytes through an encoding, optionally sliced.
static int format_string(const idl_resolved_leaf_t *leaf,
                         const cs_format_string_t *string,
                         char *value_out,
                         size_t value_out_size) {
    // The trailing NULs of a STRING_FIXED are padding, dropped here because the text encoders
    // refuse a NUL. A prefixed string is sized by the transaction, so its NULs stay and refuse.
    idl_resolved_leaf_t text;
    memcpy(&text, leaf, sizeof(text));
    if (leaf->kind == IDL_KIND_STRING_FIXED && encoding_is_text(string->encoding)) {
        text.value_size = text_size_without_padding(leaf);
    }

    int status;
    if (text.value_size == 0) {
        // The window carried padding only, so the transaction stated no text here. The
        // marker is chosen from the value, never from the outcome of formatting.
        PRINTF("format_string: fixed-size window holds padding only\n");
        strlcpy(value_out, "<empty>", value_out_size);
        status = 0;
    } else if (!string->has_slice) {
        PRINTF("format_string: no slice, encoding %u bytes encoding=%d\n",
               (unsigned) text.value_size,
               string->encoding);
        status = 0;
        if (encode_string_bytes(string->encoding,
                                text.value,
                                text.value_size,
                                value_out,
                                value_out_size) < 0) {
            PRINTF("format_string: whole-value encode failed\n");
            status = -1;
        }
    } else if (string->slice_applies_to == CS_SLICE_APPLIES_TO_SOURCE) {
        status = format_source_slice(&text, string, value_out, value_out_size);
    } else {
        status = format_formatted_slice(&text, string, value_out, value_out_size);
    }
    // A value that held bytes and formats to nothing visible has no honest substitute: a
    // space reads as an empty row, and an empty row says the field had no value.
    if (status == 0 && !text_is_visible(value_out)) {
        PRINTF("format_string: formatting produced no visible text\n");
        status = -1;
    }
    if (status == 0) {
        PRINTF("format_string: rendered value=%s\n", value_out);
    }
    return status;
}

// Format an ARGUMENT_PATH field based on its param_type.
static int format_argument_field(const cs_display_field_t *field,
                                 const idl_resolved_leaf_t *leaf,
                                 const uint8_t *mint_pubkey,
                                 const cs_field_decimals_t *decimals,
                                 uint8_t field_leaf_kind,
                                 char *value_out,
                                 size_t value_out_size) {
    switch (field->argument.param_type) {
        case CS_PARAM_TYPE_RAW:
            return format_leaf(leaf, value_out, value_out_size);

        case CS_PARAM_TYPE_AMOUNT:
            return format_amount(leaf,
                                 &field->argument.format.amount,
                                 field_leaf_kind,
                                 value_out,
                                 value_out_size);

        case CS_PARAM_TYPE_TOKEN_AMOUNT:
            return format_token_amount(leaf,
                                       &field->argument.format.token_amount,
                                       mint_pubkey,
                                       decimals,
                                       field_leaf_kind,
                                       value_out,
                                       value_out_size);

        case CS_PARAM_TYPE_ENUM:
            return format_leaf(leaf, value_out, value_out_size);

        case CS_PARAM_TYPE_DATETIME:
            return format_datetime(leaf,
                                   field->argument.format.datetime.ticks_per_second,
                                   value_out,
                                   value_out_size);

        case CS_PARAM_TYPE_DURATION:
            return format_duration(leaf, value_out, value_out_size);

        case CS_PARAM_TYPE_UNIT:
            return format_unit(leaf, &field->argument.format.unit, value_out, value_out_size);

        case CS_PARAM_TYPE_ACCOUNT:
            return format_account_named(leaf,
                                        &field->argument.format.trusted_name,
                                        value_out,
                                        value_out_size);

        case CS_PARAM_TYPE_TRUSTED_NAME:
            return format_trusted_name(leaf,
                                       &field->argument.format.trusted_name,
                                       value_out,
                                       value_out_size);

        case CS_PARAM_TYPE_STRING:
            return format_string(leaf, &field->argument.format.string, value_out, value_out_size);

        default:
            PRINTF("format_argument_field: unsupported param_type %d\n",
                   field->argument.param_type);
            return -1;
    }
}

// Dispatch on the field's source. `field_leaf_kind` is the type of the field's own leaf.
static int format_field(const cs_display_field_t *field,
                        const idl_resolved_leaf_t *leaf,
                        const uint8_t *mint_pubkey,
                        const cs_field_decimals_t *decimals,
                        uint8_t field_leaf_kind,
                        char *value_out,
                        size_t value_out_size) {
    if (leaf->value == NULL || leaf->value_size == 0) {
        strlcpy(value_out, "<empty>", value_out_size);
        return 0;
    }

    switch (field->source) {
        case CS_VALUE_SOURCE_ARGUMENT_PATH:
            return format_argument_field(field,
                                         leaf,
                                         mint_pubkey,
                                         decimals,
                                         field_leaf_kind,
                                         value_out,
                                         value_out_size);

        // A CONSTANT field is always the address the descriptor embedded, so both
        // sources render an account, each under the allow-lists its field carries.
        case CS_VALUE_SOURCE_ACCOUNT_PATH:
            return format_account_named(leaf,
                                        &field->account.trusted_name,
                                        value_out,
                                        value_out_size);

        case CS_VALUE_SOURCE_CONSTANT:
            return format_account_named(leaf,
                                        &field->constant.trusted_name,
                                        value_out,
                                        value_out_size);

        default:
            PRINTF("format_field: unsupported source %d\n", field->source);
            return -1;
    }
}

// Whether two ports reading one amount leaf carry the same figure in the same units.
static bool leaf_ports_agree(const cs_resolved_port_t *first, const cs_resolved_port_t *second) {
    bool agree = false;
    uint64_t first_amount = 0;
    uint64_t second_amount = 0;
    if (idl_decode_unsigned_le(first->amount_le,
                               first->amount_size,
                               first->amount_leaf_kind,
                               &first_amount) != 0 ||
        idl_decode_unsigned_le(second->amount_le,
                               second->amount_size,
                               second->amount_leaf_kind,
                               &second_amount) != 0) {
        PRINTF("leaf_ports_agree: amount undecodable\n");
    } else if (first_amount != second_amount) {
        PRINTF("leaf_ports_agree: amounts differ\n");
    } else if (first->units != second->units) {
        PRINTF("leaf_ports_agree: units differ, first=%d second=%d\n", first->units, second->units);
    } else if (first->units == CS_PORT_UNITS_ORIGINAL) {
        PRINTF("leaf_ports_agree: same amount in the units of the descriptor\n");
        agree = true;
    } else {
        // Rewritten units are the stated token of each port, so both must state the same one.
        const uint8_t *first_mint = cs_port_stated_mint(first);
        const uint8_t *second_mint = cs_port_stated_mint(second);
        if (first_mint == NULL || second_mint == NULL) {
            PRINTF("leaf_ports_agree: a rewritten port states no mint\n");
        } else if (memcmp(first_mint, second_mint, PUBKEY_SIZE) != 0) {
            PRINTF("leaf_ports_agree: rewritten ports state different mints\n");
        } else {
            PRINTF("leaf_ports_agree: same amount in the same rewritten token\n");
            agree = true;
        }
    }
    return agree;
}

// Whether the port carries the field's own figure in the units of the descriptor.
static bool port_carries_leaf_figure(const cs_resolved_port_t *amount_port,
                                     const idl_resolved_leaf_t *leaf) {
    bool carries = false;
    if (amount_port->units != CS_PORT_UNITS_ORIGINAL) {
        PRINTF("port_carries_leaf_figure: port figure measured in other units=%d\n",
               amount_port->units);
    } else if (leaf->value == NULL || amount_port->amount_leaf_kind != leaf->kind ||
               amount_port->amount_size != leaf->value_size) {
        PRINTF("port_carries_leaf_figure: port kind=%d size=%u, leaf kind=%d size=%u\n",
               amount_port->amount_leaf_kind,
               (unsigned) amount_port->amount_size,
               leaf->kind,
               (unsigned) leaf->value_size);
    } else if (memcmp(amount_port->amount_le, leaf->value, leaf->value_size) != 0) {
        PRINTF("port_carries_leaf_figure: port=%.*H leaf=%.*H\n",
               (int) amount_port->amount_size,
               amount_port->amount_le,
               (int) leaf->value_size,
               leaf->value);
    } else {
        PRINTF("port_carries_leaf_figure: port carries the field's own figure\n");
        carries = true;
    }
    return carries;
}

// Whether the walk read the port's amount from the instruction-data leaf `leaf`.
static bool port_reads_leaf(const cs_resolved_port_t *port, const idl_resolved_leaf_t *leaf) {
    // The leaf address names one element of an array, where a field path can iterate the array
    // and a port path addresses that element alone.
    bool reads = cs_port_is_active(port) && port->resolved && port->instruction_amount_le != NULL &&
                 port->instruction_amount_le == leaf->value;
    PRINTF("port_reads_leaf: reads=%d\n", reads);
    return reads;
}

// Whether a port reading `leaf` holds no figure the field can show.
static bool leaf_port_lacks_figure(const cs_instruction_result_t *instruction,
                                   const idl_resolved_leaf_t *leaf) {
    bool lacks_figure = false;
    for (size_t p = 0; p < instruction->resolved_port_count && !lacks_figure; p++) {
        if (port_reads_leaf(&instruction->resolved_ports[p], leaf) &&
            (instruction->resolved_ports[p].is_symbolic ||
             instruction->resolved_ports[p].amount_le == NULL)) {
            PRINTF("leaf_port_lacks_figure: port %u holds no figure\n", (unsigned) p);
            lacks_figure = true;
        }
    }
    return lacks_figure;
}

// Find the port of `direction` reading `leaf`, NULL in `match` when none does. Among agreeing
// ports, the match is one that carries another figure than the field's own. Returns -1 when
// two of them disagree on the figure or its units.
static int find_leaf_port_in_direction(const cs_instruction_result_t *instruction,
                                       const idl_resolved_leaf_t *leaf,
                                       uint8_t direction,
                                       const cs_resolved_port_t **match) {
    *match = NULL;
    for (size_t p = 0; p < instruction->resolved_port_count; p++) {
        if (instruction->template->ports[p].direction != direction ||
            !port_reads_leaf(&instruction->resolved_ports[p], leaf)) {
            continue;
        }
        if (*match == NULL) {
            PRINTF("find_leaf_port_in_direction: direction=%d matched port %u\n",
                   direction,
                   (unsigned) p);
            *match = &instruction->resolved_ports[p];
        } else if (!leaf_ports_agree(*match, &instruction->resolved_ports[p])) {
            PRINTF("find_leaf_port_in_direction: direction=%d port %u disagrees\n",
                   direction,
                   (unsigned) p);
            return -1;
        } else if (port_carries_leaf_figure(*match, leaf) &&
                   !port_carries_leaf_figure(&instruction->resolved_ports[p], leaf)) {
            PRINTF("find_leaf_port_in_direction: port %u carries another figure, it is the match\n",
                   (unsigned) p);
            *match = &instruction->resolved_ports[p];
        } else {
            PRINTF("find_leaf_port_in_direction: port %u agrees with the matched port\n",
                   (unsigned) p);
        }
    }
    return 0;
}

// Find the port that supplies the figure of the field leaf `leaf`, NULL in `match` when no port
// reads it. Returns -1 when a port reading the leaf holds no figure, or when the ports that
// supply the figure disagree on it or its units.
static int find_port_reading_leaf(const cs_instruction_result_t *instruction,
                                  const idl_resolved_leaf_t *leaf,
                                  const cs_resolved_port_t **match) {
    *match = NULL;
    int status = 0;
    // An empty leaf starts where the next leaf does, and no amount leaf is empty.
    if (leaf->value_size == 0) {
        PRINTF("find_port_reading_leaf: empty leaf, no port reads it\n");
    } else if (leaf_port_lacks_figure(instruction, leaf)) {
        PRINTF("find_port_reading_leaf: a port on the leaf holds no figure\n");
        status = -1;
    } else {
        // The figure shown is what leaves the source account, so an input port supplies it
        // before an output port.
        status = find_leaf_port_in_direction(instruction, leaf, CS_PORT_DIRECTION_INPUT, match);
        if (status == 0 && *match == NULL) {
            PRINTF("find_port_reading_leaf: no input port reads the leaf\n");
            status = find_leaf_port_in_direction(instruction,
                                                 leaf,
                                                 CS_PORT_DIRECTION_OUTPUT,
                                                 match);
        }
        if (status == 0 && *match == NULL) {
            PRINTF("find_port_reading_leaf: no port reads this leaf\n");
        }
    }
    return status;
}

// Point a TOKEN_AMOUNT field at the token a merge rewrote its amount port to. Returns -1
// when the field states its units itself, the port's figure is not measured in its token, or
// the port states no mint.
static int take_units_from_rewritten_port(const cs_display_field_t *display_field,
                                          const cs_resolved_port_t *amount_port,
                                          const uint8_t **mint) {
    if (amount_port->units == CS_PORT_UNITS_SPLIT) {
        PRINTF("take_units_from_rewritten_port: figure measured in another token\n");
        return -1;
    }
    if (display_field->argument.param_type != CS_PARAM_TYPE_TOKEN_AMOUNT ||
        display_field->argument.format.token_amount.mint_source != CS_TOKEN_MINT_ACCOUNT_INDEX) {
        PRINTF("take_units_from_rewritten_port: field states fixed units, param_type=%d\n",
               display_field->argument.param_type);
        return -1;
    }
    // A decimals override is the scale of the token the descriptor was written for.
    if (display_field->argument.format.token_amount.has_decimals) {
        PRINTF("take_units_from_rewritten_port: field overrides the decimals\n");
        return -1;
    }
    const uint8_t *port_mint = cs_port_stated_mint(amount_port);
    if (port_mint == NULL) {
        PRINTF("take_units_from_rewritten_port: port states no readable mint\n");
        return -1;
    }
    *mint = port_mint;
    PRINTF("take_units_from_rewritten_port: mint of the amount port\n");
    return 0;
}

// Take a TOKEN_AMOUNT field's mint from the port covering its mint slot. Returns -1 when a
// merge rewrote that port apart from the field's amount.
static int take_mint_from_slot_port(const cs_instruction_result_t *instruction,
                                    const cs_display_field_t *display_field,
                                    const uint8_t **mint) {
    const cs_resolved_port_t *port = cs_find_port_by_account_index(
        instruction,
        display_field->argument.format.token_amount.ref.account_index);
    if (port != NULL && port->units != CS_PORT_UNITS_ORIGINAL) {
        PRINTF("take_mint_from_slot_port: slot port rewritten apart from the amount\n");
        return -1;
    }
    if (port != NULL && port->mint != NULL) {
        *mint = port->mint;
        PRINTF("take_mint_from_slot_port: token mint overridden by port\n");
    } else if (port != NULL && cs_port_token_is_unread(port)) {
        // A merge can repoint the port away from the slot, so the mint follows the
        // account the port names.
        *mint = port->account_display_mint;
        PRINTF("take_mint_from_slot_port: port token unread, mint of the port account\n");
    } else {
        PRINTF("take_mint_from_slot_port: field keeps its own mint\n");
    }
    return 0;
}

// Point an ACCOUNT_PATH field's leaf at the account the screen shows. Returns -1 when the
// field shows no account.
static int override_account_leaf(const cs_instruction_result_t *instruction,
                                 size_t field_index,
                                 idl_resolved_leaf_t *override_leaf,
                                 const idl_resolved_leaf_t **leaf) {
    const uint8_t *account = cs_account_field_displayed_account(instruction, field_index);
    if (account == NULL) {
        PRINTF("override_account_leaf: field=%u shows no account\n", (unsigned) field_index);
        return -1;
    }
    memcpy(override_leaf, *leaf, sizeof(*override_leaf));
    override_leaf->value = account;
    override_leaf->value_size = PUBKEY_SIZE;
    *leaf = override_leaf;
    PRINTF("override_account_leaf: field=%u account=%.*H\n",
           (unsigned) field_index,
           PUBKEY_SIZE,
           account);
    return 0;
}

static bool field_formats_port_amount(const cs_display_field_t *display_field) {
    bool formats_amount = false;
    if (display_field->argument.param_type == CS_PARAM_TYPE_AMOUNT ||
        display_field->argument.param_type == CS_PARAM_TYPE_TOKEN_AMOUNT ||
        display_field->argument.param_type == CS_PARAM_TYPE_UNIT) {
        formats_amount = true;
    }
    PRINTF("field_formats_port_amount: param_type=%d formats_amount=%d\n",
           display_field->argument.param_type,
           formats_amount);
    return formats_amount;
}

// Override an ARGUMENT_PATH field's amount and mint from the value-flow port that supplies its
// figure. Returns -1 when the ports on the field leaf give no single figure, or when the field
// cannot show that figure in the units it is measured in.
static int override_amount_leaf(const cs_instruction_result_t *instruction,
                                const cs_display_field_t *display_field,
                                idl_resolved_leaf_t *override_leaf,
                                const idl_resolved_leaf_t **leaf,
                                const uint8_t **mint) {
    const cs_resolved_port_t *amount_port = NULL;
    if (find_port_reading_leaf(instruction, *leaf, &amount_port) != 0) {
        PRINTF("override_amount_leaf: no single figure for the field leaf\n");
        return -1;
    }
    bool formats_amount = field_formats_port_amount(display_field);
    bool port_figure_is_own = true;
    if (amount_port != NULL) {
        port_figure_is_own = port_carries_leaf_figure(amount_port, *leaf);
    }
    // Any other formatter shows the instruction data as it stands, so it is only right while
    // the port still carries that same figure in the same units.
    if (amount_port != NULL && !formats_amount && !port_figure_is_own) {
        PRINTF("override_amount_leaf: param_type=%d cannot show the figure of its port, units=%d\n",
               display_field->argument.param_type,
               amount_port->units);
        return -1;
    }

    int status = 0;
    if (!port_figure_is_own) {
        memcpy(override_leaf, *leaf, sizeof(*override_leaf));
        override_leaf->value = amount_port->amount_le;
        override_leaf->value_size = amount_port->amount_size;
        override_leaf->kind = amount_port->amount_leaf_kind;
        *leaf = override_leaf;
        PRINTF("override_amount_leaf: amount field overridden by port\n");
    } else {
        PRINTF("override_amount_leaf: field keeps its own figure\n");
    }
    if (amount_port != NULL && amount_port->units != CS_PORT_UNITS_ORIGINAL) {
        PRINTF("override_amount_leaf: amount port units=%d\n", amount_port->units);
        status = take_units_from_rewritten_port(display_field, amount_port, mint);
    } else if (display_field->argument.param_type == CS_PARAM_TYPE_TOKEN_AMOUNT &&
               display_field->argument.format.token_amount.mint_source ==
                   CS_TOKEN_MINT_ACCOUNT_INDEX) {
        status = take_mint_from_slot_port(instruction, display_field, mint);
    } else {
        PRINTF("override_amount_leaf: field keeps its own units\n");
    }
    return status;
}

// Override a field's leaf and mint from a value-flow port before formatting. Returns -1 when
// the field cannot be shown.
static int apply_port_overrides(const cs_instruction_result_t *instruction,
                                size_t field_index,
                                idl_resolved_leaf_t *override_leaf,
                                const idl_resolved_leaf_t **leaf,
                                const uint8_t **mint) {
    int status = 0;
    if (instruction->template->display_fields[field_index].source == CS_VALUE_SOURCE_ACCOUNT_PATH) {
        status = override_account_leaf(instruction, field_index, override_leaf, leaf);
    } else if (instruction->template->display_fields[field_index].source ==
               CS_VALUE_SOURCE_ARGUMENT_PATH) {
        status = override_amount_leaf(instruction,
                                      &instruction->template->display_fields[field_index],
                                      override_leaf,
                                      leaf,
                                      mint);
    } else {
        PRINTF("apply_port_overrides: field=%u source=%d takes no port override\n",
               (unsigned) field_index,
               instruction->template->display_fields[field_index].source);
    }
    return status;
}

static bool is_native_program(const uint8_t program_id[PUBKEY_SIZE]) {
    if (memcmp(program_id, &system_program_id, PUBKEY_SIZE) == 0) {
        return true;
    } else if (memcmp(program_id, &stake_program_id, PUBKEY_SIZE) == 0) {
        return true;
    } else if (memcmp(program_id, &vote_program_id, PUBKEY_SIZE) == 0) {
        return true;
    } else if (memcmp(program_id, &spl_token_program_id, PUBKEY_SIZE) == 0) {
        return true;
    } else if (memcmp(program_id, &spl_token2022_program_id, PUBKEY_SIZE) == 0) {
        return true;
    } else if (memcmp(program_id, &spl_associated_token_account_program_id, PUBKEY_SIZE) == 0) {
        return true;
    } else if (memcmp(program_id, &compute_budget_program_id, PUBKEY_SIZE) == 0) {
        return true;
    }
    PRINTF("is_native_program: program is not native\n");
    return false;
}

// Populate an instruction's intent and optional program fields.
static int render_instruction_header(cs_display_instruction_t *display_instruction,
                                     const cs_instruction_result_t *instruction) {
    // An instruction with no intent declares no port, or ingest would have refused the
    // descriptor, and the merge engine drops it. One arriving here is a sequencing bug.
    if (instruction->template->operation_type == NULL) {
        PRINTF("render_instruction_header: intent-less instruction reached the renderer\n");
        return -1;
    }
    display_instruction->intent = instruction->template->operation_type;
    PRINTF("render_instruction_header: intent=%s\n", display_instruction->intent);

    // Program field: skip for native programs
    if (!is_native_program(instruction->template->program_id)) {
        if (instruction->template->program_name != NULL &&
            instruction->template->program_name[0] != '\0') {
            display_instruction->program = duplicate_string(instruction->template->program_name);
        } else {
            char address[BASE58_PUBKEY_LENGTH];
            if (encode_base58(instruction->template->program_id,
                              PUBKEY_SIZE,
                              address,
                              sizeof(address)) != 0) {
                PRINTF(
                    "render_instruction_header: base58 encode "
                    "program_id failed\n");
                return -1;
            }
            display_instruction->program = duplicate_string(address);
        }
        if (display_instruction->program == NULL) {
            PRINTF("render_instruction_header: program allocation failed\n");
            return -1;
        }
        PRINTF("render_instruction_header: program=%s\n", display_instruction->program);
    } else {
        PRINTF("render_instruction_header: native program, no program line\n");
    }
    return 0;
}

// Bytes an ARGUMENT_PATH field's rendering can need, judged from its formatter and the
// value it will format. Returns 0 for a formatter that cannot render this field at all.
static size_t argument_render_capacity(const cs_display_field_t *field,
                                       const idl_resolved_leaf_t *leaf,
                                       const uint8_t *mint_pubkey,
                                       const cs_field_decimals_t *decimals) {
    switch (field->argument.param_type) {
        case CS_PARAM_TYPE_RAW:
        case CS_PARAM_TYPE_ENUM:
            return leaf_render_capacity(leaf);

        case CS_PARAM_TYPE_AMOUNT:
            return amount_render_capacity(field->argument.format.amount.decimals,
                                          NULL,
                                          field->argument.format.amount.max_label);

        case CS_PARAM_TYPE_TOKEN_AMOUNT: {
            // Resolved through the same helper format_token_amount uses, so the buffer and
            // the rendering cannot disagree about the ticker or the scale.
            const char *symbol;
            uint8_t magnitude;
            if (resolve_token_display(&field->argument.format.token_amount,
                                      mint_pubkey,
                                      decimals,
                                      &symbol,
                                      &magnitude) != 0) {
                return 0;
            }
            return amount_render_capacity(magnitude,
                                          symbol,
                                          field->argument.format.token_amount.max_label);
        }

        case CS_PARAM_TYPE_DATETIME:
            return CS_DATETIME_TEXT_SIZE;

        case CS_PARAM_TYPE_DURATION:
            return CS_DURATION_TEXT_SIZE;

        case CS_PARAM_TYPE_UNIT: {
            size_t needed = amount_render_capacity(field->argument.format.unit.decimals,
                                                   field->argument.format.unit.symbol,
                                                   NULL);
            if (is_signed_int_kind(leaf->kind)) {
                // A negative value prints a minus ahead of the number.
                needed += 1;
            }
            return needed;
        }

        case CS_PARAM_TYPE_ACCOUNT:
        case CS_PARAM_TYPE_TRUSTED_NAME:
            return larger_capacity(trusted_name_capacity(leaf), base58_capacity(PUBKEY_SIZE));

        case CS_PARAM_TYPE_STRING:
            return string_render_capacity(&field->argument.format.string, leaf);

        default:
            PRINTF("argument_render_capacity: unsupported param_type %d\n",
                   field->argument.param_type);
            return 0;
    }
}

// Bytes this field's rendering can need, so the value buffer is sized to the field rather
// than to a ceiling every field shares. Returns 0 when the field cannot be rendered.
static size_t field_render_capacity(const cs_display_field_t *field,
                                    const idl_resolved_leaf_t *leaf,
                                    const uint8_t *mint_pubkey,
                                    const cs_field_decimals_t *decimals) {
    // format_field answers "<empty>" for a valueless leaf whatever the source says.
    if (leaf->value == NULL || leaf->value_size == 0) {
        return CS_EMPTY_TEXT_SIZE;
    }
    switch (field->source) {
        case CS_VALUE_SOURCE_ARGUMENT_PATH:
            return argument_render_capacity(field, leaf, mint_pubkey, decimals);

        case CS_VALUE_SOURCE_ACCOUNT_PATH:
        case CS_VALUE_SOURCE_CONSTANT:
            // Either the cached trusted name or the full base58 address.
            return larger_capacity(trusted_name_capacity(leaf), base58_capacity(PUBKEY_SIZE));

        default:
            PRINTF("field_render_capacity: unsupported source %d\n", field->source);
            return 0;
    }
}

// Write the field title: its NAME or "Field N", plus " (i/count)" when instance_count > 1.
// Returns 0 on success, -1 when the label cannot be allocated.
static int render_field_title(cs_rendered_field_t *rendered,
                              const cs_display_field_t *field,
                              size_t field_index,
                              size_t ordinal,
                              size_t instance_count) {
    char fallback[sizeof("Field ") + CS_UINT64_TEXT_SIZE];
    const char *label = field->name;
    if (label == NULL || label[0] == '\0') {
        snprintf(fallback, sizeof(fallback), "Field %u", (unsigned) (field_index + 1));
        label = fallback;
    }
    if (instance_count > 1) {
        // Which element the value came from, so five recipients read as five rather than as
        // a list the reviewer has to count. A lone instance carries no ordinal, which would
        // only be noise to read past.
        size_t capacity = strlen(label) + sizeof(" (/)") + 2 * CS_UINT64_TEXT_SIZE;
        if (!APP_MEM_CALLOC((void **) &rendered->title, capacity)) {
            PRINTF("render_field_title: numbered title allocation failed field=%u\n",
                   (unsigned) field_index);
            return -1;
        }
        snprintf(rendered->title,
                 capacity,
                 "%s (%u/%u)",
                 label,
                 (unsigned) (ordinal + 1),
                 (unsigned) instance_count);
    } else {
        rendered->title = duplicate_string(label);
    }
    if (rendered->title == NULL) {
        PRINTF("render_field_title: title allocation failed field=%u\n", (unsigned) field_index);
        return -1;
    }
    PRINTF("render_field_title: field=%u titled\n", (unsigned) field_index);
    return 0;
}

// Render one resolved value of one field into the instruction's field list, labelled with
// the instance it belongs to. Returns 0, -1 on error.
static int render_field(cs_display_instruction_t *display_instruction,
                        const cs_instruction_result_t *instruction,
                        size_t field_index,
                        size_t value_index,
                        size_t ordinal,
                        size_t instance_count) {
    cs_rendered_field_t *rendered = append_instruction_field(display_instruction);
    if (rendered == NULL) {
        PRINTF("render_field: field append failed field=%u\n", (unsigned) field_index);
        return -1;
    }

    if (render_field_title(rendered,
                           &instruction->template->display_fields[field_index],
                           field_index,
                           ordinal,
                           instance_count) != 0) {
        return -1;
    }

    const idl_resolved_leaf_t *leaf = &instruction->resolved[field_index].values[value_index];
    const uint8_t *mint = instruction->field_mint[field_index];
    idl_resolved_leaf_t override_leaf;
    if (apply_port_overrides(instruction, field_index, &override_leaf, &leaf, &mint) != 0) {
        PRINTF("render_field: field=%u port override refused\n", (unsigned) field_index);
        return -1;
    }

    // Sizing from the field's own formatter and value is what lets a long string, a wide
    // scale or a long trusted name render instead of being refused for overflowing a
    // shared buffer.
    size_t capacity = field_render_capacity(&instruction->template->display_fields[field_index],
                                            leaf,
                                            mint,
                                            &instruction->field_decimals[field_index]);
    if (capacity == 0) {
        PRINTF("render_field: field=%u cannot be rendered\n", (unsigned) field_index);
        return -1;
    }
    if (!APP_MEM_CALLOC((void **) &rendered->value, capacity)) {
        PRINTF("render_field: value buffer allocation failed field=%u size=%u\n",
               (unsigned) field_index,
               (unsigned) capacity);
        return -1;
    }

    // MAX_LABEL fires at the maximum of the field's own leaf type, also for a merged figure.
    if (format_field(&instruction->template->display_fields[field_index],
                     leaf,
                     mint,
                     &instruction->field_decimals[field_index],
                     instruction->resolved[field_index].values[value_index].kind,
                     rendered->value,
                     capacity) != 0) {
        PRINTF("render_field: format failed field=%u\n", (unsigned) field_index);
        APP_MEM_FREE_AND_NULL((void **) &rendered->value);
        return -1;
    }
    rendered->value = shrink_render_buffer(rendered->value);
    if (rendered->value == NULL) {
        return -1;
    }
    return 0;
}

// Whether `field` walks an array, which is what makes it render one line per element.
static bool field_iterates(const cs_instruction_result_t *instruction, size_t field) {
    if (instruction->resolved[field].value_count == 0) {
        return false;
    }
    if (instruction->resolved[field].key_width == 0) {
        return false;
    }
    PRINTF("field_iterates: field=%u walks an array\n", (unsigned) field);
    return true;
}

// Whether two fields walk the same array: their paths agree up to and including their last
// iterate-all step, so one element of that array is one record.
static bool fields_share_iteration(const cs_instruction_result_t *instruction,
                                   size_t first,
                                   size_t second) {
    if (instruction->resolved[first].group_step_count !=
            instruction->resolved[second].group_step_count ||
        instruction->resolved[first].group_prefix_size !=
            instruction->resolved[second].group_prefix_size) {
        PRINTF("fields_share_iteration: fields %u and %u iterate at different depths\n",
               (unsigned) first,
               (unsigned) second);
        return false;
    }
    // The packed prefix starts after the leading step count, and both paths carry it at the
    // same widths because both describe a descent through the same pool.
    if (memcmp(instruction->template->display_fields[first].argument.path + 1,
               instruction->template->display_fields[second].argument.path + 1,
               instruction->resolved[first].group_prefix_size) != 0) {
        PRINTF("fields_share_iteration: fields %u and %u walk different arrays\n",
               (unsigned) first,
               (unsigned) second);
        return false;
    }
    return true;
}

// Extend the run of consecutive fields that walk one array, starting at `first`.
static size_t iteration_run_end(const cs_instruction_result_t *instruction, size_t first) {
    size_t end = first + 1;
    for (size_t f = first + 1; f < instruction->resolved_count; f++) {
        // A field that resolved no value renders nothing, so it neither joins a run nor ends one.
        if (instruction->resolved[f].value_count == 0) {
            continue;
        }
        if (!field_iterates(instruction, f) || !fields_share_iteration(instruction, first, f)) {
            break;
        }
        end = f + 1;
    }
    PRINTF("iteration_run_end: fields %u..%u walk one array\n",
           (unsigned) first,
           (unsigned) (end - 1));
    return end;
}

// Compare two instance keys of `width` element indexes. Returns -1, 0 or 1, ordering an
// outer index before an inner one and ascending within either, which is on-wire order.
static int compare_instance_keys(const uint16_t *left, const uint16_t *right, uint8_t width) {
    for (uint8_t k = 0; k < width; k++) {
        if (left[k] < right[k]) {
            return -1;
        }
        if (left[k] > right[k]) {
            return 1;
        }
    }
    return 0;
}

// Collect in on-wire order the union of the instance keys of all fields in the run.
// Returns 0, -1 on allocation failure.
static int collect_run_instances(const cs_instruction_result_t *instruction,
                                 size_t first,
                                 size_t run_end,
                                 uint16_t **out_keys,
                                 size_t *out_count) {
    uint8_t width = instruction->resolved[first].key_width;
    size_t capacity = 0;
    *out_keys = NULL;
    *out_count = 0;
    // Use all fields, so a field missing from some elements does not change the ordinals.
    for (size_t f = first; f < run_end; f++) {
        for (size_t v = 0; v < instruction->resolved[f].value_count; v++) {
            const uint16_t *key = &instruction->resolved[f].instance_keys[v * width];
            size_t position = 0;
            bool present = false;
            while (position < *out_count && !present) {
                int order = compare_instance_keys(&(*out_keys)[position * width], key, width);
                if (order == 0) {
                    present = true;
                } else if (order > 0) {
                    break;
                } else {
                    position++;
                }
            }
            if (present) {
                continue;
            }
            if (*out_count == capacity) {
                capacity += CS_FIELD_CAP_STEP;
                uint16_t *grown = APP_MEM_REALLOC(*out_keys, capacity * width * sizeof(uint16_t));
                if (grown == NULL) {
                    PRINTF("collect_run_instances: instance list growth failed\n");
                    return -1;
                }
                *out_keys = grown;
            }
            // Insertion keeps the list sorted, so the ordinals come out in on-wire order.
            memmove(&(*out_keys)[(position + 1) * width],
                    &(*out_keys)[position * width],
                    (*out_count - position) * width * sizeof(uint16_t));
            memcpy(&(*out_keys)[position * width], key, width * sizeof(uint16_t));
            (*out_count)++;
        }
    }
    PRINTF("collect_run_instances: %u instance(s) over fields %u..%u\n",
           (unsigned) *out_count,
           (unsigned) first,
           (unsigned) (run_end - 1));
    return 0;
}

// Render one run element by element: every field of element 1, then every field of element
// 2. Returns 0, -1 on error.
static int render_iteration_run(cs_display_instruction_t *display_instruction,
                                const cs_instruction_result_t *instruction,
                                size_t first,
                                size_t run_end,
                                const uint16_t *keys,
                                size_t instance_count) {
    uint8_t width = instruction->resolved[first].key_width;
    // One element at a time, so that each recipient shows next to its own amount.
    for (size_t ordinal = 0; ordinal < instance_count; ordinal++) {
        for (size_t f = first; f < run_end; f++) {
            for (size_t v = 0; v < instruction->resolved[f].value_count; v++) {
                if (compare_instance_keys(&instruction->resolved[f].instance_keys[v * width],
                                          &keys[ordinal * width],
                                          width) != 0) {
                    continue;
                }
                if (render_field(display_instruction, instruction, f, v, ordinal, instance_count) !=
                    0) {
                    PRINTF("render_iteration_run: field=%u value=%u render failed\n",
                           (unsigned) f,
                           (unsigned) v);
                    return -1;
                }
            }
        }
    }
    return 0;
}

// Render the fields of one run, releasing the instance list on every exit. Returns 0, -1.
static int render_run(cs_display_instruction_t *display_instruction,
                      const cs_instruction_result_t *instruction,
                      size_t first,
                      size_t run_end) {
    uint16_t *keys = NULL;
    size_t instance_count = 0;
    int status = collect_run_instances(instruction, first, run_end, &keys, &instance_count);
    if (status == 0) {
        status = render_iteration_run(display_instruction,
                                      instruction,
                                      first,
                                      run_end,
                                      keys,
                                      instance_count);
    }
    APP_MEM_FREE(keys);
    return status;
}

// One of the three renderings a field takes.
typedef enum cs_field_step_kind_e {
    CS_FIELD_STEP_ABSENT,
    CS_FIELD_STEP_RUN,
    CS_FIELD_STEP_SINGLE,
} cs_field_step_kind_t;

// Classify the step that starts at `field` and report the field index that follows it.
static cs_field_step_kind_t field_step(const cs_instruction_result_t *instruction,
                                       size_t field,
                                       size_t *next_field) {
    cs_field_step_kind_t kind;
    if (instruction->resolved[field].value_count == 0) {
        PRINTF("field_step: field=%u resolved no value\n", (unsigned) field);
        kind = CS_FIELD_STEP_ABSENT;
        *next_field = field + 1;
    } else if (field_iterates(instruction, field)) {
        kind = CS_FIELD_STEP_RUN;
        *next_field = iteration_run_end(instruction, field);
        PRINTF("field_step: field=%u opens a run ending at %u\n",
               (unsigned) field,
               (unsigned) *next_field);
    } else {
        PRINTF("field_step: field=%u renders one line\n", (unsigned) field);
        kind = CS_FIELD_STEP_SINGLE;
        *next_field = field + 1;
    }
    return kind;
}

// Total lines the fields of one instruction render. Returns 0, -1 on an unclassified step.
static int count_rendered_fields(const cs_instruction_result_t *instruction, size_t *total) {
    *total = 0;
    size_t field = 0;
    int status = 0;
    while (field < instruction->resolved_count && status == 0) {
        size_t next_field = 0;
        // The same classifier the render walk uses, so the two cannot disagree.
        switch (field_step(instruction, field, &next_field)) {
            case CS_FIELD_STEP_ABSENT:
                break;

            case CS_FIELD_STEP_RUN:
                for (size_t f = field; f < next_field; f++) {
                    *total += instruction->resolved[f].value_count;
                }
                break;

            case CS_FIELD_STEP_SINGLE:
                (*total)++;
                break;

            default:
                PRINTF("count_rendered_fields: unclassified step at field=%u\n", (unsigned) field);
                status = -1;
                break;
        }
        // Held back on failure so the walk cannot restart from the unset index.
        if (status == 0) {
            field = next_field;
        }
    }
    PRINTF("count_rendered_fields: status=%d total=%u\n", status, (unsigned) *total);
    return status;
}

// Allocate the field array of one instruction. Returns 0, -1 on a second reservation or on
// allocation failure.
static int reserve_field_capacity(cs_display_instruction_t *display_instruction, size_t wanted) {
    int status = 0;
    if (display_instruction->fields != NULL || display_instruction->field_capacity != 0) {
        PRINTF("reserve_field_capacity: the instruction already holds a field array\n");
        status = -1;
    } else if (wanted == 0) {
        PRINTF("reserve_field_capacity: the instruction renders no field\n");
    } else {
        cs_rendered_field_t *initial = NULL;
        if (!APP_MEM_CALLOC((void **) &initial, wanted * sizeof(*initial))) {
            PRINTF("reserve_field_capacity: %u slots failed\n", (unsigned) wanted);
            status = -1;
        } else {
            display_instruction->fields = initial;
            display_instruction->field_capacity = wanted;
        }
    }
    return status;
}

// Render every field of one instruction, in declaration order. Returns 0, -1 on error.
static int render_instruction_fields(cs_display_instruction_t *display_instruction,
                                     const cs_instruction_result_t *instruction) {
    size_t wanted = 0;
    if (count_rendered_fields(instruction, &wanted) != 0) {
        PRINTF("render_instruction_fields: field count failed\n");
        return -1;
    }
    // Counted first so the array comes as one block rather than a series of growth steps.
    if (reserve_field_capacity(display_instruction, wanted) != 0) {
        PRINTF("render_instruction_fields: field array reservation failed\n");
        return -1;
    }
    PRINTF("render_instruction_fields: rendering %u field(s)\n",
           (unsigned) instruction->resolved_count);
    size_t field = 0;
    int status = 0;
    while (field < instruction->resolved_count && status == 0) {
        size_t next_field = 0;
        switch (field_step(instruction, field, &next_field)) {
            case CS_FIELD_STEP_ABSENT:
                break;

            case CS_FIELD_STEP_RUN:
                status = render_run(display_instruction, instruction, field, next_field);
                break;

            case CS_FIELD_STEP_SINGLE:
                status = render_field(display_instruction, instruction, field, 0, 0, 1);
                break;

            default:
                PRINTF("render_instruction_fields: unclassified step at field=%u\n",
                       (unsigned) field);
                status = -1;
                break;
        }
        // Held back on failure so the log below names the field that failed.
        if (status == 0) {
            field = next_field;
        }
    }
    if (status != 0) {
        PRINTF("render_instruction_fields: field %u render failed\n", (unsigned) field);
    }
    return status;
}

int cs_display_renderer_run(const cs_instruction_result_t *walked_instructions,
                            size_t walked_instructions_count,
                            const bool *survivors) {
    if (G_cs_display_renderer.instruction_count != 0 ||
        G_cs_display_renderer.instructions != NULL) {
        PRINTF(
            "cs_display_renderer_run: renderer already populated, "
            "refusing to run\n");
        return -1;
    }

    PRINTF("cs_display_renderer_run: %u instructions\n", (unsigned) walked_instructions_count);

    for (size_t ix = 0; ix < walked_instructions_count; ix++) {
        if (!survivors[ix]) {
            continue;
        }
        PRINTF("cs_display_renderer_run: rendering instruction ix=%u\n", (unsigned) ix);

        cs_display_instruction_t *display_instruction = append_instruction();
        if (display_instruction == NULL) {
            PRINTF(
                "cs_display_renderer_run: instruction append failed "
                "ix=%u\n",
                (unsigned) ix);
            return -1;
        }

        if (render_instruction_header(display_instruction, &walked_instructions[ix]) != 0) {
            PRINTF(
                "cs_display_renderer_run: header render failed "
                "ix=%u\n",
                (unsigned) ix);
            return -1;
        }

        if (render_instruction_fields(display_instruction, &walked_instructions[ix]) != 0) {
            PRINTF("cs_display_renderer_run: field render failed ix=%u\n", (unsigned) ix);
            return -1;
        }
    }

    PRINTF("cs_display_renderer_run: produced %u instructions\n",
           (unsigned) G_cs_display_renderer.instruction_count);
    return 0;
}

int cs_display_renderer_append_transaction_field(const char *title, const char *value) {
    if (title == NULL || value == NULL) {
        PRINTF(
            "cs_display_renderer_append_transaction_field: NULL title "
            "or value\n");
        return -1;
    }
    cs_rendered_field_t *field = append_transaction_field();
    if (field == NULL) {
        PRINTF(
            "cs_display_renderer_append_transaction_field: append "
            "failed\n");
        return -1;
    }
    field->title = duplicate_string(title);
    if (field->title == NULL) {
        return -1;
    }
    field->value = duplicate_string(value);
    if (field->value == NULL) {
        return -1;
    }
    PRINTF("cs_display_renderer_append_transaction_field: %s = %s\n", title, value);
    return 0;
}

size_t cs_display_renderer_instruction_count(void) {
    return G_cs_display_renderer.instruction_count;
}

const cs_display_instruction_t *cs_display_renderer_instruction(size_t index) {
    if (index >= G_cs_display_renderer.instruction_count) {
        PRINTF("cs_display_renderer_instruction: index %u out of range\n", (unsigned) index);
        return NULL;
    }
    return &G_cs_display_renderer.instructions[index];
}

const cs_display_transaction_fields_t *cs_display_renderer_transaction_fields(void) {
    return &G_cs_display_renderer.transaction_fields;
}

// Count flat elements for one instruction: intent + optional program + fields.
static size_t instruction_flat_count(const cs_display_instruction_t *instruction) {
    // "Instruction intent" field is always present
    size_t count = 1;
    if (instruction->program != NULL) {
        count++;
    }
    count += instruction->field_count;
    return count;
}

size_t cs_display_renderer_flat_count(void) {
    size_t total = 0;
    bool multi = (G_cs_display_renderer.instruction_count > 1);

    for (size_t i = 0; i < G_cs_display_renderer.instruction_count; i++) {
        if (multi) {
            // Separator screen per instruction
            total++;
        }
        total += instruction_flat_count(&G_cs_display_renderer.instructions[i]);
    }

    // Transaction-level fields (fees)
    if (G_cs_display_renderer.transaction_fields.field_count > 0) {
        if (multi) {
            // Separator screen before fees
            total++;
        }
        total += G_cs_display_renderer.transaction_fields.field_count;
    }

    PRINTF("cs_display_renderer_flat_count: %u\n", (unsigned) total);
    return total;
}

// Translate a flat NBGL index into a display element with layout flags.
// Layout for multi-instruction:
//   [separator] [intent] [program?] [field0..N] ... [fee separator] [fee fields]
// Layout for single instruction:
//   [intent] [program?] [field0..N] [fee fields]
int cs_display_renderer_flat_element(size_t index, cs_display_flat_element_t *out) {
    explicit_bzero(out, sizeof(*out));
    size_t remaining = index;
    bool multi = (G_cs_display_renderer.instruction_count > 1);

    // Walk instruction groups
    for (size_t i = 0; i < G_cs_display_renderer.instruction_count; i++) {
        const cs_display_instruction_t *instruction = &G_cs_display_renderer.instructions[i];

        // Multi-instruction separator
        if (multi) {
            if (remaining == 0) {
                out->title = "Review instruction";
                // Format "X of Y" into a static buffer: the NBGL callback
                // copies the result, so a single static buffer is safe.
                static char separator_value[16];
                snprintf(separator_value,
                         sizeof(separator_value),
                         "%u of %u",
                         (unsigned) (i + 1),
                         (unsigned) G_cs_display_renderer.instruction_count);
                out->value = separator_value;
                out->centered_info = true;
                if (i > 0) {
                    out->force_page_start = true;
                }
                return 0;
            }
            remaining--;
        }

        // Intent field
        if (remaining == 0) {
            out->title = "Instruction intent";
            out->value = instruction->intent;
            return 0;
        }
        remaining--;

        // Program field (optional)
        if (instruction->program != NULL) {
            if (remaining == 0) {
                out->title = "Program";
                out->value = instruction->program;
                return 0;
            }
            remaining--;
        }

        // Instruction fields
        if (remaining < instruction->field_count) {
            out->title = instruction->fields[remaining].title;
            out->value = instruction->fields[remaining].value;
            return 0;
        }
        remaining -= instruction->field_count;
    }

    // Transaction-level fields (fees)
    const cs_display_transaction_fields_t *txn_fields = &G_cs_display_renderer.transaction_fields;
    if (txn_fields->field_count > 0) {
        // Fee separator in multi-instruction layout
        if (multi) {
            if (remaining == 0) {
                out->title = "Review priority fees";
                out->value = "";
                out->centered_info = true;
                out->force_page_start = true;
                return 0;
            }
            remaining--;
        }

        if (remaining < txn_fields->field_count) {
            out->title = txn_fields->fields[remaining].title;
            out->value = txn_fields->fields[remaining].value;
            return 0;
        }
    }

    PRINTF("cs_display_renderer_flat_element: index %u out of range\n", (unsigned) index);
    return -1;
}
