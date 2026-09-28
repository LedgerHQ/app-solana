// Inline type-descriptor reader. See idl_inline.h for the contract.

#include <string.h>

#include "idl_inline.h"
#include "idl_kinds.h"
#include "app_mem_utils.h"
#include "os_print.h"

// Growth step for the span work stack, and its initial capacity. A descriptor
// nests shallowly, so a small linear step keeps the reserved capacity close to
// the real depth.
#define IDL_INLINE_STACK_STEP 8

int idl_inline_header(const uint8_t *ptr,
                      const uint8_t *end,
                      uint8_t *out_kind,
                      size_t *out_header_len,
                      uint8_t *out_child_count,
                      bool *out_is_zeroable) {
    if (ptr == NULL || ptr >= end) {
        PRINTF("idl_inline: header read from null or past end\n");
        return -1;
    }
    uint8_t kind = ptr[0];
    size_t header_len;
    uint8_t child_count = 0;
    bool is_zeroable = false;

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
        case IDL_KIND_BYTES_REMAINDER:
            header_len = 1;
            break;
        case IDL_KIND_BYTES_FIXED:
            header_len = 3;
            break;
        case IDL_KIND_STRING_FIXED:
            header_len = 4;
            break;
        case IDL_KIND_STRING_PREFIXED:
            header_len = 3;
            break;
        case IDL_KIND_STRUCT:
        case IDL_KIND_TUPLE:
            if (ptr + 2 > end) {
                PRINTF("idl_inline: struct/tuple header truncated\n");
                return -1;
            }
            child_count = ptr[1];
            header_len = 2;
            break;
        case IDL_KIND_OPTION_DYNAMIC:
        case IDL_KIND_OPTION_FIXED:
            child_count = 1;
            header_len = 2;
            break;
        case IDL_KIND_OPTION_ZEROABLE:
            child_count = 1;
            is_zeroable = true;
            header_len = 1;
            break;
        case IDL_KIND_ARRAY_FIXED:
            child_count = 1;
            header_len = 3;
            break;
        case IDL_KIND_ARRAY_PREFIXED:
            child_count = 1;
            header_len = 2;
            break;
        case IDL_KIND_ARRAY_REMAINDER:
        case IDL_KIND_OPTION_REMAINDER:
            child_count = 1;
            header_len = 1;
            break;
        case IDL_KIND_ENUM:
            if (ptr + 5 > end) {
                PRINTF("idl_inline: enum header truncated\n");
                return -1;
            }
            header_len = 5 + (size_t) ptr[4];
            break;
        case IDL_KIND_HIDDEN_PREFIX:
        case IDL_KIND_HIDDEN_SUFFIX:
            child_count = 2;
            header_len = 1;
            break;
        default:
            PRINTF("idl_inline: unknown kind 0x%02x\n", kind);
            return -1;
    }

    if (ptr + header_len > end) {
        PRINTF("idl_inline: header of kind 0x%02x truncated\n", kind);
        return -1;
    }

    *out_kind = kind;
    *out_header_len = header_len;
    *out_child_count = child_count;
    *out_is_zeroable = is_zeroable;
    return 0;
}

int idl_inline_span(idl_inline_scratch_t *scratch,
                    const uint8_t *ptr,
                    const uint8_t *end,
                    size_t *out_span) {
    if (ptr == NULL) {
        PRINTF("idl_inline: span over null descriptor\n");
        return -1;
    }
    const uint8_t *cur = ptr;
    size_t depth = 0;

    // Seed with a virtual parent that expects exactly one subtree (the root).
    if (scratch->capacity == 0) {
        scratch->frames = APP_MEM_ALLOC(IDL_INLINE_STACK_STEP * sizeof(idl_inline_span_frame_t));
        if (scratch->frames == NULL) {
            PRINTF("idl_inline: span stack allocation failed\n");
            return -1;
        }
        scratch->capacity = IDL_INLINE_STACK_STEP;
    }
    scratch->frames[depth].children_left = 1;
    scratch->frames[depth].is_zeroable = false;
    depth++;

    while (depth > 0) {
        idl_inline_span_frame_t *top = &scratch->frames[depth - 1];
        if (top->children_left == 0) {
            if (top->is_zeroable) {
                if (cur >= end) {
                    PRINTF("idl_inline: zeroable sentinel length past end\n");
                    return -1;
                }
                uint8_t sentinel_len = *cur;
                cur++;
                if (cur + sentinel_len > end) {
                    PRINTF("idl_inline: zeroable sentinel past end\n");
                    return -1;
                }
                cur += sentinel_len;
            }
            depth--;
            if (depth > 0) {
                scratch->frames[depth - 1].children_left--;
            }
            continue;
        }

        uint8_t kind;
        size_t header_len;
        uint8_t child_count;
        bool is_zeroable;
        if (idl_inline_header(cur, end, &kind, &header_len, &child_count, &is_zeroable) != 0) {
            return -1;
        }
        cur += header_len;

        if (depth == scratch->capacity) {
            size_t new_cap = scratch->capacity + IDL_INLINE_STACK_STEP;
            idl_inline_span_frame_t *grown = APP_MEM_REALLOC(
                scratch->frames,
                new_cap * sizeof(idl_inline_span_frame_t));
            if (grown == NULL) {
                PRINTF("idl_inline: span stack growth failed\n");
                return -1;
            }
            scratch->frames = grown;
            scratch->capacity = new_cap;
        }
        scratch->frames[depth].children_left = child_count;
        scratch->frames[depth].is_zeroable = is_zeroable;
        depth++;
    }

    *out_span = (size_t) (cur - ptr);
    return 0;
}

int idl_inline_parse(idl_inline_scratch_t *scratch,
                     const uint8_t *ptr,
                     const uint8_t *end,
                     idl_pool_entry_t *out,
                     size_t *header_len) {
    if (ptr == NULL) {
        PRINTF("idl_inline: header parse over null descriptor\n");
        return -1;
    }
    uint8_t kind;
    uint8_t child_count;
    bool is_zeroable;
    if (idl_inline_header(ptr, end, &kind, header_len, &child_count, &is_zeroable) != 0) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->kind = kind;
    out->ref_count = child_count;

    switch (kind) {
        case IDL_KIND_BYTES_FIXED:
            out->fixed_size = ((uint16_t) ptr[1] << 8) | (uint16_t) ptr[2];
            break;
        case IDL_KIND_STRING_FIXED:
            out->fixed_size = ((uint16_t) ptr[1] << 8) | (uint16_t) ptr[2];
            out->encoding = ptr[3];
            break;
        case IDL_KIND_STRING_PREFIXED:
            out->len_kind = ptr[1];
            out->encoding = ptr[2];
            break;
        case IDL_KIND_OPTION_DYNAMIC:
        case IDL_KIND_OPTION_FIXED:
            out->flag_kind = ptr[1];
            break;
        case IDL_KIND_ARRAY_FIXED:
            out->fixed_size = ((uint16_t) ptr[1] << 8) | (uint16_t) ptr[2];
            break;
        case IDL_KIND_ARRAY_PREFIXED:
            out->len_kind = ptr[1];
            break;
        case IDL_KIND_ENUM:
            out->disc_kind = ptr[1];
            out->total_variants = ((uint16_t) ptr[2] << 8) | (uint16_t) ptr[3];
            out->enum_id_len = ptr[4];
            out->enum_id = ptr + 5;
            break;
        case IDL_KIND_OPTION_ZEROABLE: {
            // The sentinel trails the (single) inner subtree; skip the inner
            // descriptor to locate it.
            size_t inner_span;
            if (idl_inline_span(scratch, ptr + 1, end, &inner_span) != 0) {
                return -1;
            }
            const uint8_t *sentinel_len_ptr = ptr + 1 + inner_span;
            if (sentinel_len_ptr >= end) {
                PRINTF("idl_inline: zeroable sentinel length past end\n");
                return -1;
            }
            out->sentinel_len = *sentinel_len_ptr;
            out->sentinel = sentinel_len_ptr + 1;
            if (out->sentinel + out->sentinel_len > end) {
                PRINTF("idl_inline: zeroable sentinel past end\n");
                return -1;
            }
            break;
        }
        default:
            // Primitives, PUBKEY, BYTES_REMAINDER, STRUCT/TUPLE, remainder
            // arrays/options, and hidden wrappers carry no extra metadata the
            // reader needs beyond kind and child count.
            break;
    }
    return 0;
}

int idl_inline_child(idl_inline_scratch_t *scratch,
                     const uint8_t *children_base,
                     const uint8_t *end,
                     size_t child_index,
                     const uint8_t **out) {
    const uint8_t *cur = children_base;
    for (size_t k = 0; k < child_index; k++) {
        size_t span;
        if (idl_inline_span(scratch, cur, end, &span) != 0) {
            return -1;
        }
        cur += span;
    }
    if (cur >= end) {
        PRINTF("idl_inline: child %d past end of payload\n", child_index);
        return -1;
    }
    *out = cur;
    return 0;
}

void idl_inline_scratch_release(idl_inline_scratch_t *scratch) {
    PRINTF("idl_inline_scratch_release: capacity=%d\n", (int) scratch->capacity);
    if (scratch->frames != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &scratch->frames);
    }
    scratch->capacity = 0;
}
