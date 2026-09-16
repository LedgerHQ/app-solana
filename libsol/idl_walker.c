// IDL walker. See idl_walker.h for the contract.
//
// Decodes the raw argument bytes of a Solana instruction against the
// kind-driven IDL_TYPE_POOL descriptor and delivers matched leaves to the
// collector. The pool descriptor is owned by the idl_pool module and read here
// through its getters; the data bytes are borrowed, never copied. The walk's
// own scratch (frame stack, path, fixed-size table) is released before
// idl_walker_run() returns.
//
// Descent is iterative over an explicit heap frame stack (no C recursion), so
// deeply nested descriptors cannot overflow the device stack. Any inconsistency
// between the descriptor and the data returns -1, resolving no leaf.

#include <string.h>

#include "idl_walker.h"
#include "idl_path.h"
#include "idl_pool.h"
#include "cs_enum_cache.h"
#include "util.h"
#include "app_mem_utils.h"

// =============================================================================
// Static-size table (OPTION_FIXED skip)
// =============================================================================

// Fixed-size table sentinels (see compute_fixed_sizes).
#define FS_UNKNOWN  (SIZE_MAX)
#define FS_VARIABLE (SIZE_MAX - 1)
// Largest size that stays distinct from both sentinels.
#define FS_MAX      (SIZE_MAX - 2)

// Width in bytes of a fixed-width numeric/pubkey primitive, or 0 if `kind` is
// not such a primitive.
static size_t fixed_primitive_width(uint8_t kind) {
    switch (kind) {
        case IDL_KIND_U8:
        case IDL_KIND_I8:
        case IDL_KIND_BOOL_U8:
            return 1;
        case IDL_KIND_U16:
        case IDL_KIND_I16:
        case IDL_KIND_BOOL_U16:
            return 2;
        case IDL_KIND_U32:
        case IDL_KIND_I32:
        case IDL_KIND_BOOL_U32:
        case IDL_KIND_F32:
            return 4;
        case IDL_KIND_U64:
        case IDL_KIND_I64:
        case IDL_KIND_F64:
            return 8;
        case IDL_KIND_U128:
        case IDL_KIND_I128:
            return 16;
        case IDL_KIND_PUBKEY_32:
            return PUBKEY_SIZE;
        default:
            return 0;
    }
}

// Adds `addend` to *total, which must be FS_MAX or less. Returns -1 when the
// sum would reach the sentinels.
static int add_fixed_size(size_t *total, size_t addend) {
    if (addend > FS_MAX - *total) {
        PRINTF("idl_walker: fixed size sum overflow, %d + %d\n", *total, addend);
        return -1;
    }
    *total += addend;
    return 0;
}

// Multiplies *total by `multiplier`. *total must be FS_MAX or less. Returns -1
// when the product would reach the sentinels.
static int multiply_fixed_size(size_t *total, size_t multiplier) {
    if (*total != 0 && multiplier > FS_MAX / *total) {
        PRINTF("idl_walker: fixed size product overflow, %d * %d\n", *total, multiplier);
        return -1;
    }
    *total *= multiplier;
    return 0;
}

// Try to determine the static serialized size of pool entry `idx` from the
// partially filled size table `sizes`. Writes the result to *out and returns
// true when it can be decided now; returns false when a child size is still
// FS_UNKNOWN.
static bool try_static_size(uint8_t idx, const size_t *sizes, size_t *out) {
    const idl_pool_entry_t *entry = idl_pool_entry(idx);
    uint8_t kind = entry->kind;

    size_t primitive_width = fixed_primitive_width(kind);
    if (primitive_width != 0) {
        *out = primitive_width;
        return true;
    }

    switch (kind) {
        case IDL_KIND_BYTES_FIXED:
        case IDL_KIND_STRING_FIXED:
            *out = entry->fixed_size;
            return true;

        case IDL_KIND_SHORT_U16:
        case IDL_KIND_STRING_PREFIXED:
        case IDL_KIND_BYTES_REMAINDER:
        case IDL_KIND_ARRAY_PREFIXED:
        case IDL_KIND_ARRAY_REMAINDER:
        case IDL_KIND_OPTION_DYNAMIC:
        case IDL_KIND_OPTION_REMAINDER:
        case IDL_KIND_ENUM:
            *out = FS_VARIABLE;
            return true;

        case IDL_KIND_STRUCT:
        case IDL_KIND_TUPLE: {
            size_t total = 0;
            for (uint8_t j = 0; j < entry->ref_count; j++) {
                size_t child_size = sizes[entry->refs[j]];
                if (child_size == FS_UNKNOWN) {
                    return false;
                }
                if (child_size == FS_VARIABLE) {
                    *out = FS_VARIABLE;
                    return true;
                }
                if (add_fixed_size(&total, child_size) != 0) {
                    PRINTF("idl_walker: entry %d struct/tuple size overflow, marking variable\n",
                           idx);
                    *out = FS_VARIABLE;
                    return true;
                }
            }
            *out = total;
            return true;
        }

        case IDL_KIND_ARRAY_FIXED: {
            size_t child_size = sizes[entry->refs[0]];
            if (child_size == FS_UNKNOWN) {
                return false;
            }
            if (child_size == FS_VARIABLE) {
                *out = FS_VARIABLE;
                return true;
            }
            size_t total = child_size;
            if (multiply_fixed_size(&total, entry->fixed_size) != 0) {
                PRINTF("idl_walker: entry %d array size overflow, marking variable\n", idx);
                *out = FS_VARIABLE;
                return true;
            }
            *out = total;
            return true;
        }

        case IDL_KIND_OPTION_FIXED: {
            size_t child_size = sizes[entry->refs[0]];
            if (child_size == FS_UNKNOWN) {
                return false;
            }
            if (child_size == FS_VARIABLE) {
                *out = FS_VARIABLE;
                return true;
            }
            size_t total = fixed_primitive_width(entry->flag_kind);
            if (add_fixed_size(&total, child_size) != 0) {
                PRINTF("idl_walker: entry %d option size overflow, marking variable\n", idx);
                *out = FS_VARIABLE;
                return true;
            }
            *out = total;
            return true;
        }

        case IDL_KIND_OPTION_ZEROABLE: {
            size_t child_size = sizes[entry->refs[0]];
            if (child_size == FS_UNKNOWN) {
                return false;
            }
            *out = child_size;  // sentinel and inner occupy the same width
            return true;
        }

        case IDL_KIND_HIDDEN_PREFIX:
        case IDL_KIND_HIDDEN_SUFFIX: {
            size_t skip_size = sizes[entry->refs[0]];
            size_t inner_size = sizes[entry->refs[1]];
            if (skip_size == FS_UNKNOWN || inner_size == FS_UNKNOWN) {
                return false;
            }
            if (skip_size == FS_VARIABLE || inner_size == FS_VARIABLE) {
                *out = FS_VARIABLE;
                return true;
            }
            size_t total = skip_size;
            if (add_fixed_size(&total, inner_size) != 0) {
                PRINTF("idl_walker: entry %d hidden size overflow, marking variable\n", idx);
                *out = FS_VARIABLE;
                return true;
            }
            *out = total;
            return true;
        }

        default:
            *out = FS_VARIABLE;
            return true;
    }
}

// Compute the static-size table for every pool entry via a fixpoint pass (no
// recursion). Entries that cannot be resolved (e.g. reference cycles) are left
// FS_VARIABLE, so any OPTION_FIXED that depends on them is rejected at walk.
//
// Returns 0 on success (caller owns *out_sizes), -1 on out-of-space.
static int compute_fixed_sizes(uint8_t count, size_t **out_sizes) {
    // An empty pool still gets one slot, since asking the allocator for zero bytes is
    // not worth doing.
    size_t alloc_count = count;
    if (count == 0) {
        alloc_count = 1;
    }
    size_t *sizes = APP_MEM_ALLOC(alloc_count * sizeof(size_t));
    if (sizes == NULL) {
        PRINTF("idl_walker: fixed-size table allocation failed\n");
        return -1;
    }
    for (size_t i = 0; i < alloc_count; i++) {
        sizes[i] = FS_UNKNOWN;
    }

    bool changed = true;
    while (changed) {
        changed = false;
        for (uint8_t i = 0; i < count; i++) {
            if (sizes[i] != FS_UNKNOWN) {
                continue;
            }
            size_t size;
            if (try_static_size(i, sizes, &size)) {
                sizes[i] = size;
                changed = true;
            }
        }
    }

    // Anything still unknown is part of a cycle; treat as variable.
    for (uint8_t i = 0; i < count; i++) {
        if (sizes[i] == FS_UNKNOWN) {
            PRINTF("idl_walker: entry %d size unresolved (cycle), marking variable\n", i);
            sizes[i] = FS_VARIABLE;
        }
        PRINTF("idl_walker: fixed_size[%d]=%d\n", i, sizes[i]);
    }

    *out_sizes = sizes;
    return 0;
}

static bool pool_has_option_fixed(void) {
    uint8_t count = idl_pool_count();
    for (uint8_t i = 0; i < count; i++) {
        if (idl_pool_entry(i)->kind == IDL_KIND_OPTION_FIXED) {
            return true;
        }
    }
    return false;
}

// =============================================================================
// Walk state
// =============================================================================

// One node on the descent stack. A frame is pushed when its parent steps into
// it and popped once its subtree is fully consumed.
//
// A frame walks either a shared pool entry (is_inline == false, addressed by
// `entry_idx`) or a self-contained inline type descriptor (is_inline == true,
// addressed by `inline_ptr`/`inline_end`). Inline descriptors carry their
// children embedded sequentially instead of as pool ref indices; they back an
// enum variant's INLINE payload.
typedef struct frame_s {
    uint8_t kind;         // cached entry kind (pool or inline header)
    bool entered;         // first-visit work (length/flag reads) already done
    size_t child_i;       // next child to descend into
    size_t child_count;   // total children to descend into
    size_t mark;          // cursor at last child push, read by the array progress guard
    uint8_t parent_kind;  // kind of the parent that pushed this frame (0 = root)
    size_t step_value;    // step index this frame occupies within its parent
    size_t step_bytes;    // byte width of this frame's step in its parent's path

    bool is_inline;  // tags which arm of `source` addresses this frame's node
    union {
        uint8_t entry_idx;  // is_inline == false: pool index of the walked entry
        struct {
            const uint8_t *ptr;  // is_inline == true: inline descriptor start
            const uint8_t *end;  // inline payload buffer end bound
        } inline_descriptor;
    } source;

    // ENUM frames with an INLINE payload stash the descent target here on the
    // first visit so the discriminator is read exactly once. Independent of
    // `is_inline`: an ENUM node may itself be a pool or an inline frame.
    const uint8_t *enum_payload;
    size_t enum_payload_size;
    size_t enum_variant_index;
} frame_t;

// One node on the inline-span work stack (see inline_span). `children_left`
// counts embedded child descriptors still to consume; `is_zeroable` flags an
// OPTION_ZEROABLE whose trailing sentinel is consumed after its child.
typedef struct span_frame_s {
    uint16_t children_left;
    bool is_zeroable;
} span_frame_t;

// One node on the inline data-size work stack (see inline_static_data_size).
// Accumulates the static serialized DATA size of an inline subtree. `kind` is 0
// for the virtual root; `multiplier` scales an ARRAY_FIXED child; `own` holds a
// node's fixed self-contribution (an OPTION_FIXED flag byte width).
typedef struct size_frame_s {
    uint8_t kind;
    uint16_t children_left;
    bool is_zeroable;
    size_t multiplier;
    size_t own;
    size_t acc;
} size_frame_t;

// Growth step for the walk scratch stacks (also their initial capacity). Fixed
// increment rather than doubling: the walk is bounded and shallow, so a small
// linear step keeps the reserved capacity close to the real depth.
#define IDL_WALK_STACK_STEP 8

// Growth step for a slot's value list. A path that iterates resolves to as many values as
// the transaction carries elements, so the list grows in small steps until the allocator
// says no, which is the only ceiling the device has.
#define IDL_WALK_VALUE_STEP 4

typedef struct walk_ctx_s {
    // Instruction argument bytes under decode, and the current read offset.
    const uint8_t *data;
    size_t data_size;
    size_t cursor;

    const uint8_t *program_id;  // 32 bytes, enum-variant cache lookup key

    const size_t *fixed_sizes;  // NULL unless the pool contains an OPTION_FIXED

    // Explicit descent stack replacing C recursion; grows on demand.
    frame_t *stack;
    size_t stack_len;
    size_t stack_cap;

    span_frame_t *span_stack;  // reusable scratch for inline_span (grows on demand)
    size_t span_cap;

    size_frame_t *size_stack;  // reusable scratch for inline_static_data_size (grows on demand)
    size_t size_cap;

    uint8_t *path;  // reusable scratch for the current leaf's packed path
    size_t path_cap;

    uint16_t *key_scratch;  // reusable scratch for one comparison's instance key
    size_t key_cap;

    // Collector I/O: paths to match, the slots filled on a match, and the running
    // count of filled slots, which exceeds the number of matched leaves when several
    // slots name one path.
    const idl_match_path_t *match_paths;
    size_t match_count;
    idl_resolved_slot_t *resolved;
    size_t *slot_capacity;  // allocated entries per slot, parallel to `resolved`
} walk_ctx_t;

// Select the (pool ref, step value) the current frame descends into for its
// `child_i`-th child, honoring the per-kind ordering rules from the spec.
static void select_child(const idl_pool_entry_t *entry,
                         uint8_t kind,
                         size_t child_i,
                         uint8_t *ref_idx,
                         size_t *step_val) {
    switch (kind) {
        case IDL_KIND_STRUCT:
        case IDL_KIND_TUPLE:
            *ref_idx = entry->refs[child_i];
            *step_val = child_i;
            break;
        case IDL_KIND_ARRAY_FIXED:
        case IDL_KIND_ARRAY_PREFIXED:
        case IDL_KIND_ARRAY_REMAINDER:
            *ref_idx = entry->refs[0];
            *step_val = child_i;
            break;
        case IDL_KIND_OPTION_DYNAMIC:
        case IDL_KIND_OPTION_FIXED:
        case IDL_KIND_OPTION_ZEROABLE:
        case IDL_KIND_OPTION_REMAINDER:
            *ref_idx = entry->refs[0];
            *step_val = 0;
            break;
        case IDL_KIND_HIDDEN_PREFIX:
            // skip side first (step 1, never displayed), then inner (step 0).
            if (child_i == 0) {
                *ref_idx = entry->refs[0];
                *step_val = 1;
            } else {
                *ref_idx = entry->refs[1];
                *step_val = 0;
            }
            break;
        case IDL_KIND_HIDDEN_SUFFIX:
            // inner side first (step 0), then skip (step 1, never displayed).
            if (child_i == 0) {
                *ref_idx = entry->refs[1];
                *step_val = 0;
            } else {
                *ref_idx = entry->refs[0];
                *step_val = 1;
            }
            break;
        default:
            *ref_idx = 0;
            *step_val = 0;
            break;
    }
}

// =============================================================================
// Inline type descriptors (enum variant INLINE payloads)
// =============================================================================
//
// An INLINE variant payload is a self-contained, kind-prefixed type descriptor
// with the same per-kind header bytes as an IDL_TYPE_POOL entry, except that
// child types are embedded sequentially in place of the pool's u8 ref indices.
// The functions below let the walker descend such a descriptor without a pool.

// Decode just the metadata header of the inline node at `ptr`, reporting its
// kind, the header byte count (excluding embedded children and any trailing
// sentinel), the number of embedded child descriptors, and whether it is an
// OPTION_ZEROABLE (whose sentinel trails its child). Returns 0 on success, -1
// on a truncated or unknown header.
static int inline_header_len(const uint8_t *ptr,
                             const uint8_t *end,
                             uint8_t *out_kind,
                             size_t *out_header_len,
                             uint8_t *out_child_count,
                             bool *out_is_zeroable) {
    if (ptr == NULL || ptr >= end) {
        PRINTF("idl_walker: inline header read from null or past end\n");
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
                PRINTF("idl_walker: inline struct/tuple header truncated\n");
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
                PRINTF("idl_walker: inline enum header truncated\n");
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
            PRINTF("idl_walker: inline unknown kind 0x%02x\n", kind);
            return -1;
    }

    if (ptr + header_len > end) {
        PRINTF("idl_walker: inline header of kind 0x%02x truncated\n", kind);
        return -1;
    }

    *out_kind = kind;
    *out_header_len = header_len;
    *out_child_count = child_count;
    *out_is_zeroable = is_zeroable;
    return 0;
}

// Compute the byte length of the single inline type subtree rooted at `ptr`
// (its header, all embedded children, and any trailing sentinel). Iterative,
// backed by the reusable per-walk span stack. Returns 0 on success and writes
// *out_span, or -1 on a truncated/unknown descriptor or allocator failure.
static int inline_span(walk_ctx_t *walk, const uint8_t *ptr, const uint8_t *end, size_t *out_span) {
    if (ptr == NULL) {
        PRINTF("idl_walker: inline span over null descriptor\n");
        return -1;
    }
    const uint8_t *cur = ptr;
    size_t depth = 0;

    // Seed with a virtual parent that expects exactly one subtree (the root).
    if (walk->span_cap == 0) {
        walk->span_stack = APP_MEM_ALLOC(8 * sizeof(span_frame_t));
        if (walk->span_stack == NULL) {
            PRINTF("idl_walker: span stack allocation failed\n");
            return -1;
        }
        walk->span_cap = 8;
    }
    walk->span_stack[depth].children_left = 1;
    walk->span_stack[depth].is_zeroable = false;
    depth++;

    while (depth > 0) {
        span_frame_t *top = &walk->span_stack[depth - 1];
        if (top->children_left == 0) {
            if (top->is_zeroable) {
                if (cur >= end) {
                    PRINTF("idl_walker: inline zeroable sentinel length past end\n");
                    return -1;
                }
                uint8_t sentinel_len = *cur;
                cur++;
                if (cur + sentinel_len > end) {
                    PRINTF("idl_walker: inline zeroable sentinel past end\n");
                    return -1;
                }
                cur += sentinel_len;
            }
            depth--;
            if (depth > 0) {
                walk->span_stack[depth - 1].children_left--;
            }
            continue;
        }

        uint8_t kind;
        size_t header_len;
        uint8_t child_count;
        bool is_zeroable;
        if (inline_header_len(cur, end, &kind, &header_len, &child_count, &is_zeroable) != 0) {
            return -1;
        }
        cur += header_len;

        if (depth == walk->span_cap) {
            size_t new_cap = walk->span_cap + IDL_WALK_STACK_STEP;
            span_frame_t *grown = APP_MEM_REALLOC(walk->span_stack, new_cap * sizeof(span_frame_t));
            if (grown == NULL) {
                PRINTF("idl_walker: span stack growth failed\n");
                return -1;
            }
            walk->span_stack = grown;
            walk->span_cap = new_cap;
        }
        walk->span_stack[depth].children_left = child_count;
        walk->span_stack[depth].is_zeroable = is_zeroable;
        depth++;
    }

    *out_span = (size_t) (cur - ptr);
    return 0;
}

// Parse the inline node at `ptr` into `out` (mirroring the pool entry fields
// the walker reads) and report its header byte count in *header_len. Embedded
// children start at `ptr + *header_len`; they are NOT referenced through
// `out->refs`. Returns 0 on success, -1 on a truncated/unknown descriptor.
static int parse_inline_header(walk_ctx_t *walk,
                               const uint8_t *ptr,
                               const uint8_t *end,
                               idl_pool_entry_t *out,
                               size_t *header_len) {
    if (ptr == NULL) {
        PRINTF("idl_walker: inline header parse over null descriptor\n");
        return -1;
    }
    uint8_t kind;
    uint8_t child_count;
    bool is_zeroable;
    if (inline_header_len(ptr, end, &kind, header_len, &child_count, &is_zeroable) != 0) {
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
            if (inline_span(walk, ptr + 1, end, &inner_span) != 0) {
                return -1;
            }
            const uint8_t *sentinel_len_ptr = ptr + 1 + inner_span;
            if (sentinel_len_ptr >= end) {
                PRINTF("idl_walker: inline zeroable sentinel length past end\n");
                return -1;
            }
            out->sentinel_len = *sentinel_len_ptr;
            out->sentinel = sentinel_len_ptr + 1;
            if (out->sentinel + out->sentinel_len > end) {
                PRINTF("idl_walker: inline zeroable sentinel past end\n");
                return -1;
            }
            break;
        }
        default:
            // Primitives, PUBKEY, BYTES_REMAINDER, STRUCT/TUPLE, remainder
            // arrays/options, and hidden wrappers carry no extra metadata the
            // walker needs beyond kind and child count.
            break;
    }
    return 0;
}

// Locate the `dci`-th embedded child descriptor within an inline aggregate
// whose children begin at `children_base`, by skipping the spans of the
// preceding children. Returns 0 and writes *out on success, -1 on error.
static int inline_child_ptr(walk_ctx_t *walk,
                            const uint8_t *children_base,
                            const uint8_t *end,
                            size_t dci,
                            const uint8_t **out) {
    const uint8_t *cur = children_base;
    for (size_t k = 0; k < dci; k++) {
        size_t span;
        if (inline_span(walk, cur, end, &span) != 0) {
            return -1;
        }
        cur += span;
    }
    if (cur >= end) {
        PRINTF("idl_walker: inline child %d past end of payload\n", dci);
        return -1;
    }
    *out = cur;
    return 0;
}

// Static serialized DATA size of the inline type subtree rooted at `ptr`
// (bounded by `end`): the number of instruction-data bytes it occupies once
// encoded. Writes a concrete size, or FS_VARIABLE when any part is
// variable-width, to *out. Iterative post-order over the reusable size stack
// (no recursion), mirroring try_static_size over inline descriptors instead of
// pool refs. Returns 0 on success, -1 on a truncated/unknown descriptor,
// allocator failure, or size overflow.
static int inline_static_data_size(walk_ctx_t *walk,
                                   const uint8_t *ptr,
                                   const uint8_t *end,
                                   size_t *out) {
    if (ptr == NULL) {
        PRINTF("idl_walker: inline size over null descriptor\n");
        return -1;
    }
    if (walk->size_cap == 0) {
        walk->size_stack = APP_MEM_ALLOC(8 * sizeof(size_frame_t));
        if (walk->size_stack == NULL) {
            PRINTF("idl_walker: size stack allocation failed\n");
            return -1;
        }
        walk->size_cap = 8;
    }

    const uint8_t *cur = ptr;
    // Virtual parent expecting exactly one subtree (the inner root).
    walk->size_stack[0].kind = 0;
    walk->size_stack[0].children_left = 1;
    walk->size_stack[0].is_zeroable = false;
    walk->size_stack[0].multiplier = 1;
    walk->size_stack[0].own = 0;
    walk->size_stack[0].acc = 0;
    size_t depth = 1;

    while (depth > 0) {
        size_frame_t *top = &walk->size_stack[depth - 1];
        if (top->children_left == 0) {
            // OPTION_ZEROABLE trails a sentinel in the descriptor (no data cost).
            if (top->is_zeroable) {
                if (cur >= end) {
                    PRINTF("idl_walker: inline size zeroable sentinel length past end\n");
                    return -1;
                }
                uint8_t sentinel_len = *cur;
                cur++;
                if (cur + sentinel_len > end) {
                    PRINTF("idl_walker: inline size zeroable sentinel past end\n");
                    return -1;
                }
                cur += sentinel_len;
            }
            size_t node_size;
            if (top->kind == IDL_KIND_ARRAY_FIXED) {
                node_size = top->acc;
                if (multiply_fixed_size(&node_size, top->multiplier) != 0) {
                    PRINTF("idl_walker: inline ARRAY_FIXED size overflow\n");
                    return -1;
                }
            } else if (top->kind == IDL_KIND_OPTION_FIXED) {
                node_size = top->own;
                if (add_fixed_size(&node_size, top->acc) != 0) {
                    PRINTF("idl_walker: inline OPTION_FIXED size overflow\n");
                    return -1;
                }
            } else {
                // virtual root, STRUCT, TUPLE, OPTION_ZEROABLE, HIDDEN_*
                node_size = top->acc;
            }
            depth--;
            if (depth == 0) {
                *out = node_size;
                return 0;
            }
            if (add_fixed_size(&walk->size_stack[depth - 1].acc, node_size) != 0) {
                PRINTF("idl_walker: inline aggregate size overflow\n");
                return -1;
            }
            walk->size_stack[depth - 1].children_left--;
            continue;
        }

        uint8_t kind;
        size_t header_len;
        uint8_t child_count;
        bool is_zeroable;
        if (inline_header_len(cur, end, &kind, &header_len, &child_count, &is_zeroable) != 0) {
            return -1;
        }
        const uint8_t *header_start = cur;
        cur += header_len;

        // Any variable-width construct makes the whole subtree variable, which
        // an OPTION_FIXED inner must never be (that is OPTION_DYNAMIC's role).
        size_t primitive_width = fixed_primitive_width(kind);
        if (primitive_width == 0) {
            switch (kind) {
                case IDL_KIND_BYTES_FIXED:
                case IDL_KIND_STRING_FIXED:
                case IDL_KIND_STRUCT:
                case IDL_KIND_TUPLE:
                case IDL_KIND_ARRAY_FIXED:
                case IDL_KIND_OPTION_FIXED:
                case IDL_KIND_OPTION_ZEROABLE:
                case IDL_KIND_HIDDEN_PREFIX:
                case IDL_KIND_HIDDEN_SUFFIX:
                    break;
                default:
                    PRINTF("idl_walker: inline OPTION_FIXED inner has variable kind 0x%02x\n",
                           kind);
                    *out = FS_VARIABLE;
                    return 0;
            }
        }

        // True leaves fold their size in immediately. Aggregates are pushed,
        // including an empty STRUCT/TUPLE (child_count 0), whose data footprint
        // is zero and must not be read as a fixed-size header field.
        if (primitive_width != 0) {
            if (add_fixed_size(&top->acc, primitive_width) != 0) {
                PRINTF("idl_walker: inline primitive size overflow\n");
                return -1;
            }
            top->children_left--;
            continue;
        }
        if (kind == IDL_KIND_BYTES_FIXED || kind == IDL_KIND_STRING_FIXED) {
            if (add_fixed_size(&top->acc,
                               ((size_t) header_start[1] << 8) | (size_t) header_start[2]) != 0) {
                PRINTF("idl_walker: inline fixed-length leaf size overflow\n");
                return -1;
            }
            top->children_left--;
            continue;
        }

        if (depth == walk->size_cap) {
            size_t new_cap = walk->size_cap + IDL_WALK_STACK_STEP;
            size_frame_t *grown = APP_MEM_REALLOC(walk->size_stack, new_cap * sizeof(size_frame_t));
            if (grown == NULL) {
                PRINTF("idl_walker: size stack growth failed\n");
                return -1;
            }
            walk->size_stack = grown;
            walk->size_cap = new_cap;
        }
        walk->size_stack[depth].kind = kind;
        walk->size_stack[depth].children_left = child_count;
        walk->size_stack[depth].is_zeroable = is_zeroable;
        walk->size_stack[depth].multiplier = 1;
        walk->size_stack[depth].own = 0;
        walk->size_stack[depth].acc = 0;
        if (kind == IDL_KIND_ARRAY_FIXED) {
            walk->size_stack[depth].multiplier = ((size_t) header_start[1] << 8) |
                                                 (size_t) header_start[2];
        } else if (kind == IDL_KIND_OPTION_FIXED) {
            size_t flag_width = fixed_primitive_width(header_start[1]);
            if (flag_width == 0) {
                PRINTF("idl_walker: inline OPTION_FIXED invalid flag kind 0x%02x\n",
                       header_start[1]);
                return -1;
            }
            walk->size_stack[depth].own = flag_width;
        }
        depth++;
    }

    PRINTF("idl_walker: inline size stack drained unexpectedly\n");
    return -1;
}

// Inline counterpart of select_child: reports the embedded child index `dci`
// (position among the node's inline children) and the argument-path step value
// for the current frame's `child_i`-th child.
static void select_child_inline(uint8_t kind, size_t child_i, size_t *dci, size_t *step_val) {
    switch (kind) {
        case IDL_KIND_STRUCT:
        case IDL_KIND_TUPLE:
            *dci = child_i;
            *step_val = child_i;
            break;
        case IDL_KIND_ARRAY_FIXED:
        case IDL_KIND_ARRAY_PREFIXED:
        case IDL_KIND_ARRAY_REMAINDER:
            *dci = 0;
            *step_val = child_i;
            break;
        case IDL_KIND_OPTION_DYNAMIC:
        case IDL_KIND_OPTION_FIXED:
        case IDL_KIND_OPTION_ZEROABLE:
        case IDL_KIND_OPTION_REMAINDER:
            *dci = 0;
            *step_val = 0;
            break;
        case IDL_KIND_HIDDEN_PREFIX:
            // skip side first (descriptor child 0, step 1), then inner (child 1, step 0).
            if (child_i == 0) {
                *dci = 0;
                *step_val = 1;
            } else {
                *dci = 1;
                *step_val = 0;
            }
            break;
        case IDL_KIND_HIDDEN_SUFFIX:
            // inner first (descriptor child 1, step 0), then skip (child 0, step 1).
            if (child_i == 0) {
                *dci = 1;
                *step_val = 0;
            } else {
                *dci = 0;
                *step_val = 1;
            }
            break;
        default:
            *dci = 0;
            *step_val = 0;
            break;
    }
}

// Whether `size` bytes are still available at the cursor.
static bool fits_in_remaining(const walk_ctx_t *walk, uint64_t size) {
    // Subtract instead of add: `size` can be a 64-bit attacker-controlled length, and
    // `cursor + size` would be evaluated in 64-bit arithmetic and could wrap past
    // `data_size`. `cursor <= data_size` holds at every step, so this form cannot wrap.
    if (size > (uint64_t) (walk->data_size - walk->cursor)) {
        PRINTF("idl_walker: %llu bytes wanted at cursor %d, only %d left\n",
               size,
               walk->cursor,
               walk->data_size - walk->cursor);
        return false;
    }
    return true;
}

// Read a Solana ShortU16 varint (1-3 bytes) from the cursor, advancing it.
// Returns false on a read past the end of the data.
static bool read_short_u16(walk_ctx_t *walk, uint64_t *out) {
    uint64_t value = 0;
    for (int i = 0; i < 3; i++) {
        if (walk->cursor >= walk->data_size) {
            PRINTF("idl_walker: SHORT_U16 read past end of data\n");
            return false;
        }
        uint8_t byte = walk->data[walk->cursor++];
        value |= (uint64_t) (byte & 0x7F) << (7 * i);
        if ((byte & 0x80) == 0) {
            break;
        }
    }
    *out = value;
    PRINTF("idl_walker: read SHORT_U16 value=%llu cursor=%d\n", value, walk->cursor);
    return true;
}
// Read a little-endian unsigned integer of the given primitive `kind` (or a
// SHORT_U16 varint) from the cursor, advancing it. Returns false on a read
// past the end of the data or an unsupported kind.
static bool read_uint_le(walk_ctx_t *walk, uint8_t kind, uint64_t *out) {
    if (kind == IDL_KIND_SHORT_U16) {
        return read_short_u16(walk, out);
    }
    size_t width = fixed_primitive_width(kind);
    if (width == 0 || width > 8) {
        PRINTF("idl_walker: kind 0x%02x is not a readable integer length\n", kind);
        return false;
    }
    if (!fits_in_remaining(walk, width)) {
        PRINTF("idl_walker: integer read past end of data\n");
        return false;
    }
    uint64_t value = 0;
    for (size_t i = 0; i < width; i++) {
        value |= (uint64_t) walk->data[walk->cursor + i] << (8 * i);
    }
    walk->cursor += width;
    *out = value;
    PRINTF("idl_walker: read uint kind=0x%02x width=%d value=%llu cursor=%d\n",
           kind,
           width,
           value,
           walk->cursor);
    return true;
}

// Build the packed argument path for the current leaf (the top frame) into the
// reusable scratch buffer. Returns 0 on success, -1 on error.
static int build_path(walk_ctx_t *walk, size_t *out_len) {
    size_t steps = walk->stack_len - 1;
    if (steps > 0xFF) {
        PRINTF("idl_walker: path depth %d exceeds u8 limit\n", (int) steps);
        return -1;
    }

    size_t total = 1;
    for (size_t i = 1; i < walk->stack_len; i++) {
        size_t width = walk->stack[i].step_bytes;
        // The packing loop below shifts the step value by 8 * (width - 1), so a width wider
        // than the value refuses rather than shifting past the end of the type.
        if (width == 0 || width > sizeof(uint64_t)) {
            PRINTF("idl_walker: frame at depth %d has step width %d\n", (int) i, (int) width);
            return -1;
        }
        total += width;
    }

    if (walk->path_cap < total) {
        uint8_t *new_path = APP_MEM_REALLOC(walk->path, total);
        if (new_path == NULL) {
            PRINTF("idl_walker: scratch path allocation failed\n");
            return -1;
        }
        walk->path = new_path;
        walk->path_cap = total;
    }

    walk->path[0] = (uint8_t) steps;
    size_t offset = 1;
    for (size_t i = 1; i < walk->stack_len; i++) {
        size_t width = walk->stack[i].step_bytes;
        uint64_t value = walk->stack[i].step_value;
        // A step as wide as the value holds every value, so the check applies below that.
        if (width < sizeof(uint64_t) && (value >> (width * 8)) != 0) {
            PRINTF("idl_walker: step value %llu overflows width %d\n", value, (int) width);
            return -1;
        }
        for (size_t byte_i = 0; byte_i < width; byte_i++) {
            walk->path[offset + byte_i] = (uint8_t) (value >> (8 * (width - 1 - byte_i)));
        }
        offset += width;
    }

    *out_len = total;
    return 0;
}

// How a requested path relates to the node the walk is standing on.
enum path_relation {
    PATH_RELATION_OTHER = 0,  // the request names something else
    PATH_RELATION_NODE,       // the request names this node
    PATH_RELATION_BELOW,      // the request names something under this node
};

// What comparing a request against the descent produced: the element indexes the walk
// substituted for the request's iterate-all steps, and the packed extent of the request up
// to and including the last of them.
typedef struct path_match_s {
    uint16_t *keys;  // walk->key_scratch, holding key_count entries
    uint8_t key_count;
    uint8_t group_prefix_size;
    uint8_t group_step_count;
} path_match_t;

// Make room for one element index per frame below the root.
static int ensure_key_capacity(walk_ctx_t *walk) {
    if (walk->key_cap >= walk->stack_len) {
        return 0;
    }
    uint16_t *grown = APP_MEM_REALLOC(walk->key_scratch, walk->stack_len * sizeof(uint16_t));
    if (grown == NULL) {
        PRINTF("idl_walker: instance key scratch growth failed\n");
        return -1;
    }
    walk->key_scratch = grown;
    walk->key_cap = walk->stack_len;
    PRINTF("idl_walker: instance key scratch now holds %d entries\n", (int) walk->key_cap);
    return 0;
}

// Compare the request of `slot` against the frames the walk is standing on, one step at a
// time at the width each parent kind implies. Returns 0 with *relation set, or -1 on a
// request the walk must refuse rather than read past.
static int compare_path(walk_ctx_t *walk,
                        size_t slot,
                        path_match_t *match,
                        enum path_relation *relation) {
    *relation = PATH_RELATION_OTHER;
    match->key_count = 0;
    match->group_prefix_size = 0;
    match->group_step_count = 0;
    // An empty path names no leaf, so it matches nothing and its slot stays empty, which
    // the use site reading it treats as a path whose parent was never visited.
    if (walk->match_paths[slot].path_size == 0) {
        PRINTF("idl_walker: slot %d carries an empty path\n", (int) slot);
        return 0;
    }
    size_t depth = walk->stack_len - 1;
    if (walk->match_paths[slot].path[0] < depth) {
        return 0;
    }

    size_t offset = 1;
    for (size_t i = 1; i < walk->stack_len; i++) {
        size_t width = walk->stack[i].step_bytes;
        // The request is accumulated into a uint64_t below, so a wider step would drop its
        // leading bytes and compare a different value than build_path packed.
        if (width == 0 || width > sizeof(uint64_t)) {
            PRINTF("idl_walker: frame at depth %d has step width %d\n", (int) i, (int) width);
            return -1;
        }
        if (offset + width > walk->match_paths[slot].path_size) {
            PRINTF("idl_walker: slot %d path ends inside step %d\n", (int) slot, (int) i);
            return -1;
        }
        // An ENUM steps at its discriminator's width, up to eight bytes, so the request is
        // read at full width and compared as such rather than narrowed into the frame's.
        uint64_t requested = 0;
        for (size_t byte_i = 0; byte_i < width; byte_i++) {
            requested = (requested << 8) | walk->match_paths[slot].path[offset + byte_i];
        }
        offset += width;

        if (requested == IDL_PATH_ITERATE_ALL && idl_kind_is_array(walk->stack[i].parent_kind)) {
            // The element index the descent is at is what the wildcard stands for, so the
            // value and the instance it belongs to come out of the same step.
            if (!walk->match_paths[slot].allow_iteration) {
                PRINTF("idl_walker: slot %d iterates where one value is expected\n", (int) slot);
                return -1;
            }
            match->keys[match->key_count] = (uint16_t) walk->stack[i].step_value;
            match->key_count++;
            match->group_prefix_size = (uint8_t) (offset - 1);
            match->group_step_count = (uint8_t) i;
        } else if (idl_kind_is_host_counted_array(walk->stack[i].parent_kind)) {
            // The transaction picks how many elements there are, so element k names nothing
            // the descriptor could vouch for. Only iterate-all survives that choice.
            PRINTF("idl_walker: slot %d holds element index %llu under a host-counted array\n",
                   (int) slot,
                   requested);
            return -1;
        } else if (requested != (uint64_t) walk->stack[i].step_value) {
            return 0;
        }
    }

    if (walk->match_paths[slot].path[0] == depth) {
        *relation = PATH_RELATION_NODE;
    } else {
        *relation = PATH_RELATION_BELOW;
    }
    return 0;
}

// Store one matched leaf and the instance it belongs to. Returns 0, -1 on an allocation the
// device cannot serve, which refuses the transaction rather than truncating the list.
static int slot_append(walk_ctx_t *walk,
                       size_t slot,
                       uint8_t kind,
                       const uint8_t *value,
                       size_t value_size,
                       const path_match_t *match) {
    if (walk->resolved[slot].value_count > 0 && walk->resolved[slot].key_width != match->key_count) {
        PRINTF("idl_walker: slot %d matched at %d wildcards, %d before\n",
               (int) slot,
               match->key_count,
               walk->resolved[slot].key_width);
        return -1;
    }
    if (walk->resolved[slot].value_count == walk->slot_capacity[slot]) {
        size_t grown_count = walk->slot_capacity[slot] + IDL_WALK_VALUE_STEP;
        idl_resolved_leaf_t *values =
            APP_MEM_REALLOC(walk->resolved[slot].values, grown_count * sizeof(idl_resolved_leaf_t));
        if (values == NULL) {
            PRINTF("idl_walker: slot %d cannot hold value %d\n",
                   (int) slot,
                   (int) walk->resolved[slot].value_count);
            return -1;
        }
        walk->resolved[slot].values = values;
        if (match->key_count > 0) {
            uint16_t *keys = APP_MEM_REALLOC(walk->resolved[slot].instance_keys,
                                             grown_count * match->key_count * sizeof(uint16_t));
            if (keys == NULL) {
                PRINTF("idl_walker: slot %d cannot hold the instance of value %d\n",
                       (int) slot,
                       (int) walk->resolved[slot].value_count);
                return -1;
            }
            walk->resolved[slot].instance_keys = keys;
        }
        walk->slot_capacity[slot] = grown_count;
    }
    walk->resolved[slot].values[walk->resolved[slot].value_count].kind = kind;
    walk->resolved[slot].values[walk->resolved[slot].value_count].value = value;
    walk->resolved[slot].values[walk->resolved[slot].value_count].value_size = value_size;
    for (uint8_t k = 0; k < match->key_count; k++) {
        walk->resolved[slot].instance_keys[walk->resolved[slot].value_count * match->key_count + k] =
            match->keys[k];
    }
    walk->resolved[slot].key_width = match->key_count;
    walk->resolved[slot].group_prefix_size = match->group_prefix_size;
    walk->resolved[slot].group_step_count = match->group_step_count;
    walk->resolved[slot].value_count++;
    PRINTF("idl_walker: slot %d now holds %d value(s), key_width=%d\n",
           (int) slot,
           (int) walk->resolved[slot].value_count,
           match->key_count);
    return 0;
}

// Offer one decoded leaf to whoever asked for it. Returns 0, -1 on error.
static int emit_leaf(walk_ctx_t *walk, uint8_t kind, const uint8_t *value, size_t value_size) {
    if (walk->match_count == 0) {
        return 0;
    }
    // The walk visits every leaf and the collector wants only some, so the leaf's own path
    // is built for the trace before anything is compared.
    size_t path_len;
    if (build_path(walk, &path_len) != 0) {
        PRINTF("idl_walker: build_path failed for leaf kind=0x%02x\n", kind);
        return -1;
    }
    if (ensure_key_capacity(walk) != 0) {
        return -1;
    }
    PRINTF("idl_walker: emit leaf kind=0x%02x value_size=%d path=%.*H\n",
           kind,
           value_size,
           path_len,
           walk->path);

    // Every slot naming this path is filled, not merely the first. One argument commonly
    // feeds several requests: a transfer states the same amount on its input and its output
    // port, and a field may be labelled twice. Stopping early left those slots empty, and
    // an empty slot carries no kind, so whatever read it either refused the transaction or
    // quietly treated the value as absent.
    path_match_t match = {0};
    match.keys = walk->key_scratch;
    bool matched = false;
    for (size_t i = 0; i < walk->match_count; i++) {
        enum path_relation relation;
        if (compare_path(walk, i, &match, &relation) != 0) {
            return -1;
        }
        if (relation == PATH_RELATION_NODE) {
            PRINTF("idl_walker: leaf matched slot %d\n", (int) i);
            if (slot_append(walk, i, kind, value, value_size, &match) != 0) {
                return -1;
            }
            matched = true;
        }
    }
    if (!matched) {
        PRINTF("idl_walker: leaf did not match any slot, discarding\n");
    }
    return 0;
}

// Record that the walk read a container that decides for itself how much it holds, which
// answers "is anything below me there?" for its whole subtree. Returns 0, -1 on a request
// the walk must refuse.
static int note_visit(walk_ctx_t *walk) {
    if (walk->match_count == 0) {
        return 0;
    }
    if (ensure_key_capacity(walk) != 0) {
        return -1;
    }
    path_match_t match = {0};
    match.keys = walk->key_scratch;
    for (size_t i = 0; i < walk->match_count; i++) {
        if (walk->resolved[i].parent_visited) {
            continue;
        }
        enum path_relation relation;
        if (compare_path(walk, i, &match, &relation) != 0) {
            return -1;
        }
        if (relation == PATH_RELATION_BELOW) {
            PRINTF("idl_walker: slot %d sits under this container, its absence is stated\n",
                   (int) i);
            walk->resolved[i].parent_visited = true;
        }
    }
    return 0;
}

static int ensure_frame_capacity(walk_ctx_t *walk) {
    if (walk->stack_len == walk->stack_cap) {
        size_t new_cap = walk->stack_cap + IDL_WALK_STACK_STEP;
        frame_t *new_stack = APP_MEM_REALLOC(walk->stack, new_cap * sizeof(frame_t));
        if (new_stack == NULL) {
            PRINTF("idl_walker: frame stack growth failed\n");
            return -1;
        }
        walk->stack = new_stack;
        walk->stack_cap = new_cap;
    }
    return 0;
}

static int push_frame(walk_ctx_t *walk,
                      uint8_t entry_idx,
                      uint8_t parent_kind,
                      size_t step_value,
                      size_t step_bytes) {
    const idl_pool_entry_t *entry = idl_pool_entry(entry_idx);
    if (entry == NULL) {
        PRINTF("idl_walker: push_frame ref %d out of range\n", entry_idx);
        return -1;
    }
    if (ensure_frame_capacity(walk) != 0) {
        return -1;
    }
    frame_t *frame = &walk->stack[walk->stack_len++];
    frame->kind = entry->kind;
    frame->entered = false;
    frame->child_i = 0;
    frame->child_count = 0;
    frame->mark = 0;
    frame->parent_kind = parent_kind;
    frame->step_value = step_value;
    frame->step_bytes = step_bytes;
    frame->is_inline = false;
    frame->source.entry_idx = entry_idx;
    frame->enum_payload = NULL;
    frame->enum_payload_size = 0;
    frame->enum_variant_index = 0;
    PRINTF(
        "idl_walker: push_frame entry_idx=%d kind=0x%02x parent_kind=0x%02x step_value=%d "
        "depth=%d\n",
        entry_idx,
        frame->kind,
        parent_kind,
        step_value,
        walk->stack_len);
    return 0;
}

// Push a frame that walks the inline descriptor at `ptr` (bounded by `end`).
// The node's kind is decoded from its header. Returns 0 on success, -1 on a
// malformed header or allocator failure.
static int push_inline_frame(walk_ctx_t *walk,
                             const uint8_t *ptr,
                             const uint8_t *end,
                             uint8_t parent_kind,
                             size_t step_value,
                             size_t step_bytes) {
    idl_pool_entry_t header;
    size_t header_len;
    if (parse_inline_header(walk, ptr, end, &header, &header_len) != 0) {
        PRINTF("idl_walker: push_inline_frame header parse failed\n");
        return -1;
    }
    if (ensure_frame_capacity(walk) != 0) {
        return -1;
    }
    frame_t *frame = &walk->stack[walk->stack_len++];
    frame->kind = header.kind;
    frame->entered = false;
    frame->child_i = 0;
    frame->child_count = 0;
    frame->mark = 0;
    frame->parent_kind = parent_kind;
    frame->step_value = step_value;
    frame->step_bytes = step_bytes;
    frame->is_inline = true;
    frame->source.inline_descriptor.ptr = ptr;
    frame->source.inline_descriptor.end = end;
    frame->enum_payload = NULL;
    frame->enum_payload_size = 0;
    frame->enum_variant_index = 0;
    PRINTF("idl_walker: push_inline_frame kind=0x%02x parent_kind=0x%02x step_value=%d depth=%d\n",
           frame->kind,
           parent_kind,
           step_value,
           walk->stack_len);
    return 0;
}

// Whether another element is due while the one just walked consumed no data.
// Call once the frame's child_count is settled.
static bool array_element_made_no_progress(const walk_ctx_t *walk, const frame_t *frame) {
    // `mark` only holds a cursor once an element has been descended into, and walking the
    // same element again at an unchanged cursor is deterministic: it consumes nothing again.
    if (frame->child_i > 0 && frame->child_i < frame->child_count && walk->cursor == frame->mark) {
        PRINTF("idl_walker: array element consumed no bytes, refusing\n");
        return true;
    }
    return false;
}

// Descend into the current frame's next child, or pop the frame when its
// children are exhausted. Used by every aggregate/option/hidden kind whose
// child count is fixed once `entered`. `children_base` locates the first
// embedded child of an inline frame (NULL/unused for pool frames).
static int step_children(walk_ctx_t *walk,
                         frame_t *frame,
                         const idl_pool_entry_t *entry,
                         const uint8_t *children_base) {
    if (frame->child_i < frame->child_count) {
        uint8_t parent_kind = frame->kind;
        size_t step_bytes = idl_kind_step_width(parent_kind, 0);
        // Taken before the descent so an array can compare it against the cursor on its
        // next step and see whether the element consumed anything.
        frame->mark = walk->cursor;
        if (frame->is_inline) {
            size_t dci;
            size_t step_val;
            select_child_inline(frame->kind, frame->child_i, &dci, &step_val);
            const uint8_t *inline_end = frame->source.inline_descriptor.end;
            const uint8_t *child_ptr;
            if (inline_child_ptr(walk, children_base, inline_end, dci, &child_ptr) != 0) {
                return -1;
            }
            frame->child_i++;
            // push_inline_frame may reallocate the stack: do not touch `frame`.
            return push_inline_frame(walk,
                                     child_ptr,
                                     inline_end,
                                     parent_kind,
                                     step_val,
                                     step_bytes);
        } else {
            uint8_t ref_idx;
            size_t step_val;
            select_child(entry, frame->kind, frame->child_i, &ref_idx, &step_val);
            frame->child_i++;
            // push_frame may reallocate the stack: do not touch `frame` afterwards.
            return push_frame(walk, ref_idx, parent_kind, step_val, step_bytes);
        }
    }
    PRINTF("idl_walker: frame kind=0x%02x children exhausted at %d, popping\n",
           frame->kind,
           frame->child_count);
    walk->stack_len--;  // pop
    return 0;
}

// Process one unit of work on the top frame: emit a leaf and pop, descend into
// a child, or pop. Returns 0 on progress, -1 on a fatal error.
static int walk_top(walk_ctx_t *walk) {
    frame_t *frame = &walk->stack[walk->stack_len - 1];
    const idl_pool_entry_t *entry;
    idl_pool_entry_t inline_entry;
    const uint8_t *children_base = NULL;
    if (frame->is_inline) {
        size_t header_len;
        if (parse_inline_header(walk,
                                frame->source.inline_descriptor.ptr,
                                frame->source.inline_descriptor.end,
                                &inline_entry,
                                &header_len) != 0) {
            return -1;
        }
        entry = &inline_entry;
        children_base = frame->source.inline_descriptor.ptr + header_len;
    } else {
        entry = idl_pool_entry(frame->source.entry_idx);
    }
    PRINTF("idl_walker: walk_top kind=0x%02x cursor=%d depth=%d inline=%d\n",
           frame->kind,
           walk->cursor,
           walk->stack_len,
           frame->is_inline);

    // Reading such a container answers whether anything below it is there, and the answer
    // holds for its whole subtree whatever it turns out to hold.
    if (!frame->entered && idl_kind_decides_own_contents(frame->kind)) {
        if (note_visit(walk) != 0) {
            return -1;
        }
    }

    switch (frame->kind) {
        // ---- fixed-width primitive / pubkey leaves --------------------------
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
        case IDL_KIND_BOOL_U8:
        case IDL_KIND_BOOL_U16:
        case IDL_KIND_BOOL_U32:
        case IDL_KIND_PUBKEY_32: {
            size_t width = fixed_primitive_width(frame->kind);
            if (!fits_in_remaining(walk, width)) {
                PRINTF("idl_walker: primitive kind 0x%02x read past end of data\n", frame->kind);
                return -1;
            }
            const uint8_t *value = walk->data + walk->cursor;
            PRINTF("idl_walker: primitive leaf kind=0x%02x width=%d value=%.*H\n",
                   frame->kind,
                   width,
                   width,
                   value);
            if (emit_leaf(walk, frame->kind, value, width) != 0) {
                return -1;
            }
            walk->cursor += width;
            walk->stack_len--;
            return 0;
        }

        // ---- variable-width SHORT_U16 leaf ----------------------------------
        case IDL_KIND_SHORT_U16: {
            size_t start = walk->cursor;
            uint64_t value;
            if (!read_short_u16(walk, &value)) {
                return -1;
            }
            if (emit_leaf(walk, frame->kind, walk->data + start, walk->cursor - start) != 0) {
                return -1;
            }
            walk->stack_len--;
            return 0;
        }

        // ---- fixed byte/string leaves ---------------------------------------
        case IDL_KIND_BYTES_FIXED:
        case IDL_KIND_STRING_FIXED: {
            size_t width = entry->fixed_size;
            if (!fits_in_remaining(walk, width)) {
                PRINTF("idl_walker: fixed bytes/string read past end of data\n");
                return -1;
            }
            const uint8_t *value = walk->data + walk->cursor;
            PRINTF("idl_walker: fixed bytes/string leaf kind=0x%02x width=%d\n",
                   frame->kind,
                   width);
            if (emit_leaf(walk, frame->kind, value, width) != 0) {
                return -1;
            }
            walk->cursor += width;
            walk->stack_len--;
            return 0;
        }

        // ---- length-prefixed string leaf ------------------------------------
        case IDL_KIND_STRING_PREFIXED: {
            uint64_t len;
            if (!read_uint_le(walk, entry->len_kind, &len)) {
                return -1;
            }
            if (!fits_in_remaining(walk, len)) {
                PRINTF("idl_walker: prefixed string body read past end of data\n");
                return -1;
            }
            const uint8_t *value = walk->data + walk->cursor;
            PRINTF("idl_walker: prefixed string leaf len=%llu\n", len);
            if (emit_leaf(walk, frame->kind, value, (size_t) len) != 0) {
                return -1;
            }
            walk->cursor += len;
            walk->stack_len--;
            return 0;
        }

        // ---- tail-of-buffer raw bytes leaf ----------------------------------
        case IDL_KIND_BYTES_REMAINDER: {
            const uint8_t *value = walk->data + walk->cursor;
            size_t width = walk->data_size - walk->cursor;
            PRINTF("idl_walker: bytes remainder leaf width=%d\n", width);
            if (emit_leaf(walk, frame->kind, value, width) != 0) {
                return -1;
            }
            walk->cursor = walk->data_size;
            walk->stack_len--;
            return 0;
        }

        // ---- aggregates with a fixed child count ----------------------------
        case IDL_KIND_STRUCT:
        case IDL_KIND_TUPLE:
            if (!frame->entered) {
                frame->child_count = entry->ref_count;
                frame->child_i = 0;
                frame->entered = true;
            }
            return step_children(walk, frame, entry, children_base);

        case IDL_KIND_ARRAY_FIXED:
            if (!frame->entered) {
                frame->child_count = entry->fixed_size;
                frame->child_i = 0;
                frame->entered = true;
            } else if (array_element_made_no_progress(walk, frame)) {
                // A zero-width element makes the declared count pure iteration: nesting two
                // such arrays squares it, so the walk stops as soon as one consumes nothing.
                return -1;
            }
            return step_children(walk, frame, entry, children_base);

        case IDL_KIND_ARRAY_PREFIXED:
            if (!frame->entered) {
                uint64_t len;
                if (!read_uint_le(walk, entry->len_kind, &len)) {
                    return -1;
                }
                PRINTF("idl_walker: ARRAY_PREFIXED element count=%llu\n", len);
                // A count wider than the walker can index would be silently narrowed, and
                // the walk would then walk a different array than the data states.
                if (len > (uint64_t) SIZE_MAX) {
                    PRINTF("idl_walker: ARRAY_PREFIXED count %llu exceeds addressable range\n", len);
                    return -1;
                }
                frame->child_count = (size_t) len;
                frame->child_i = 0;
                frame->entered = true;
            } else if (array_element_made_no_progress(walk, frame)) {
                // The count comes from the data and can name more elements than any buffer
                // holds, so a zero-width element would be walked for as long as it says.
                return -1;
            }
            return step_children(walk, frame, entry, children_base);

        // ---- remainder array: iterate until the buffer is consumed ----------
        case IDL_KIND_ARRAY_REMAINDER:
            // The element count is not stated anywhere: one more element is due for as
            // long as bytes remain, so the bound is recomputed before every step.
            frame->child_count = frame->child_i;
            if (walk->cursor < walk->data_size) {
                frame->child_count = frame->child_i + 1;
            }
            if (array_element_made_no_progress(walk, frame)) {
                return -1;
            }
            return step_children(walk, frame, entry, children_base);

        // ---- options --------------------------------------------------------
        case IDL_KIND_OPTION_DYNAMIC:
            if (!frame->entered) {
                uint64_t flag;
                if (!read_uint_le(walk, entry->flag_kind, &flag)) {
                    return -1;
                }
                PRINTF("idl_walker: OPTION_DYNAMIC flag=%llu\n", flag);
                frame->child_count = 0;
                if (flag != 0) {
                    frame->child_count = 1;
                }
                frame->child_i = 0;
                frame->entered = true;
            }
            return step_children(walk, frame, entry, children_base);

        case IDL_KIND_OPTION_FIXED:
            if (!frame->entered) {
                uint64_t flag;
                if (!read_uint_le(walk, entry->flag_kind, &flag)) {
                    return -1;
                }
                if (flag != 0) {
                    PRINTF("idl_walker: OPTION_FIXED flag=%llu present, descending\n", flag);
                    frame->child_count = 1;
                } else if (frame->is_inline) {
                    // Absent inline OPTION_FIXED: the inner bytes are still
                    // present as padding, so advance by the inner's static data
                    // size computed straight from the inline descriptor (the
                    // pool-wide size table does not index inline subtrees).
                    size_t inner_size;
                    if (inline_static_data_size(walk,
                                                children_base,
                                                frame->source.inline_descriptor.end,
                                                &inner_size) != 0) {
                        return -1;
                    }
                    if (inner_size == FS_VARIABLE) {
                        PRINTF("idl_walker: inline OPTION_FIXED with variable-size inner\n");
                        return -1;
                    }
                    if (!fits_in_remaining(walk, inner_size)) {
                        PRINTF("idl_walker: inline OPTION_FIXED skip past end of data\n");
                        return -1;
                    }
                    PRINTF(
                        "idl_walker: inline OPTION_FIXED flag=0 absent, skipping inner_size=%d\n",
                        inner_size);
                    walk->cursor += inner_size;
                    frame->child_count = 0;
                } else {
                    size_t inner_size = walk->fixed_sizes[entry->refs[0]];
                    PRINTF("idl_walker: OPTION_FIXED flag=0 absent, skipping inner_size=%d\n",
                           inner_size);
                    if (inner_size == FS_VARIABLE) {
                        PRINTF("idl_walker: OPTION_FIXED with variable-size inner\n");
                        return -1;
                    }
                    if (!fits_in_remaining(walk, inner_size)) {
                        PRINTF("idl_walker: OPTION_FIXED skip past end of data\n");
                        return -1;
                    }
                    walk->cursor += inner_size;
                    frame->child_count = 0;
                }
                frame->child_i = 0;
                frame->entered = true;
            }
            return step_children(walk, frame, entry, children_base);

        case IDL_KIND_OPTION_ZEROABLE:
            if (!frame->entered) {
                size_t sentinel_len = entry->sentinel_len;
                bool match;
                if (sentinel_len == 0) {
                    match = true;
                } else if (!fits_in_remaining(walk, sentinel_len)) {
                    match = false;
                } else {
                    match = (memcmp(walk->data + walk->cursor, entry->sentinel, sentinel_len) == 0);
                }
                if (match) {
                    PRINTF("idl_walker: OPTION_ZEROABLE sentinel matched (len=%d), absent\n",
                           sentinel_len);
                    walk->cursor += sentinel_len;
                    frame->child_count = 0;
                } else {
                    PRINTF("idl_walker: OPTION_ZEROABLE sentinel mismatch, present\n");
                    frame->child_count = 1;
                }
                frame->child_i = 0;
                frame->entered = true;
            }
            return step_children(walk, frame, entry, children_base);

        case IDL_KIND_OPTION_REMAINDER:
            if (!frame->entered) {
                frame->child_count = 0;
                if (walk->cursor < walk->data_size) {
                    frame->child_count = 1;
                }
                frame->child_i = 0;
                frame->entered = true;
            }
            return step_children(walk, frame, entry, children_base);

        // ---- hidden wrappers ------------------------------------------------
        case IDL_KIND_HIDDEN_PREFIX:
        case IDL_KIND_HIDDEN_SUFFIX:
            if (!frame->entered) {
                frame->child_count = 2;
                frame->child_i = 0;
                frame->entered = true;
            }
            return step_children(walk, frame, entry, children_base);

        // ---- enum: discriminator + variant payload --------------------------
        case IDL_KIND_ENUM: {
            if (!frame->entered) {
                uint64_t disc;
                if (!read_uint_le(walk, entry->disc_kind, &disc)) {
                    return -1;
                }
                if (disc >= entry->total_variants) {
                    PRINTF("idl_walker: ENUM discriminator %llu >= total_variants %d\n",
                           disc,
                           entry->total_variants);
                    return -1;
                }
                const cs_enum_variant_t *variant = cs_enum_cache_find(walk->program_id,
                                                                      entry->enum_id,
                                                                      entry->enum_id_len,
                                                                      (uint16_t) disc);
                if (variant == NULL) {
                    PRINTF("idl_walker: no cached variant %llu for enum_id=%.*s\n",
                           disc,
                           entry->enum_id_len,
                           entry->enum_id);
                    return -1;
                }
                // The variant name is the enum node's own displayable leaf value.
                if (emit_leaf(walk,
                              IDL_KIND_ENUM,
                              (const uint8_t *) variant->variant_name,
                              strlen(variant->variant_name)) != 0) {
                    return -1;
                }
                frame->child_i = 0;
                if (variant->payload_kind == CS_VARIANT_PAYLOAD_EMPTY) {
                    frame->child_count = 0;
                } else if (variant->payload_kind == CS_VARIANT_PAYLOAD_RAW_SIZE) {
                    uint16_t raw_size = variant->payload.raw_size;
                    if (!fits_in_remaining(walk, raw_size)) {
                        PRINTF("idl_walker: ENUM RAW_SIZE payload %d read past end of data\n",
                               raw_size);
                        return -1;
                    }
                    walk->cursor += raw_size;
                    frame->child_count = 0;
                } else if (variant->payload_kind == CS_VARIANT_PAYLOAD_INLINE) {
                    frame->enum_payload = variant->payload.inline_descriptor.bytes;
                    frame->enum_payload_size = variant->payload.inline_descriptor.size;
                    frame->enum_variant_index = (uint16_t) disc;
                    frame->child_count = 1;
                } else {
                    PRINTF("idl_walker: ENUM unknown payload_kind 0x%02x\n", variant->payload_kind);
                    return -1;
                }
                frame->entered = true;
            }
            if (frame->child_i < frame->child_count) {
                // INLINE payload: descend into its self-contained descriptor
                // root exactly once. The path step under an enum is the variant
                // index at the discriminator's byte width (big-endian per spec).
                size_t disc_width = idl_kind_step_width(IDL_KIND_ENUM, entry->disc_kind);
                if (disc_width == 0) {
                    PRINTF("idl_walker: ENUM disc_kind 0x%02x has no step width\n",
                           entry->disc_kind);
                    return -1;
                }
                const uint8_t *payload = frame->enum_payload;
                const uint8_t *payload_end = frame->enum_payload + frame->enum_payload_size;
                size_t variant_index = frame->enum_variant_index;
                frame->child_i++;
                return push_inline_frame(walk,
                                         payload,
                                         payload_end,
                                         IDL_KIND_ENUM,
                                         variant_index,
                                         disc_width);
            }
            walk->stack_len--;  // pop
            return 0;
        }

        default:
            PRINTF("idl_walker: unhandled kind 0x%02x\n", frame->kind);
            return -1;
    }
}

// =============================================================================
// Public API
// =============================================================================

int idl_walker_run(const uint8_t *data,
                   size_t data_size,
                   const uint8_t program_id[PUBKEY_SIZE],
                   const idl_match_path_t *match_paths,
                   size_t match_count,
                   idl_resolved_slot_t *resolved) {
    if (!idl_pool_ready()) {
        PRINTF("idl_walker_run: no pool provided\n");
        return -1;
    }
    if (data == NULL && data_size > 0) {
        PRINTF("idl_walker_run: NULL data with non-zero size (data_size=%d)\n", data_size);
        return -1;
    }
    if (program_id == NULL) {
        PRINTF("idl_walker_run: NULL program_id\n");
        return -1;
    }

    uint8_t entry_count = idl_pool_count();
    uint8_t root_index = idl_pool_root_index();
    PRINTF(
        "idl_walker_run: starting (entry_count=%d, root_index=%d, data_size=%d, match_count=%d)\n",
        entry_count,
        root_index,
        (int) data_size,
        (int) match_count);

    size_t *fixed_sizes = NULL;
    if (pool_has_option_fixed()) {
        PRINTF("idl_walker_run: pool has OPTION_FIXED, building fixed-size table\n");
        if (compute_fixed_sizes(entry_count, &fixed_sizes) != 0) {
            PRINTF("idl_walker_run: fixed-size table build failed\n");
            return -1;
        }
    }

    size_t *slot_capacity = NULL;
    if (match_count > 0) {
        memset(resolved, 0, match_count * sizeof(idl_resolved_slot_t));
        if (!APP_MEM_CALLOC((void **) &slot_capacity, match_count * sizeof(size_t))) {
            PRINTF("idl_walker_run: slot capacity table allocation failed\n");
            APP_MEM_FREE(fixed_sizes);
            return -1;
        }
    }

    walk_ctx_t walk = {0};
    walk.data = data;
    walk.data_size = data_size;
    walk.cursor = 0;
    walk.program_id = program_id;
    walk.fixed_sizes = fixed_sizes;
    walk.match_paths = match_paths;
    walk.match_count = match_count;
    walk.resolved = resolved;
    walk.slot_capacity = slot_capacity;
    walk.stack_cap = 8;
    walk.stack = APP_MEM_ALLOC(walk.stack_cap * sizeof(frame_t));

    int walk_result = 0;
    if (walk.stack == NULL) {
        PRINTF("idl_walker: frame stack allocation failed\n");
        walk_result = -1;
    } else {
        walk_result = push_frame(&walk, root_index, 0, 0, 0);
        while (walk_result == 0 && walk.stack_len > 0) {
            walk_result = walk_top(&walk);
        }
        if (walk_result == 0 && walk.cursor != walk.data_size) {
            PRINTF("idl_walker: cursor %d != data_size %d, refusing\n",
                   walk.cursor,
                   walk.data_size);
            walk_result = -1;
        }
    }

    if (walk_result != 0) {
        idl_walker_free_slots(resolved, match_count);
    }

    APP_MEM_FREE(slot_capacity);
    APP_MEM_FREE(walk.key_scratch);
    APP_MEM_FREE(walk.path);
    APP_MEM_FREE(walk.stack);
    APP_MEM_FREE(walk.span_stack);
    APP_MEM_FREE(walk.size_stack);
    APP_MEM_FREE(fixed_sizes);
    PRINTF("idl_walker_run: finished with result=%d (cursor=%d, data_size=%d)\n",
           walk_result,
           walk.cursor,
           walk.data_size);
    return walk_result;
}

void idl_walker_free_slots(idl_resolved_slot_t *slots, size_t count) {
    if (slots == NULL) {
        PRINTF("idl_walker_free_slots: nothing to release\n");
        return;
    }
    for (size_t i = 0; i < count; i++) {
        APP_MEM_FREE_AND_NULL((void **) &slots[i].values);
        APP_MEM_FREE_AND_NULL((void **) &slots[i].instance_keys);
        slots[i].value_count = 0;
        slots[i].key_width = 0;
        slots[i].group_prefix_size = 0;
        slots[i].group_step_count = 0;
        slots[i].parent_visited = false;
    }
    PRINTF("idl_walker_free_slots: released %d slot(s)\n", (int) count);
}
