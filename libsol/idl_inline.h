#pragma once

// Inline type-descriptor reader.
//
// An ENUM_VARIANT ships its payload type as a self-contained inline descriptor:
// every node carries its metadata header followed by its children embedded in
// order, where the IDL type pool would carry u8 ref indices instead. This
// module reads one node, measures one subtree and locates one embedded child.
// The IDL walker and the argument-path checker both read variant payloads
// through it.
//
// Mirrors spec/device/tlv_structs.md ENUM_VARIANT and
// spec/device/idl_descriptor.md "Type-pool kinds".

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "idl_pool.h"

// One node of the work stack a subtree measurement descends with.
// `children_left` counts embedded child descriptors still to consume, and
// `is_zeroable` flags an OPTION_ZEROABLE whose sentinel trails its child.
typedef struct idl_inline_span_frame_s {
    uint16_t children_left;
    bool is_zeroable;
} idl_inline_span_frame_t;

// Work stack owned by the caller, grown here on demand: a measurement needs one
// frame per nesting level, and a caller that measures repeatedly keeps its stack
// across calls. Zero it before the first call and release it after the last one.
typedef struct idl_inline_scratch_s {
    idl_inline_span_frame_t *frames;
    size_t capacity;
} idl_inline_scratch_t;

// Read the metadata header of the inline node at `ptr` (bounded by `end`): its
// kind, the header byte count excluding embedded children and any trailing
// sentinel, the number of embedded children, and whether it is an
// OPTION_ZEROABLE. Returns 0, -1 on a truncated or unknown header.
int idl_inline_header(const uint8_t *ptr,
                      const uint8_t *end,
                      uint8_t *out_kind,
                      size_t *out_header_len,
                      uint8_t *out_child_count,
                      bool *out_is_zeroable);

// Read the inline node at `ptr` into `out`, which mirrors the pool entry fields
// its readers consume, and report its header byte count in *header_len. The
// embedded children start at `ptr + *header_len` and are NOT reachable through
// `out->refs`. Returns 0, -1 on a truncated or unknown descriptor.
int idl_inline_parse(idl_inline_scratch_t *scratch,
                     const uint8_t *ptr,
                     const uint8_t *end,
                     idl_pool_entry_t *out,
                     size_t *header_len);

// Byte length of the single inline subtree rooted at `ptr`: its header, every
// embedded child, and any trailing sentinel. Returns 0, -1 on a truncated or
// unknown descriptor or an allocator failure.
int idl_inline_span(idl_inline_scratch_t *scratch,
                    const uint8_t *ptr,
                    const uint8_t *end,
                    size_t *out_span);

// Locate the `child_index`-th embedded child of an inline aggregate whose
// children begin at `children_base`. Returns 0, -1 on a truncated descriptor,
// an allocator failure, or a child past `end`.
int idl_inline_child(idl_inline_scratch_t *scratch,
                     const uint8_t *children_base,
                     const uint8_t *end,
                     size_t child_index,
                     const uint8_t **out);

// Release the scratch and return it to the empty state. Safe when never grown.
void idl_inline_scratch_release(idl_inline_scratch_t *scratch);
