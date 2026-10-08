#pragma once

// Decodes the argument bytes of an instruction against the IDL type pool loaded in idl_pool and
// collects the leaves that match the requested paths. The walker keeps no state across calls.
// Each requested path is checked first (see idl_path.h): one that can name no value makes the
// walk return -1.
//
// An IDL_KIND_ENUM discriminator selects a variant in cs_enum_cache, and a variant that is not
// cached makes the walk return -1. The variant name is the enum leaf. Its PAYLOAD_KIND moves the
// cursor: EMPTY reads nothing, RAW_SIZE skips a fixed byte count, INLINE descends the inline type
// descriptor, whose fields become leaves under the enum.
//
// Leaf values are borrowed: they point into the data buffer, or for an enum leaf into the variant
// name in cs_enum_cache, valid until cs_enum_cache_reset(). The caller keeps BOTH alive until it
// has consumed the leaves.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sol/pubkey.h"

// One path to match during the walk (input, read-only). `path` is borrowed for
// the duration of idl_walker_run() only; the caller owns the bytes.
// `allow_iteration` is true only for a use site that can show every value of an
// array; every other one consumes exactly one value, and an iterate-all step
// reaching it aborts the walk.
typedef struct {
    const uint8_t *path;
    uint8_t path_size;
    bool allow_iteration;
} idl_match_path_t;

// One resolved leaf value produced by the walk (output).
typedef struct {
    uint8_t kind;          // IDL kind code
    const uint8_t *value;  // borrowed bytes: instruction data, or the enum
                           // variant name from the cache for IDL_KIND_ENUM
    size_t value_size;
} idl_resolved_leaf_t;

// What one requested path resolved to over one instruction. A plain path matches at most one
// leaf, a path with an iterate-all step matches one leaf per array element.
typedef struct {
    idl_resolved_leaf_t *values;  // heap, value_count entries; NULL when none matched
    // Heap, value_count * key_width entries; NULL when none. The key_width entries of a value
    // are the element indexes that replace the iterate-all steps of the path, outermost first.
    // Elements without the member add no value, so the position in `values` can differ.
    uint16_t *instance_keys;
    size_t value_count;
    uint8_t key_width;
    // Path prefix that ends with the last iterate-all step: its size in bytes from the first
    // step byte, and its number of steps. Two display fields with the same prefix walk the same
    // array, so they render as one record per element.
    uint8_t group_prefix_size;
    uint8_t group_step_count;
    // Whether the walk read a container that decides its own contents above this path. A
    // slot with no value separates an absence the transaction stated from a descriptor
    // that disagrees with the instruction data.
    bool parent_visited;
} idl_resolved_slot_t;

// Run the walk over `data` (`data_size` bytes, NULL only when 0, borrowed for the call) against
// the pool loaded by idl_pool_provide(). `program_id` is the enum-variant cache key. On success,
// resolved[i] (caller-allocated, match_count entries) holds every leaf that matched
// match_paths[i], and the caller releases the heap arrays of each slot with
// idl_walker_free_slots(). Returns 0 on success, -1 on error.
int idl_walker_run(const uint8_t *data,
                   size_t data_size,
                   const uint8_t program_id[PUBKEY_SIZE],
                   const idl_match_path_t *match_paths,
                   size_t match_count,
                   idl_resolved_slot_t *resolved);

// Release the heap arrays of `count` slots and zero them. The slot array itself
// belongs to the caller. Safe over slots the walk never filled.
void idl_walker_free_slots(idl_resolved_slot_t *slots, size_t count);
