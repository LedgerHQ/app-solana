#pragma once

// IDL walker.
//
// Decodes the raw argument bytes of a Solana instruction against the
// kind-driven IDL type pool descriptor, matching each decoded leaf's path
// against the provided match_paths. Matched leaves are written to the resolved
// output array. The pool descriptor is owned by the idl_pool module (provide
// before walking, reset after). The walker is stateless across calls.
//
// Every requested path is read against the pool and the variant descriptors
// before the walk starts, and one that can name no value aborts it (returns
// -1): see idl_path.h.
//
// Enum (IDL_KIND_ENUM) entries are decoded against the enum-variant cache
// (cs_enum_cache): the discriminator selects a variant, whose display name is
// emitted as the enum leaf and whose PAYLOAD_KIND drives cursor advancement —
// EMPTY consumes nothing, RAW_SIZE skips a fixed byte count, and INLINE
// descends the variant's self-contained inline type descriptor (its fields
// become leaves under the enum). A discriminator with no cached variant aborts
// the walk (returns -1).
//
// Resolved value pointers are borrowed, not copied. Most leaves point into the
// instruction data buffer passed to idl_walker_run(). The exception is an enum
// leaf, whose value is the variant name owned by the enum-variant cache: it
// stays valid only as long as that cache does (until cs_enum_cache_reset()).
// A caller must keep BOTH the data buffer and the enum cache alive until it has
// finished consuming the resolved leaves.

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

// What one requested path resolved to over one instruction.
//
// A plain path matches at most one leaf. A path carrying an iterate-all step
// matches one leaf per array element, and `instance_keys` then names the
// element indexes the walk substituted for its wildcards, `key_width` of them
// per value, outermost first. That is the instance a value belongs to, which is
// not its position in `values`: an array member only some elements carry
// resolves to fewer values than the array holds.
//
// `group_prefix_size` is the packed byte count of the path up to and including
// its last iterate-all step, counted from the first step byte, and
// `group_step_count` the number of steps it spans. Two display fields walk the
// same array when their paths agree over that prefix, which is what makes them
// render as one record per element.
typedef struct {
    idl_resolved_leaf_t *values;  // heap, value_count entries; NULL when none matched
    uint16_t *instance_keys;      // heap, value_count * key_width entries; NULL when none
    size_t value_count;
    uint8_t key_width;
    uint8_t group_prefix_size;
    uint8_t group_step_count;
    // Whether the walk read a container that decides its own contents above this path. A
    // slot with no value separates an absence the transaction stated from a descriptor
    // that disagrees with the instruction data.
    bool parent_visited;
} idl_resolved_slot_t;

// Run the walk over `data` (`data_size` bytes) against the pool currently
// loaded in the idl_pool module.
//
// INPUT:
//   program_id   — 32-byte program id, used as the enum-variant cache key
//   match_paths  — array of paths to look for (read-only, not modified)
//   match_count  — number of entries in match_paths
//
// OUTPUT:
//   resolved     — caller-allocated array of at least match_count entries;
//                  on success, resolved[i] holds every leaf that matched
//                  match_paths[i]. The caller owns the heap arrays inside each
//                  slot and releases them with idl_walker_free_slots().
//
// A pool must have been provided via idl_pool_provide(). `data` may be NULL
// only when `data_size` is 0. The data buffer is borrowed for the duration of
// the call only.
//
// Returns 0 on success, -1 on error.
int idl_walker_run(const uint8_t *data,
                   size_t data_size,
                   const uint8_t program_id[PUBKEY_SIZE],
                   const idl_match_path_t *match_paths,
                   size_t match_count,
                   idl_resolved_slot_t *resolved);

// Release the heap arrays of `count` slots and zero them. The slot array itself
// belongs to the caller. Safe over slots the walk never filled.
void idl_walker_free_slots(idl_resolved_slot_t *slots, size_t count);
