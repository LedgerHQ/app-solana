#pragma once

// Argument-path checker.
//
// Reads one packed ARGUMENT_PATH against the IDL type pool currently loaded in
// the idl_pool module and, below an ENUM step, against the variant descriptor
// the enum-variant cache holds for it. No transaction data is involved. A path
// this module refuses can never name a value, whatever the host sends, so the
// descriptor carrying it is refused when it is ingested instead of being
// discovered mid-walk.
//
// Mirrors spec/device/idl_descriptor.md "Element addressing and iteration" and
// spec/device/tlv_structs.md "Unresolved paths".

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sol/pubkey.h"

// The ARRAY_* step value that addresses every element instead of one.
#define IDL_PATH_ITERATE_ALL 0xFFFF

// Check `path` (`path_size` bytes, packed as `u8 step_count || steps`) against
// the loaded pool. `program_id` keys the enum-variant cache lookup of a step
// that descends into a variant. `iteration_allowed` is true only for a
// DISPLAY_FIELD value: every other use site consumes exactly one value.
//
// A variant the cache does not hold stops the descent: the wallet ships only
// the variant descriptors a transaction needs, so nothing here can judge the
// steps below it, and the walk checks that tail as it descends it.
//
// Returns 0 when the path could name a value, -1 otherwise.
int idl_path_check(const uint8_t program_id[PUBKEY_SIZE],
                   const uint8_t *path,
                   size_t path_size,
                   bool iteration_allowed);
