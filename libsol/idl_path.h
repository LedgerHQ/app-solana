#pragma once

// Checks a packed ARGUMENT_PATH against the loaded IDL type pool and, below an ENUM step, the
// variant descriptor in the enum-variant cache. No transaction data is involved. A refused path
// can never name a value, so its descriptor is refused at ingest instead of during the walk.
//
// Mirrors spec/device/idl_descriptor.md "Element addressing and iteration" and
// spec/device/tlv_structs.md "Unresolved paths".

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sol/pubkey.h"

// The ARRAY_* step value that addresses every element instead of one.
#define IDL_PATH_ITERATE_ALL 0xFFFF

// Check `path` (`path_size` bytes, packed as `u8 step_count || steps`) against the loaded pool.
// `program_id` keys the enum-variant cache lookup. `iteration_allowed` is true only for a
// DISPLAY_FIELD value, because every other use site takes exactly one value. A variant missing
// from the cache stops the check: the host sends only the variants a transaction uses, and the
// walk checks the steps below it. Returns 0 when the path could name a value, -1 otherwise.
int idl_path_check(const uint8_t program_id[PUBKEY_SIZE],
                   const uint8_t *path,
                   size_t path_size,
                   bool iteration_allowed);
