#pragma once

// Argument-path checker.
//
// Reads one packed ARGUMENT_PATH against the IDL type pool currently loaded in
// the idl_pool module, with no transaction data involved. A path this module
// refuses can never name a value, whatever the host sends, so the descriptor
// carrying it is refused when it is ingested instead of being discovered
// mid-walk.
//
// Mirrors spec/device/idl_descriptor.md "Element addressing and iteration" and
// spec/device/tlv_structs.md "Unresolved paths".

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// The ARRAY_* step value that addresses every element instead of one.
#define IDL_PATH_ITERATE_ALL 0xFFFF

// Check `path` (`path_size` bytes, packed as `u8 step_count || steps`) against
// the loaded pool. `iteration_allowed` is true only for a DISPLAY_FIELD value:
// every other use site consumes exactly one value.
//
// Returns 0 when the path could name a value, -1 otherwise.
int idl_path_check(const uint8_t *path, size_t path_size, bool iteration_allowed);
