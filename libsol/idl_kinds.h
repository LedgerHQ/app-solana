#pragma once

// IDL type-pool kind codes (spec/device/idl_descriptor.md "Type-pool kinds"), carried in the
// leading byte of each IDL_TYPE_POOL entry and in the inline *_kind markers of INSTRUCTION_INFO.
// Descriptor metadata (sizes, counts) is big-endian.
// Numbers in the instruction data are little-endian.

#include <stdint.h>

// --- Numeric primitives ------------------------------------------------------
enum idl_kind {
    IDL_KIND_U8 = 0x01,
    IDL_KIND_U16 = 0x02,
    IDL_KIND_U32 = 0x03,
    IDL_KIND_U64 = 0x04,
    IDL_KIND_U128 = 0x05,
    IDL_KIND_I8 = 0x06,
    IDL_KIND_I16 = 0x07,
    IDL_KIND_I32 = 0x08,
    IDL_KIND_I64 = 0x09,
    IDL_KIND_I128 = 0x0A,
    IDL_KIND_F32 = 0x0B,
    IDL_KIND_F64 = 0x0C,
    IDL_KIND_SHORT_U16 = 0x0D,
    IDL_KIND_BOOL_U8 = 0x0E,
    IDL_KIND_BOOL_U16 = 0x0F,
    IDL_KIND_BOOL_U32 = 0x10,

    // --- Fixed / variable byte leaves ----------------------------------------
    IDL_KIND_PUBKEY_32 = 0x11,
    IDL_KIND_BYTES_FIXED = 0x12,
    IDL_KIND_STRING_FIXED = 0x13,
    IDL_KIND_STRING_PREFIXED = 0x14,
    IDL_KIND_BYTES_REMAINDER = 0x15,

    // --- Aggregates / composites ---------------------------------------------
    IDL_KIND_STRUCT = 0x20,
    IDL_KIND_TUPLE = 0x21,
    IDL_KIND_OPTION_DYNAMIC = 0x22,
    IDL_KIND_OPTION_FIXED = 0x23,
    IDL_KIND_OPTION_ZEROABLE = 0x24,
    IDL_KIND_ARRAY_FIXED = 0x25,
    IDL_KIND_ARRAY_PREFIXED = 0x26,
    IDL_KIND_ARRAY_REMAINDER = 0x27,
    IDL_KIND_ENUM = 0x28,
    IDL_KIND_HIDDEN_PREFIX = 0x29,
    IDL_KIND_HIDDEN_SUFFIX = 0x2A,
    IDL_KIND_OPTION_REMAINDER = 0x2B,
};

// --- String encodings (STRING_FIXED / STRING_PREFIXED `encoding` arg) --------
enum idl_encoding {
    IDL_ENCODING_UTF8 = 0x00,
    IDL_ENCODING_BASE16 = 0x01,
};

// --- Integer kinds -----------------------------------------------------------

#include <stddef.h>

// Byte width of an unsigned-integer IDL kind of at most 64 bits, the kinds an amount is read
// from. Returns 0, -1 when the kind is not one.
int idl_unsigned_kind_width(uint8_t kind, size_t *out_width);

// Read a little-endian unsigned integer of `kind` from the first bytes of `bytes`. Returns 0, -1
// when the kind is not an unsigned integer of at most 64 bits or `size` is too small for it.
int idl_decode_unsigned_le(const uint8_t *bytes, size_t size, uint8_t kind, uint64_t *out);

// Read a Solana ShortU16 varint from the start of `bytes`. Returns 0 with the value and the
// number of bytes it took, -1 when `size` ends before the varint does.
int idl_decode_short_u16(const uint8_t *bytes,
                         size_t size,
                         uint64_t *out_value,
                         size_t *out_consumed);

// Read an integer of any integer `kind`, a ShortU16 varint included, whose value is 0 to
// UINT8_MAX, such as a token scale. Returns 0, -1 when the kind is not an integer, `size` is too
// small for it, or the value is out of range.
int idl_decode_integer_le_u8(const uint8_t *bytes, size_t size, uint8_t kind, uint8_t *out);

// Read a descriptor CONSTANT, an unsigned little-endian integer whose byte count is its width,
// whose value is 0 to UINT8_MAX. Returns 0, -1 otherwise.
int idl_decode_constant_le_u8(const uint8_t *payload, size_t size, uint8_t *out);

// --- Argument-path step properties -------------------------------------------
//
// An argument-path step carries no length tag: its width comes from the kind of the parent
// it steps through. These lookups are the single place that states the step table of
// spec/device/idl_descriptor.md, so the walker and the path checker cannot read one path
// differently.

#include <stdbool.h>

// Byte width of one argument-path step under `parent_kind`. `disc_kind` is read for an
// ENUM parent only and ignored otherwise. Returns 0 for a parent kind that contributes no
// step, and for an ENUM whose discriminator kind cannot carry one.
size_t idl_kind_step_width(uint8_t parent_kind, uint8_t disc_kind);

// Whether the walk emits a value for `kind`, which is what an argument path must end on.
bool idl_kind_emits_value(uint8_t kind);

// Whether a container of `kind` decides for itself how much it holds, so a path below one
// that reached no leaf is an absence rather than a descriptor/data disagreement.
bool idl_kind_decides_own_contents(uint8_t kind);

// Whether the element count of an array of `kind` comes from the transaction rather than
// from the descriptor.
bool idl_kind_is_host_counted_array(uint8_t kind);

// Whether `kind` is one of the three array kinds.
bool idl_kind_is_array(uint8_t kind);

// The unsigned-integer IDL kind occupying a given byte width, for a number carried
// without a kind of its own. Returns 0, -1 when no kind has that width.
int idl_unsigned_kind_for_width(size_t width, uint8_t *out_kind);
