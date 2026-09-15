#pragma once
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

bool is_data_utf8(const uint8_t *data, size_t length);
bool is_data_ascii(const uint8_t *data, size_t length);

// Encode raw bytes to lowercase hexadecimal. Returns encoded length or -1.
int encode_hex(const uint8_t *in, size_t in_len, char *out, size_t out_size);

// Encode raw bytes to standard (padded) base64. Returns encoded length or -1.
int encode_base64(const uint8_t *in, size_t in_len, char *out, size_t out_size);

// The characters a host may put on the screen: printable ASCII, less the two the device
// keeps for the text it writes itself. '<' opens the "<empty>" marker, which only means "the
// transaction stated no value here" if no transaction can spell it. '?' is what the device
// draws for a code point it has no glyph for, which only reads as "undrawable" if a host
// cannot send it. Both are absent from the transaction memos observed on chain.
#define TEXT_REPERTOIRE_MIN   0x20
#define TEXT_REPERTOIRE_MAX   0x7E
#define TEXT_RESERVED_MARKER  '<'
#define TEXT_SUBSTITUTE       '?'

// Encode raw bytes as text drawn from the host repertoire, substituting every other code
// point. Requires well-formed UTF-8 and rejects an embedded NUL. Returns the number of
// characters written, which is the code point count, or -1.
int encode_text(const uint8_t *in, size_t in_len, char *out, size_t out_size);