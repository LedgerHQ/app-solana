#pragma once
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

bool is_data_utf8(const uint8_t *data, size_t length);
bool is_data_ascii(const uint8_t *data, size_t length);
// Accepts 0x20 to 0x7E only
bool is_data_printable_ascii(const uint8_t *data, size_t length);

// Encode raw bytes to lowercase hexadecimal. Returns encoded length or -1.
int encode_hex(const uint8_t *in, size_t in_len, char *out, size_t out_size);

// Encode raw bytes to standard (padded) base64. Returns encoded length or -1.
int encode_base64(const uint8_t *in, size_t in_len, char *out, size_t out_size);

// Printable ASCII range that a host can show, less two characters that only the device writes.
// These two characters in host text become TEXT_SUBSTITUTE, so a host cannot imitate device text.
// Both are absent from the transaction memos observed on chain.
#define TEXT_REPERTOIRE_MIN  0x20
#define TEXT_REPERTOIRE_MAX  0x7E
#define TEXT_RESERVED_MARKER '<'  // starts the "<empty>" marker
#define TEXT_SUBSTITUTE      '?'  // replaces each code point that a host cannot show

// Encode raw bytes as text drawn from the host repertoire, substituting every other code
// point. Requires well-formed UTF-8 and rejects an embedded NUL. Returns the number of
// characters written, which is the code point count, or -1.
int encode_text(const uint8_t *in, size_t in_len, char *out, size_t out_size);