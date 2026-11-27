#include "include/sol/string_utils.h"
#include "os_print.h"

// Adapted from: https://www.cl.cam.ac.uk/~mgk25/ucs/utf8_check.c
bool is_data_utf8(const uint8_t *data, size_t length) {
    if (!data) {
        return false;
    }
    size_t i = 0;
    while (i < length) {
        if (data[i] < 0x80) {
            /* 0xxxxxxx */
            ++i;
        } else if ((data[i] & 0xe0) == 0xc0) {
            /* 110XXXXx 10xxxxxx */
            if (i + 1 >= length || (data[i + 1] & 0xc0) != 0x80 ||
                (data[i] & 0xfe) == 0xc0) /* overlong? */ {
                return false;
            } else {
                i += 2;
            }
        } else if ((data[i] & 0xf0) == 0xe0) {
            /* 1110XXXX 10Xxxxxx 10xxxxxx */
            if (i + 2 >= length || (data[i + 1] & 0xc0) != 0x80 || (data[i + 2] & 0xc0) != 0x80 ||
                (data[i] == 0xe0 && (data[i + 1] & 0xe0) == 0x80) || /* overlong? */
                (data[i] == 0xed && (data[i + 1] & 0xe0) == 0xa0) || /* surrogate? */
                (data[i] == 0xef && data[i + 1] == 0xbf &&
                 (data[i + 2] & 0xfe) == 0xbe)) /* U+FFFE or U+FFFF? */ {
                return false;
            } else {
                i += 3;
            }
        } else if ((data[i] & 0xf8) == 0xf0) {
            /* 11110XXX 10XXxxxx 10xxxxxx 10xxxxxx */
            if (i + 3 >= length || (data[i + 1] & 0xc0) != 0x80 || (data[i + 2] & 0xc0) != 0x80 ||
                (data[i + 3] & 0xc0) != 0x80 ||
                (data[i] == 0xf0 && (data[i + 1] & 0xf0) == 0x80) || /* overlong? */
                (data[i] == 0xf4 && data[i + 1] > 0x8f) || data[i] > 0xf4) /* > U+10FFFF? */ {
                return false;
            } else {
                i += 4;
            }
        } else {
            return false;
        }
    }
    return true;
}

bool is_data_ascii(const uint8_t *data, size_t length) {
    if (!data) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        // Line feed char is accepted
        if (((data[i] < 0x20 && data[i] != 0x0A) || data[i] > 0x7e)) {
            return false;
        }
    }
    return true;
}

bool is_data_printable_ascii(const uint8_t *data, size_t length) {
    if (data == NULL) {
        PRINTF("is_data_printable_ascii: NULL data\n");
        return false;
    }
    bool printable = true;
    for (size_t i = 0; printable && i < length; ++i) {
        if (data[i] < 0x20 || data[i] > 0x7e) {
            PRINTF("is_data_printable_ascii: byte 0x%02x at %u is not printable\n", data[i], i);
            printable = false;
        }
    }
    return printable;
}

int encode_hex(const uint8_t *in, size_t in_len, char *out, size_t out_size) {
    static const char digits[] = "0123456789abcdef";

    if (out_size == 0 || in_len > (out_size - 1) / 2) {
        PRINTF("encode_hex: output does not fit\n");
        return -1;
    }
    for (size_t i = 0; i < in_len; i++) {
        out[i * 2] = digits[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = digits[in[i] & 0x0F];
    }
    out[in_len * 2] = '\0';
    return (int) (in_len * 2);
}

int encode_base64(const uint8_t *in, size_t in_len, char *out, size_t out_size) {
    static const char
        alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t groups = in_len / 3 + (in_len % 3 != 0);
    size_t o = 0;

    if (out_size == 0 || groups > (out_size - 1) / 4) {
        PRINTF("encode_base64: output does not fit\n");
        return -1;
    }
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t triple = (uint32_t) in[i] << 16;
        size_t remaining = in_len - i;
        if (remaining > 1) {
            triple |= (uint32_t) in[i + 1] << 8;
        }
        if (remaining > 2) {
            triple |= (uint32_t) in[i + 2];
        }
        out[o++] = alphabet[(triple >> 18) & 0x3F];
        out[o++] = alphabet[(triple >> 12) & 0x3F];
        if (remaining > 1) {
            out[o++] = alphabet[(triple >> 6) & 0x3F];
        } else {
            out[o++] = '=';
        }
        if (remaining > 2) {
            out[o++] = alphabet[triple & 0x3F];
        } else {
            out[o++] = '=';
        }
    }
    out[o] = '\0';
    return (int) o;
}

// Byte count of the well-formed UTF-8 sequence starting at `byte`. The caller has already
// run is_data_utf8 over the buffer, so the lead byte alone gives the count.
static size_t utf8_sequence_length(uint8_t byte) {
    if (byte < 0x80) {
        return 1;
    }
    if ((byte & 0xe0) == 0xc0) {
        return 2;
    }
    if ((byte & 0xf0) == 0xe0) {
        return 3;
    }
    PRINTF("utf8_sequence_length: 4-byte lead 0x%02x\n", byte);
    return 4;
}

// Whether the screen has a glyph for this code point and a host may send it.
static bool is_host_text_character(uint8_t byte) {
    if (byte < TEXT_REPERTOIRE_MIN || byte > TEXT_REPERTOIRE_MAX) {
        return false;
    }
    if (byte == TEXT_RESERVED_MARKER || byte == TEXT_SUBSTITUTE) {
        PRINTF("is_host_text_character: 0x%02x is reserved for device-authored text\n", byte);
        return false;
    }
    return true;
}

int encode_text(const uint8_t *in, size_t in_len, char *out, size_t out_size) {
    // One code point of one to four bytes renders as one byte, so the input length bounds
    // the output.
    if (in_len >= out_size) {
        PRINTF("encode_text: output does not fit\n");
        return -1;
    }
    // Substitution reads the input by code point, so the whole buffer must be well-formed
    // UTF-8 before the walk starts. An ASCII value is UTF-8 too.
    if (!is_data_utf8(in, in_len)) {
        PRINTF("encode_text: input is not well-formed UTF-8\n");
        return -1;
    }
    size_t written = 0;
    size_t i = 0;
    while (i < in_len) {
        // A NUL would terminate the C string the screen draws from, hiding every byte the
        // transaction put after it, and no substitute makes that visible again.
        if (in[i] == 0) {
            PRINTF("encode_text: embedded NUL byte\n");
            return -1;
        }
        if (is_host_text_character(in[i])) {
            out[written] = (char) in[i];
        } else {
            // One substitute per code point: the row still says content is there and the
            // device could not draw part of it, where dropping it would say there was none.
            PRINTF("encode_text: substituting code point at byte %u (0x%02x)\n",
                   (unsigned) i,
                   in[i]);
            out[written] = TEXT_SUBSTITUTE;
        }
        written++;
        i += utf8_sequence_length(in[i]);
    }
    out[written] = '\0';
    return (int) written;
}
