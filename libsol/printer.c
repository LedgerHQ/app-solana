#include <string.h>
#include <limits.h>
#include "rfc3339.h"
#include "app_mem_utils.h"
#include "sol/printer.h"
#include "util.h"

// max amount is max uint64 scaled down: "18446744073.709551615"
#define AMOUNT_MAX_SIZE 22

static int print_token_amount_internal(uint64_t amount,
                                       const char *const asset,
                                       uint8_t decimals,
                                       char *out,
                                       const size_t out_length) {
    // The guard keeps the cast below value preserving
    BAIL_IF(out_length > INT_MAX);
    // One digit and the NUL are the smallest output this can write
    BAIL_IF(out_length < 2);
    uint64_t dVal = amount;
    const int outlen = (int) out_length;
    int i = 0;
    int min_chars = decimals + 1;

    if (i < (outlen - 1)) {
        do {
            if (i == decimals) {
                out[i] = '.';
                i += 1;
                BAIL_IF(i >= outlen);
            }
            out[i] = (dVal % 10) + '0';
            dVal /= 10;
            i += 1;
        } while ((dVal > 0 || i < min_chars) && i < outlen);
    }
    BAIL_IF(i >= outlen);
    // Reverse order
    int j, k;
    for (j = 0, k = i - 1; j < k; j++, k--) {
        char tmp = out[j];
        out[j] = out[k];
        out[k] = tmp;
    }
    // Strip trailing 0s
    for (i -= 1; i > 0; i--) {
        if (out[i] != '0') break;
    }
    i += 1;

    // Strip trailing .
    if (out[i - 1] == '.') i -= 1;

    if (asset) {
        const int asset_length = strlen(asset);
        // Check buffer has space
        BAIL_IF((i + 1 + asset_length + 1) > outlen);
        // Qualify amount
        out[i++] = ' ';
        strncpy(out + i, asset, asset_length + 1);
    } else {
        out[i] = '\0';
    }

    return 0;
}

int print_token_amount(uint64_t amount,
                       const char *const asset,
                       uint8_t decimals,
                       char *out,
                       const size_t out_length) {
    int status = print_token_amount_internal(amount, asset, decimals, out, out_length);
    // The digits are written before the overflow is found, so the output holds no terminator
    if (status != 0 && out_length > 0) {
        PRINTF("Erasing the partially printed token amount\n");
        memset(out, 0, out_length);
    }
    return status;
}

static int print_signed_token_amount_internal(int64_t amount,
                                              const char *const asset,
                                              uint8_t decimals,
                                              char *out,
                                              size_t out_length) {
    BAIL_IF(out_length < 1);
    uint64_t magnitude = (uint64_t) amount;
    if (amount < 0) {
        // Negating INT64_MIN overflows the signed domain, so the two's complement is taken in
        // the unsigned one, where the magnitude is representable.
        magnitude = (magnitude ^ 0xffffffffffffffff) + 1;
        out[0] = '-';
        out++;
        out_length--;
    }
    return print_token_amount_internal(magnitude, asset, decimals, out, out_length);
}

int print_signed_token_amount(int64_t amount,
                              const char *const asset,
                              uint8_t decimals,
                              char *out,
                              size_t out_length) {
    int status = print_signed_token_amount_internal(amount, asset, decimals, out, out_length);
    // The sign is written apart from the magnitude, so the whole buffer is erased here
    if (status != 0 && out_length > 0) {
        PRINTF("Erasing the partially printed signed token amount\n");
        memset(out, 0, out_length);
    }
    return status;
}

int print_amount(uint64_t amount, char *out, size_t out_length) {
    return print_token_amount(amount, "SOL", SOL_DECIMALS, out, out_length);
}

int print_sized_string(const SizedString *string, char *out, size_t out_length) {
    if (out_length == 0) {
        PRINTF("print_sized_string called with an empty output buffer\n");
        return -1;
    }
    size_t len = MIN(out_length, string->length);
    strncpy(out, string->string, len);
    if (string->length < out_length) {
        out[string->length] = '\0';
        return 0;
    } else {
        PRINTF("Truncating sized string of length %llu\n", string->length);
        out[--out_length] = '\0';
        if (out_length != 0) {
            /* signal truncation */
            out[out_length - 1] = '~';
        }
        return 1;
    }
}

int print_string(const char *in, char *out, size_t out_length) {
    if (out_length == 0) {
        PRINTF("print_string called with an empty output buffer\n");
        return -1;
    }
    strncpy(out, in, out_length);
    int rc = (out[--out_length] != '\0');
    if (rc) {
        PRINTF("Truncating string to %u characters\n", out_length);
        /* ensure the output is NUL terminated */
        out[out_length] = '\0';
        if (out_length != 0) {
            /* signal truncation */
            out[out_length - 1] = '~';
        }
    }
    return rc;
}

// Writes "<title> <index>", the title of an item that belongs to a numbered list
int print_indexed_title(const char *title, uint8_t index, char *out, size_t out_length) {
    // The number is built apart so nothing is written to the output before it is known to fit
    char index_string[4];  // "255" + NUL
    BAIL_IF(print_u64(index, index_string, sizeof(index_string)));

    size_t title_length = strlen(title);
    size_t index_length = strlen(index_string);
    if (title_length + 1 + index_length + 1 > out_length) {
        PRINTF("Indexed title does not fit in the output buffer\n");
        return 1;
    }

    memmove(out, title, title_length);
    out[title_length] = ' ';
    memmove(out + title_length + 1, index_string, index_length + 1);
    return 0;
}

int print_summary(const char *in,
                  char *out,
                  size_t out_length,
                  size_t left_length,
                  size_t right_length) {
    // Subtractions keep the capacity check free of wrap: both ends, "..", and the NUL must fit
    if (left_length >= out_length || right_length >= out_length - left_length ||
        out_length - left_length - right_length <= 2) {
        PRINTF("Summary ends %u and %u do not fit in %u bytes\n",
               left_length,
               right_length,
               out_length);
        return 1;
    }
    size_t in_length = strlen(in);
    PRINTF("in_length=%u\n", in_length);
    if ((in_length + 1) > out_length) {
        PRINTF("Shortening the input to its two ends\n");
        memcpy(out, in, left_length);
        out[left_length] = '.';
        out[left_length + 1] = '.';
        memcpy(out + left_length + 2, in + in_length - right_length, right_length);
        out[left_length + right_length + 2] = '\0';
    } else {
        PRINTF("Copying the input in full\n");
        BAIL_IF(print_string(in, out, out_length));
    }

    return 0;
}

// Longest input encoded without pool memory. Every caller but a display descriptor passes 32.
#define BASE58_STACK_INPUT_MAX 32

static const char BASE58_ALPHABET[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C',
                                       'D', 'E', 'F', 'G', 'H', 'J', 'K', 'L', 'M', 'N', 'P', 'Q',
                                       'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c',
                                       'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'm', 'n', 'o', 'p',
                                       'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z'};

// Base58 digits of `length` input bytes, NUL-terminated into `out`. `tmp` needs `length` bytes
// of scratch, `buffer` needs `2 * length`. Returns -1 when the digits do not fit `maxoutlen`.
static int base58_digits(const void *in,
                         size_t length,
                         char *out,
                         size_t maxoutlen,
                         uint8_t *tmp,
                         uint8_t *buffer) {
    // Digits fill `buffer` backwards from the end, under 1.37 per input byte.
    size_t j = 2 * length;
    size_t zero_count = 0;
    size_t start_at;

    // memmove is undefined for a NULL source, which an empty value passes.
    if (length > 0) {
        memmove(tmp, in, length);
    }
    // Leading zero bytes divide away, so they are re-emitted as '1' digits below.
    while ((zero_count < length) && (tmp[zero_count] == 0)) {
        ++zero_count;
    }
    start_at = zero_count;
    // Repeated division of the whole remaining value by 58, least significant digit first.
    while (start_at < length) {
        uint16_t remainder = 0;
        size_t div_loop;
        for (div_loop = start_at; div_loop < length; div_loop++) {
            uint16_t digit256 = (uint16_t) (tmp[div_loop] & 0xff);
            uint16_t tmp_div = remainder * 256 + digit256;
            tmp[div_loop] = (uint8_t) (tmp_div / 58);
            remainder = (tmp_div % 58);
        }
        if (tmp[start_at] == 0) {
            ++start_at;
        }
        buffer[--j] = (uint8_t) BASE58_ALPHABET[remainder];
    }
    while ((j < (2 * length)) && (buffer[j] == BASE58_ALPHABET[0])) {
        ++j;
    }
    while (zero_count-- > 0) {
        buffer[--j] = BASE58_ALPHABET[0];
    }

    size_t digit_count = 2 * length - j;
    if (maxoutlen < digit_count + 1) {
        PRINTF("base58_digits: %u digits do not fit in %u bytes\n",
               (unsigned) digit_count,
               (unsigned) maxoutlen);
        return -1;
    }
    memmove(out, (buffer + j), digit_count);
    out[digit_count] = '\0';
    return 0;
}

int encode_base58(const void *in, size_t length, char *out, size_t maxoutlen) {
    int status;

    // The scratch is 3 * length, which wraps for a length near SIZE_MAX.
    if (length > SIZE_MAX / 3) {
        PRINTF("encode_base58: length %u overflows the scratch size\n", (unsigned) length);
        return -1;
    }
    // Base58 never spells fewer digits than input bytes, so refuse before taking any scratch.
    if (maxoutlen < length + 1) {
        PRINTF("encode_base58: %u bytes never fit an output of %u bytes\n",
               (unsigned) length,
               (unsigned) maxoutlen);
        return -1;
    }

    // Swap entry points run without an initialized allocator, so the 32-byte callers must stay
    // on the stack.
    if (length <= BASE58_STACK_INPUT_MAX) {
        uint8_t tmp[BASE58_STACK_INPUT_MAX];
        uint8_t buffer[2 * BASE58_STACK_INPUT_MAX];
        status = base58_digits(in, length, out, maxoutlen, tmp, buffer);
    } else {
        // A descriptor can ask for base58 over any length, so a longer input takes pool
        // scratch. No scratch byte is read before it is written, so it needs no zeroing.
        uint8_t *scratch = APP_MEM_ALLOC(3 * length);
        if (scratch == NULL) {
            PRINTF("encode_base58: scratch allocation of %u bytes failed\n",
                   (unsigned) (3 * length));
            status = -1;
        } else {
            status = base58_digits(in, length, out, maxoutlen, scratch, scratch + length);
            APP_MEM_FREE_AND_NULL((void **) &scratch);
        }
    }
    if (status != 0) {
        PRINTF("encode_base58: encoding %u bytes failed\n", (unsigned) length);
    }
    return status;
}

int print_i64(int64_t i64, char *out, size_t out_length) {
    BAIL_IF(out_length < 1);
    uint64_t u64 = (uint64_t) i64;
    if (i64 < 0) {
        out[0] = '-';
        out++;
        out_length--;
        u64 = (u64 ^ 0xffffffffffffffff) + 1;
    }
    return print_u64(u64, out, out_length);
}

int print_u64(uint64_t u64, char *out, size_t out_length) {
    BAIL_IF(out_length > INT_MAX);
    uint64_t dVal = u64;
    int outlen = (int) out_length;
    int i = 0;
    int j = 0;

    if (i < (outlen - 1)) {
        do {
            if (dVal > 0) {
                out[i] = (dVal % 10) + '0';
                dVal /= 10;
            } else {
                out[i] = '0';
            }
            i++;
        } while (dVal > 0 && i < outlen);
    }

    BAIL_IF(i >= outlen);

    out[i--] = '\0';

    for (; j < i; j++, i--) {
        int tmp = out[j];
        out[j] = out[i];
        out[i] = tmp;
    }

    return 0;
}

// Divide a little-endian array of `count` uint32_t limbs by 10 in place and
// return the remainder. Used to render a 128-bit value one decimal digit at a
// time without a native 128-bit integer type.
static uint32_t divmod10_u32(uint32_t *limbs, size_t count) {
    uint64_t remainder = 0;
    for (size_t i = count; i-- > 0;) {
        uint64_t current = (remainder << 32) | limbs[i];
        limbs[i] = (uint32_t) (current / 10);
        remainder = current % 10;
    }
    return (uint32_t) remainder;
}

int print_u128(const uint8_t value[16], char *out, size_t out_length) {
    uint32_t limbs[4];
    for (size_t i = 0; i < 4; i++) {
        limbs[i] = (uint32_t) value[i * 4] | ((uint32_t) value[i * 4 + 1] << 8) |
                   ((uint32_t) value[i * 4 + 2] << 16) | ((uint32_t) value[i * 4 + 3] << 24);
    }
    // Max u128 is 39 decimal digits.
    char digits[39];
    int count = 0;
    if ((limbs[0] | limbs[1] | limbs[2] | limbs[3]) == 0) {
        digits[count++] = '0';
    } else {
        while ((limbs[0] | limbs[1] | limbs[2] | limbs[3]) != 0) {
            digits[count++] = (char) ('0' + divmod10_u32(limbs, 4));
        }
    }
    BAIL_IF((size_t) count + 1 > out_length);
    // Digits were produced least-significant first, so reverse into the output.
    for (int i = 0; i < count; i++) {
        out[i] = digits[count - 1 - i];
    }
    out[count] = '\0';
    return 0;
}

int print_i128(const uint8_t value[16], char *out, size_t out_length) {
    if ((value[15] & 0x80) == 0) {
        return print_u128(value, out, out_length);
    } else {
        // Negative: render '-' then the two's-complement magnitude (~value + 1).
        uint8_t magnitude[16];
        uint16_t carry = 1;
        for (size_t i = 0; i < 16; i++) {
            uint16_t sum = (uint16_t) ((uint8_t) ~value[i]) + carry;
            magnitude[i] = (uint8_t) (sum & 0xFF);
            carry = sum >> 8;
        }
        BAIL_IF(out_length < 1);
        out[0] = '-';
        return print_u128(magnitude, out + 1, out_length - 1);
    }
}

int print_timestamp(int64_t timestamp, char *out, size_t out_length) {
    return rfc3339_format(out, out_length, timestamp);
}

// Validate that numeric part of an amount string contains only digits and at most one dot.
// Returns the position of the dot (or num_len if no dot).
// Returns -1 on validation error.
static int validate_numeric_part(const char *str, size_t num_len) {
    int dot_pos = (int) num_len;
    bool has_dot = false;

    if (num_len == 0) {
        PRINTF("validate_numeric_part: empty numeric part\n");
        return -1;
    }

    for (size_t i = 0; i < num_len; i++) {
        if (str[i] == '.') {
            if (has_dot) {
                PRINTF("validate_numeric_part: multiple dots\n");
                return -1;
            }
            if (i == 0) {
                PRINTF("validate_numeric_part: leading dot\n");
                return -1;
            }
            if (i == num_len - 1) {
                PRINTF("validate_numeric_part: trailing dot\n");
                return -1;
            }
            dot_pos = (int) i;
            has_dot = true;
        } else if (str[i] < '0' || str[i] > '9') {
            PRINTF("validate_numeric_part: invalid char '%c'\n", str[i]);
            return -1;
        }
    }

    return dot_pos;
}

bool amount_as_string_is_greater_or_equal(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        PRINTF("amount_as_string_is_greater_or_equal: NULL input\n");
        return false;
    }

    // Find space separating numeric part from ticker
    const char *a_space = strchr(a, ' ');
    const char *b_space = strchr(b, ' ');

    if (a_space == NULL || b_space == NULL) {
        PRINTF("amount_as_string_is_greater_or_equal: missing ticker (no space found)\n");
        return false;
    }

    // Check tickers are not empty
    const char *a_ticker = a_space + 1;
    const char *b_ticker = b_space + 1;
    if (*a_ticker == '\0' || *b_ticker == '\0') {
        PRINTF("amount_as_string_is_greater_or_equal: empty ticker\n");
        return false;
    }

    // Check tickers match
    if (strcmp(a_ticker, b_ticker) != 0) {
        PRINTF("amount_as_string_is_greater_or_equal: ticker mismatch '%s' vs '%s'\n",
               a_ticker,
               b_ticker);
        return false;
    }

    // Numeric part lengths
    size_t a_num_len = (size_t) (a_space - a);
    size_t b_num_len = (size_t) (b_space - b);

    PRINTF("amount_as_string_is_greater_or_equal: comparing '%.*s' vs '%.*s' (%s)\n",
           (int) a_num_len,
           a,
           (int) b_num_len,
           b,
           a_ticker);

    // Validate numeric parts
    int a_dot = validate_numeric_part(a, a_num_len);
    int b_dot = validate_numeric_part(b, b_num_len);
    if (a_dot < 0 || b_dot < 0) {
        return false;
    }

    // Compare integer part lengths: more digits means larger number
    if (a_dot != b_dot) {
        PRINTF("amount_as_string_is_greater_or_equal: integer part lengths differ: %d vs %d\n",
               a_dot,
               b_dot);
        return (a_dot > b_dot);
    }

    // Same integer part length: compare integer digits
    for (int i = 0; i < a_dot; i++) {
        if (a[i] != b[i]) {
            PRINTF("amount_as_string_is_greater_or_equal: digit diff at pos %d: '%c' vs '%c'\n",
                   i,
                   a[i],
                   b[i]);
            return (a[i] > b[i]);
        }
    }

    // Integer parts are equal, compare fractional parts
    bool a_has_frac = ((size_t) a_dot < a_num_len);
    bool b_has_frac = ((size_t) b_dot < b_num_len);
    size_t a_frac_start = a_has_frac ? (size_t) a_dot + 1 : a_num_len;
    size_t b_frac_start = b_has_frac ? (size_t) b_dot + 1 : b_num_len;
    size_t a_frac_len = a_has_frac ? a_num_len - (size_t) a_dot - 1 : 0;
    size_t b_frac_len = b_has_frac ? b_num_len - (size_t) b_dot - 1 : 0;
    size_t max_frac = (a_frac_len > b_frac_len) ? a_frac_len : b_frac_len;

    for (size_t i = 0; i < max_frac; i++) {
        // Assume a character is '0' if it's past the end of the fractional part, "1.5" == "1.50"
        char ca = (i < a_frac_len) ? a[a_frac_start + i] : '0';
        char cb = (i < b_frac_len) ? b[b_frac_start + i] : '0';
        if (ca != cb) {
            PRINTF("amount_as_string_is_greater_or_equal: frac diff at pos %u: '%c' vs '%c'\n",
                   i,
                   ca,
                   cb);
            return (ca > cb);
        }
    }

    PRINTF("amount_as_string_is_greater_or_equal: values are equal\n");
    return true;
}
