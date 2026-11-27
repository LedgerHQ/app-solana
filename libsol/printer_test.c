#include "printer.c"
#include "test_utils.h"
#include "app_mem_utils.h"
#include <assert.h>
#include <stdio.h>

void test_print_amount() {
    char printed[24];

    print_amount(0, printed, sizeof(printed));
    assert_string_equal(printed, "0 SOL");
    print_amount(1, printed, sizeof(printed));
    assert_string_equal(printed, "0.000000001 SOL");
    print_amount(1000000000, printed, sizeof(printed));
    assert_string_equal(printed, "1 SOL");
    print_amount(10000000000000001, printed, sizeof(printed));
    assert_string_equal(printed, "10000000.000000001 SOL");
    print_amount(10000000001, printed, sizeof(printed));
    assert_string_equal(printed, "10.000000001 SOL");
    print_amount(10000000100000000, printed, sizeof(printed));
    assert_string_equal(printed, "10000000.1 SOL");
}

void test_print_token_amount() {
    char printed[26];

    print_token_amount(0, "TST", 0, printed, sizeof(printed));
    assert_string_equal(printed, "0 TST");
    print_token_amount(0, "TST", 10, printed, sizeof(printed));
    assert_string_equal(printed, "0 TST");
    print_token_amount(0, "TST", 19, printed, sizeof(printed));
    assert_string_equal(printed, "0 TST");
    print_token_amount(1, "TST", 0, printed, sizeof(printed));
    assert_string_equal(printed, "1 TST");
    print_token_amount(1, "TST", 10, printed, sizeof(printed));
    assert_string_equal(printed, "0.0000000001 TST");
    print_token_amount(1, "TST", 19, printed, sizeof(printed));
    assert_string_equal(printed, "0.0000000000000000001 TST");
    print_token_amount(10000000000000000000ULL, "TST", 19, printed, sizeof(printed));
    assert_string_equal(printed, "1 TST");
    print_token_amount(UINT64_MAX, "TST", 19, printed, sizeof(printed));
    assert_string_equal(printed, "1.8446744073709551615 TST");
    print_token_amount(UINT64_MAX, "TST", 10, printed, sizeof(printed));
    assert_string_equal(printed, "1844674407.3709551615 TST");
    print_token_amount(UINT64_MAX, "TST", 1, printed, sizeof(printed));
    assert_string_equal(printed, "1844674407370955161.5 TST");
    print_token_amount(UINT64_MAX, "TST", 0, printed, sizeof(printed));
    assert_string_equal(printed, "18446744073709551615 TST");
}

void test_print_token_amount_failure_terminates() {
    char printed[26];

    // The scaling zeroes alone fill the buffer, so the overflow is found after every byte is
    // written
    memset(printed, 'A', sizeof(printed));
    assert(print_token_amount(1, "TST", 255, printed, sizeof(printed)) != 0);
    assert_string_equal(printed, "");

    memset(printed, 'A', sizeof(printed));
    assert(print_token_amount(UINT64_MAX, "TOO_LONG_SYMBOL", 0, printed, sizeof(printed)) != 0);
    assert_string_equal(printed, "");

    // A one byte buffer holds no digit, and the byte before the output must stay untouched
    char guarded[2] = {'.', 'A'};
    assert(print_token_amount(0, NULL, 0, guarded + 1, 1) != 0);
    assert(guarded[0] == '.');
    assert_string_equal(guarded + 1, "");
}

void test_print_signed_token_amount() {
    char printed[26];

    assert(print_signed_token_amount(0, "TST", 0, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "0 TST");
    assert(print_signed_token_amount(1250, "%", 2, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "12.5 %");
    assert(print_signed_token_amount(-1250, "%", 2, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "-12.5 %");
    assert(print_signed_token_amount(-1, NULL, 0, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "-1");
    assert(print_signed_token_amount(-1, NULL, 10, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "-0.0000000001");
    assert(print_signed_token_amount(INT64_MAX, NULL, 0, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "9223372036854775807");
    // The most negative i64 has no positive counterpart, so its magnitude must still print.
    assert(print_signed_token_amount(INT64_MIN, NULL, 0, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "-9223372036854775808");
    assert(print_signed_token_amount(INT64_MIN, NULL, 9, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "-9223372036.854775808");

    // The sign takes one byte of the buffer: what fits unsigned can overflow signed.
    assert(print_signed_token_amount(INT64_MIN, NULL, 0, printed, 21) == 1);
    assert(print_signed_token_amount(0, NULL, 0, printed, 0) == 1);
    assert(print_signed_token_amount(-1, NULL, 0, printed, 2) == 1);
}

void test_print_signed_token_amount_failure_terminates() {
    char printed[26];

    memset(printed, 'A', sizeof(printed));
    assert(print_signed_token_amount(-1, NULL, 255, printed, sizeof(printed)) != 0);
    assert_string_equal(printed, "");

    // The sign is written before the magnitude, so a failure must also erase it
    memset(printed, 'A', sizeof(printed));
    assert(print_signed_token_amount(INT64_MIN, NULL, 0, printed, 21) != 0);
    assert_string_equal(printed, "");
}

void test_print_sized_string() {
    char buf[5];
    const char test[] = {0x74, 0x65, 0x73, 0x74};
    SizedString string = {sizeof(test), test};

    assert(print_sized_string(&string, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "test");

    // A string without room for its terminator is refused and nothing is written
    memset(buf, 'X', sizeof(buf));
    assert(print_sized_string(&string, buf, 4) == -1);
    assert(print_sized_string(&string, buf, 1) == -1);
    assert(memcmp(buf, "XXXXX", sizeof(buf)) == 0);

    char guard[4] = "AAA";
    assert(print_sized_string(&string, guard + 2, 0) == -1);
    assert_string_equal(guard, "AAA");

    // The length delimits the string, a NUL byte inside it does not stop the copy
    const char embedded_nul[] = {0x74, 0x00, 0x73, 0x74};
    SizedString with_nul = {sizeof(embedded_nul), embedded_nul};
    memset(buf, 'X', sizeof(buf));
    assert(print_sized_string(&with_nul, buf, sizeof(buf)) == 0);
    assert(memcmp(buf, embedded_nul, sizeof(embedded_nul)) == 0);
    assert(buf[sizeof(embedded_nul)] == '\0');
}

void test_print_string() {
    char buf[5];

    assert(print_string("fits", buf, sizeof(buf)) == 0);
    assert_string_equal("fits", buf);
    assert(print_string("too long", buf, sizeof(buf)) == 1);
    assert_string_equal("too~", buf);
    assert(print_string("too_long", buf, 2) == 1);
    assert_string_equal("~", buf);
    assert(print_string("too_long", buf, 1) == 1);
    assert_string_equal("", buf);

    char guard[4] = "AAA";
    assert(print_string("too_long", guard + 2, 0) == -1);
    assert_string_equal(guard, "AAA");
}

void test_print_indexed_title() {
    char buf[TITLE_SIZE];

    assert(print_indexed_title("Signer", 1, buf, sizeof(buf)) == 0);
    assert_string_equal("Signer 1", buf);
    assert(print_indexed_title("Signer", 11, buf, sizeof(buf)) == 0);
    assert_string_equal("Signer 11", buf);
    assert(print_indexed_title("Signer", 255, buf, sizeof(buf)) == 0);
    assert_string_equal("Signer 255", buf);

    // "Signer 1" plus the NUL is the smallest buffer that holds the result
    assert(print_indexed_title("Signer", 1, buf, 9) == 0);
    assert_string_equal("Signer 1", buf);
    assert(print_indexed_title("Signer", 1, buf, 8) == 1);
    assert(print_indexed_title("Signer", 11, buf, 9) == 1);
}

void test_print_summary() {
    char summary[27];
    const char *long_input = "GADFVW3UXVKDOU626XUPYDJU2BFCGFJHQ6SREYOZ6IJV4XSHOALEQN2I";
    assert(print_summary(long_input, summary, sizeof(summary), 12, 12) == 0);
    assert_string_equal(summary, "GADFVW3UXVKD..4XSHOALEQN2I");
    assert(print_summary(long_input, summary, sizeof(summary), 6, 6) == 0);
    assert_string_equal(summary, "GADFVW..LEQN2I");

    const char *test_fits = "short enough";
    assert(print_summary(test_fits, summary, sizeof(summary), 12, 12) == 0);
    assert_string_equal(summary, test_fits);

    assert(print_summary("buffer too small", NULL, 0, 12, 12) == 1);

    assert(print_summary(long_input, summary, sizeof(summary), SIZE_MAX - 1, 0) == 1);
    assert(print_summary(long_input, summary, sizeof(summary), 0, SIZE_MAX) == 1);
    assert(print_summary(long_input, summary, 26, 12, 12) == 1);
}

void test_print_i64() {
    char buf[21];
    assert(print_i64(INT64_MIN, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "-9223372036854775808");
    assert(print_i64(INT64_MAX, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "9223372036854775807");
    assert(print_i64(0, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "0");
    assert(print_i64(-1, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "-1");
}

void test_print_u64() {
#define U64_MAX_STR (20 + 1)  // strlen("18446744073709551615") + NUL
    char out[U64_MAX_STR];

    assert(print_u64(0, out, sizeof(out)) == 0);
    assert_string_equal(out, "0");
    assert(print_u64(UINT64_MAX, out, sizeof(out)) == 0);
    assert_string_equal(out, "18446744073709551615");

    assert(print_u64(UINT64_MAX, out, sizeof(out) - 1) == 1);
    assert(print_u64(0, NULL, 0) == 1);
}

void test_print_u128() {
    char buf[64];

    uint8_t zero[16] = {0};
    assert(print_u128(zero, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "0");

    // 2^64 = 18446744073709551616 (byte 8 set).
    uint8_t two_pow_64[16] = {0};
    two_pow_64[8] = 1;
    assert(print_u128(two_pow_64, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "18446744073709551616");

    // Max u128: all bytes 0xFF, 39 digits.
    uint8_t max[16];
    memset(max, 0xFF, sizeof(max));
    assert(print_u128(max, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "340282366920938463463374607431768211455");

    // Refuse when the buffer cannot hold the digits plus NUL.
    assert(print_u128(max, buf, 39) == 1);
}

void test_print_i128() {
    char buf[64];

    uint8_t zero[16] = {0};
    assert(print_i128(zero, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "0");

    // -1: all bytes 0xFF.
    uint8_t minus_one[16];
    memset(minus_one, 0xFF, sizeof(minus_one));
    assert(print_i128(minus_one, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "-1");

    // Max i128 = 2^127 - 1.
    uint8_t max[16];
    memset(max, 0xFF, sizeof(max));
    max[15] = 0x7F;
    assert(print_i128(max, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "170141183460469231731687303715884105727");

    // Min i128 = -2^127.
    uint8_t min[16] = {0};
    min[15] = 0x80;
    assert(print_i128(min, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "-170141183460469231731687303715884105728");

    // -(2^64): low 8 bytes zero, high 8 bytes 0xFF.
    uint8_t neg_two_pow_64[16];
    memset(neg_two_pow_64, 0x00, 8);
    memset(neg_two_pow_64 + 8, 0xFF, 8);
    assert(print_i128(neg_two_pow_64, buf, sizeof(buf)) == 0);
    assert_string_equal(buf, "-18446744073709551616");
}

void test_print_timestamp() {
#define RFC3339_MAX (4 + 1 + 2 + 1 + 2 + 1 + 2 + 1 + 2 + 1 + 2 + 1)
    char out[RFC3339_MAX];
    int64_t unix_epoch = 0;
    const char *expect_unix_epoch = "1970-01-01 00:00:00";

    assert(print_timestamp(unix_epoch, out, sizeof(out)) == 0);
    assert_string_equal(out, expect_unix_epoch);

    int64_t now = 1588374349;
    const char *expect_now = "2020-05-01 23:05:49";

    assert(print_timestamp(now, out, sizeof(out)) == 0);
    assert_string_equal(out, expect_now);

    assert(print_timestamp(0, out, sizeof(out) - 1) == 1);
}

void test_amount_as_string_is_greater_or_equal() {
    // ---- Exact equality ----
    assert(amount_as_string_is_greater_or_equal("0 SOL", "0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("1 SOL", "1 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("123 SOL", "123 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("1.5 SOL", "1.5 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.000000001 SOL", "0.000000001 SOL") == true);

    // ---- Equal with different trailing precision ----
    assert(amount_as_string_is_greater_or_equal("1.50 SOL", "1.5 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("1.5 SOL", "1.50 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("1.500 SOL", "1.5 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("12.0 SOL", "12 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("12 SOL", "12.0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("12 SOL", "12.00 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("7.10 SOL", "7.1 SOL") == true);

    // ---- Different integer part lengths ----
    assert(amount_as_string_is_greater_or_equal("10 SOL", "9 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("9 SOL", "10 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("100 SOL", "99 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("99 SOL", "100 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("10.5 SOL", "9.9 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("9.9 SOL", "10.5 SOL") == false);

    // ---- Same integer part length, different digits ----
    assert(amount_as_string_is_greater_or_equal("15 SOL", "14 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("14 SOL", "15 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("99 SOL", "11 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("11 SOL", "99 SOL") == false);

    // ---- Fractional comparison ----
    assert(amount_as_string_is_greater_or_equal("1.9 SOL", "1.1 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("1.1 SOL", "1.9 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("0.123456789 SOL", "0.123456788 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.123456788 SOL", "0.123456789 SOL") == false);

    // ---- Integer vs fractional (same integer part) ----
    assert(amount_as_string_is_greater_or_equal("2 SOL", "1.999 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("1.999 SOL", "2 SOL") == false);

    // ---- One has fractional, other doesn't ----
    assert(amount_as_string_is_greater_or_equal("12 SOL", "12.5 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("12.5 SOL", "12 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("12 SOL", "12.0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("12.0 SOL", "12 SOL") == true);

    // ---- Realistic SOL fee values ----
    assert(amount_as_string_is_greater_or_equal("0.002123 SOL", "0.002123 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.002123 SOL", "0.005543 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("0.005543 SOL", "0.002123 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("10.005543 SOL", "2.002123 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.000005000 SOL", "0.000005 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.000005 SOL", "0.000005000 SOL") == true);

    // ---- Large values ----
    assert(amount_as_string_is_greater_or_equal("18446744073.709551615 SOL",
                                                "18446744073.709551615 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("18446744073.709551615 SOL",
                                                "18446744073.709551614 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("18446744073.709551614 SOL",
                                                "18446744073.709551615 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("99999999999 SOL", "1 SOL") == true);

    // ---- Zero handling ----
    assert(amount_as_string_is_greater_or_equal("0 SOL", "0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.0 SOL", "0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0 SOL", "0.0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0 SOL", "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1 SOL", "0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.0 SOL", "0.0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.1 SOL", "0 SOL") == true);

    // ---- Different tickers (tokens / SPL) ----
    assert(amount_as_string_is_greater_or_equal("100 USDC", "50 USDC") == true);
    assert(amount_as_string_is_greater_or_equal("50 USDC", "100 USDC") == false);
    assert(amount_as_string_is_greater_or_equal("1.5 BONK", "1.5 BONK") == true);

    // ---- Ticker mismatch -> false ----
    assert(amount_as_string_is_greater_or_equal("10 SOL", "10 USDC") == false);
    assert(amount_as_string_is_greater_or_equal("10 USDC", "10 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("10 SOL", "5 USDC") == false);
    assert(amount_as_string_is_greater_or_equal("10 ABC", "10 ABCD") == false);

    // ---- Missing ticker -> false ----
    assert(amount_as_string_is_greater_or_equal("10", "10 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("10 SOL", "10") == false);
    assert(amount_as_string_is_greater_or_equal("10", "10") == false);

    // ---- Empty ticker -> false ----
    assert(amount_as_string_is_greater_or_equal("10 ", "10 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("10 SOL", "10 ") == false);
    assert(amount_as_string_is_greater_or_equal("10 ", "10 ") == false);

    // ---- NULL inputs -> false ----
    assert(amount_as_string_is_greater_or_equal(NULL, "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1 SOL", NULL) == false);
    assert(amount_as_string_is_greater_or_equal(NULL, NULL) == false);

    // ---- Multiple dots -> false ----
    assert(amount_as_string_is_greater_or_equal("1.2.3 SOL", "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1 SOL", "1.2.3 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1..2 SOL", "1 SOL") == false);

    // ---- Leading dot -> false ----
    assert(amount_as_string_is_greater_or_equal(".5 SOL", "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1 SOL", ".5 SOL") == false);

    // ---- Trailing dot -> false ----
    assert(amount_as_string_is_greater_or_equal("5. SOL", "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1 SOL", "5. SOL") == false);

    // ---- Non-digit characters -> false ----
    assert(amount_as_string_is_greater_or_equal("abc SOL", "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1 SOL", "abc SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1a2 SOL", "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("-1 SOL", "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1 SOL", "+1 SOL") == false);

    // ---- Empty numeric part -> false ----
    assert(amount_as_string_is_greater_or_equal(" SOL", "1 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("1 SOL", " SOL") == false);

    // ---- Boundary: single digit values ----
    assert(amount_as_string_is_greater_or_equal("9 SOL", "0 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0 SOL", "9 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("5 SOL", "5 SOL") == true);

    // ---- Long fractional part comparison ----
    assert(amount_as_string_is_greater_or_equal("0.000000001 SOL", "0.000000002 SOL") == false);
    assert(amount_as_string_is_greater_or_equal("0.000000002 SOL", "0.000000001 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.100000000 SOL", "0.099999999 SOL") == true);
    assert(amount_as_string_is_greater_or_equal("0.099999999 SOL", "0.100000000 SOL") == false);
}

void test_encode_base58() {
    // 32 bytes use the stack scratch.
    const uint8_t address[32] = {0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                                 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                                 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42};
    char printed[128];

    mock_mem_reset();
    assert(encode_base58(address, sizeof(address), printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "5TeWSsjg2gbxCyWVniXeCmwM7UtHTCK7svzJr5xYJzHf");
    assert(mock_mem_outstanding() == 0);

    // Leading zero bytes each spell one '1'.
    const uint8_t zeros[32] = {0};
    assert(encode_base58(zeros, sizeof(zeros), printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "11111111111111111111111111111111");

    // An empty input spells no digit, but still needs room for the NUL.
    assert(encode_base58(address, 0, printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "");
    assert(encode_base58(address, 0, printed, 0) == -1);

    // 33 bytes is the shortest input that takes its scratch from the pool.
    uint8_t over_stack[33];
    for (size_t i = 0; i < sizeof(over_stack); i++) {
        over_stack[i] = (uint8_t) (i + 1);
    }
    assert(encode_base58(over_stack, sizeof(over_stack), printed, sizeof(printed)) == 0);
    assert_string_equal(printed, "JNArUumxYJcSQpbuxuroRZtcSMVLcy5WbYGt14SRm1Fv");
    assert(mock_mem_outstanding() == 0);

    // A 64-byte value encodes.
    uint8_t signature[64];
    for (size_t i = 0; i < sizeof(signature); i++) {
        signature[i] = (uint8_t) (i + 1);
    }
    assert(encode_base58(signature, sizeof(signature), printed, sizeof(printed)) == 0);
    assert_string_equal(printed,
                        "2Ana1pUpv2ZbMVkwF5FXapYeBEjdxDatLn7nvJkhgTSXbs59SyZSx866bXirPgj8QQVB5"
                        "7uxHJBG1YFvkRbFj4T");
    assert(mock_mem_outstanding() == 0);

    // The renderer capacity for 64 bytes holds the digits and the NUL.
    char sized[(64 * 138) / 100 + 2];
    assert(encode_base58(signature, sizeof(signature), sized, sizeof(sized)) == 0);

    // One byte short of the digits and the NUL is refused.
    char narrow[44];
    assert(encode_base58(address, sizeof(address), narrow, sizeof(narrow)) == -1);

    // Shorter than the input alone is refused before any scratch is taken.
    char tiny[10];
    assert(encode_base58(signature, sizeof(signature), tiny, sizeof(tiny)) == -1);
    assert(mock_mem_outstanding() == 0);

    // Refused after the scratch is taken, so the pool path must still free it.
    char short_of_digits[80];
    assert(encode_base58(signature, sizeof(signature), short_of_digits, sizeof(short_of_digits)) ==
           -1);
    assert(mock_mem_outstanding() == 0);

    // A failed scratch allocation refuses.
    mock_mem_fail_after(0);
    assert(encode_base58(signature, sizeof(signature), printed, sizeof(printed)) == -1);
    mock_mem_reset();
    assert(mock_mem_outstanding() == 0);
}

int main() {
    RUN_TEST(test_encode_base58);
    RUN_TEST(test_print_amount);
    RUN_TEST(test_print_token_amount);
    RUN_TEST(test_print_token_amount_failure_terminates);
    RUN_TEST(test_print_signed_token_amount);
    RUN_TEST(test_print_signed_token_amount_failure_terminates);
    RUN_TEST(test_print_sized_string);
    RUN_TEST(test_print_string);
    RUN_TEST(test_print_indexed_title);
    RUN_TEST(test_print_summary);
    RUN_TEST(test_print_i64);
    RUN_TEST(test_print_u64);
    RUN_TEST(test_print_u128);
    RUN_TEST(test_print_i128);
    RUN_TEST(test_print_timestamp);
    RUN_TEST(test_amount_as_string_is_greater_or_equal);

    printf("passed\n");
    return 0;
}
