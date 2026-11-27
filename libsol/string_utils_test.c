#include "include/sol/string_utils.h"
#include "test_utils.h"
#include <assert.h>
#include <stdio.h>
#include <stdbool.h>

void test_is_ascii() {
    uint8_t message[] = "normal ascii text";
    //                             don't count 0x00 byte at the end
    assert(is_data_ascii(message, sizeof(message) - 1) == true);
}

void test_is_ascii_invalid_end_char() {
    uint8_t message[] = "normal ascii text";

    // Null terminated string should not be recognized as ascii
    assert(is_data_ascii(message, sizeof(message)) == false);
}

void test_is_ascii_invalid_emoji() {
    uint8_t message[] = "👍";

    assert(is_data_ascii(message, sizeof(message)) == false);
}

void test_is_ascii_invalid_null() {
    uint8_t *message = NULL;
    assert(is_data_ascii(message, sizeof(message)) == false);
}

// test if emoji is going to be recognized as utf8 string
void test_is_utf8() {
    uint8_t message[] = "👍";

    assert(is_data_utf8(message, sizeof(message)) == true);
}

void test_is_utf8_2() {
    uint8_t message[] = "żółć 안녕하세요 привет";

    assert(is_data_ascii(message, sizeof(message) - 1) == false);  // And we ignore null terminator
    assert(is_data_utf8(message, sizeof(message)) == true);
}

void test_is_utf8_invalid_1() {
    // Invalid Sequence Identifier
    uint8_t message[] = {0xa0, 0xa1};

    assert(is_data_utf8(message, sizeof(message)) == false);
}

void test_is_utf8_invalid_overlong() {
    // Invalid UTF-8 (overlong)
    uint8_t message[] = {0xC0, 0xAF};
    uint8_t message2[] = {0xC0, 0x80};

    assert(is_data_utf8(message, sizeof(message)) == false);
    assert(is_data_utf8(message2, sizeof(message2)) == false);
}

void test_is_utf8_invalid_surrogate() {
    // Invalid UTF-8 (surrogate)
    uint8_t message[] = {0xED, 0xA0, 0x80};

    assert(is_data_utf8(message, sizeof(message)) == false);
}

void test_is_utf8_invalid_3() {
    uint8_t message1[] = {0x80};                    // Invalid UTF-8 (starts with 10xxxxxx)
    uint8_t message2[] = {0xF4, 0x90, 0x80, 0x80};  // Invalid UTF-8 (> U+10FFFF)

    assert(is_data_utf8(message1, sizeof(message1)) == false);
    assert(is_data_utf8(message2, sizeof(message2)) == false);
}

void test_is_utf8_invalid_null() {
    uint8_t *message = NULL;

    assert(is_data_utf8(message, sizeof(message)) == false);
}

void test_is_printable_ascii() {
    uint8_t message[] = " stake:0 ~";
    assert(is_data_printable_ascii(message, sizeof(message) - 1) == true);
    assert(is_data_printable_ascii(message, 0) == true);
}

void test_is_printable_ascii_invalid_bytes() {
    uint8_t nul[] = {'a', 0x00, 'b'};
    uint8_t line_feed[] = {'a', 0x0A, 'b'};
    uint8_t unit_separator[] = {'a', 0x1F, 'b'};
    uint8_t del[] = {'a', 0x7F, 'b'};
    uint8_t accent[] = {'c', 'a', 'f', 0xC3, 0xA9};

    assert(is_data_printable_ascii(nul, sizeof(nul)) == false);
    assert(is_data_printable_ascii(line_feed, sizeof(line_feed)) == false);
    assert(is_data_printable_ascii(unit_separator, sizeof(unit_separator)) == false);
    assert(is_data_printable_ascii(del, sizeof(del)) == false);
    assert(is_data_printable_ascii(accent, sizeof(accent)) == false);
}

void test_is_printable_ascii_invalid_null() {
    assert(is_data_printable_ascii(NULL, 0) == false);
}

void test_encode_text_valid() {
    uint8_t message[] = "hello world";
    char out[32];
    assert(encode_text(message, sizeof(message) - 1, out, sizeof(out)) == 11);
    assert(strcmp(out, "hello world") == 0);
}

void test_encode_text_substitutes_control_bytes() {
    // A control byte has no glyph, so it is drawn as the substitute and the row still says
    // that content is there.
    uint8_t newline[] = {'a', 0x0A, 'b'};
    uint8_t del[] = {'a', 0x7F, 'b'};
    char out[32];
    assert(encode_text(newline, sizeof(newline), out, sizeof(out)) == 3);
    assert(strcmp(out, "a?b") == 0);
    assert(encode_text(del, sizeof(del), out, sizeof(out)) == 3);
    assert(strcmp(out, "a?b") == 0);
}

void test_encode_text_substitutes_one_per_code_point() {
    // Each code point gives one character whatever its byte count, so a four-byte emoji and a
    // two-byte accent both shrink to a single substitute.
    uint8_t emoji[] = {'a', 0xF0, 0x9F, 0x91, 0x8D, 'b'};
    uint8_t accent[] = {'c', 'a', 'f', 0xC3, 0xA9};
    char out[32];
    assert(encode_text(emoji, sizeof(emoji), out, sizeof(out)) == 3);
    assert(strcmp(out, "a?b") == 0);
    assert(encode_text(accent, sizeof(accent), out, sizeof(out)) == 4);
    assert(strcmp(out, "caf?") == 0);
}

void test_encode_text_substitutes_reserved_characters() {
    // A host that spells the empty marker or the substitute gets the substitute back, so
    // neither can be passed off as text the device wrote.
    uint8_t marker[] = "<empty>";
    uint8_t substitute[] = "ok?";
    char out[32];
    assert(encode_text(marker, sizeof(marker) - 1, out, sizeof(out)) == 7);
    assert(strcmp(out, "?empty>") == 0);
    assert(encode_text(substitute, sizeof(substitute) - 1, out, sizeof(out)) == 3);
    assert(strcmp(out, "ok?") == 0);
}

void test_encode_text_rejects_malformed() {
    // Bare continuation byte is not well-formed UTF-8, so the bytes are not the string the
    // descriptor promised.
    uint8_t message[] = {0x80};
    char out[32];
    assert(encode_text(message, sizeof(message), out, sizeof(out)) == -1);
}

void test_encode_text_rejects_nul() {
    // An embedded NUL would truncate the displayed C-string, so it is rejected.
    uint8_t nul[] = {'a', 0x00, 'b'};
    char out[32];
    assert(encode_text(nul, sizeof(nul), out, sizeof(out)) == -1);
}

void test_encode_text_rejects_overflow() {
    uint8_t message[] = "hello";
    char out[4];
    assert(encode_text(message, sizeof(message) - 1, out, sizeof(out)) == -1);
}

// A length larger than any output buffer must be refused before the write loop starts.
void test_encoders_reject_unholdable_length() {
    uint8_t message[] = "hello";
    char out[4];
    assert(encode_hex(message, SIZE_MAX, out, sizeof(out)) == -1);
    assert(encode_base64(message, SIZE_MAX, out, sizeof(out)) == -1);
    assert(encode_text(message, SIZE_MAX, out, sizeof(out)) == -1);
}

int main() {
    RUN_TEST(test_is_ascii);
    RUN_TEST(test_is_ascii_invalid_end_char);
    RUN_TEST(test_is_ascii_invalid_emoji);
    RUN_TEST(test_is_ascii_invalid_null);

    RUN_TEST(test_is_printable_ascii);
    RUN_TEST(test_is_printable_ascii_invalid_bytes);
    RUN_TEST(test_is_printable_ascii_invalid_null);

    RUN_TEST(test_is_utf8);
    RUN_TEST(test_is_utf8_2);
    RUN_TEST(test_is_utf8_invalid_1);
    RUN_TEST(test_is_utf8_invalid_overlong);
    RUN_TEST(test_is_utf8_invalid_surrogate);
    RUN_TEST(test_is_utf8_invalid_3);
    RUN_TEST(test_is_utf8_invalid_null);

    RUN_TEST(test_encode_text_valid);
    RUN_TEST(test_encode_text_substitutes_control_bytes);
    RUN_TEST(test_encode_text_substitutes_one_per_code_point);
    RUN_TEST(test_encode_text_substitutes_reserved_characters);
    RUN_TEST(test_encode_text_rejects_malformed);
    RUN_TEST(test_encode_text_rejects_nul);
    RUN_TEST(test_encode_text_rejects_overflow);
    RUN_TEST(test_encoders_reject_unholdable_length);

    printf("passed\n");
    return 0;
}
