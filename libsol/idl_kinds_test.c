#include "idl_kinds.h"
#include "test_utils.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

void test_decode_unsigned_le() {
    const uint8_t bytes[] = {0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint64_t value = 0;
    assert(idl_decode_unsigned_le(bytes, 1, IDL_KIND_U8, &value) == 0);
    assert(value == 0x40);
    assert(idl_decode_unsigned_le(bytes, sizeof(bytes), IDL_KIND_U64, &value) == 0);
    assert(value == 1000000);
    assert(idl_decode_unsigned_le(bytes, sizeof(bytes), IDL_KIND_I64, &value) == -1);
    assert(idl_decode_unsigned_le(bytes, 4, IDL_KIND_U64, &value) == -1);
    assert(idl_decode_unsigned_le(NULL, 8, IDL_KIND_U64, &value) == -1);
}

void test_decode_integer_le_u8_accepted() {
    uint8_t value = 0;
    const uint8_t u64_255[] = {0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    assert(idl_decode_integer_le_u8(u64_255, sizeof(u64_255), IDL_KIND_U64, &value) == 0);
    assert(value == 255);
    uint8_t u128_6[16] = {0};
    u128_6[0] = 6;
    assert(idl_decode_integer_le_u8(u128_6, sizeof(u128_6), IDL_KIND_U128, &value) == 0);
    assert(value == 6);
    const uint8_t i8_6[] = {0x06};
    assert(idl_decode_integer_le_u8(i8_6, sizeof(i8_6), IDL_KIND_I8, &value) == 0);
    assert(value == 6);
    const uint8_t i16_200[] = {0xC8, 0x00};
    assert(idl_decode_integer_le_u8(i16_200, sizeof(i16_200), IDL_KIND_I16, &value) == 0);
    assert(value == 200);
    const uint8_t short_u16_6[] = {0x06};
    assert(idl_decode_integer_le_u8(short_u16_6, sizeof(short_u16_6), IDL_KIND_SHORT_U16, &value) ==
           0);
    assert(value == 6);
    const uint8_t short_u16_200[] = {0xC8, 0x01};
    assert(idl_decode_integer_le_u8(short_u16_200,
                                    sizeof(short_u16_200),
                                    IDL_KIND_SHORT_U16,
                                    &value) == 0);
    assert(value == 200);
}

void test_decode_integer_le_u8_refused() {
    uint8_t value = 0;
    const uint8_t u64_256[] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    assert(idl_decode_integer_le_u8(u64_256, sizeof(u64_256), IDL_KIND_U64, &value) == -1);
    const uint8_t i8_minus_one[] = {0xFF};
    assert(idl_decode_integer_le_u8(i8_minus_one, sizeof(i8_minus_one), IDL_KIND_I8, &value) == -1);
    const uint8_t i32_minus_one[] = {0xFF, 0xFF, 0xFF, 0xFF};
    assert(idl_decode_integer_le_u8(i32_minus_one, sizeof(i32_minus_one), IDL_KIND_I32, &value) ==
           -1);
    const uint8_t bytes[] = {0x06};
    assert(idl_decode_integer_le_u8(bytes, sizeof(bytes), IDL_KIND_BYTES_FIXED, &value) == -1);
    const uint8_t short_u32[] = {0x06, 0x00};
    assert(idl_decode_integer_le_u8(short_u32, sizeof(short_u32), IDL_KIND_U32, &value) == -1);
    const uint8_t short_u16_256[] = {0x80, 0x02};
    assert(idl_decode_integer_le_u8(short_u16_256,
                                    sizeof(short_u16_256),
                                    IDL_KIND_SHORT_U16,
                                    &value) == -1);
    const uint8_t short_u16_truncated[] = {0x80};
    assert(idl_decode_integer_le_u8(short_u16_truncated,
                                    sizeof(short_u16_truncated),
                                    IDL_KIND_SHORT_U16,
                                    &value) == -1);
}

void test_decode_constant_le_u8() {
    uint8_t value = 0;
    const uint8_t two_bytes_2[] = {0x02, 0x00};
    assert(idl_decode_constant_le_u8(two_bytes_2, sizeof(two_bytes_2), &value) == 0);
    assert(value == 2);
    const uint8_t two_bytes_256[] = {0x00, 0x01};
    assert(idl_decode_constant_le_u8(two_bytes_256, sizeof(two_bytes_256), &value) == -1);
    const uint8_t three_bytes[] = {0x02, 0x00, 0x00};
    assert(idl_decode_constant_le_u8(three_bytes, sizeof(three_bytes), &value) == -1);
}

void test_decode_short_u16() {
    uint64_t value = 0;
    size_t consumed = 0;
    const uint8_t one_byte[] = {0x7F, 0xFF};
    assert(idl_decode_short_u16(one_byte, sizeof(one_byte), &value, &consumed) == 0);
    assert(value == 0x7F);
    assert(consumed == 1);
    const uint8_t three_bytes[] = {0xFF, 0xFF, 0x03};
    assert(idl_decode_short_u16(three_bytes, sizeof(three_bytes), &value, &consumed) == 0);
    assert(value == 0xFFFF);
    assert(consumed == 3);
    const uint8_t truncated[] = {0x80, 0x80};
    assert(idl_decode_short_u16(truncated, sizeof(truncated), &value, &consumed) == -1);
}

int main() {
    RUN_TEST(test_decode_short_u16);
    RUN_TEST(test_decode_unsigned_le);
    RUN_TEST(test_decode_integer_le_u8_accepted);
    RUN_TEST(test_decode_integer_le_u8_refused);
    RUN_TEST(test_decode_constant_le_u8);

    printf("passed\n");
    return 0;
}
