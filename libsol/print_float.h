#pragma once

#include <stdint.h>
#include <stddef.h>

// Renders a raw little-endian IEEE-754 float as a decimal string
int print_f32(const uint8_t value[4], char *out, size_t out_length);

int print_f64(const uint8_t value[8], char *out, size_t out_length);
