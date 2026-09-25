#include "cs_substructure.h"
#include "os_utils.h"
#include "test_utils.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

// Compute a SHA-256 over a single buffer using the same crypto surface the
// module relies on. Used to derive the target digests the tests commit to.
static void sha256_of(const uint8_t *data, size_t len, uint8_t out[CX_SHA256_SIZE]) {
    cx_sha256_t ctx;
    cx_sha256_init(&ctx);
    CX_ASSERT(cx_hash_update((cx_hash_t *) &ctx, data, len));
    CX_ASSERT(cx_hash_final((cx_hash_t *) &ctx, out));
}

// One substructure as the device receives it, before framing.
typedef struct substructure_s {
    uint8_t type;
    const uint8_t *tlv;
    size_t tlv_size;
} substructure_t;

// Build the expected target digest the CAL announces: every substructure folded
// as type || uint32be length || TLV. Built here rather than reusing the module,
// so the test pins the wire framing and not just self-agreement.
static void expected_digest(const substructure_t *substructures,
                            size_t count,
                            uint8_t out[CX_SHA256_SIZE]) {
    cx_sha256_t ctx;
    cx_sha256_init(&ctx);
    for (size_t i = 0; i < count; i++) {
        uint8_t frame[1 + sizeof(uint32_t)];
        frame[0] = substructures[i].type;
        U4BE_ENCODE(frame, 1, (uint32_t) substructures[i].tlv_size);
        CX_ASSERT(cx_hash_update((cx_hash_t *) &ctx, frame, sizeof(frame)));
        CX_ASSERT(
            cx_hash_update((cx_hash_t *) &ctx, substructures[i].tlv, substructures[i].tlv_size));
    }
    CX_ASSERT(cx_hash_final((cx_hash_t *) &ctx, out));
}

static void setup(void) {
    cs_substructure_reset();
}

// Poll completeness on a live accumulation. Asserts the call itself succeeds
// (active) and returns the match verdict.
static bool query_complete(void) {
    bool complete = false;
    assert(cs_substructure_check_complete(&complete) == 0);
    return complete;
}

// =============================================================================
// SHA-256 backing sanity
// =============================================================================

// Guards against a broken vendored hash: SHA-256("abc") is a published vector.
void test_sha256_known_vector() {
    setup();

    const uint8_t expected[CX_SHA256_SIZE] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                                              0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                              0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                                              0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    uint8_t digest[CX_SHA256_SIZE];
    sha256_of((const uint8_t *) "abc", 3, digest);

    assert(memcmp(digest, expected, CX_SHA256_SIZE) == 0);
}

// This published vector puts the 0x80 padding byte at the start of a message word.
void test_sha256_known_vector_padding_at_word_start() {
    setup();

    const char *message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    const uint8_t expected[CX_SHA256_SIZE] = {0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8,
                                              0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
                                              0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67,
                                              0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1};
    uint8_t digest[CX_SHA256_SIZE];
    sha256_of((const uint8_t *) message, strlen(message), digest);

    assert(memcmp(digest, expected, CX_SHA256_SIZE) == 0);
}

// =============================================================================
// Lifecycle
// =============================================================================

void test_inactive_state() {
    setup();

    // No accumulation begun: add and completeness check must both refuse (-1)
    // rather than silently absorb data or report a verdict.
    bool complete = true;
    assert(cs_substructure_check_complete(&complete) == -1);
    assert(complete == true);  // left untouched by the refused call
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, (const uint8_t *) "refused", 7) ==
           -1);
}

void test_reset_returns_to_inactive() {
    setup();

    const uint8_t payload[] = {0x10, 0x20, 0x30};
    const substructure_t one[] = {{SUBSTRUCTURE_TYPE_DISPLAY_FIELD, payload, sizeof(payload)}};
    uint8_t target[CX_SHA256_SIZE];
    expected_digest(one, 1, target);

    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, payload, sizeof(payload)) == 0);
    assert(query_complete() == true);

    // After reset the module is inactive again: both entry points refuse.
    cs_substructure_reset();
    bool complete = false;
    assert(cs_substructure_check_complete(&complete) == -1);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, payload, sizeof(payload)) == -1);
}

// =============================================================================
// Framing
// =============================================================================

// The digest is taken over type || uint32be length || TLV, not over the bare TLV.
void test_single_add_matches_framed_digest() {
    setup();

    const uint8_t payload[] = {0xaa, 0xbb, 0xcc, 0xdd};
    const substructure_t one[] = {{SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, payload, sizeof(payload)}};
    uint8_t target[CX_SHA256_SIZE];
    expected_digest(one, 1, target);

    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, payload, sizeof(payload)) == 0);
    assert(query_complete() == true);
}

// A digest over the bare TLV, as an unframed accumulator would produce, is never
// reached by the framed one.
void test_unframed_digest_never_completes() {
    setup();

    const uint8_t payload[] = {0xaa, 0xbb, 0xcc, 0xdd};
    uint8_t bare_target[CX_SHA256_SIZE];
    sha256_of(payload, sizeof(payload), bare_target);

    cs_substructure_begin(bare_target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, payload, sizeof(payload)) == 0);
    assert(query_complete() == false);
}

// The type enters the digest, so the same TLV announced under one type does not
// match when it arrives under another.
void test_type_change_never_completes() {
    setup();

    const uint8_t payload[] = {0x01, 0x02, 0x03};
    const substructure_t authored[] = {{SUBSTRUCTURE_TYPE_DISPLAY_FIELD, payload, sizeof(payload)}};
    uint8_t target[CX_SHA256_SIZE];
    expected_digest(authored, 1, target);

    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, payload, sizeof(payload)) == 0);
    assert(query_complete() == false);
}

// The finding this framing closes: one byte stream cut at two different places.
// The cut the author signed matches; the recut stream, identical byte for byte,
// never does. Here the last record of the first substructure is moved to the
// front of the second one.
void test_recut_of_same_byte_stream_never_completes() {
    setup();

    // Authored cut: a 5-byte port ending on a 3-byte guard record, then a 2-byte port.
    const uint8_t authored_first[] = {0xa0, 0xa1, 0x07, 0x01, 0x01};
    const uint8_t authored_second[] = {0xb0, 0xb1};
    // Recut: the guard record moved onto the second port. Same bytes, same order.
    const uint8_t recut_first[] = {0xa0, 0xa1};
    const uint8_t recut_second[] = {0x07, 0x01, 0x01, 0xb0, 0xb1};

    const substructure_t authored[] = {
        {SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, authored_first, sizeof(authored_first)},
        {SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, authored_second, sizeof(authored_second)},
    };
    uint8_t target[CX_SHA256_SIZE];
    expected_digest(authored, 2, target);

    // The authored cut reaches the target.
    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT,
                               authored_first,
                               sizeof(authored_first)) == 0);
    assert(query_complete() == false);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT,
                               authored_second,
                               sizeof(authored_second)) == 0);
    assert(query_complete() == true);

    // The recut cut of the very same byte stream does not.
    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT,
                               recut_first,
                               sizeof(recut_first)) == 0);
    assert(query_complete() == false);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT,
                               recut_second,
                               sizeof(recut_second)) == 0);
    assert(query_complete() == false);
}

// =============================================================================
// Completion
// =============================================================================

// Several substructures of mixed types reach the target in arrival order.
void test_multiple_substructures_match() {
    setup();

    const uint8_t field[] = {0x01, 0x02, 0x03};
    const uint8_t port[] = {0x04, 0x05};
    const uint8_t other_port[] = {0x06, 0x07, 0x08, 0x09};
    const substructure_t authored[] = {
        {SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field, sizeof(field)},
        {SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port, sizeof(port)},
        {SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, other_port, sizeof(other_port)},
    };
    uint8_t target[CX_SHA256_SIZE];
    expected_digest(authored, 3, target);

    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field, sizeof(field)) == 0);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port, sizeof(port)) == 0);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, other_port, sizeof(other_port)) ==
           0);
    assert(query_complete() == true);
}

// The target is only reached once the last substructure has been folded in.
void test_incomplete_until_target_reached() {
    setup();

    const uint8_t field[] = {0x11, 0x22};
    const uint8_t port[] = {0x33, 0x44};
    const substructure_t authored[] = {
        {SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field, sizeof(field)},
        {SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port, sizeof(port)},
    };
    uint8_t target[CX_SHA256_SIZE];
    expected_digest(authored, 2, target);

    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field, sizeof(field)) == 0);
    assert(query_complete() == false);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port, sizeof(port)) == 0);
    assert(query_complete() == true);
}

void test_wrong_data_never_completes() {
    setup();

    const uint8_t expected[] = {0xde, 0xad, 0xbe, 0xef};
    const uint8_t actual[] = {0xfe, 0xed, 0xfa, 0xce};
    const substructure_t authored[] = {
        {SUBSTRUCTURE_TYPE_DISPLAY_FIELD, expected, sizeof(expected)}};
    uint8_t target[CX_SHA256_SIZE];
    expected_digest(authored, 1, target);

    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, actual, sizeof(actual)) == 0);
    assert(query_complete() == false);
}

// check_complete() clones and finalizes a copy, so the live context survives and
// further substructures keep accumulating.
void test_check_complete_is_non_destructive() {
    setup();

    const uint8_t field[] = {0x71, 0x72};
    const uint8_t port[] = {0x73, 0x74};
    const substructure_t first_only[] = {{SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field, sizeof(field)}};
    const substructure_t both[] = {
        {SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field, sizeof(field)},
        {SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port, sizeof(port)},
    };
    uint8_t target_first[CX_SHA256_SIZE];
    uint8_t target_both[CX_SHA256_SIZE];
    expected_digest(first_only, 1, target_first);
    expected_digest(both, 2, target_both);

    cs_substructure_begin(target_first);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field, sizeof(field)) == 0);
    // Polling twice must not consume the running context.
    assert(query_complete() == true);
    assert(query_complete() == true);

    // The accumulation can still progress past the first match.
    cs_substructure_begin(target_both);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field, sizeof(field)) == 0);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port, sizeof(port)) == 0);
    assert(query_complete() == true);
}

// A fresh begin() discards any in-progress accumulation.
void test_begin_discards_previous() {
    setup();

    const uint8_t stale[] = {0x90, 0x91, 0x92};
    const uint8_t payload[] = {0xa0, 0xa1};
    const substructure_t authored[] = {{SUBSTRUCTURE_TYPE_DISPLAY_FIELD, payload, sizeof(payload)}};
    uint8_t target[CX_SHA256_SIZE];
    expected_digest(authored, 1, target);

    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, stale, sizeof(stale)) == 0);
    assert(query_complete() == false);

    cs_substructure_begin(target);
    assert(cs_substructure_add(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, payload, sizeof(payload)) == 0);
    assert(query_complete() == true);
}

int main() {
    // SHA-256 backing sanity
    RUN_TEST(test_sha256_known_vector);
    RUN_TEST(test_sha256_known_vector_padding_at_word_start);

    // Lifecycle
    RUN_TEST(test_inactive_state);
    RUN_TEST(test_reset_returns_to_inactive);

    // Framing
    RUN_TEST(test_single_add_matches_framed_digest);
    RUN_TEST(test_unframed_digest_never_completes);
    RUN_TEST(test_type_change_never_completes);
    RUN_TEST(test_recut_of_same_byte_stream_never_completes);

    // Completion
    RUN_TEST(test_multiple_substructures_match);
    RUN_TEST(test_incomplete_until_target_reached);
    RUN_TEST(test_wrong_data_never_completes);
    RUN_TEST(test_check_complete_is_non_destructive);
    RUN_TEST(test_begin_discards_previous);

    printf("passed\n");
    return 0;
}
