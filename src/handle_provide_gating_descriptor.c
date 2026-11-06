#include <os.h>
#include <cx.h>
#include <stdint.h>
#include <string.h>

#include "handle_provide_gating_descriptor.h"
#include "apdu.h"
#include "globals.h"
#include "os_pki.h"
#include "ledger_pki.h"
#include "tlv_library.h"
#include "app_mem_utils.h"
#include "instruction_match.h"
#include "reply.h"
#include "ui_api.h"

#define TYPE_GATED_SIGNING       0x0D
#define GATING_STRUCTURE_VERSION 0x01
#define GATED_SIGNING_MAX_COUNT  10

typedef enum gating_transaction_type_e {
    GatingTransactionTypeTransaction = 0x00,
} gating_transaction_type_t;

typedef struct gating_tlv_out_s {
    TLV_reception_t received_tags;

    gating_descriptor_t descriptor;

    cx_sha256_t hash_ctx;
    buffer_t signature;
} gating_tlv_out_t;

gating_descriptor_t *G_gating_descriptor;

static bool handle_structure_type(const tlv_data_t *data, gating_tlv_out_t *out) {
    UNUSED(out);
    bool valid = tlv_enforce_u8_value(data, TYPE_GATED_SIGNING);
    PRINTF("structure type valid=%d\n", valid);
    return valid;
}

static bool handle_version(const tlv_data_t *data, gating_tlv_out_t *out) {
    UNUSED(out);
    bool valid = tlv_enforce_u8_value(data, GATING_STRUCTURE_VERSION);
    PRINTF("version valid=%d\n", valid);
    return valid;
}

static bool handle_program_id(const tlv_data_t *data, gating_tlv_out_t *out) {
    buffer_t program_id;
    if (!get_buffer_from_tlv_data(data, &program_id, PUBKEY_SIZE, PUBKEY_SIZE)) {
        PRINTF("Error: program id must be %d bytes\n", PUBKEY_SIZE);
        return false;
    }
    memcpy(out->descriptor.program_id.data, program_id.ptr, PUBKEY_SIZE);
    PRINTF("program_id=%.*H\n", PUBKEY_SIZE, out->descriptor.program_id.data);
    return true;
}

static bool handle_discriminator(const tlv_data_t *data, gating_tlv_out_t *out) {
    buffer_t discriminator;
    if (!get_buffer_from_tlv_data(data, &discriminator, 1, GATING_DISCRIMINATOR_MAX_LENGTH)) {
        PRINTF("Error: discriminator must be 1 to %d bytes\n", GATING_DISCRIMINATOR_MAX_LENGTH);
        return false;
    }
    memcpy(out->descriptor.discriminator, discriminator.ptr, discriminator.size);
    out->descriptor.discriminator_length = discriminator.size;
    PRINTF("discriminator=%.*H\n",
           out->descriptor.discriminator_length,
           out->descriptor.discriminator);
    return true;
}

static bool handle_intro_message(const tlv_data_t *data, gating_tlv_out_t *out) {
    if (!get_string_from_tlv_data(data,
                                  out->descriptor.intro_message,
                                  1,
                                  sizeof(out->descriptor.intro_message))) {
        PRINTF("Error: invalid intro message\n");
        return false;
    }
    PRINTF("intro_message=%s\n", out->descriptor.intro_message);
    return true;
}

static bool handle_tiny_url(const tlv_data_t *data, gating_tlv_out_t *out) {
    if (!get_string_from_tlv_data(data,
                                  out->descriptor.tiny_url,
                                  1,
                                  sizeof(out->descriptor.tiny_url))) {
        PRINTF("Error: invalid tiny url\n");
        return false;
    }
    PRINTF("tiny_url=%s\n", out->descriptor.tiny_url);
    return true;
}

static bool handle_transaction_type(const tlv_data_t *data, gating_tlv_out_t *out) {
    UNUSED(out);
    bool valid = tlv_enforce_u8_value(data, GatingTransactionTypeTransaction);
    PRINTF("transaction type valid=%d\n", valid);
    return valid;
}

static bool handle_signature(const tlv_data_t *data, gating_tlv_out_t *out) {
    bool parsed = get_buffer_from_tlv_data(data,
                                           &out->signature,
                                           CX_ECDSA_SHA256_SIG_MIN_ASN1_LENGTH,
                                           CX_ECDSA_SHA256_SIG_MAX_ASN1_LENGTH);
    PRINTF("signature parsed=%d\n", parsed);
    return parsed;
}

static bool handle_common(const tlv_data_t *data, gating_tlv_out_t *out);

// clang-format off
#define GATING_TAGS(X) \
    X(0x01, GATING_TAG_STRUCT_TYPE,      handle_structure_type,   ENFORCE_UNIQUE_TAG) \
    X(0x02, GATING_TAG_STRUCT_VERSION,   handle_version,          ENFORCE_UNIQUE_TAG) \
    X(0x22, GATING_TAG_PROGRAM_ID,       handle_program_id,       ENFORCE_UNIQUE_TAG) \
    X(0x40, GATING_TAG_DISCRIMINATOR,    handle_discriminator,    ENFORCE_UNIQUE_TAG) \
    X(0x82, GATING_TAG_INTRO_MESSAGE,    handle_intro_message,    ENFORCE_UNIQUE_TAG) \
    X(0x83, GATING_TAG_TINY_URL,         handle_tiny_url,         ENFORCE_UNIQUE_TAG) \
    X(0x84, GATING_TAG_TRANSACTION_TYPE, handle_transaction_type, ENFORCE_UNIQUE_TAG) \
    X(0x15, GATING_TAG_SIGNATURE,        handle_signature,        ENFORCE_UNIQUE_TAG)
// clang-format on

DEFINE_TLV_PARSER(GATING_TAGS, &handle_common, parse_gating_tlv)

static bool handle_common(const tlv_data_t *data, gating_tlv_out_t *out) {
    if (data->tag != GATING_TAG_SIGNATURE) {
        CX_ASSERT(cx_hash_update((cx_hash_t *) &out->hash_ctx, data->raw.ptr, data->raw.size));
    }
    return true;
}

static int parse_gating_descriptor(gating_tlv_out_t *tlv_out) {
    buffer_t payload = {.ptr = G_command.message, .size = G_command.message_length};
    cx_sha256_init(&tlv_out->hash_ctx);

    if (!parse_gating_tlv(&payload, tlv_out, &tlv_out->received_tags)) {
        PRINTF("Error: parse_gating_tlv failed\n");
        return -1;
    }

    if (!TLV_CHECK_RECEIVED_TAGS(tlv_out->received_tags,
                                 GATING_TAG_STRUCT_TYPE,
                                 GATING_TAG_STRUCT_VERSION,
                                 GATING_TAG_PROGRAM_ID,
                                 GATING_TAG_INTRO_MESSAGE,
                                 GATING_TAG_TINY_URL,
                                 GATING_TAG_TRANSACTION_TYPE,
                                 GATING_TAG_SIGNATURE)) {
        PRINTF("Error: missing required fields\n");
        return -1;
    }

    uint8_t tlv_hash[CX_SHA256_SIZE] = {0};
    CX_ASSERT(cx_hash_final((cx_hash_t *) &tlv_out->hash_ctx, tlv_hash));
    buffer_t hash = {.ptr = tlv_hash, .size = sizeof(tlv_hash)};

    uint8_t expected_key_usage = CERTIFICATE_PUBLIC_KEY_USAGE_GATED_SIGNING;
    cx_curve_t curve = CX_CURVE_SECP256K1;
    check_signature_with_pki_status_t err = check_signature_with_pki(hash,
                                                                     &expected_key_usage,
                                                                     &curve,
                                                                     tlv_out->signature);
    if (err != CHECK_SIGNATURE_WITH_PKI_SUCCESS) {
        PRINTF("Error: signature verification failed (%d)\n", err);
        return -1;
    }

    PRINTF("Gating descriptor signature is valid\n");
    return 0;
}

static int store_gating_descriptor(const gating_tlv_out_t *tlv_out) {
    if (!APP_MEM_CALLOC((void **) &G_gating_descriptor, sizeof(gating_descriptor_t))) {
        PRINTF("Error: memory allocation failed for the gating descriptor\n");
        return -1;
    }
    memcpy(G_gating_descriptor, &tlv_out->descriptor, sizeof(gating_descriptor_t));
    PRINTF("Gating descriptor stored\n");
    return 0;
}

int handle_provide_gating_descriptor(void) {
    PRINTF("handle_provide_gating_descriptor\n");

    // A new descriptor replaces the previous one
    reset_gating_descriptor();

    gating_tlv_out_t tlv_out;
    memset(&tlv_out, 0, sizeof(tlv_out));

    if (parse_gating_descriptor(&tlv_out) != 0) {
        PRINTF("Error: invalid gating descriptor\n");
        return reply_sw(ApduReplySolanaInvalidGatingDescriptor);
    }

    if (store_gating_descriptor(&tlv_out) != 0) {
        PRINTF("Error: cannot store the gating descriptor\n");
        return reply_sw(ApduReplySdkNotEnoughSpace);
    }

    return reply_sw(ApduReplySuccess);
}

void reset_gating_descriptor(void) {
    PRINTF("reset_gating_descriptor\n");
    // The review screens point into the descriptor
    ui_reset_gating_screen();
    APP_MEM_FREE_AND_NULL((void **) &G_gating_descriptor);
}

static void increment_gating_counter(void) {
    uint8_t counter = (N_storage.gating_counter % GATED_SIGNING_MAX_COUNT) + 1;
    PRINTF("gating_counter=%d\n", counter);
    nvm_write((void *) &N_storage.gating_counter, (void *) &counter, sizeof(counter));
}

int apply_gating_descriptor(const MessageHeader *header,
                            const uint8_t *instructions_section,
                            size_t instructions_section_length) {
    int ret = 0;
    if (G_gating_descriptor == NULL) {
        PRINTF("No gating descriptor to apply\n");
    } else if (!message_has_matching_instruction(header,
                                                 instructions_section,
                                                 instructions_section_length,
                                                 &G_gating_descriptor->program_id,
                                                 G_gating_descriptor->discriminator,
                                                 G_gating_descriptor->discriminator_length)) {
        PRINTF("Error: the gating descriptor matches no instruction\n");
        ret = -1;
    } else {
        PRINTF("The gating descriptor matches an instruction\n");
        increment_gating_counter();
        G_gating_descriptor->show_screen = (N_storage.gating_counter == 1);
        PRINTF("show_screen=%d\n", G_gating_descriptor->show_screen);
    }
    return ret;
}
