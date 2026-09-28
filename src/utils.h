#include "os.h"
#include "cx.h"
#include "globals.h"
#include <string.h>
#include "apdu.h"
#include "buffer.h"
#include "sol/printer.h"
#include "sol/parser.h"

#ifndef _UTILS_H_
#define _UTILS_H_

#define ARRAY_COUNT(array) (sizeof(array) / sizeof(array[0]))

// Marker flag for DEPRECATED ADPU exchange format
#define DATA_HAS_LENGTH_PREFIX (1 << 15)

typedef enum rlpTxType {
    TX_LENGTH = 0,
    TX_TYPE,
    TX_SENDER,
    TX_RECIPIENT,
    TX_AMOUNT,
    TX_FEE
} rlpTxType;

cx_err_t get_public_key(uint8_t publicKeyArray[static PUBKEY_LENGTH],
                        const uint32_t *derivationPath,
                        size_t pathLength);

int get_pubkey_index(const Pubkey *needle,
                     const Pubkey *haystack,
                     size_t haystack_len,
                     size_t *index);

// Locate the key the derivation path yields among the message's required signers, writing
// its header index. Returns -1 when it cannot be derived or does not sign the message.
int scan_header_for_signer(const uint32_t *derivation_path,
                           uint32_t derivation_path_length,
                           size_t *signer_index,
                           const MessageHeader *header);

// Whether the token account is the canonical associated token address of the key the derivation
// path yields, for the given mint. Returns false when the key cannot be derived.
bool is_signer_associated_token_address(const uint32_t *derivation_path,
                                        uint32_t derivation_path_length,
                                        const uint8_t mint_account[PUBKEY_LENGTH],
                                        const uint8_t token_account[PUBKEY_LENGTH],
                                        bool is_token_2022);

/**
 * Deserialize derivation path from raw bytes.
 *
 * @param[in] data_buffer
 *   Pointer to serialized bytes.
 * @param[in] data_size
 *   Size of the data_buffer.
 * @param[out] derivation_path
 *   Pointer to the target array to store deserialized data into.
 * @param[out] derivation_path_length
 *   Pointer to the variable that will hold derivation path length.
 *
 * @return zero on success, ApduReply error code otherwise.
 *
 */
int read_derivation_path(const uint8_t *data_buffer,
                         size_t data_size,
                         uint32_t *derivation_path,
                         uint32_t *derivation_path_length);

int set_result_sign_message(void);

#define SET_BIT(a) (1 << a)

#endif  //_UTILS_H_

// Outdated ?
#ifdef TEST
#include <stdio.h>
#define PRINTF(msg, arg) printf(msg, arg)
#define PIC(code)        code
#define TARGET_BLUE      1
#define MEMCLEAR(dest)   explicit_bzero(&dest, sizeof(dest));
#else
#define MEMCLEAR(dest)                       \
    do {                                     \
        explicit_bzero(&dest, sizeof(dest)); \
    } while (0)
#include "bolos_target.h"
#endif  // TEST

int copy_and_decode_pubkey(const buffer_t in_encoded_address,
                           char *out_encoded_address,
                           uint8_t *decoded_address);

// Returns true when the application version is higher than the given version
bool is_expired(uint8_t major, uint8_t minor, uint16_t patch);

void debug_print_u64(const char *prefix, uint64_t u64);

#define HAS_MASK(value, mask) (((value) & (mask)) == (mask))
