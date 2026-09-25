#include "os.h"
#include "cx.h"
#include <stdbool.h>
#include <stdlib.h>
#include "base58.h"
#include "bip32.h"

#include "lib_standard_app/crypto_helpers.h"

#include "utils.h"
#include "ed25519_helpers.h"

cx_err_t get_public_key(uint8_t publicKeyArray[static PUBKEY_LENGTH],
                        const uint32_t *derivationPath,
                        size_t pathLength) {
    uint8_t rawPubkey[65];
    cx_err_t cx_err;

    cx_err = bip32_derive_with_seed_get_pubkey_256(HDW_ED25519_SLIP10,
                                                   CX_CURVE_Ed25519,
                                                   derivationPath,
                                                   pathLength,
                                                   rawPubkey,
                                                   NULL,
                                                   CX_SHA512,
                                                   NULL,
                                                   0);

    if (CX_OK != cx_err) {
        PRINTF("bip32_derive_with_seed_get_pubkey_256 failed: %x\n", cx_err);
        return cx_err;
    }

    for (int i = 0; i < PUBKEY_LENGTH; i++) {
        publicKeyArray[i] = rawPubkey[PUBKEY_LENGTH + PRIVATEKEY_LENGTH - i];
    }
    if ((rawPubkey[PUBKEY_LENGTH] & 1) != 0) {
        publicKeyArray[PUBKEY_LENGTH - 1] |= 0x80;
    }
    return CX_OK;
}

int get_pubkey_index(const Pubkey *needle,
                     const Pubkey *haystack,
                     size_t haystack_len,
                     size_t *index) {
    for (size_t i = 0; i < haystack_len; ++i) {
        const Pubkey *current_pubkey = &(haystack[i]);
        if (memcmp(current_pubkey, needle, PUBKEY_SIZE) == 0) {
            *index = i;
            return 0;
        }
    }
    return -1;
}

int scan_header_for_signer(const uint32_t *derivation_path,
                           uint32_t derivation_path_length,
                           size_t *signer_index,
                           const MessageHeader *header) {
    Pubkey signer_pubkey;
    cx_err_t cx_err = get_public_key(signer_pubkey.data, derivation_path, derivation_path_length);
    if (cx_err != CX_OK) {
        PRINTF("scan_header_for_signer: key derivation failed: %x\n", cx_err);
        return -1;
    }
    // Only the first num_required_signatures accounts sign, so a key found past them is
    // present in the message without being a party to it.
    if (get_pubkey_index(&signer_pubkey,
                         header->pubkeys,
                         header->pubkeys_header.num_required_signatures,
                         signer_index) != 0) {
        PRINTF("scan_header_for_signer: device key is not a required signer\n");
        return -1;
    }
    PRINTF("scan_header_for_signer: device key signs at index %d\n", (int) *signer_index);
    return 0;
}

bool is_signer_associated_token_address(const uint32_t *derivation_path,
                                        uint32_t derivation_path_length,
                                        const uint8_t mint_account[PUBKEY_LENGTH],
                                        const uint8_t token_account[PUBKEY_LENGTH],
                                        bool is_token_2022) {
    uint8_t signer_pubkey[PUBKEY_LENGTH];
    cx_err_t cx_err = get_public_key(signer_pubkey, derivation_path, derivation_path_length);
    if (cx_err != CX_OK) {
        PRINTF("is_signer_associated_token_address: key derivation failed: %x\n", cx_err);
        return false;
    }
    PRINTF("Derived signer_pubkey = %.*H\n", PUBKEY_LENGTH, signer_pubkey);

    bool is_signer_ata = validate_associated_token_address(signer_pubkey,
                                                           mint_account,
                                                           token_account,
                                                           is_token_2022);
    PRINTF("token_account is the ATA of the signer: %d\n", is_signer_ata);
    return is_signer_ata;
}

int read_derivation_path(const uint8_t *data_buffer,
                         size_t data_size,
                         uint32_t *derivation_path,
                         uint32_t *derivation_path_length) {
    if (!data_buffer || !derivation_path || !derivation_path_length) {
        return ApduReplySdkInvalidParameter;
    }
    if (!data_size) {
        return ApduReplySolanaInvalidMessageSize;
    }
    const size_t len = data_buffer[0];
    data_buffer += 1;
    if (len < 1 || len > MAX_BIP32_PATH_LENGTH) {
        return ApduReplySolanaInvalidMessage;
    }
    if (1 + 4 * len > data_size) {
        return ApduReplySolanaInvalidMessageSize;
    }

    for (size_t i = 0; i < len; i++) {
        derivation_path[i] = ((data_buffer[0] << 24u) | (data_buffer[1] << 16u) |
                              (data_buffer[2] << 8u) | (data_buffer[3]));
        data_buffer += 4;
    }

    *derivation_path_length = len;

    // Enforce Solana derivation path policy: must start with m/44'/501'.
    // The OS already enforces this via PATH_APP_LOAD_PARAMS in the Makefile, but we also
    // enforce it at the application level as defense-in-depth, independently from the OS
    // restriction.
    if (len < 2 || derivation_path[0] != (BIP32_HARDENED_MASK | 44) ||
        derivation_path[1] != (BIP32_HARDENED_MASK | 501)) {
        PRINTF("Invalid derivation path: must start with m/44'/501'\n");
        return ApduReplySolanaInvalidDerivationPath;
    }

    return 0;
}

int set_result_sign_message(void) {
    size_t sigLen = SIGNATURE_LENGTH;
    cx_err_t cx_err;

    cx_err = bip32_derive_with_seed_eddsa_sign_hash_256(HDW_ED25519_SLIP10,
                                                        CX_CURVE_Ed25519,
                                                        G_command.derivation_path,
                                                        G_command.derivation_path_length,
                                                        CX_SHA512,
                                                        G_command.message,
                                                        G_command.message_length,
                                                        G_io_apdu_buffer,
                                                        &sigLen,
                                                        NULL,
                                                        0);

    if (cx_err != CX_OK) {
        PRINTF("bip32_derive_with_seed_eddsa_sign_hash_256 failed: %x\n", cx_err);
        return -1;
    }

    return SIGNATURE_LENGTH;
}

int copy_and_decode_pubkey(const buffer_t in_encoded_address,
                           char *out_encoded_address,
                           uint8_t *decoded_address) {
    int res;

    // Should be caught at parsing but let's double check
    if (in_encoded_address.size >= BASE58_PUBKEY_LENGTH) {
        PRINTF("Input address size exceeds buffer length\n");
        return -1;
    }

    // Should be caught at parsing but let's double check
    if (in_encoded_address.size == 0) {
        PRINTF("Input address size is 0\n");
        return -1;
    }

    // Save the encoded address
    memset(out_encoded_address, 0, BASE58_PUBKEY_LENGTH);
    memcpy(out_encoded_address, in_encoded_address.ptr, in_encoded_address.size);

    // Decode and save the decoded address
    res = base58_decode(out_encoded_address,
                        strlen(out_encoded_address),
                        decoded_address,
                        PUBKEY_LENGTH);
    if (res != PUBKEY_LENGTH) {
        PRINTF("base58_decode error, %d != PUBKEY_LENGTH %d\n", res, PUBKEY_LENGTH);
        return -1;
    }

    return 0;
}

// PRINTF cannot print u64. This function is optimized out when HAVE_PRINTF=0
void debug_print_u64(const char *prefix, uint64_t u64) {
#ifdef HAVE_PRINTF
    uint32_t u64_high = (uint32_t) (u64 >> 32);
    uint32_t u64_low = (uint32_t) (u64 & 0xFFFFFFFF);
    PRINTF("%s = 0x%08X%08X\n", prefix, u64_high, u64_low);
#else
    UNUSED(prefix);
    UNUSED(u64);
#endif
}

bool is_expired(uint8_t major, uint8_t minor, uint16_t patch) {
    bool expired = false;
    PRINTF("Not valid after %u.%u.%u, application is %u.%u.%u\n",
           major,
           minor,
           patch,
           MAJOR_VERSION,
           MINOR_VERSION,
           PATCH_VERSION);
    if (major != MAJOR_VERSION) {
        PRINTF("Expiry decided by major version\n");
        expired = major < MAJOR_VERSION;
    } else if (minor != MINOR_VERSION) {
        PRINTF("Expiry decided by minor version\n");
        expired = minor < MINOR_VERSION;
    } else {
        PRINTF("Expiry decided by patch version\n");
        expired = patch < PATCH_VERSION;
    }
    PRINTF("expired=%d\n", expired);
    return expired;
}
