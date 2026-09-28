#pragma once

#include "os.h"
#include "ux.h"
#include "os_io_seproxyhal.h"
#include "feature_transaction_check.h"

#define CLA 0xE0

// header offsets
#define OFFSET_CLA              0
#define OFFSET_INS              1
#define OFFSET_P1               2
#define OFFSET_P2               3
#define OFFSET_LC               4
#define OFFSET_CDATA            5
#define DEPRECATED_OFFSET_CDATA 6

#define P1_CONFIRM     0x01
#define P1_NON_CONFIRM 0x00

#define P2_NONE                    0x00
#define P2_EXTEND                  (0x01 << 0)
#define P2_MORE                    (0x01 << 1)
#define P2_IS_ATA_OR_TOKEN_ACCOUNT (0x01 << 3)

// Solana chain IDs as used by the swap backend (LiFi / Transaction Check)
#define SOLANA_CHAIN_ID_MAINNET 900
#define SOLANA_CHAIN_ID_DEVNET  901
#define SOLANA_CHAIN_ID_TESTNET 902

// Off-chain message reception buffer size. v1 (sRFC 38) messages have no length prefix and no
// format-imposed bound, so this is the size preallocated for a chunked off-chain message.
#define MAX_OFFCHAIN_MESSAGE_LENGTH ((15 * 1024) - 40 - 8)

#define MAX_BIP32_PATH_LENGTH 5

// credit: https://stackoverflow.com/questions/807244/c-compiler-asserts-how-to-implement
#define CASSERT(predicate, file) _impl_CASSERT_LINE(predicate, __LINE__, file)
#define _impl_PASTE(a, b)        a##b
#define _impl_CASSERT_LINE(predicate, line, file) \
    typedef char _impl_PASTE(assertion_failed_##file##_, line)[2 * !!(predicate) -1];

typedef enum InstructionCode {
    // DEPRECATED - Use non "16" suffixed variants below
    InsDeprecatedGetAppConfiguration = 0x01,
    InsDeprecatedGetPubkey = 0x02,
    InsDeprecatedSignMessage = 0x03,
    // END DEPRECATED
    InsGetAppConfiguration = 0x04,
    InsGetPubkey = 0x05,
    InsSignMessage = 0x06,
    InsSignOffchainMessage = 0x07,
    InsSignMessagePreview = 0x08,
    InsSignMessageDelayed = 0x09,
    InsStartGenericClearSigningSession = 0x0A,
    InsPromptUiDisplay = 0x0B,
    InsFinalizeGenericClearSigning = 0x0C,
    InsTrustedInfoProvideInstructionDescriptor = 0x16,
    InsTrustedInfoGetChallenge = 0x20,
    InsTrustedInfoProvideInfo = 0x21,
    InsTrustedInfoProvideDynamicDescriptor = 0x22,
#ifdef HAVE_TRANSACTION_CHECKS
    InsProvideTransactionCheck = 0x23,
#endif
    InsProvideInstructionInfo = 0x24,
    InsProvideInstructionSubstructure = 0x25,
    InsProvideEnumVariant = 0x26,
    InsProvideTokenAccountState = 0x27,
    InsProvideAltResolution = 0x28,
    InsProvideTrustedName = 0x29,
} InstructionCode;

// Generic clear signing
typedef enum cs_session_state_e {
    CS_SESSION_IDLE,
    CS_SESSION_STREAMING,
    CS_SESSION_FINALIZED,
} cs_session_state_t;

extern cs_session_state_t G_cs_session_state;

// Tears down preview and clear-signing session state that the incoming instruction does not own.
// Called when a new command begins, before its message buffer is allocated.
void reset_unrelated_sessions(uint8_t instruction);

// SWAP flow globals, defined in SDK
extern volatile bool G_called_from_swap;
extern volatile bool G_swap_response_ready;

// display stepped screens
extern unsigned int ux_step;
extern unsigned int ux_step_count;

enum BlindSign {
    BlindSignDisabled = 0,
    BlindSignEnabled = 1,
};

enum PubkeyDisplay {
    PubkeyDisplayLong = 0,
    PubkeyDisplayShort = 1,
};

enum DisplayMode {
    DisplayModeUser = 0,
    DisplayModeExpert = 1,
};

enum FullInstructionDisplay {
    FullInstructionDisplayDisabled = 0,
    FullInstructionDisplayEnabled = 1,
};

typedef struct AppSettings {
    uint8_t allow_blind_sign;
    uint8_t pubkey_display;
    uint8_t display_mode;
#ifdef HAVE_TRANSACTION_CHECKS
    uint8_t tx_check_enable;
    uint8_t tx_check_opt_in;
#endif
    uint8_t full_instruction_display;
} AppSettings;

typedef struct internalStorage_t {
    AppSettings settings;
    uint8_t initialized;
} internalStorage_t;

extern const internalStorage_t N_storage_real;
#define N_storage (*(volatile internalStorage_t *) PIC(&N_storage_real))
