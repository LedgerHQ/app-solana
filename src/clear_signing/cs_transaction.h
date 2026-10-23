#pragma once

// Session-scoped captured transaction for clear signing. The copy survives the descriptor
// APDUs, which reuse the G_command.message buffer.

#include <stddef.h>
#include <stdint.h>
#include "globals.h"

typedef struct cs_transaction_s {
    uint8_t *transaction;  // heap copy of the serialized message captured at 0x0A
    size_t transaction_size;
    uint32_t derivation_path[MAX_BIP32_PATH_LENGTH];
    uint32_t derivation_path_length;
} cs_transaction_t;

// Returns the current transaction context, or NULL if no session is active.
const cs_transaction_t *cs_transaction_get(void);

// Release the captured transaction and the whole clear-signing session (instruction
// templates and merge engine) and return to the empty state. Safe when none is loaded.
void cs_transaction_reset(void);

typedef enum cs_abandon_reason_e {
    CS_ABANDON_ERROR,
    CS_ABANDON_CANCEL,
} cs_abandon_reason_t;

// Release the session data and roll the challenge, without changing the session state.
void cs_session_clear(void);

// Reset the full CS session (transaction, templates, renderer) and return to IDLE.
void cs_session_reset(void);

// Shows the status screen matching the reason if a session was active, then resets the session.
void cs_session_abandon(cs_abandon_reason_t reason);

// Returns 0 when the state matches, an error SW otherwise.
int cs_check_state(cs_session_state_t expected);

// Stores a copy of the transaction and derivation path. Returns -1 when a context
// already exists, on invalid input, or on allocation failure.
int cs_transaction_begin(const uint8_t *transaction,
                         size_t transaction_size,
                         const uint32_t *derivation_path,
                         uint32_t derivation_path_length);
