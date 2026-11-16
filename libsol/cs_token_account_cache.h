#pragma once

// Heap cache of the signed TOKEN_ACCOUNT_STATE descriptors (PROVIDE TOKEN ACCOUNT STATE, 0x27),
// keyed by token account address. They give the mint, and so the ticker and the decimals, of a
// token account whose mint is not in the transaction, for example in a plain SPL transfer.
// Allocated on demand, released on reset, kept for the session.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sol/pubkey.h"

// One cached token account state, keyed by account_address. Every field is the
// chain-attested value committed to by the HSM signature verified at ingest.
typedef struct cs_token_account_s {
    uint8_t account_address[PUBKEY_SIZE];
    // The chain reports no mint and no owner for an address without token state (not created,
    // system-owned or owned by another program). Each field can be absent alone. The field
    // behind a false flag is zeroed, never an attested key.
    bool has_mint;
    uint8_t mint[PUBKEY_SIZE];
    bool has_owner;
    uint8_t owner[PUBKEY_SIZE];
    // The token balance before the transaction, in the SPL_TOKEN domain of this mint.
    uint64_t pre_balance;
    // NATIVE balance before the transaction: the lamports above the rent-exempt reserve that are
    // not wrapped yet. A SyncNative wraps them, and a native whole-balance leg moves at most them.
    uint64_t native_pre_balance;
} cs_token_account_t;

// Store one token account state keyed by account_address. A NULL `mint` or `owner`
// is a field the descriptor omitted. Returns 0 on success, -1 when the pool cannot
// allocate or the key already exists (duplicate descriptor).
int cs_token_account_cache_add(const uint8_t account_address[PUBKEY_SIZE],
                               const uint8_t *mint,
                               const uint8_t *owner,
                               uint64_t pre_balance,
                               uint64_t native_pre_balance);

// Find the cached token account state matching account_address. Returns NULL
// when no descriptor was provided for that account.
const cs_token_account_t *cs_token_account_cache_find(const uint8_t account_address[PUBKEY_SIZE]);

size_t cs_token_account_cache_count(void);

// Cached token account state at `index`, for callers enumerating the whole cache.
// Returns NULL when the index is past the end.
const cs_token_account_t *cs_token_account_cache_at(size_t index);

// Release the cache, returning to the empty state. Safe when none allocated.
void cs_token_account_cache_reset(void);
