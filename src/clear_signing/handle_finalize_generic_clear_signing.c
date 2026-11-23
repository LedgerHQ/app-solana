#include <os.h>
#include <string.h>

#include "handle_finalize_generic_clear_signing.h"
#include "cs_transaction.h"
#include "cs_merge_engine.h"
#include "cs_display_renderer.h"
#include "cs_account_schema.h"
#include "cs_instruction_template.h"
#include "cs_token_account_cache.h"
#include "cs_alt_cache.h"
#include "apdu.h"
#include "globals.h"
#include "io.h"
#include "reply.h"
#include "app_mem_utils.h"
#include "sol/parser.h"
#include "sol/printer.h"
#include "compute_budget_instruction.h"
#include "idl_pool.h"
#include "idl_walker.h"
#include "idl_kinds.h"
#include "sol/pubkey.h"
#include "utils.h"
#include "ed25519_helpers.h"

// Fee-relevant ComputeBudget values, held by value so the append site can point at them.
typedef struct cs_compute_budget_summary_s {
    bool has_unit_limit;
    ComputeBudgetChangeUnitLimitInfo unit_limit;
    bool has_unit_price;
    ComputeBudgetChangeUnitPriceInfo unit_price;
} cs_compute_budget_summary_t;

// One MINT_ASSOC binding: a token account and the mint of its token. Both pubkeys borrow
// the buffered transaction.
typedef struct mint_binding_s {
    const uint8_t *token_account;
    const uint8_t *mint;
} mint_binding_t;

// The MINT_ASSOC map over caller-owned storage. Carrying the capacity beside the count keeps
// every append able to refuse rather than run past the allocation.
typedef struct mint_binding_map_s {
    mint_binding_t *bindings;
    size_t count;
    size_t capacity;
} mint_binding_map_t;

// The owner map over caller-owned storage, capacity included for the same reason as the mint
// map.
typedef struct owner_binding_map_s {
    cs_owner_binding_t *bindings;
    size_t count;
    size_t capacity;
} owner_binding_map_t;

// Record a token account -> mint binding from a MINT_ASSOC pair. Returns 0, -1 when the
// transaction or the attested state gives that account another mint, or when the map is full.
static int append_mint_binding(mint_binding_map_t *map,
                               const uint8_t *token_account,
                               const uint8_t *mint) {
    const cs_token_account_t *attested = cs_token_account_cache_find(token_account);
    if (attested != NULL && attested->has_mint && memcmp(attested->mint, mint, PUBKEY_SIZE) != 0) {
        PRINTF("finalize cs: account %.*H bound to a mint its attested state denies, refusing\n",
               PUBKEY_SIZE,
               token_account);
        return -1;
    }
    const mint_binding_t *existing = NULL;
    for (size_t b = 0; b < map->count && existing == NULL; b++) {
        if (memcmp(map->bindings[b].token_account, token_account, PUBKEY_SIZE) == 0) {
            existing = &map->bindings[b];
        }
    }
    if (existing != NULL && memcmp(existing->mint, mint, PUBKEY_SIZE) != 0) {
        PRINTF("finalize cs: account %.*H bound to two different mints, refusing to sign\n",
               PUBKEY_SIZE,
               token_account);
        return -1;
    }
    if (existing != NULL) {
        PRINTF("finalize cs: account %.*H is already bound to this same mint\n",
               PUBKEY_SIZE,
               token_account);
    } else {
        // The caller sizes the map for one pair per instruction, so a full map means the walk
        // read more pairs than the transaction can hold.
        if (map->count >= map->capacity) {
            PRINTF("finalize cs: mint binding map full at %d entries\n", (int) map->capacity);
            return -1;
        }
        map->bindings[map->count].token_account = token_account;
        map->bindings[map->count].mint = mint;
        map->count++;
        PRINTF("finalize cs: mint binding added for account %.*H\n", PUBKEY_SIZE, token_account);
    }
    return 0;
}

// Record a token account -> owner binding from an OWNER_ASSOC pair, in effect for the
// instructions after the declaring one. Returns 0, -1 when the transaction or the attested
// state gives that account another owner, or when the map is full.
static int append_owner_binding(owner_binding_map_t *map,
                                const uint8_t *token_account,
                                const uint8_t *owner,
                                size_t declaring_instruction_index) {
    // The attested owner is compared even when the canonical ATA check keeps it out of the
    // map: it still states who owned the account.
    const cs_token_account_t *attested = cs_token_account_cache_find(token_account);
    if (attested != NULL && attested->has_owner &&
        memcmp(attested->owner, owner, PUBKEY_SIZE) != 0) {
        PRINTF("finalize cs: account %.*H bound to an owner its attested state denies, refusing\n",
               PUBKEY_SIZE,
               token_account);
        return -1;
    }
    const cs_owner_binding_t *existing = NULL;
    for (size_t b = 0; b < map->count && existing == NULL; b++) {
        if (memcmp(map->bindings[b].token_account, token_account, PUBKEY_SIZE) == 0) {
            existing = &map->bindings[b];
        }
    }
    if (existing != NULL && memcmp(existing->owner, owner, PUBKEY_SIZE) != 0) {
        PRINTF("finalize cs: account %.*H bound to two different owners, refusing to sign\n",
               PUBKEY_SIZE,
               token_account);
        return -1;
    }
    if (existing != NULL) {
        PRINTF("finalize cs: account %.*H is already bound to this same owner\n",
               PUBKEY_SIZE,
               token_account);
    } else {
        // The caller sizes the map for one pair per instruction plus one per attested state,
        // so a full map here means the walk read more pairs than the transaction can hold.
        if (map->count >= map->capacity) {
            PRINTF("finalize cs: owner binding map full at %d entries\n", (int) map->capacity);
            return -1;
        }
        map->bindings[map->count].token_account = token_account;
        map->bindings[map->count].owner = owner;
        map->bindings[map->count].first_instruction_in_effect = declaring_instruction_index + 1;
        map->count++;
        PRINTF("finalize cs: owner binding added for account %.*H from instruction %d\n",
               PUBKEY_SIZE,
               token_account,
               (int) (declaring_instruction_index + 1));
    }
    return 0;
}

// Find the mint of a token account, in the MINT_ASSOC bindings then in the attested cache.
// Returns NULL when neither covers it.
static const uint8_t *lookup_mint_binding(const mint_binding_map_t *map, const uint8_t *token_ref) {
    for (size_t b = 0; b < map->count; b++) {
        if (memcmp(map->bindings[b].token_account, token_ref, PUBKEY_SIZE) == 0) {
            return map->bindings[b].mint;
        }
    }
    // A state naming no mint covers nothing here.
    const cs_token_account_t *entry = cs_token_account_cache_find(token_ref);
    if (entry != NULL && entry->has_mint) {
        return entry->mint;
    }
    PRINTF("finalize cs: no mint bound to this token reference\n");
    return NULL;
}

// Resolve a token reference to its mint, per spec "Token amount metadata resolution".
static const uint8_t *resolve_field_mint(const mint_binding_map_t *map, const uint8_t *token_ref) {
    const uint8_t *mint = lookup_mint_binding(map, token_ref);
    if (mint != NULL) {
        return mint;
    }
    return token_ref;
}

// Resolve the token amount metadata mint of each port's own account.
static void resolve_port_display_mints(cs_instruction_result_t *instruction_result,
                                       const mint_binding_map_t *mint_map) {
    for (size_t p = 0; p < instruction_result->resolved_port_count; p++) {
        if (instruction_result->resolved_ports[p].account == NULL) {
            PRINTF("finalize cs: port %d names no account, no display mint\n", (int) p);
            continue;
        }
        instruction_result->resolved_ports[p].account_display_mint = resolve_field_mint(
            mint_map,
            instruction_result->resolved_ports[p].account);
        PRINTF("finalize cs: port %d display mint=%.*H\n",
               (int) p,
               PUBKEY_SIZE,
               instruction_result->resolved_ports[p].account_display_mint);
    }
}

// Resolve an instruction accounts-array index to its pubkey. Returns NULL when the index is
// out of range, or when an ALT-loaded key has no attested resolution.
static const uint8_t *pubkey_from_account_index(const cs_transaction_t *cs_tx,
                                                const MessageHeader *header,
                                                const Instruction *instruction,
                                                size_t account_index) {
    if (account_index >= instruction->accounts_length) {
        PRINTF("finalize cs: account_index %d out of range (%d)\n",
               (int) account_index,
               (int) instruction->accounts_length);
        return NULL;
    }
    uint8_t pubkey_index = instruction->accounts[account_index];

    const uint8_t *pubkey;
    if (pubkey_index < header->pubkeys_header.pubkeys_length) {
        // Static key: read directly from the message's account list.
        pubkey = header->pubkeys[pubkey_index].data;
    } else {
        // ALT-loaded key: map the global index back to its (alt_address, entry_index) origin.
        const uint8_t *alt_address = NULL;
        uint8_t entry_index = 0;
        if (resolve_alt_loaded_index(cs_tx->transaction,
                                     cs_tx->transaction_size,
                                     pubkey_index,
                                     &alt_address,
                                     &entry_index) != 0) {
            PRINTF("finalize cs: pubkey_index %d is not a resolvable ALT-loaded account\n",
                   pubkey_index);
            return NULL;
        }
        // Only an attested ALT_RESOLUTION descriptor can supply the concrete key.
        pubkey = cs_alt_cache_find(alt_address, entry_index);
        if (pubkey == NULL) {
            PRINTF("finalize cs: no ALT resolution for entry index %d, refusing to sign\n",
                   entry_index);
            return NULL;
        }
    }
    return pubkey;
}

// What reading one accounts-array slot yielded, per spec "Unset account slots".
enum account_slot_resolution {
    ACCOUNT_SLOT_RESOLVED,
    ACCOUNT_SLOT_UNSET,
    ACCOUNT_SLOT_REFUSED,
};

// Read one accounts-array slot, writing its address on RESOLVED.
static enum account_slot_resolution resolve_account_slot(const cs_transaction_t *cs_tx,
                                                         const MessageHeader *header,
                                                         const Instruction *instruction,
                                                         uint8_t account_index,
                                                         bool is_optional,
                                                         uint8_t strategy,
                                                         const uint8_t **out_pubkey) {
    *out_pubkey = NULL;
    enum account_slot_resolution outcome;
    // Test the range first: an unresolved ALT key also has no address, but it is not OMITTED.
    if (account_index >= instruction->accounts_length) {
        if (is_optional && strategy == CS_OPTIONAL_ACCOUNT_STRATEGY_OMITTED) {
            PRINTF("finalize cs: slot %d is past the account list, OMITTED means unset\n",
                   account_index);
            outcome = ACCOUNT_SLOT_UNSET;
        } else {
            // PROGRAM_ID keeps every declared slot present, so a short account list means
            // the descriptor and the deployed program disagree.
            PRINTF("finalize cs: slot %d out of range and not an OMITTED optional, refusing\n",
                   account_index);
            outcome = ACCOUNT_SLOT_REFUSED;
        }
    } else {
        const uint8_t *pubkey = pubkey_from_account_index(cs_tx,
                                                          header,
                                                          instruction,
                                                          account_index);
        if (pubkey == NULL) {
            PRINTF("finalize cs: slot %d holds no determinable address, refusing\n", account_index);
            outcome = ACCOUNT_SLOT_REFUSED;
        } else if (is_optional && strategy == CS_OPTIONAL_ACCOUNT_STRATEGY_PROGRAM_ID &&
                   memcmp(pubkey,
                          header->pubkeys[instruction->program_id_index].data,
                          PUBKEY_SIZE) == 0) {
            PRINTF("finalize cs: slot %d holds the program id, PROGRAM_ID means unset\n",
                   account_index);
            outcome = ACCOUNT_SLOT_UNSET;
        } else {
            *out_pubkey = pubkey;
            outcome = ACCOUNT_SLOT_RESOLVED;
        }
    }
    return outcome;
}

// Resolve which of an instruction's accounts it may write, for the merge guards to reason
// over. Returns 0, -1 on allocation failure.
static int collect_writable_accounts(const cs_transaction_t *cs_tx,
                                     const MessageHeader *header,
                                     const Instruction *instruction,
                                     size_t alt_writable_count,
                                     cs_instruction_result_t *result) {
    result->writable_complete = true;
    if (instruction->accounts_length == 0) {
        PRINTF("finalize cs: instruction has no accounts, no writable list\n");
        return 0;
    }
    // Sized to every slot, since how many are writable is only known while walking them.
    if (!APP_MEM_CALLOC((void **) &result->writable_accounts,
                        instruction->accounts_length * sizeof(*result->writable_accounts))) {
        PRINTF("finalize cs: writable account list allocation failed\n");
        return -1;
    }

    // The raw account list is walked, not the descriptor's ports: a write the descriptor
    // never mentioned is exactly what the guards need to see.
    for (size_t slot = 0; slot < instruction->accounts_length; slot++) {
        if (!pubkey_index_is_writable(header, alt_writable_count, instruction->accounts[slot])) {
            continue;
        }
        const uint8_t *pubkey = pubkey_from_account_index(cs_tx, header, instruction, slot);
        // An ALT-loaded account with no attested resolution cannot be named, so the list
        // is recorded as partial instead of quietly missing an entry.
        if (pubkey == NULL) {
            PRINTF("finalize cs: writable slot %d unresolved, list marked incomplete\n",
                   (int) slot);
            result->writable_complete = false;
            continue;
        }
        result->writable_accounts[result->writable_account_count] = pubkey;
        result->writable_account_count++;
    }
    PRINTF("finalize cs: %d writable accounts collected, complete=%d\n",
           (int) result->writable_account_count,
           result->writable_complete);
    return 0;
}

// Resolve an instruction's raw account list, one entry for each slot, which lets the
// conditions see an address no port declares. Returns 0, -1 on allocation failure.
static int collect_all_accounts(const cs_transaction_t *cs_tx,
                                const MessageHeader *header,
                                const Instruction *instruction,
                                cs_instruction_result_t *result) {
    if (instruction->accounts_length == 0) {
        PRINTF("finalize cs: instruction has no accounts, no raw list\n");
    } else {
        if (!APP_MEM_CALLOC((void **) &result->accounts,
                            instruction->accounts_length * sizeof(*result->accounts))) {
            PRINTF("finalize cs: raw account list allocation failed\n");
            return -1;
        }
        for (size_t slot = 0; slot < instruction->accounts_length; slot++) {
            result->accounts[slot] = pubkey_from_account_index(cs_tx, header, instruction, slot);
            PRINTF("finalize cs: raw account slot %d known=%d\n",
                   (int) slot,
                   result->accounts[slot] != NULL);
        }
        result->account_count = instruction->accounts_length;
        PRINTF("finalize cs: %d raw accounts collected\n", (int) result->account_count);
    }
    return 0;
}

// Where an ARGUMENT_PATH walker result must be scattered after the single walk.
enum walk_scatter_kind {
    WALK_SCATTER_DISPLAY_FIELD,
    WALK_SCATTER_PORT_AMOUNT,
    WALK_SCATTER_PORT_MINT,
    WALK_SCATTER_RESET_AMOUNT,
    WALK_SCATTER_RESET_MINT,
    WALK_SCATTER_HIDE_TARGET,
    WALK_SCATTER_OWNER,
    WALK_SCATTER_FIELD_DECIMALS,
};

typedef struct walk_scatter_target_s {
    uint8_t kind;  // enum walk_scatter_kind
    size_t index;  // display field / port / reset / hide-rule index (unused for OWNER)
} walk_scatter_target_t;

// ARGUMENT_PATH registrations for one walk.
typedef struct argument_match_set_s {
    idl_match_path_t *paths;
    walk_scatter_target_t *targets;
    size_t count;
    size_t capacity;
} argument_match_set_t;

// Register one ARGUMENT_PATH VALUE path into the walker match set, recording where
// its result is scattered. A set without storage only counts the path. Returns 0, -1 when
// the path length is out of range or the set is full.
static int match_set_register(argument_match_set_t *match_set,
                              const uint8_t *path,
                              size_t path_size,
                              uint8_t kind,
                              size_t index) {
    PRINTF("finalize cs: register argument path kind=%d index=%u\n", kind, index);
    if (path_size == 0 || path_size > UINT8_MAX) {
        PRINTF("finalize cs: argument path size %u out of range\n", path_size);
        return -1;
    }
    if (match_set->paths != NULL) {
        if (match_set->count >= match_set->capacity) {
            PRINTF("finalize cs: argument match set full at %u entries\n", match_set->capacity);
            return -1;
        }
        PRINTF("finalize cs: argument path stored at %u\n", match_set->count);
        match_set->paths[match_set->count].path = path;
        match_set->paths[match_set->count].path_size = (uint8_t) path_size;
        // A display field renders one line per element; every other site reads one value and
        // has nowhere to put a second, so a path iterating into one aborts the walk.
        match_set->paths[match_set->count].allow_iteration = (kind == WALK_SCATTER_DISPLAY_FIELD);
        match_set->targets[match_set->count].kind = kind;
        match_set->targets[match_set->count].index = index;
    } else {
        PRINTF("finalize cs: argument path counted\n");
    }
    match_set->count++;
    return 0;
}

static int register_argument_paths(const cs_instruction_template_t *template,
                                   argument_match_set_t *match_set) {
    PRINTF("finalize cs: register argument paths, storage=%d\n", match_set->paths != NULL);
    // One walk resolves every ARGUMENT_PATH VALUE, so each match records where its result
    // goes.
    int register_status = 0;
    for (size_t f = 0; f < template->display_field_count && register_status == 0; f++) {
        if (template->display_fields[f].source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
            register_status = match_set_register(match_set,
                                                 template->display_fields[f].argument.path,
                                                 template->display_fields[f].argument.path_size,
                                                 WALK_SCATTER_DISPLAY_FIELD,
                                                 f);
            // ARGUMENT_PATH is the zero source, so only has_decimals says a path is there.
            if (register_status == 0 &&
                template->display_fields[f].argument.param_type == CS_PARAM_TYPE_TOKEN_AMOUNT &&
                template->display_fields[f].argument.format.token_amount.has_decimals &&
                template->display_fields[f].argument.format.token_amount.decimals.source ==
                    CS_VALUE_SOURCE_ARGUMENT_PATH) {
                register_status = match_set_register(
                    match_set,
                    template->display_fields[f].argument.format.token_amount.decimals.argument.path,
                    template->display_fields[f]
                        .argument.format.token_amount.decimals.argument.path_size,
                    WALK_SCATTER_FIELD_DECIMALS,
                    f);
            }
        }
    }
    for (size_t p = 0; p < template->port_count && register_status == 0; p++) {
        if (template->ports[p].amount.kind == CS_AMOUNT_KIND_NUMERIC &&
            template->ports[p].amount.has_value &&
            template->ports[p].amount.value.source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
            register_status = match_set_register(match_set,
                                                 template->ports[p].amount.value.payload,
                                                 template->ports[p].amount.value.payload_size,
                                                 WALK_SCATTER_PORT_AMOUNT,
                                                 p);
        }
        if (register_status == 0 && template->ports[p].has_token &&
            template->ports[p].token.kind == CS_TOKEN_KIND_DIRECT &&
            template->ports[p].token.has_value &&
            template->ports[p].token.value.source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
            register_status = match_set_register(match_set,
                                                 template->ports[p].token.value.payload,
                                                 template->ports[p].token.value.payload_size,
                                                 WALK_SCATTER_PORT_MINT,
                                                 p);
        }
    }
    for (size_t r = 0; r < template->account_reset_count && register_status == 0; r++) {
        if (template->account_resets[r].has_reset_value &&
            template->account_resets[r].reset_value.has_value &&
            template->account_resets[r].reset_value.value.source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
            register_status = match_set_register(
                match_set,
                template->account_resets[r].reset_value.value.payload,
                template->account_resets[r].reset_value.value.payload_size,
                WALK_SCATTER_RESET_AMOUNT,
                r);
        }
        if (register_status == 0 && template->account_resets[r].has_token &&
            template->account_resets[r].token.kind == CS_TOKEN_KIND_DIRECT &&
            template->account_resets[r].token.has_value &&
            template->account_resets[r].token.value.source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
            register_status = match_set_register(
                match_set,
                template->account_resets[r].token.value.payload,
                template->account_resets[r].token.value.payload_size,
                WALK_SCATTER_RESET_MINT,
                r);
        }
    }
    for (size_t h = 0; h < template->hide_rule_count && register_status == 0; h++) {
        if (template->hide_rules[h].target.source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
            register_status = match_set_register(match_set,
                                                 template->hide_rules[h].target.payload,
                                                 template->hide_rules[h].target.payload_size,
                                                 WALK_SCATTER_HIDE_TARGET,
                                                 h);
        }
    }
    if (register_status == 0 && template->has_owner_assoc &&
        template->owner_assoc_owner.source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
        register_status = match_set_register(match_set,
                                             template->owner_assoc_owner.payload,
                                             template->owner_assoc_owner.payload_size,
                                             WALK_SCATTER_OWNER,
                                             0);
    }
    if (register_status != 0) {
        PRINTF("finalize cs: argument path registration failed\n");
        return -1;
    }
    PRINTF("finalize cs: %u argument paths registered\n", match_set->count);
    return 0;
}

// What one use site that reads a single value got back from the walk.
enum slot_outcome {
    SLOT_OUTCOME_RESOLVED,   // the walk matched the leaf the path names
    SLOT_OUTCOME_ABSENT,     // the walk visited the parent, which holds no value
    SLOT_OUTCOME_UNREACHED,  // the walk never visited the parent: descriptor and data disagree
};

// Read one walked slot on behalf of a use site that consumes exactly one value. Returns 0
// with *outcome set, -1 when the slot holds several values.
static int single_value_outcome(const idl_resolved_slot_t *slot,
                                const idl_resolved_leaf_t **leaf,
                                enum slot_outcome *outcome) {
    *leaf = NULL;
    if (slot->value_count > 1) {
        PRINTF("finalize cs: %d values where one is read\n", (int) slot->value_count);
        return -1;
    }
    if (slot->value_count == 1) {
        *leaf = &slot->values[0];
        *outcome = SLOT_OUTCOME_RESOLVED;
    } else if (slot->parent_visited) {
        PRINTF("finalize cs: the transaction states this value is not there\n");
        *outcome = SLOT_OUTCOME_ABSENT;
    } else {
        PRINTF("finalize cs: the walk never visited this path's parent\n");
        *outcome = SLOT_OUTCOME_UNREACHED;
    }
    return 0;
}

// Resolve the port's ACCOUNT_INDEX candidate list to one account, per spec "Account
// resolution". Writes the winning address and slot on RESOLVED, and answers UNSET when
// every candidate is an unset optional slot.
static enum account_slot_resolution resolve_port_account(const cs_transaction_t *cs_tx,
                                                         const MessageHeader *header,
                                                         const Instruction *instruction,
                                                         const cs_value_flow_port_t *port,
                                                         const uint8_t **out_pubkey,
                                                         uint8_t *out_index) {
    *out_pubkey = NULL;
    enum account_slot_resolution outcome = ACCOUNT_SLOT_UNSET;
    // Only an unset candidate falls through: substituting a later one for an address the
    // device cannot read would sign against an account nobody chose.
    for (size_t c = 0; c < port->candidate_count && outcome == ACCOUNT_SLOT_UNSET; c++) {
        outcome = resolve_account_slot(cs_tx,
                                       header,
                                       instruction,
                                       port->account_candidates[c],
                                       port->has_optional_account_strategy,
                                       port->optional_account_strategy,
                                       out_pubkey);
        if (outcome == ACCOUNT_SLOT_RESOLVED) {
            *out_index = port->account_candidates[c];
        }
    }
    PRINTF("finalize cs: port account resolution over %d candidates gave %d\n",
           (int) port->candidate_count,
           outcome);
    return outcome;
}

// Resolve a non-ARGUMENT_PATH VALUE that must yield a 32-byte pubkey. ARGUMENT_PATH
// is handled through the walker instead. Returns the pubkey or NULL on error.
static const uint8_t *resolve_pubkey_value_direct(const cs_transaction_t *cs_tx,
                                                  const MessageHeader *header,
                                                  const Instruction *instruction,
                                                  const cs_stored_value_t *value) {
    if (value->source == CS_VALUE_SOURCE_ACCOUNT_PATH) {
        if (value->payload_size != 1) {
            PRINTF("finalize cs: pubkey ACCOUNT_PATH payload size %d != 1\n",
                   (int) value->payload_size);
            return NULL;
        }
        return pubkey_from_account_index(cs_tx, header, instruction, value->payload[0]);
    } else if (value->source == CS_VALUE_SOURCE_CONSTANT) {
        if (value->payload_size != PUBKEY_SIZE) {
            PRINTF("finalize cs: pubkey CONSTANT payload size %d != 32\n",
                   (int) value->payload_size);
            return NULL;
        }
        return value->payload;
    }
    PRINTF("finalize cs: unexpected pubkey VALUE source %d\n", value->source);
    return NULL;
}

// Gives the unsigned IDL kind that matches the size of a CONSTANT amount.
static int constant_amount_leaf_kind(size_t payload_size, uint8_t *out_kind) {
    // A CONSTANT carries no IDL kind, so its byte count is its width, read little-endian like
    // every other embedded number. The parser already refused any other length.
    if (idl_unsigned_kind_for_width(payload_size, out_kind) != 0) {
        PRINTF("finalize cs: constant amount size %d is not an integer width\n",
               (int) payload_size);
        return -1;
    }
    return 0;
}

// Read out an amount the descriptor states outright, rather than one it points into the
// instruction data for. Returns 0, -1.
static int resolve_amount_value_direct(const cs_stored_value_t *value,
                                       const uint8_t **out_bytes,
                                       size_t *out_size,
                                       uint8_t *out_kind) {
    // Only a CONSTANT gets this far. An ACCOUNT_PATH would resolve to an address, which is
    // not a number, and the substructure parser turns those away on arrival.
    if (value->source != CS_VALUE_SOURCE_CONSTANT) {
        PRINTF("finalize cs: unexpected amount VALUE source %d\n", value->source);
        return -1;
    }
    if (constant_amount_leaf_kind(value->payload_size, out_kind) != 0) {
        return -1;
    }
    *out_bytes = value->payload;
    *out_size = value->payload_size;
    return 0;
}

// Whether a leaf reached through the instruction data can serve as an amount.
static bool amount_leaf_kind_is_readable(uint8_t kind) {
    // A pubkey, a string, or a width past the decoders gives bytes no comparison can use.
    size_t width = 0;
    if (idl_unsigned_kind_width(kind, &width) != 0) {
        PRINTF("finalize cs: amount leaf kind %d is not a readable integer\n", kind);
        return false;
    }
    return true;
}

// Resolve everything local to one port except ARGUMENT_PATH values (filled by the
// walker scatter) and the RESOLVE mint (read from the binding map afterwards).
static int resolve_port_local(const cs_transaction_t *cs_tx,
                              const MessageHeader *header,
                              const Instruction *instruction,
                              const cs_value_flow_port_t *port,
                              cs_resolved_port_t *out) {
    out->value_kind = port->value_kind;
    out->amount_kind = port->amount.kind;
    if (port->has_token) {
        out->token_kind = port->token.kind;
    } else {
        out->token_kind = CS_TOKEN_KIND_NULL;
    }

    const uint8_t *account = NULL;
    enum account_slot_resolution outcome = resolve_port_account(cs_tx,
                                                                header,
                                                                instruction,
                                                                port,
                                                                &account,
                                                                &out->account_index);
    if (outcome == ACCOUNT_SLOT_REFUSED) {
        return -1;
    }

    if (outcome == ACCOUNT_SLOT_UNSET) {
        PRINTF("finalize cs: port account is unset, the port declares no leg\n");
    } else {
        out->account = account;
        out->resolved = true;

        if (port->amount.kind == CS_AMOUNT_KIND_NUMERIC && port->amount.has_value &&
            port->amount.value.source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
            if (resolve_amount_value_direct(&port->amount.value,
                                            &out->amount_le,
                                            &out->amount_size,
                                            &out->amount_leaf_kind) != 0) {
                return -1;
            }
        }

        // DIRECT non-ARGUMENT_PATH mint resolves now; RESOLVE waits for the binding
        // map; ARGUMENT_PATH mint is filled by the walker scatter.
        if (port->has_token && port->token.kind == CS_TOKEN_KIND_DIRECT && port->token.has_value &&
            port->token.value.source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
            const uint8_t *mint = resolve_pubkey_value_direct(cs_tx,
                                                              header,
                                                              instruction,
                                                              &port->token.value);
            if (mint == NULL) {
                return -1;
            }
            out->mint = mint;
        }
    }
    return 0;
}

// Resolve the ledger that a witnessed scope names in the declaring instruction. Returns -1 when
// WITNESS_RESET_INDEX is past the instruction's accounts. An unknown address leaves it NULL.
static int resolve_reset_witness_ledger(const cs_transaction_t *cs_tx,
                                        const MessageHeader *header,
                                        const Instruction *instruction,
                                        const cs_account_reset_t *reset,
                                        cs_resolved_reset_t *out) {
    if (!reset->has_scope || !reset->scope.has_witness) {
        PRINTF("finalize cs: reset carries no witness\n");
        out->witness_ledger_account = NULL;
    } else if (reset->scope.witness_reset_index >= instruction->accounts_length) {
        PRINTF("finalize cs: WITNESS_RESET_INDEX %d out of range (%d), refusing\n",
               reset->scope.witness_reset_index,
               (int) instruction->accounts_length);
        return -1;
    } else {
        out->witness_ledger_account = pubkey_from_account_index(cs_tx,
                                                                header,
                                                                instruction,
                                                                reset->scope.witness_reset_index);
        PRINTF("finalize cs: witness ledger at slot %d known=%d\n",
               reset->scope.witness_reset_index,
               out->witness_ledger_account != NULL);
    }
    return 0;
}

// Resolve everything local to one account reset (ARGUMENT_PATH amount deferred to
// the walker scatter). Returns 0, -1 on error.
static int resolve_reset_local(const cs_transaction_t *cs_tx,
                               const MessageHeader *header,
                               const Instruction *instruction,
                               const cs_account_reset_t *reset,
                               cs_resolved_reset_t *out) {
    const uint8_t *account = pubkey_from_account_index(cs_tx,
                                                       header,
                                                       instruction,
                                                       reset->account_index);
    if (account == NULL) {
        PRINTF("finalize cs: reset account at slot %d unresolved\n", reset->account_index);
        return -1;
    }
    out->account = account;
    if (resolve_reset_witness_ledger(cs_tx, header, instruction, reset, out) != 0) {
        PRINTF("finalize cs: reset witness resolution failed\n");
        return -1;
    }
    out->value_kind = reset->value_kind;
    if (reset->has_token) {
        out->token_kind = reset->token.kind;
    } else {
        out->token_kind = CS_TOKEN_KIND_NULL;
    }

    // Read exactly as a port's TOKEN_VALUE is, so the two sides of a claim land in the same
    // domain: DIRECT resolves here, RESOLVE waits for the binding map and ARGUMENT_PATH is
    // filled by the walker scatter.
    if (reset->has_token && reset->token.kind == CS_TOKEN_KIND_DIRECT && reset->token.has_value &&
        reset->token.value.source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
        const uint8_t *mint = resolve_pubkey_value_direct(cs_tx,
                                                          header,
                                                          instruction,
                                                          &reset->token.value);
        if (mint == NULL) {
            return -1;
        }
        out->mint = mint;
    }
    if (reset->has_reset_value && reset->reset_value.has_value &&
        reset->reset_value.value.source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
        if (resolve_amount_value_direct(&reset->reset_value.value,
                                        &out->amount_le,
                                        &out->amount_size,
                                        &out->amount_leaf_kind) != 0) {
            return -1;
        }
        out->has_amount = true;
    }
    return 0;
}

// Give one display field the single value its source holds, for a source the walk does not
// read. Returns 0, -1 when the value list cannot be allocated.
static int result_field_set_single(cs_instruction_result_t *result,
                                   size_t field,
                                   uint8_t kind,
                                   const uint8_t *value,
                                   size_t value_size) {
    if (!APP_MEM_CALLOC((void **) &result->resolved[field].values, sizeof(idl_resolved_leaf_t))) {
        PRINTF("finalize cs: display field %d value allocation failed\n", (int) field);
        return -1;
    }
    result->resolved[field].values[0].kind = kind;
    result->resolved[field].values[0].value = value;
    result->resolved[field].values[0].value_size = value_size;
    result->resolved[field].value_count = 1;
    PRINTF("finalize cs: display field %d holds one value of kind %d\n", (int) field, kind);
    return 0;
}

// Resolve one instruction's RESOLVE-kind port token mints through the binding map. Returns 0,
// -1 on error.
static int resolve_port_mints_for_instruction(const cs_transaction_t *cs_tx,
                                              const MessageHeader *header,
                                              const Instruction *instruction,
                                              const cs_instruction_template_t *template,
                                              cs_resolved_port_t *resolved_ports,
                                              const mint_binding_map_t *mint_map) {
    for (size_t p = 0; p < template->port_count; p++) {
        if (!template->ports[p].has_token ||
            template->ports[p].token.kind != CS_TOKEN_KIND_RESOLVE) {
            continue;
        }
        // A port declaring no leg carries no token identity to bind.
        if (!resolved_ports[p].resolved) {
            PRINTF("finalize cs: port %d account is unset, no mint to bind\n", (int) p);
            continue;
        }
        const uint8_t *token_ref;
        if (template->ports[p].token.has_account) {
            token_ref = pubkey_from_account_index(cs_tx,
                                                  header,
                                                  instruction,
                                                  template->ports[p].token.account_index);
        } else {
            token_ref = resolved_ports[p].account;
        }
        if (token_ref == NULL) {
            PRINTF("finalize cs: port %d RESOLVE token reference unresolved\n", (int) p);
            return -1;
        }
        const uint8_t *mint = lookup_mint_binding(mint_map, token_ref);
        if (mint == NULL && template->ports[p].token.has_fallback_account) {
            mint = pubkey_from_account_index(cs_tx,
                                             header,
                                             instruction,
                                             template->ports[p].token.fallback_account_index);
            if (mint == NULL) {
                PRINTF("finalize cs: port %d fallback account unresolved\n", (int) p);
                return -1;
            }
        }
        // No binding and no declared fallback leaves the port without a mint. The token
        // account's own address is not one, and writing it here would answer with a mint the
        // descriptor never named instead of reporting that none was read.
        if (mint == NULL) {
            PRINTF("finalize cs: port %d RESOLVE token bound to no mint\n", (int) p);
        }
        resolved_ports[p].mint = mint;
    }
    return 0;
}

// Resolve one instruction's RESOLVE-kind reset token mints through the binding map. Returns 0,
// -1 on error.
static int resolve_reset_mints_for_instruction(const cs_transaction_t *cs_tx,
                                               const MessageHeader *header,
                                               const Instruction *instruction,
                                               const cs_instruction_template_t *template,
                                               cs_resolved_reset_t *resolved_resets,
                                               const mint_binding_map_t *mint_map) {
    for (size_t r = 0; r < template->account_reset_count; r++) {
        if (!template->account_resets[r].has_token ||
            template->account_resets[r].token.kind != CS_TOKEN_KIND_RESOLVE) {
            continue;
        }
        const uint8_t *token_ref;
        if (template->account_resets[r].token.has_account) {
            token_ref = pubkey_from_account_index(cs_tx,
                                                  header,
                                                  instruction,
                                                  template->account_resets[r].token.account_index);
        } else {
            token_ref = resolved_resets[r].account;
        }
        if (token_ref == NULL) {
            PRINTF("finalize cs: reset %d RESOLVE token reference unresolved\n", (int) r);
            return -1;
        }
        const uint8_t *mint = lookup_mint_binding(mint_map, token_ref);
        if (mint == NULL && template->account_resets[r].token.has_fallback_account) {
            mint = pubkey_from_account_index(
                cs_tx,
                header,
                instruction,
                template->account_resets[r].token.fallback_account_index);
            if (mint == NULL) {
                PRINTF("finalize cs: reset %d fallback account unresolved\n", (int) r);
                return -1;
            }
        }
        // No binding and no declared fallback leaves the reset in no domain, which is what
        // stops it from being matched against another claim whose mint is equally unknown.
        if (mint == NULL) {
            PRINTF("finalize cs: reset %d RESOLVE token bound to no mint\n", (int) r);
        }
        resolved_resets[r].mint = mint;
    }
    return 0;
}

// Copy the CONSTANT DECIMALS of every TOKEN_AMOUNT display field into the result.
static void copy_constant_field_decimals(const cs_instruction_template_t *template,
                                         cs_instruction_result_t *result) {
    PRINTF("finalize cs: copy constant field decimals\n");
    for (size_t f = 0; f < template->display_field_count; f++) {
        if (template->display_fields[f].source == CS_VALUE_SOURCE_ARGUMENT_PATH &&
            template->display_fields[f].argument.param_type == CS_PARAM_TYPE_TOKEN_AMOUNT &&
            template->display_fields[f].argument.format.token_amount.has_decimals &&
            template->display_fields[f].argument.format.token_amount.decimals.source ==
                CS_VALUE_SOURCE_CONSTANT) {
            result->field_decimals[f].value = template->display_fields[f]
                                                  .argument.format.token_amount.decimals.constant;
            result->field_decimals[f].is_known = true;
            PRINTF("finalize cs: field %u constant decimals=%d\n",
                   f,
                   result->field_decimals[f].value);
        }
    }
}

// Fill one result slot from one parsed instruction. Returns 0, -1 on error.
static int walk_instruction_inner(const cs_transaction_t *cs_tx,
                                  const MessageHeader *header,
                                  const Instruction *instruction,
                                  const uint8_t *program_id,
                                  const cs_instruction_template_t *template,
                                  cs_instruction_result_t *result,
                                  const argument_match_set_t *match_set,
                                  idl_resolved_slot_t *walker_results,
                                  size_t walked_index,
                                  mint_binding_map_t *mint_map,
                                  owner_binding_map_t *owner_map) {
    PRINTF("finalize cs: walking instruction %d\n", (int) walked_index);
    if (idl_pool_provide(template->idl_type_pool,
                         template->idl_type_pool_size,
                         template->idl_root_type) != 0) {
        PRINTF("finalize cs: idl pool load failed\n");
        return -1;
    }

    int walk_status = idl_walker_run(instruction->data,
                                     instruction->data_length,
                                     program_id,
                                     match_set->paths,
                                     match_set->count,
                                     walker_results);
    idl_pool_reset();
    if (walk_status != 0) {
        PRINTF("finalize cs: walk failed\n");
        return -1;
    }

    // Scatter each walker result to its recorded destination. Each use site decides what an
    // absent value means, but an unreached path always refuses the transaction.
    const uint8_t *owner_walker_pubkey = NULL;
    for (size_t w = 0; w < match_set->count; w++) {
        size_t index = match_set->targets[w].index;
        if (match_set->targets[w].kind == WALK_SCATTER_DISPLAY_FIELD) {
            if (walker_results[w].value_count == 0 && !walker_results[w].parent_visited) {
                PRINTF("finalize cs: display field %d path is unreached\n", (int) index);
                return -1;
            }
            // The result owns the slot's lists from here, so the scratch must not free them.
            memcpy(&result->resolved[index], &walker_results[w], sizeof(idl_resolved_slot_t));
            memset(&walker_results[w], 0, sizeof(idl_resolved_slot_t));
            continue;
        }

        const idl_resolved_leaf_t *leaf = NULL;
        enum slot_outcome outcome;
        if (single_value_outcome(&walker_results[w], &leaf, &outcome) != 0) {
            PRINTF("finalize cs: scatter kind %d index %d reads one value\n",
                   match_set->targets[w].kind,
                   (int) index);
            return -1;
        }
        if (outcome == SLOT_OUTCOME_UNREACHED) {
            PRINTF("finalize cs: scatter kind %d index %d path is unreached\n",
                   match_set->targets[w].kind,
                   (int) index);
            return -1;
        }

        switch (match_set->targets[w].kind) {
            case WALK_SCATTER_PORT_AMOUNT:
                // An amount the device could not read is not an amount of zero, and the
                // program is free to read a missing one as the whole balance. The port
                // states a movement of unknown size, which pins its instruction.
                if (outcome == SLOT_OUTCOME_ABSENT || !amount_leaf_kind_is_readable(leaf->kind)) {
                    PRINTF("finalize cs: port %d amount went unread\n", (int) index);
                    result->resolved_ports[index].amount_unread = true;
                } else {
                    result->resolved_ports[index].amount_le = leaf->value;
                    result->resolved_ports[index].instruction_amount_le = leaf->value;
                    result->resolved_ports[index].amount_size = leaf->value_size;
                    result->resolved_ports[index].amount_leaf_kind = leaf->kind;
                }
                break;
            case WALK_SCATTER_PORT_MINT:
                // The mint stays NULL, which the engine reads as a token identity that
                // agrees with nothing rather than as one that matches.
                if (outcome == SLOT_OUTCOME_ABSENT) {
                    PRINTF("finalize cs: port %d DIRECT mint is absent, identity unknown\n",
                           (int) index);
                } else if (leaf->kind != IDL_KIND_PUBKEY_32 || leaf->value_size != PUBKEY_SIZE) {
                    PRINTF("finalize cs: port %d DIRECT mint path is not a pubkey\n", (int) index);
                    return -1;
                } else {
                    result->resolved_ports[index].mint = leaf->value;
                }
                break;
            case WALK_SCATTER_RESET_AMOUNT:
                // An unread reset value must not count as zero: a zero is the strongest claim
                // the substructure can make.
                if (outcome == SLOT_OUTCOME_ABSENT || !amount_leaf_kind_is_readable(leaf->kind)) {
                    PRINTF("finalize cs: reset %d value went unread\n", (int) index);
                    result->resolved_resets[index].value_unread = true;
                } else {
                    result->resolved_resets[index].amount_le = leaf->value;
                    result->resolved_resets[index].amount_size = leaf->value_size;
                    result->resolved_resets[index].amount_leaf_kind = leaf->kind;
                    result->resolved_resets[index].has_amount = true;
                }
                break;
            case WALK_SCATTER_RESET_MINT:
                // The mint stays NULL, which leaves the reset in no domain rather than in
                // one it never named.
                if (outcome == SLOT_OUTCOME_ABSENT) {
                    PRINTF("finalize cs: reset %d DIRECT mint is absent, domain unknown\n",
                           (int) index);
                } else if (leaf->kind != IDL_KIND_PUBKEY_32 || leaf->value_size != PUBKEY_SIZE) {
                    PRINTF("finalize cs: reset %d DIRECT mint path is not a pubkey\n", (int) index);
                    return -1;
                } else {
                    result->resolved_resets[index].mint = leaf->value;
                }
                break;
            case WALK_SCATTER_HIDE_TARGET:
                // An absent target leaves the rule with nothing to test, and a condition the
                // device cannot evaluate does not hide the instruction.
                if (outcome == SLOT_OUTCOME_ABSENT) {
                    PRINTF("finalize cs: hide rule %d target is absent\n", (int) index);
                } else if (leaf->kind != IDL_KIND_PUBKEY_32 || leaf->value_size != PUBKEY_SIZE) {
                    PRINTF("finalize cs: hide rule %d target path is not a pubkey\n", (int) index);
                    return -1;
                } else {
                    result->resolved_hide_rules[index].target = leaf->value;
                }
                break;
            case WALK_SCATTER_OWNER:
                if (outcome == SLOT_OUTCOME_ABSENT) {
                    PRINTF("finalize cs: owner assoc owner is absent, binding dropped\n");
                } else if (leaf->kind != IDL_KIND_PUBKEY_32 || leaf->value_size != PUBKEY_SIZE) {
                    PRINTF("finalize cs: owner assoc path is not a pubkey\n");
                    return -1;
                } else {
                    owner_walker_pubkey = leaf->value;
                }
                break;
            case WALK_SCATTER_FIELD_DECIMALS:
                // An absent scale is not an error here: it stays unknown.
                if (outcome == SLOT_OUTCOME_ABSENT) {
                    PRINTF("finalize cs: field %u decimals are absent\n", index);
                } else if (idl_decode_integer_le_u8(leaf->value,
                                                    leaf->value_size,
                                                    leaf->kind,
                                                    &result->field_decimals[index].value) != 0) {
                    PRINTF("finalize cs: field %u decimals are not a scale\n", index);
                    return -1;
                } else {
                    result->field_decimals[index].is_known = true;
                    PRINTF("finalize cs: field %u decimals=%d\n",
                           index,
                           result->field_decimals[index].value);
                }
                break;
            default:
                PRINTF("finalize cs: unknown scatter kind %d\n", match_set->targets[w].kind);
                return -1;
        }
    }

    // Resolve ACCOUNT_PATH fields from the instruction's accounts array
    for (size_t f = 0; f < template->display_field_count; f++) {
        if (template->display_fields[f].source != CS_VALUE_SOURCE_ACCOUNT_PATH) {
            continue;
        }
        const uint8_t *pubkey = NULL;
        enum account_slot_resolution outcome = resolve_account_slot(
            cs_tx,
            header,
            instruction,
            template->display_fields[f].account.index,
            template->display_fields[f].account.has_optional_account_strategy,
            template->display_fields[f].account.optional_account_strategy,
            &pubkey);
        if (outcome == ACCOUNT_SLOT_REFUSED) {
            PRINTF("finalize cs: ACCOUNT_PATH field %d names no address\n", (int) f);
            return -1;
        }
        if (outcome == ACCOUNT_SLOT_UNSET) {
            // A valueless field is what keeps it off the review and out of the field total.
            PRINTF("finalize cs: ACCOUNT_PATH field %d is unset, it is not displayed\n", (int) f);
        } else {
            if (result_field_set_single(result, f, IDL_KIND_PUBKEY_32, pubkey, PUBKEY_SIZE) != 0) {
                return -1;
            }
        }
    }

    // Resolve CONSTANT fields directly from the template
    for (size_t f = 0; f < template->display_field_count; f++) {
        if (template->display_fields[f].source != CS_VALUE_SOURCE_CONSTANT) {
            continue;
        }
        if (result_field_set_single(result,
                                    f,
                                    IDL_KIND_PUBKEY_32,
                                    template->display_fields[f].constant.address,
                                    PUBKEY_SIZE) != 0) {
            return -1;
        }
    }

    // Resolve each port's local values (account, non-ARGUMENT_PATH amount and
    // DIRECT mint). RESOLVE mints wait for the binding map.
    for (size_t p = 0; p < template->port_count; p++) {
        if (resolve_port_local(cs_tx,
                               header,
                               instruction,
                               &template->ports[p],
                               &result->resolved_ports[p]) != 0) {
            PRINTF("finalize cs: port %d resolution failed\n", (int) p);
            return -1;
        }
    }

    // Resolve each account reset's local values.
    for (size_t r = 0; r < template->account_reset_count; r++) {
        if (resolve_reset_local(cs_tx,
                                header,
                                instruction,
                                &template->account_resets[r],
                                &result->resolved_resets[r]) != 0) {
            PRINTF("finalize cs: reset %d resolution failed\n", (int) r);
            return -1;
        }
    }

    // Resolve non-ARGUMENT_PATH hide-rule targets (ARGUMENT_PATH filled above).
    for (size_t h = 0; h < template->hide_rule_count; h++) {
        if (template->hide_rules[h].target.source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
            const uint8_t *target = resolve_pubkey_value_direct(cs_tx,
                                                                header,
                                                                instruction,
                                                                &template->hide_rules[h].target);
            if (target == NULL) {
                PRINTF("finalize cs: hide rule %d target resolution failed\n", (int) h);
                return -1;
            }
            result->resolved_hide_rules[h].target = target;
        }
    }

    // Seed the owner-binding map from this instruction's OWNER_ASSOC pair. When the transaction
    // states that the owner is absent, the pair is dropped and binds no other address.
    bool owner_assoc_bound = template->has_owner_assoc;
    if (template->has_owner_assoc &&
        template->owner_assoc_owner.source == CS_VALUE_SOURCE_ARGUMENT_PATH &&
        owner_walker_pubkey == NULL) {
        PRINTF("finalize cs: owner assoc owner is absent, no binding\n");
        owner_assoc_bound = false;
    }
    if (owner_assoc_bound) {
        const uint8_t *owner;
        if (template->owner_assoc_owner.source == CS_VALUE_SOURCE_ARGUMENT_PATH) {
            owner = owner_walker_pubkey;
        } else {
            owner = resolve_pubkey_value_direct(cs_tx,
                                                header,
                                                instruction,
                                                &template->owner_assoc_owner);
            if (owner == NULL) {
                return -1;
            }
        }
        const uint8_t *owner_token_account = pubkey_from_account_index(
            cs_tx,
            header,
            instruction,
            template->owner_assoc_account);
        if (owner_token_account == NULL) {
            PRINTF("finalize cs: owner assoc account index out of range\n");
            return -1;
        }
        if (append_owner_binding(owner_map, owner_token_account, owner, walked_index) != 0) {
            return -1;
        }
        // The merge engine's accountEffectsDisplayedElsewhere reads the pair per instruction,
        // and the raw accounts list is compacted so it cannot recover them by slot index.
        result->has_resolved_owner_assoc = true;
        result->owner_assoc_token_account = owner_token_account;
        result->owner_assoc_owner = owner;
    }

    // The mint reads below come before this instruction's own MINT_ASSOC joins the map, so
    // they see only the bindings of earlier instructions and the attested states.
    for (size_t f = 0; f < template->display_field_count; f++) {
        const cs_display_field_t *field = &template->display_fields[f];
        if (field->source != CS_VALUE_SOURCE_ARGUMENT_PATH) {
            continue;
        }
        if (field->argument.param_type != CS_PARAM_TYPE_TOKEN_AMOUNT) {
            continue;
        }
        switch (field->argument.format.token_amount.mint_source) {
            case CS_TOKEN_MINT_NATIVE:
            case CS_TOKEN_MINT_NONE:
                break;
            case CS_TOKEN_MINT_ACCOUNT_INDEX: {
                const uint8_t *token_ref = pubkey_from_account_index(
                    cs_tx,
                    header,
                    instruction,
                    field->argument.format.token_amount.ref.account_index);
                if (token_ref == NULL) {
                    PRINTF("finalize cs: TOKEN account index out of range\n");
                    return -1;
                }
                result->field_mint[f] = resolve_field_mint(mint_map, token_ref);
                break;
            }
            case CS_TOKEN_MINT_CONSTANT:
                result->field_mint[f] = resolve_field_mint(
                    mint_map,
                    field->argument.format.token_amount.ref.mint);
                break;
            default:
                PRINTF("finalize cs: unknown TOKEN mint_source %d\n",
                       field->argument.format.token_amount.mint_source);
                return -1;
        }
    }
    copy_constant_field_decimals(template, result);
    resolve_port_display_mints(result, mint_map);
    if (resolve_port_mints_for_instruction(cs_tx,
                                           header,
                                           instruction,
                                           template,
                                           result->resolved_ports,
                                           mint_map) != 0) {
        return -1;
    }
    if (resolve_reset_mints_for_instruction(cs_tx,
                                            header,
                                            instruction,
                                            template,
                                            result->resolved_resets,
                                            mint_map) != 0) {
        return -1;
    }

    // Seed the mint-binding map from this instruction's MINT_ASSOC pair, for the instructions
    // after this one.
    if (template->has_mint_assoc) {
        const uint8_t *token_account = pubkey_from_account_index(cs_tx,
                                                                 header,
                                                                 instruction,
                                                                 template->mint_assoc_account);
        const uint8_t *mint = pubkey_from_account_index(cs_tx,
                                                        header,
                                                        instruction,
                                                        template->mint_assoc_mint);
        if (token_account == NULL || mint == NULL) {
            PRINTF("finalize cs: mint_assoc index out of range\n");
            return -1;
        }
        if (append_mint_binding(mint_map, token_account, mint) != 0) {
            return -1;
        }
        // The merge engine's accountEffectsDisplayedElsewhere reads the pair per instruction,
        // and the raw accounts list is compacted so it cannot recover them by slot index.
        result->has_resolved_mint_assoc = true;
        result->mint_assoc_token_account = token_account;
        result->mint_assoc_mint = mint;
    }
    return 0;
}

// Match one instruction to its template, allocate its result arrays and fill the result.
// Returns 0, -1 on error.
static int walk_instruction(const cs_transaction_t *cs_tx,
                            const MessageHeader *header,
                            const Instruction *instruction,
                            const uint8_t *program_id,
                            size_t alt_writable_count,
                            cs_instruction_result_t *result,
                            size_t walked_index,
                            mint_binding_map_t *mint_map,
                            owner_binding_map_t *owner_map) {
    const cs_instruction_template_t *template = cs_instruction_template_find(
        program_id,
        instruction->data,
        instruction->data_length);
    if (template == NULL) {
        PRINTF("finalize cs: no template for instruction, refusing to sign\n");
        return -1;
    }
    // A template committing to an account shape must fit the instruction it matched,
    // otherwise its ACCOUNT_PATH indices point at accounts it never described.
    if (template->has_account_schema && !cs_account_schema_matches(&template->account_schema,
                                                                   header,
                                                                   instruction,
                                                                   alt_writable_count)) {
        PRINTF("finalize cs: instruction does not fit its template account schema\n");
        return -1;
    }
    result->template = template;
    result->instruction_data = instruction->data;
    result->instruction_data_size = instruction->data_length;
    result->resolved_count = template->display_field_count;
    result->resolved_port_count = template->port_count;
    result->resolved_hide_rule_count = template->hide_rule_count;
    result->resolved_reset_count = template->account_reset_count;

    size_t field_count = template->display_field_count;
    bool alloc_ok = true;
    if (field_count > 0) {
        alloc_ok = APP_MEM_CALLOC((void **) &result->resolved,
                                  field_count * sizeof(*result->resolved)) &&
                   APP_MEM_CALLOC((void **) &result->field_mint,
                                  field_count * sizeof(*result->field_mint)) &&
                   APP_MEM_CALLOC((void **) &result->field_decimals,
                                  field_count * sizeof(*result->field_decimals));
    }
    if (alloc_ok && template->port_count > 0) {
        alloc_ok = APP_MEM_CALLOC((void **) &result->resolved_ports,
                                  template->port_count * sizeof(*result->resolved_ports));
    }
    if (alloc_ok && template->hide_rule_count > 0) {
        alloc_ok = APP_MEM_CALLOC((void **) &result->resolved_hide_rules,
                                  template->hide_rule_count * sizeof(*result->resolved_hide_rules));
    }
    if (alloc_ok && template->account_reset_count > 0) {
        alloc_ok = APP_MEM_CALLOC((void **) &result->resolved_resets,
                                  template->account_reset_count * sizeof(*result->resolved_resets));
    }
    if (!alloc_ok) {
        PRINTF("finalize cs: result array allocation failed\n");
        return -1;
    }

    if (collect_writable_accounts(cs_tx, header, instruction, alt_writable_count, result) != 0) {
        return -1;
    }
    if (collect_all_accounts(cs_tx, header, instruction, result) != 0) {
        return -1;
    }

    // A first registration pass without storage sizes the scratch for the second one.
    argument_match_set_t match_set = {.paths = NULL, .targets = NULL, .count = 0, .capacity = 0};
    if (register_argument_paths(template, &match_set) != 0) {
        PRINTF("finalize cs: argument path count failed\n");
        return -1;
    }
    match_set.capacity = match_set.count;
    match_set.count = 0;
    PRINTF("finalize cs: argument path capacity=%u\n", match_set.capacity);
    idl_resolved_slot_t *walker_results = NULL;
    int rc = 0;
    if (match_set.capacity > 0) {
        if (!APP_MEM_CALLOC((void **) &match_set.paths,
                            match_set.capacity * sizeof(*match_set.paths)) ||
            !APP_MEM_CALLOC((void **) &match_set.targets,
                            match_set.capacity * sizeof(*match_set.targets)) ||
            !APP_MEM_CALLOC((void **) &walker_results,
                            match_set.capacity * sizeof(*walker_results))) {
            PRINTF("finalize cs: walk scratch allocation failed\n");
            rc = -1;
        }
    } else {
        PRINTF("finalize cs: no argument path to walk\n");
    }
    if (rc == 0) {
        rc = register_argument_paths(template, &match_set);
    }
    if (rc == 0) {
        rc = walk_instruction_inner(cs_tx,
                                    header,
                                    instruction,
                                    program_id,
                                    template,
                                    result,
                                    &match_set,
                                    walker_results,
                                    walked_index,
                                    mint_map,
                                    owner_map);
    }

    // Free scratch in reverse order of allocation.
    if (walker_results != NULL) {
        // Every slot a display field took over was zeroed at the handover, so what is left
        // here is what no use site kept.
        idl_walker_free_slots(walker_results, match_set.capacity);
        APP_MEM_FREE_AND_NULL((void **) &walker_results);
    }
    if (match_set.targets != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &match_set.targets);
    }
    if (match_set.paths != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &match_set.paths);
    }
    return rc;
}

// Parse one ComputeBudget instruction into the running fee summary. Returns 0, -1 on a
// malformed instruction.
static int accumulate_compute_budget(const Instruction *instruction,
                                     cs_compute_budget_summary_t *summary) {
    ComputeBudgetInfo info;
    if (parse_compute_budget_instructions(instruction, &info) != 0) {
        PRINTF("finalize cs: malformed ComputeBudget instruction\n");
        return -1;
    }
    // Last writer wins on duplicates; the chain rejects duplicates anyway.
    if (info.kind == ComputeBudgetChangeUnitLimit) {
        summary->has_unit_limit = true;
        memcpy(&summary->unit_limit, &info.change_unit_limit, sizeof(summary->unit_limit));
    } else if (info.kind == ComputeBudgetChangeUnitPrice) {
        summary->has_unit_price = true;
        memcpy(&summary->unit_price, &info.change_unit_price, sizeof(summary->unit_price));
    }
    PRINTF("finalize cs: ComputeBudget kind=%d accumulated\n", (int) info.kind);
    return 0;
}

static bool attested_account_is_canonical_ata(const cs_token_account_t *entry) {
    // The descriptor does not give the token program of the account, so try SPL Token and
    // Token-2022. Matching the wrong one would be a PDA collision.
    bool is_canonical = validate_associated_token_address(entry->owner,
                                                          entry->mint,
                                                          entry->account_address,
                                                          false) ||
                        validate_associated_token_address(entry->owner,
                                                          entry->mint,
                                                          entry->account_address,
                                                          true);
    if (!is_canonical) {
        PRINTF("finalize cs: account %.*H is not the canonical ATA of its attested owner\n",
               PUBKEY_SIZE,
               entry->account_address);
    }
    return is_canonical;
}

// Extend the owner-binding map with the attested TOKEN_ACCOUNT_STATE bindings, in effect for
// every instruction. Returns 0, -1 when the map is full.
static int append_attested_owner_bindings(owner_binding_map_t *map) {
    for (size_t i = 0; i < cs_token_account_cache_count(); i++) {
        const cs_token_account_t *entry = cs_token_account_cache_at(i);
        if (entry == NULL) {
            continue;
        }
        // A state attesting an address with no token state names no owner to bind.
        if (!entry->has_owner) {
            PRINTF("finalize cs: attested state %d carries no owner\n", (int) i);
            continue;
        }
        // The canonical ATA check below cannot derive the address without the mint.
        if (!entry->has_mint) {
            PRINTF("finalize cs: attested state %d carries an owner but no mint\n", (int) i);
            continue;
        }
        // An attested owner says who owns the account, not who may close it. Only a canonical
        // ATA starts with no close authority and needs its owner to sign for one.
        if (!attested_account_is_canonical_ata(entry)) {
            continue;
        }
        // The caller sizes the map for one pair per instruction plus one per attested state,
        // so a full map here means the cache grew past what the caller counted.
        if (map->count >= map->capacity) {
            PRINTF("finalize cs: owner binding map full at %d entries\n", (int) map->capacity);
            return -1;
        }
        // The cache outlives the merge run, so its storage backs the borrowed pointers.
        map->bindings[map->count].token_account = entry->account_address;
        map->bindings[map->count].owner = entry->owner;
        map->bindings[map->count].first_instruction_in_effect = 0;
        map->count++;
        PRINTF("finalize cs: attested owner binding added for account %.*H\n",
               PUBKEY_SIZE,
               entry->account_address);
    }
    return 0;
}

// Walk every transaction instruction against its template into per-instruction results, and
// seed the caller-owned binding maps. Returns 0, -1 on error.
static int walk_transaction(const cs_transaction_t *cs_tx,
                            cs_instruction_result_t *walked_instructions,
                            size_t *walked_instructions_count,
                            mint_binding_map_t *mint_map,
                            owner_binding_map_t *owner_map,
                            cs_compute_budget_summary_t *cb_summary) {
    Parser parser = {cs_tx->transaction, cs_tx->transaction_size};
    MessageHeader header;
    if (parse_message_header(&parser, &header) != 0) {
        PRINTF("finalize cs: failed to parse buffered transaction\n");
        return -1;
    }

    // Writable-block boundary of the ALT-loaded key range. Computed once here because
    // it depends on the whole message, then applied to every raw account index.
    size_t alt_writable_count = 0;
    if (message_alt_writable_count(cs_tx->transaction,
                                   cs_tx->transaction_size,
                                   &alt_writable_count) != 0) {
        PRINTF("finalize cs: ALT writable count failed\n");
        return -1;
    }

    *walked_instructions_count = 0;
    memset(cb_summary, 0, sizeof(*cb_summary));

    InstructionIterator iterator;
    instruction_iterator_init(&iterator, &header, parser.buffer, parser.buffer_length);
    for (size_t i = 0; i < header.instructions_length; i++) {
        Instruction instruction;
        if (instruction_iterator_next(&iterator, &instruction) != 0) {
            PRINTF("finalize cs: failed to parse instruction %d\n", (int) i);
            return -1;
        }
        if (instruction.program_id_index >= header.pubkeys_header.pubkeys_length) {
            PRINTF("finalize cs: instruction %d program id index out of range\n", (int) i);
            return -1;
        }
        const uint8_t *program_id = header.pubkeys[instruction.program_id_index].data;

        // ComputeBudget carries no template. Its fee effect is collected and the slot is
        // skipped, so every walked slot keeps a template.
        if (memcmp(program_id, &compute_budget_program_id, PUBKEY_SIZE) == 0) {
            // A V1 message takes its priority fee from the message config and the runtime runs
            // this instruction as a no-op, whatever its data
            if (header.version == MessageVersion1) {
                PRINTF("finalize cs: ComputeBudget instruction %d has no effect in V1\n", (int) i);
            } else if (accumulate_compute_budget(&instruction, cb_summary) != 0) {
                return -1;
            }
            continue;
        }

        cs_instruction_result_t *result = &walked_instructions[*walked_instructions_count];
        if (walk_instruction(cs_tx,
                             &header,
                             &instruction,
                             program_id,
                             alt_writable_count,
                             result,
                             *walked_instructions_count,
                             mint_map,
                             owner_map) != 0) {
            PRINTF("finalize cs: instruction %d walk failed\n", (int) i);
            return -1;
        }
        (*walked_instructions_count)++;
    }

    size_t alt_table_count;
    if (instruction_iterator_finish(&iterator, &alt_table_count) != 0) {
        PRINTF("finalize cs: transaction does not end after its instructions\n");
        return -1;
    }

    if (append_attested_owner_bindings(owner_map) != 0) {
        return -1;
    }
    return 0;
}

// Free the result-owned arrays of every walked-instruction slot. Safe over the
// whole calloc'd array: unpopulated slots hold NULL pointers.
static void free_walked_instructions(cs_instruction_result_t *walked_instructions, size_t count) {
    if (walked_instructions == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        if (walked_instructions[i].writable_accounts != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &walked_instructions[i].writable_accounts);
        }
        if (walked_instructions[i].accounts != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &walked_instructions[i].accounts);
        }
        if (walked_instructions[i].resolved_resets != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &walked_instructions[i].resolved_resets);
        }
        if (walked_instructions[i].resolved_hide_rules != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &walked_instructions[i].resolved_hide_rules);
        }
        if (walked_instructions[i].resolved_ports != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &walked_instructions[i].resolved_ports);
        }
        if (walked_instructions[i].field_decimals != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &walked_instructions[i].field_decimals);
        }
        if (walked_instructions[i].field_mint != NULL) {
            APP_MEM_FREE_AND_NULL((void **) &walked_instructions[i].field_mint);
        }
        if (walked_instructions[i].resolved != NULL) {
            idl_walker_free_slots(walked_instructions[i].resolved,
                                  walked_instructions[i].resolved_count);
            APP_MEM_FREE_AND_NULL((void **) &walked_instructions[i].resolved);
        }
    }
}

// Append the priority fee field. Returns the APDU status word to send.
static uint16_t append_priority_fee_field(const MessageHeader *header, uint64_t priority_fee) {
    // Same amount-string buffer sizing the transaction summary uses for print_amount.
    char priority_fee_text[BASE58_PUBKEY_LENGTH];
    if (print_amount(priority_fee, priority_fee_text, sizeof(priority_fee_text)) != 0) {
        PRINTF("finalize cs: priority fee amount does not fit\n");
        return ApduReplySolanaInvalidGenericPreview;
    }
    PRINTF("finalize cs: priority_fee=%s\n", priority_fee_text);
    if (cs_display_renderer_append_transaction_field(priority_fee_title(header),
                                                     priority_fee_text) != 0) {
        PRINTF("finalize cs: priority fee field append failed\n");
        return ApduReplySolanaInvalidGenericPreview;
    }
    return ApduReplySuccess;
}

// Append the priority fee field when the transaction sets a priority fee. Returns the APDU status
// word to send.
static uint16_t append_priority_fee(const MessageHeader *header,
                                    cs_compute_budget_summary_t *summary) {
    ComputeBudgetFeeInfo fee_info = {0};
    fee_info.instructions_count = header->instructions_length;
    // The fee info borrows the summary's own storage, which outlives this call.
    if (summary->has_unit_limit) {
        fee_info.change_unit_limit = &summary->unit_limit;
    }
    if (summary->has_unit_price) {
        fee_info.change_unit_price = &summary->unit_price;
    }

    bool fee_is_set = false;
    uint64_t priority_fee = 0;
    if (priority_fee_compute(header, &fee_info, &fee_is_set, &priority_fee) != 0) {
        PRINTF("finalize cs: priority fee calculation failed\n");
        return ApduReplySolanaInvalidGenericPreview;
    }
    uint16_t sw;
    if (fee_is_set) {
        sw = append_priority_fee_field(header, priority_fee);
    } else {
        PRINTF("finalize cs: the transaction sets no priority fee\n");
        sw = ApduReplySuccess;
    }
    return sw;
}

// Walk, merge and render the transaction into the display buffer. Returns the APDU status
// word to send.
static uint16_t finalize_cs_run(const cs_transaction_t *cs_tx,
                                cs_instruction_result_t *walked_instructions,
                                bool *survivors,
                                mint_binding_map_t *mint_map,
                                owner_binding_map_t *owner_map) {
    size_t walked_instructions_count = 0;
    cs_compute_budget_summary_t cb_summary;
    if (walk_transaction(cs_tx,
                         walked_instructions,
                         &walked_instructions_count,
                         mint_map,
                         owner_map,
                         &cb_summary) != 0) {
        PRINTF("finalize cs: walk engine failed\n");
        return ApduReplySolanaInvalidGenericPreview;
    }

    // Parse the header for the merge context's signer set. Its pubkeys reference
    // the buffered transaction, which outlives the merge run.
    Parser parser = {cs_tx->transaction, cs_tx->transaction_size};
    MessageHeader header;
    if (parse_message_header(&parser, &header) != 0) {
        PRINTF("finalize cs: merge context header parse failed\n");
        return ApduReplySolanaInvalidGenericPreview;
    }
    // Derive the device user's own signing key so isSigner and isAnotherSigner match against
    // it, never the fee payer. Lives on this stack frame, which outlives the merge run below.
    Pubkey device_signer;
    if (get_public_key(device_signer.data, cs_tx->derivation_path, cs_tx->derivation_path_length) !=
        CX_OK) {
        PRINTF("finalize cs: device signer derivation failed\n");
        return ApduReplySolanaInvalidGenericPreview;
    }
    cs_merge_context_t context = {
        .header = &header,
        .device_signer = device_signer.data,
        .owner_bindings = owner_map->bindings,
        .owner_binding_count = owner_map->count,
        .full_instruction_display = (N_storage.settings.full_instruction_display ==
                                     FullInstructionDisplayEnabled)};
    PRINTF("finalize cs: full_instruction_display=%d\n", context.full_instruction_display);
    if (cs_merge_engine_run(walked_instructions, walked_instructions_count, &context, survivors) !=
        0) {
        PRINTF("finalize cs: merge engine failed\n");
        return ApduReplySolanaInvalidGenericPreview;
    }
    if (cs_display_renderer_run(walked_instructions, walked_instructions_count, survivors) != 0) {
        PRINTF("finalize cs: display renderer failed\n");
        return ApduReplySolanaInvalidGenericPreview;
    }

    // A fee-only transaction has no signable intent, so the priority fee field needs a rendered
    // instruction beside it.
    if (cs_display_renderer_instruction_count() > 0) {
        uint16_t fee_sw = append_priority_fee(&header, &cb_summary);
        if (fee_sw != ApduReplySuccess) {
            return fee_sw;
        }
    }
    return ApduReplySuccess;
}

int handle_finalize_generic_clear_signing(void) {
    PRINTF("handle_finalize_generic_clear_signing\n");

    int state_err = cs_check_state(CS_SESSION_STREAMING);
    if (state_err != 0) {
        return reply_sw(state_err);
    }

    if (G_command.instruction != InsFinalizeGenericClearSigning ||
        G_command.state != ApduStatePayloadComplete) {
        return reply_sw(ApduReplySdkInvalidParameter);
    }

    const cs_transaction_t *cs_tx = cs_transaction_get();
    if (cs_tx == NULL) {
        PRINTF("finalize cs: no clear-signing context\n");
        return reply_sw(ApduReplySolanaClearSigningIncomplete);
    }
    if (cs_instruction_template_pending()) {
        PRINTF("finalize cs: an instruction template was never completed\n");
        return reply_sw(ApduReplySolanaClearSigningIncomplete);
    }
    if (cs_instruction_template_committed_count() == 0) {
        PRINTF("finalize cs: no instruction templates provided\n");
        return reply_sw(ApduReplySolanaClearSigningIncomplete);
    }

    // Size the walk buffers to the real instruction count, bounded only by the
    // wire transaction and the pool. An empty transaction has nothing to sign.
    Parser parser = {cs_tx->transaction, cs_tx->transaction_size};
    MessageHeader header;
    if (parse_message_header(&parser, &header) != 0 || header.instructions_length == 0) {
        PRINTF("finalize cs: bad or empty transaction header\n");
        return reply_sw(ApduReplySolanaClearSigningIncomplete);
    }
    size_t instruction_count = header.instructions_length;
    // Owner bindings come from two sources: at most one OWNER_ASSOC per instruction, plus
    // one per chain-attested token account state the host preloaded.
    size_t owner_binding_capacity = instruction_count + cs_token_account_cache_count();

    cs_instruction_result_t *walked_instructions = NULL;
    bool *survivors = NULL;
    mint_binding_t *bindings = NULL;
    cs_owner_binding_t *owner_bindings = NULL;
    bool alloc_ok = APP_MEM_CALLOC((void **) &walked_instructions,
                                   instruction_count * sizeof(*walked_instructions)) &&
                    APP_MEM_CALLOC((void **) &survivors, instruction_count * sizeof(*survivors)) &&
                    APP_MEM_CALLOC((void **) &bindings, instruction_count * sizeof(*bindings)) &&
                    APP_MEM_CALLOC((void **) &owner_bindings,
                                   owner_binding_capacity * sizeof(*owner_bindings));

    uint16_t sw;
    if (!alloc_ok) {
        PRINTF("finalize cs: walk buffer allocation failed\n");
        sw = ApduReplySolanaClearSigningIncomplete;
    } else {
        // The maps borrow the allocations above and state the capacity each append must
        // respect, so the sizing here and the appends stay one fact.
        mint_binding_map_t mint_map = {.bindings = bindings,
                                       .count = 0,
                                       .capacity = instruction_count};
        owner_binding_map_t owner_map = {.bindings = owner_bindings,
                                         .count = 0,
                                         .capacity = owner_binding_capacity};
        sw = finalize_cs_run(cs_tx, walked_instructions, survivors, &mint_map, &owner_map);
    }

    // Free in strict reverse order of allocation; each guard tolerates a NULL from
    // a short-circuited allocation above.
    if (owner_bindings != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &owner_bindings);
    }
    if (bindings != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &bindings);
    }
    if (survivors != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &survivors);
    }
    if (walked_instructions != NULL) {
        free_walked_instructions(walked_instructions, instruction_count);
        APP_MEM_FREE_AND_NULL((void **) &walked_instructions);
    }

    // On success the session survives to PROMPT UI DISPLAY; on error reply_sw abandons it.
    if (sw == ApduReplySuccess) {
        G_cs_session_state = CS_SESSION_FINALIZED;
    }
    return reply_sw(sw);
}
