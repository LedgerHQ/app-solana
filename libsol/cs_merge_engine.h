#pragma once

// Merge engine for clear signing. It reduces the walked instructions to the intent that the
// user reviews, with three stages in this order:
//   - Annotate: excludes each port whose ACTIVE_WHEN predicates do not all hold. An excluded
//     port has no leg and no screen line. An UNRESOLVED port pins its instruction: the
//     instruction does not merge or hide, and shows its own display fields.
//   - Merge: collapses a chain of value-flow legs that describes one movement. A junction is
//     the account of an upstream output and a downstream input. An exact relay has the same
//     amount on both legs. A symbolic junction moves a whole balance, and needs an
//     ACCOUNT_RESET and no unaccounted deposit. The junction ports of the survivor take the
//     far-side ports of the consumed instruction, so the walked instructions are mutable. A
//     merge is refused when every junction leg of the survivor is a creation marker.
//   - Hide: drops each survivor whose HIDE_RULEs pass (AND in a set, OR across sets).
// After the merge scan, instructions with no OPERATION_TYPE and no port are dropped, except
// pinned ones. Under full instruction display, the Merge and Hide stages do not run.
// survivors[i] is true for each walked instruction to show.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "idl_walker.h"
#include "cs_instruction_template.h"
#include "sol/parser.h"

// Result of the ACTIVE_WHEN predicates of a port. INACTIVE and UNRESOLVED both exclude the port,
// since neither leaves an amount or a token to show. INACTIVE is an answer about the
// transaction, UNRESOLVED is the absence of one.
enum cs_port_activation {
    // Every predicate was evaluated and held. Value 0, so a port with no ACTIVE_WHEN and any
    // port before annotation runs is active.
    CS_PORT_ACTIVATION_ACTIVE = 0,
    // A predicate does not hold, or the port account is unset.
    CS_PORT_ACTIVATION_INACTIVE,
    // No predicate fails, and a predicate or the port amount cannot be read.
    CS_PORT_ACTIVATION_UNRESOLVED,
};

// What the merge did to the units a port's figure is measured in, relative to the token the
// port's own descriptor was written for.
enum cs_port_units {
    // Value 0, so a port no merge rewrote keeps its descriptor's units.
    CS_PORT_UNITS_ORIGINAL = 0,
    // The port states another token than before, and its figure is measured in that token.
    CS_PORT_UNITS_REWRITTEN,
    // The port's figure is measured in another token than the one the port states.
    CS_PORT_UNITS_SPLIT,
};

// Resolved form of one VALUE_FLOW_PORT, produced by the finalize walk. Concrete
// values mirror the descriptor port in cs_value_flow_port_t. Borrowed pointers
// reference the buffered transaction / ALT cache / token-account cache / template.
typedef struct cs_resolved_port_s {
    // False only for a slot the descriptor declared optional and the transaction left
    // unset; any other unreachable address refuses before the merge.
    bool resolved;
    uint8_t activation;        // enum cs_port_activation, written by the Annotate stage
    const uint8_t *account;    // resolved port account, or NULL
    uint8_t account_index;     // accounts-array slot `account` resolved to
    uint8_t value_kind;        // enum cs_value_kind
    uint8_t amount_kind;       // enum cs_amount_kind
    const uint8_t *amount_le;  // little-endian amount bytes, or NULL
    // Leaf the walk read the amount from in the instruction data, or NULL. Display fields find
    // their port with it.
    const uint8_t *instruction_amount_le;
    size_t amount_size;
    uint8_t amount_leaf_kind;  // IDL kind of the amount leaf
    // The port's own AMOUNT_VALUE yielded no figure the device can read: its ARGUMENT_PATH
    // came back absent, or the leaf it reached is not an integer the decoders take. The
    // Annotate stage turns this into an unresolved port unless a predicate said no first.
    bool amount_unread;
    // The amount is a BALANCE whose value the device does not know. Always false for a NUMERIC
    // amount. Set by the balance pass of the merge engine.
    bool is_symbolic;
    uint8_t token_kind;   // enum cs_token_kind
    const uint8_t *mint;  // resolved mint pubkey, or NULL
    // Mint of the token account `account`, or NULL.
    const uint8_t *account_display_mint;
    uint8_t units;  // enum cs_port_units, written by the merge
} cs_resolved_port_t;

// Resolved form of one HIDE_RULE: the concrete target account.
typedef struct cs_resolved_hide_rule_s {
    const uint8_t *target;  // resolved target pubkey, or NULL
} cs_resolved_hide_rule_t;

// Resolved form of one ACCOUNT_RESET: the concrete account, the domain the claim is held
// in, and the balance it declares.
typedef struct cs_resolved_reset_s {
    const uint8_t *account;  // resolved reset account, or NULL
    uint8_t value_kind;      // enum cs_value_kind
    uint8_t token_kind;      // enum cs_token_kind
    const uint8_t *mint;     // resolved mint pubkey, or NULL
    // False when the descriptor carried no RESET_VALUE, which declares zero rather than
    // leaving the balance unknown.
    bool has_amount;
    const uint8_t *amount_le;  // little-endian amount bytes, or NULL
    size_t amount_size;
    uint8_t amount_leaf_kind;
    // The substructure carried a RESET_VALUE and the device could not read it. Such a reset
    // establishes nothing, which is not the implicit zero of one that carries no value.
    bool value_unread;
    // Written by the merge engine: whether the reset's preconditions hold where it runs.
    bool applicable;
    // Witnessed scope only: the ledger at WITNESS_RESET_INDEX, or NULL when its address is unknown.
    const uint8_t *witness_ledger_account;
} cs_resolved_reset_t;

// The scale of one TOKEN_AMOUNT display field with DECIMALS, resolved for one instruction.
// `is_known` is false when the instruction data does not hold the scale.
typedef struct cs_field_decimals_s {
    bool is_known;
    uint8_t value;
} cs_field_decimals_t;

// Per-instruction walk result: the template that matched and the resolved
// display-field leaf values plus the resolved merge-engine substructures.
typedef struct cs_instruction_result_s {
    const cs_instruction_template_t *template;
    // Raw instruction data, borrowed from the buffered transaction. Read by the
    // merge engine to match a RESET_SCOPE discriminator prefix.
    const uint8_t *instruction_data;
    size_t instruction_data_size;
    // Every writable account of the instruction's raw account list that resolved to a
    // concrete pubkey, in slot order. The guards read this rather than the ports, so a
    // write no descriptor declared still counts.
    const uint8_t **writable_accounts;  // heap, owned by the finalize walk
    size_t writable_account_count;
    // False when some writable slot could not be resolved, which happens for an
    // ALT-loaded account with no attested resolution. The list is then a subset of the
    // real one, so the instruction has to be treated as touching anything.
    bool writable_complete;
    // The instruction's raw account list, indexed by slot, writable or not. An entry is NULL
    // when the slot holds an ALT-loaded account with no attested resolution.
    const uint8_t **accounts;  // heap, owned by the finalize walk
    size_t account_count;
    idl_resolved_slot_t *resolved;  // heap, sized to resolved_count; owned by the finalize walk
    size_t resolved_count;
    // Per display-field resolved mint pubkey, heap array sized to resolved_count,
    // indexed like `resolved`. Non-NULL entry only for TOKEN_AMOUNT fields whose
    // TOKEN reference resolved to a mint.
    const uint8_t **field_mint;
    // Per display-field resolved scale, heap array sized to resolved_count, indexed like
    // `resolved`. Read only for TOKEN_AMOUNT fields with DECIMALS.
    cs_field_decimals_t *field_decimals;
    // Parallel resolved arrays, sized to the template's port / hide_rule /
    // account_reset counts. Owned by the finalize walk.
    cs_resolved_port_t *resolved_ports;
    size_t resolved_port_count;
    cs_resolved_hide_rule_t *resolved_hide_rules;
    size_t resolved_hide_rule_count;
    cs_resolved_reset_t *resolved_resets;
    size_t resolved_reset_count;
    // Resolved MINT_ASSOC pair, borrowed from the buffered transaction. The hide stage reads it
    // to learn the mint this instruction binds its token account to.
    bool has_resolved_mint_assoc;
    const uint8_t *mint_assoc_token_account;
    const uint8_t *mint_assoc_mint;
    // Resolved OWNER_ASSOC pair, borrowed from the buffered transaction. The hide stage reads it
    // to learn the owner this instruction binds its token account to.
    bool has_resolved_owner_assoc;
    const uint8_t *owner_assoc_token_account;
    const uint8_t *owner_assoc_owner;
} cs_instruction_result_t;

// One token-account -> owner binding, from OWNER_ASSOC or from an attested state.
typedef struct cs_owner_binding_s {
    const uint8_t *token_account;
    const uint8_t *owner;
    // Walked index of the first instruction the binding applies to.
    size_t first_instruction_in_effect;
} cs_owner_binding_t;

// What one merge run needs besides the instruction results: the transaction-wide facts the
// Annotate and Hide stages evaluate their shared condition vocabulary against, and the display
// option the user set on the device.
typedef struct cs_merge_context_s {
    const MessageHeader *header;  // signer set and account keys
    // The device user's own signing key, derived from the session derivation path. isSigner
    // and isAnotherSigner match against it specifically, never the fee payer or another
    // signer. NULL when the session carries no derivation path.
    const uint8_t *device_signer;
    const cs_owner_binding_t *owner_bindings;
    size_t owner_binding_count;
    // The user asked for every reviewable instruction on its own screen, so the collapse and
    // the hide stage are skipped.
    bool full_instruction_display;
} cs_merge_context_t;

// Whether a port contributes a leg and a screen line, which only an ACTIVE port does.
bool cs_port_is_active(const cs_resolved_port_t *port);

// Whether a port means to name a token and the device could not read which.
bool cs_port_token_is_unread(const cs_resolved_port_t *port);

// Mint of the token a port states, the wrapped-SOL mint for a NATIVE port. Returns NULL when
// the port states no readable token.
const uint8_t *cs_port_stated_mint(const cs_resolved_port_t *port);

// Active resolved port on an accounts-array slot, an output port before an input one. Returns
// NULL when no port covers the slot.
const cs_resolved_port_t *cs_find_port_by_account_index(const cs_instruction_result_t *item,
                                                        uint8_t account_index);

// Account an ACCOUNT_PATH field shows on screen. Returns NULL when the field shows no account.
const uint8_t *cs_account_field_displayed_account(const cs_instruction_result_t *item,
                                                  size_t field_index);

// Run the merge engine over the walked instructions. Fills survivors[i] = true for each
// instruction that should be displayed, and rewrites the junction ports of the survivors
// with the endpoints and amounts propagated from the instructions they absorbed.
// Returns 0 on success, -1 on failure.
int cs_merge_engine_run(cs_instruction_result_t *walked_instructions,
                        size_t walked_instructions_count,
                        const cs_merge_context_t *context,
                        bool *survivors);
