#pragma once

// Merge engine for clear signing.
//
// Receives the per-instruction resolved leaf values and reduces the transaction to the
// intent the user reviews, over three stages run in order:
//
//   - Annotate: each port's ACTIVE_WHEN predicates are evaluated; a port whose predicates
//     did not all hold is excluded, so it contributes no leg and the renderer draws nothing
//     for it. Runs before the collapse scan, since it changes the port set the scan sees.
//     A port excluded on a predicate the device could not evaluate pins its instruction: the
//     device cannot say whether the movement happens, so the instruction neither merges nor
//     hides and reaches a screen on its own display fields.
//   - Merge (collapse): chains of value-flow legs that describe one movement are fused, so
//     the review shows the intent rather than the plumbing. Two rules apply at a junction,
//     the account both a downstream input port and an upstream output port name:
//       - exact relay: both legs carry the same concrete amount, so the upstream leg
//         provably passes its value through untouched.
//       - symbolic junction: at least one leg drains or fills a whole balance the device
//         cannot read from the instruction data. Collapsing is only sound when an
//         ACCOUNT_RESET establishes that balance and no unaccounted instruction deposited
//         into the account first, which the symbolic-junction guard checks.
//     The surviving instruction's junction ports are rewritten with the consumed
//     instruction's far-side ports, so the review shows the real endpoints and amount
//     instead of the intermediate account. That rewrite is why the walked instructions are
//     passed mutable: the display renderer reads the merged ports.
//     Under either rule the collapse is also refused when every leg the survivor faces the
//     junction with is a creation marker, a zero amount under no token identity. The rewrite
//     would stamp a recipient onto a leg whose only field means the account created.
//   - Hide: each merge survivor is tested against its HIDE_RULEs, grouped by rule set
//     (AND within a set, OR across sets); a survivor whose rules pass is dropped from the
//     output so its plumbing does not reach the screen.
//
// Intent-less instructions are dropped too: those declaring no OPERATION_TYPE and left with no
// port at all, which carry neither value flow nor anything else the user needs. That happens
// after the scan rather than before, so their writable accounts and ACCOUNT_RESETs still reach
// the guards above. A pinned instruction is never dropped this way, since its empty port list
// records what went unread rather than what does not happen.
//
// Under full instruction display the collapse and the hide stage do not run, so every
// instruction the user can review reaches a screen of its own with its own endpoints. Annotate
// still runs, since a port the descriptor excluded describes no movement whatever the user asked
// to see, and intent-less instructions are still dropped, since they declare no intent to draw.
//
// Output is a caller-provided bool array: survivors[i] == true means
// walked_instructions[i] should be rendered.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "idl_walker.h"
#include "cs_instruction_template.h"
#include "sol/parser.h"

// What the Annotate stage concluded about one port's ACTIVE_WHEN predicates. Inactive and
// unresolved both exclude the port, since neither leaves an amount or a token to draw. They
// differ in what the rest of the engine may read into the gap: inactive is an answer about
// this transaction, unresolved is the absence of one.
enum cs_port_activation {
    // Every predicate was evaluated and held. Value 0, so a port with no ACTIVE_WHEN and any
    // port before annotation runs is active.
    CS_PORT_ACTIVATION_ACTIVE = 0,
    // Every predicate was evaluated and at least one did not hold.
    CS_PORT_ACTIVATION_INACTIVE,
    // At least one predicate could not be evaluated, and none was evaluated false.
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
    size_t amount_size;
    uint8_t amount_leaf_kind;  // IDL kind of the amount leaf
    // The port's own AMOUNT_VALUE yielded no figure the device can read: its ARGUMENT_PATH
    // came back absent, or the leaf it reached is not an integer the decoders take. The
    // Annotate stage turns this into an unresolved port unless a predicate said no first.
    bool amount_unread;
    // A BALANCE amount the engine could not tie to a known balance: the device does
    // not know how much this leg moves. Set by the merge engine's balance pass, for
    // NUMERIC ports always false. A symbolic leg may only be collapsed under the
    // symbolic-junction guard.
    bool is_symbolic;
    uint8_t token_kind;   // enum cs_token_kind
    const uint8_t *mint;  // resolved mint pubkey, or NULL
    // Mint that token amount metadata resolution gives for `account`, or NULL.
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
} cs_resolved_reset_t;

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
    // Every account of the instruction's raw account list that resolved to a concrete
    // pubkey, in slot order, writable or not. accountUsedElsewhere reads it to prove an
    // address appears outside the current instruction even when no port declares it.
    const uint8_t **accounts;  // heap, owned by the finalize walk
    size_t account_count;
    idl_resolved_slot_t *resolved;  // heap, sized to resolved_count; owned by the finalize walk
    size_t resolved_count;
    // Per display-field resolved mint pubkey, heap array sized to resolved_count,
    // indexed like `resolved`. Non-NULL entry only for TOKEN_AMOUNT fields whose
    // TOKEN reference resolved to a mint.
    const uint8_t **field_mint;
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
