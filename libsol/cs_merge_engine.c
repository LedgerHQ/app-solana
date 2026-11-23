#include <stdint.h>
#include <string.h>

#include "cs_merge_engine.h"
#include "cs_instruction_template.h"
#include "common_byte_strings.h"
#include "cs_token_account_cache.h"
#include "app_mem_utils.h"
#include "idl_kinds.h"
#include "sol/pubkey.h"
#include "os_print.h"
#include "util.h"

// Which collapse a junction supports, if any.
enum cs_merge_rule {
    CS_MERGE_RULE_NONE = 0,
    // Both legs declare the same concrete amount. Spec Rule 1.
    CS_MERGE_RULE_EXACT_RELAY,
    // At least one leg drains or fills a whole balance. Spec Rule 2.
    CS_MERGE_RULE_SYMBOLIC_JUNCTION,
};

// Stands in for the declarer of a safe account vouched for by a chain-attested zero
// pre-balance rather than by an ACCOUNT_RESET. No instruction carries this index.
#define ATTESTED_DECLARER_INDEX SIZE_MAX

// One balance of an account: its lamports or one of its tokens. The domains of an account do
// not interact: a token account with zero tokens still holds lamports, and an address can hold
// lamports before it is a token account.
typedef struct value_domain_s {
    const uint8_t *account;
    uint8_t value_kind;  // enum cs_value_kind
    // Never NULL on a resolved domain, wrapped SOL for NATIVE, so two unknown mints never match.
    const uint8_t *mint;
} value_domain_t;

// One ACCOUNT_RESET declaration, or one chain-attested empty account, reduced to what the
// guard needs from it.
typedef struct safe_account_s {
    value_domain_t domain;
    // Instruction that declared the reset, or ATTESTED_DECLARER_INDEX. The guard uses it to
    // place the reset in time against the legs, and to exempt the write of that instruction.
    size_t declarer_index;
    // Restricts which instruction may rely on the reset. NULL admits any of them.
    const cs_reset_scope_t *scope;
    // Witnessed scope only: the ledger the declarer wrote, or NULL when its address is unknown.
    const uint8_t *witness_ledger_account;
} safe_account_t;

// Domain whose balance a collapse must trust, and the instructions with a symbolic leg on it.
// A junction has exactly two instructions, so two flags cover all that a reset scope must allow.
typedef struct guarded_account_s {
    value_domain_t domain;
    bool survivor_owns_leg;
    bool consumed_owns_leg;
    // Set when that instruction's leg on the domain is an input, which reads the balance.
    bool survivor_reads_balance;
    bool consumed_reads_balance;
} guarded_account_t;

// Accounts collected by one guard call, with the allocated capacity. The collection walks three
// loops over two instructions, so a count over the capacity refuses the collapse instead of
// writing past the block.
typedef struct guarded_account_list_s {
    guarded_account_t *entries;
    size_t capacity;
} guarded_account_list_t;

// A balance the device knows for one domain of an account. Entries live from the reset that
// declared them until an instruction writes the account, which ends the knowledge.
typedef struct known_balance_s {
    value_domain_t domain;
    const uint8_t *amount_le;
    size_t amount_size;
    uint8_t amount_leaf_kind;
} known_balance_t;

// What the merge run tracks about one instruction.
typedef struct merge_state_s {
    bool consumed;
    // Set by the hide stage's forward pass. The backward pass acts on these and on nothing
    // else, so an instruction the merge consumed or one carrying no intent never comes back.
    bool hidden_by_rules;
    // Instructions merged into this one, itself included.
    bool *merged_from;  // slice of the shared history block, indexed by instruction
} merge_state_t;

// Everything one merge run allocates, gathered so a single free path releases it all.
typedef struct merge_scratch_s {
    merge_state_t *states;
    bool *history;  // instruction_count * instruction_count block sliced by `states`
    safe_account_t *safe_accounts;
    size_t safe_account_count;
    known_balance_t *known_balances;
    size_t known_balance_count;
} merge_scratch_t;

// Stands in for the RESET_VALUE of a reset that carries none, which declares an
// implicit zero. Static so the known-balance map can borrow it like any other amount.
static const uint8_t G_implicit_zero_reset_le[8] = {0};

// Mint of a NATIVE port, so lamports match wrapped SOL and no other token.
static const uint8_t G_wrapped_sol_mint[PUBKEY_SIZE] = {MINT_WRAPPED_SOL};

bool cs_port_is_active(const cs_resolved_port_t *port) {
    bool active = (port->activation == CS_PORT_ACTIVATION_ACTIVE);
    PRINTF("cs_port_is_active: activation=%d active=%d\n", port->activation, active);
    return active;
}

static bool instruction_lost_a_port(const cs_instruction_result_t *item) {
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        if (!cs_port_is_active(&item->resolved_ports[p])) {
            PRINTF("instruction_lost_a_port: port %d is excluded\n", (int) p);
            return true;
        }
    }
    return false;
}

// Whether the device failed to decide one of an instruction's declared movements, which is
// what pins the instruction to the review.
static bool instruction_is_pinned(const cs_instruction_result_t *item) {
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        if (item->resolved_ports[p].activation == CS_PORT_ACTIVATION_UNRESOLVED) {
            PRINTF("instruction_is_pinned: port %d went unread\n", (int) p);
            return true;
        }
    }
    return false;
}

// Find the nth input or output port of an instruction. Returns its index in
// `resolved_ports`, or SIZE_MAX when the instruction has no such port.
static size_t nth_directional_port_index(const cs_instruction_result_t *item,
                                         uint8_t direction,
                                         size_t n) {
    // Inputs and outputs share one array in streaming order, so the nth port of a
    // direction is found by counting past the ports of the other one. The direction
    // lives on the template side; the resolved side is positionally identical.
    size_t seen = 0;
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        // An excluded port declares no leg, so the scan has nothing to pair it with.
        if (item->template->ports[p].direction == direction &&
            cs_port_is_active(&item->resolved_ports[p])) {
            if (seen == n) {
                return p;
            }
            seen++;
        }
    }
    PRINTF("nth_directional_port_index: no port #%d of direction %d\n", (int) n, direction);
    return SIZE_MAX;
}

// Read the nth input or output port of an instruction. Returns NULL when it has none.
// Callers that need to write the port take the index variant instead.
static const cs_resolved_port_t *nth_directional_port(const cs_instruction_result_t *item,
                                                      uint8_t direction,
                                                      size_t n) {
    size_t index = nth_directional_port_index(item, direction, n);
    if (index == SIZE_MAX) {
        PRINTF("nth_directional_port: out of range\n");
        return NULL;
    }
    return &item->resolved_ports[index];
}

// Count how many input or output ports an instruction declares.
static size_t count_directional_ports(const cs_instruction_result_t *item, uint8_t direction) {
    size_t count = 0;
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        // An excluded port declares no leg, so it adds nothing to the count.
        if (item->template->ports[p].direction == direction &&
            cs_port_is_active(&item->resolved_ports[p])) {
            count++;
        }
    }
    PRINTF("count_directional_ports: direction=%d count=%d\n", direction, (int) count);
    return count;
}

static bool port_has_token(const cs_resolved_port_t *port) {
    // A descriptor states NULL when the port is a creation placeholder, which asserts no
    // token identity and so contradicts nothing another port claims.
    bool has_token = (port->token_kind != CS_TOKEN_KIND_NULL);
    PRINTF("port_has_token: token_kind=%d has_token=%d\n", port->token_kind, has_token);
    return has_token;
}

// Whether the port's TOKEN_VALUE is a reference the device has to read a mint out of, so
// that holding no mint is a gap rather than an answer. NULL names no token and NATIVE names
// the wrapped-SOL mint outright, so neither of those is one.
static bool port_token_is_a_reference(const cs_resolved_port_t *port) {
    bool is_reference = (port->token_kind != CS_TOKEN_KIND_NULL &&
                         port->token_kind != CS_TOKEN_KIND_NATIVE);
    PRINTF("port_token_is_a_reference: token_kind=%d is_reference=%d\n",
           port->token_kind,
           is_reference);
    return is_reference;
}

bool cs_port_token_is_unread(const cs_resolved_port_t *port) {
    bool is_unread = (port->mint == NULL && port_token_is_a_reference(port));
    PRINTF("cs_port_token_is_unread: is_unread=%d\n", is_unread);
    return is_unread;
}

// Whether a port names a figure and that figure is zero. An amount nothing can read is not
// a zero, and neither is a whole balance.
static bool port_amount_is_zero(const cs_resolved_port_t *port) {
    if (port->is_symbolic) {
        PRINTF("port_amount_is_zero: a whole balance names no figure\n");
        return false;
    }
    uint64_t amount = 0;
    if (idl_decode_unsigned_le(port->amount_le,
                               port->amount_size,
                               port->amount_leaf_kind,
                               &amount) != 0) {
        PRINTF("port_amount_is_zero: amount undecodable\n");
        return false;
    }
    PRINTF("port_amount_is_zero: amount is zero=%d\n", amount == 0);
    return amount == 0;
}

// Whether a port declares an account coming into existence rather than value moving.
static bool port_moves_no_value(const cs_resolved_port_t *port) {
    // Descriptors write that shape as a zero amount and no token. Either of those being
    // absent means value may well be moving.
    if (port_has_token(port)) {
        PRINTF("port_moves_no_value: the port names a token\n");
        return false;
    }
    return port_amount_is_zero(port);
}

// What a port states about the token it moves.
enum cs_token_identity {
    // It names a token. A NATIVE port names one too, since lamports are wrapped SOL.
    CS_TOKEN_IDENTITY_MINT = 0,
    // It claims no token, and moves no value to claim one about: the marker of an account
    // coming into existence.
    CS_TOKEN_IDENTITY_ABSENT,
    // It means to name a token and the device could not read which, or it moves value
    // while naming none.
    CS_TOKEN_IDENTITY_UNKNOWN,
};

// What a port states about the token it moves, reporting the mint it names through
// `out_mint`.
static enum cs_token_identity port_token_identity(const cs_resolved_port_t *port,
                                                  const uint8_t **out_mint) {
    enum cs_token_identity identity = CS_TOKEN_IDENTITY_UNKNOWN;
    *out_mint = NULL;
    if (port->token_kind == CS_TOKEN_KIND_NATIVE) {
        // Lamports carry no mint in the descriptor, and are wrapped SOL all the same.
        *out_mint = G_wrapped_sol_mint;
        identity = CS_TOKEN_IDENTITY_MINT;
    } else if (port->mint != NULL) {
        *out_mint = port->mint;
        identity = CS_TOKEN_IDENTITY_MINT;
    } else if (port->token_kind == CS_TOKEN_KIND_NULL && port_moves_no_value(port)) {
        PRINTF("port_token_identity: creation marker, no claim to contradict\n");
        identity = CS_TOKEN_IDENTITY_ABSENT;
    } else {
        // A token reference no attestation resolved, or a port moving value under no token
        // at all. Nothing is known here, so nothing agrees with it.
        PRINTF("port_token_identity: token_kind=%d states no readable identity\n",
               port->token_kind);
    }
    return identity;
}

const uint8_t *cs_port_stated_mint(const cs_resolved_port_t *port) {
    const uint8_t *mint = NULL;
    if (port_token_identity(port, &mint) != CS_TOKEN_IDENTITY_MINT) {
        PRINTF("cs_port_stated_mint: the port states no readable mint\n");
        mint = NULL;
    }
    return mint;
}

const cs_resolved_port_t *cs_find_port_by_account_index(const cs_instruction_result_t *item,
                                                        uint8_t account_index) {
    const cs_resolved_port_t *match = NULL;
    bool match_is_output = false;
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        if (!cs_port_is_active(&item->resolved_ports[p]) || !item->resolved_ports[p].resolved ||
            item->resolved_ports[p].account_index != account_index) {
            continue;
        }
        bool is_output = (item->template->ports[p].direction == CS_PORT_DIRECTION_OUTPUT);
        if (match == NULL || is_output || !match_is_output) {
            match = &item->resolved_ports[p];
            match_is_output = is_output;
        }
    }
    if (match != NULL) {
        PRINTF("cs_find_port_by_account_index: slot %u matched, is_output=%d\n",
               (unsigned) account_index,
               match_is_output);
    } else {
        PRINTF("cs_find_port_by_account_index: no port on slot %u\n", (unsigned) account_index);
    }
    return match;
}

const uint8_t *cs_account_field_displayed_account(const cs_instruction_result_t *item,
                                                  size_t field_index) {
    if (field_index >= item->resolved_count) {
        PRINTF("cs_account_field_displayed_account: field %u out of %u\n",
               (unsigned) field_index,
               (unsigned) item->resolved_count);
        return NULL;
    }
    if (item->template->display_fields[field_index].source != CS_VALUE_SOURCE_ACCOUNT_PATH) {
        PRINTF("cs_account_field_displayed_account: field %u source=%d is not an account\n",
               (unsigned) field_index,
               item->template->display_fields[field_index].source);
        return NULL;
    }
    if (item->resolved[field_index].value_count > 1) {
        PRINTF("cs_account_field_displayed_account: field %u holds %u values, not one slot\n",
               (unsigned) field_index,
               (unsigned) item->resolved[field_index].value_count);
        return NULL;
    }
    const uint8_t *account = NULL;
    if (item->resolved[field_index].value_count == 0) {
        PRINTF("cs_account_field_displayed_account: field %u is unset, it is not displayed\n",
               (unsigned) field_index);
    } else {
        const cs_resolved_port_t *port = cs_find_port_by_account_index(
            item,
            item->template->display_fields[field_index].account.index);
        if (port != NULL) {
            // A merge can repoint the port away from the slot, and the screen follows the port.
            account = port->account;
            PRINTF("cs_account_field_displayed_account: field %u shows its slot port account\n",
                   (unsigned) field_index);
        } else if (item->resolved[field_index].values[0].value_size == PUBKEY_SIZE) {
            account = item->resolved[field_index].values[0].value;
            PRINTF("cs_account_field_displayed_account: field %u shows its own account\n",
                   (unsigned) field_index);
        } else {
            PRINTF(
                "cs_account_field_displayed_account: field %u resolves to no account, "
                "value_size=%u\n",
                (unsigned) field_index,
                (unsigned) item->resolved[field_index].values[0].value_size);
        }
    }
    return account;
}

// Whether two ports state the very same token identity. An unknown is the same as nothing,
// since two unread tokens can be any two tokens.
static bool ports_state_same_token(const cs_resolved_port_t *first,
                                   const cs_resolved_port_t *second) {
    const uint8_t *first_mint = NULL;
    const uint8_t *second_mint = NULL;
    enum cs_token_identity first_identity = port_token_identity(first, &first_mint);
    enum cs_token_identity second_identity = port_token_identity(second, &second_mint);
    bool same = false;
    if (first_identity == CS_TOKEN_IDENTITY_MINT && second_identity == CS_TOKEN_IDENTITY_MINT) {
        same = (memcmp(first_mint, second_mint, PUBKEY_SIZE) == 0);
    } else if (first_identity == CS_TOKEN_IDENTITY_ABSENT &&
               second_identity == CS_TOKEN_IDENTITY_ABSENT) {
        same = true;
    }
    PRINTF("ports_state_same_token: first=%d second=%d same=%d\n",
           first_identity,
           second_identity,
           same);
    return same;
}

// Whether two junction legs can be carrying the same token.
static bool tokens_compatible(const cs_resolved_port_t *output_port,
                              const cs_resolved_port_t *input_port) {
    const uint8_t *output_mint = NULL;
    const uint8_t *input_mint = NULL;
    enum cs_token_identity output_identity = port_token_identity(output_port, &output_mint);
    enum cs_token_identity input_identity = port_token_identity(input_port, &input_mint);

    // An unread mint is never an agreement: it lets a leg of any token pair with any other,
    // and leaves only the equality of two raw amounts, both picked by the host. A native leg
    // states the wrapped SOL mint, so it matches a token leg only when that leg holds wrapped SOL.
    bool compatible = false;
    if (output_identity == CS_TOKEN_IDENTITY_UNKNOWN ||
        input_identity == CS_TOKEN_IDENTITY_UNKNOWN) {
        PRINTF("tokens_compatible: a leg states no readable token, refusing\n");
    } else if (output_identity == CS_TOKEN_IDENTITY_ABSENT ||
               input_identity == CS_TOKEN_IDENTITY_ABSENT) {
        PRINTF("tokens_compatible: a leg claims no token and moves none\n");
        compatible = true;
    } else {
        compatible = (memcmp(output_mint, input_mint, PUBKEY_SIZE) == 0);
        PRINTF("tokens_compatible: stated mints agree=%d\n", compatible);
    }
    return compatible;
}

// Returns false when the account, the value kind or the mint of the claim is unknown.
static bool value_domain_resolve(const uint8_t *account,
                                 uint8_t value_kind,
                                 uint8_t token_kind,
                                 const uint8_t *mint,
                                 value_domain_t *out) {
    bool resolved = false;
    if (account == NULL) {
        PRINTF("value_domain_resolve: the claim names no account\n");
    } else if (value_kind == CS_VALUE_KIND_NATIVE) {
        // Lamports are wrapped SOL, so a native claim carries no mint of its own and its
        // domain is complete without one.
        out->account = account;
        out->value_kind = CS_VALUE_KIND_NATIVE;
        out->mint = G_wrapped_sol_mint;
        resolved = true;
    } else if (value_kind != CS_VALUE_KIND_SPL_TOKEN) {
        PRINTF("value_domain_resolve: value kind %d carries no balance claim\n", value_kind);
    } else if (token_kind == CS_TOKEN_KIND_NATIVE) {
        out->account = account;
        out->value_kind = CS_VALUE_KIND_SPL_TOKEN;
        out->mint = G_wrapped_sol_mint;
        resolved = true;
    } else if (mint == NULL) {
        // Two unresolved mints are not an agreement, so a claim the device cannot place is
        // left in no domain rather than matched against another unknown.
        PRINTF("value_domain_resolve: token claim names no readable mint\n");
    } else {
        out->account = account;
        out->value_kind = CS_VALUE_KIND_SPL_TOKEN;
        out->mint = mint;
        resolved = true;
    }
    return resolved;
}

static bool port_domain(const cs_resolved_port_t *port, value_domain_t *out) {
    PRINTF("port_domain: reading the leg's domain\n");
    return value_domain_resolve(port->account, port->value_kind, port->token_kind, port->mint, out);
}

static bool reset_domain(const cs_resolved_reset_t *resolved, value_domain_t *out) {
    PRINTF("reset_domain: reading the reset's domain\n");
    return value_domain_resolve(resolved->account,
                                resolved->value_kind,
                                resolved->token_kind,
                                resolved->mint,
                                out);
}

// Whether two claims are held in the same domain, which is what lets one speak for the other.
static bool value_domains_match(const value_domain_t *left, const value_domain_t *right) {
    bool match = left->value_kind == right->value_kind &&
                 memcmp(left->account, right->account, PUBKEY_SIZE) == 0 &&
                 memcmp(left->mint, right->mint, PUBKEY_SIZE) == 0;
    PRINTF("value_domains_match: match=%d\n", match);
    return match;
}

// Whether two junction legs can be carrying the same value.
static bool value_kinds_compatible(uint8_t output_kind, uint8_t input_kind) {
    // Both defined kinds move fungible value between accounts, so a junction may
    // change form across them: a lamport deposit then a wrap reads the same account as
    // NATIVE then as SPL_TOKEN. Any other kind is unknown here and lines up with nothing.
    bool compatible = (output_kind == CS_VALUE_KIND_NATIVE ||
                       output_kind == CS_VALUE_KIND_SPL_TOKEN) &&
                      (input_kind == CS_VALUE_KIND_NATIVE || input_kind == CS_VALUE_KIND_SPL_TOKEN);
    if (!compatible) {
        PRINTF("value_kinds_compatible: unknown kind (%d, %d)\n", output_kind, input_kind);
    }
    return compatible;
}

// Whether an output leg of the upstream instruction and an input leg of the downstream
// one meet on the same account, forming one leg of a junction.
static bool junction_pair_matches(const cs_resolved_port_t *output_port,
                                  const cs_resolved_port_t *input_port) {
    // A port whose account candidate never resolved names nothing to meet on.
    if (!output_port->resolved || !input_port->resolved) {
        PRINTF("junction_pair_matches: unresolved port\n");
        return false;
    }
    if (output_port->account == NULL || input_port->account == NULL) {
        PRINTF("junction_pair_matches: missing account\n");
        return false;
    }
    if (memcmp(output_port->account, input_port->account, PUBKEY_SIZE) != 0) {
        PRINTF("junction_pair_matches: accounts differ\n");
        return false;
    }
    // Meeting on an account is not enough: what leaves must be what the other side
    // takes in, so the two legs also have to agree on the value and the token.
    if (!value_kinds_compatible(output_port->value_kind, input_port->value_kind)) {
        PRINTF("junction_pair_matches: value kinds do not line up\n");
        return false;
    }
    // Tested before the rule is classified, so it applies to both rules: equal amounts of two
    // different tokens are not one movement.
    return tokens_compatible(output_port, input_port);
}

// Which rule one leg of a junction supports, judged from the two amounts alone.
static enum cs_merge_rule classify_junction_leg(const cs_resolved_port_t *output_port,
                                                const cs_resolved_port_t *input_port) {
    // One side draining or filling a whole balance leaves the device no number to
    // compare, so this leg can only ever take the guarded collapse.
    if (output_port->is_symbolic || input_port->is_symbolic) {
        PRINTF("classify_junction_leg: symbolic junction leg\n");
        return CS_MERGE_RULE_SYMBOLIC_JUNCTION;
    }
    uint64_t output_amount = 0;
    uint64_t input_amount = 0;
    if (idl_decode_unsigned_le(output_port->amount_le,
                               output_port->amount_size,
                               output_port->amount_leaf_kind,
                               &output_amount) != 0 ||
        idl_decode_unsigned_le(input_port->amount_le,
                               input_port->amount_size,
                               input_port->amount_leaf_kind,
                               &input_amount) != 0) {
        PRINTF("classify_junction_leg: amount decode failed, no rule\n");
        return CS_MERGE_RULE_NONE;
    }
    // Both sides name a number. Equal means the upstream leg handed on exactly what it
    // received, so dropping it loses nothing. Unequal means the account kept or gained
    // something in between, which no collapse may hide.
    if (output_amount != input_amount) {
        PRINTF("classify_junction_leg: concrete amounts differ, no rule\n");
        return CS_MERGE_RULE_NONE;
    }
    PRINTF("classify_junction_leg: exact relay leg\n");
    return CS_MERGE_RULE_EXACT_RELAY;
}

// Which rule the junction between two instructions supports, or none at all.
static enum cs_merge_rule determine_junction_rule(const cs_instruction_result_t *upstream,
                                                  const cs_instruction_result_t *downstream) {
    // Legs are paired by position, so the two sides must offer the same number of them.
    // Zero legs is no junction rather than an empty one.
    size_t output_count = count_directional_ports(upstream, CS_PORT_DIRECTION_OUTPUT);
    size_t input_count = count_directional_ports(downstream, CS_PORT_DIRECTION_INPUT);
    if (output_count == 0 || output_count != input_count) {
        PRINTF("determine_junction_rule: leg counts out=%d in=%d\n",
               (int) output_count,
               (int) input_count);
        return CS_MERGE_RULE_NONE;
    }

    enum cs_merge_rule junction_rule = CS_MERGE_RULE_NONE;
    for (size_t leg = 0; leg < output_count; leg++) {
        const cs_resolved_port_t *output_port = nth_directional_port(upstream,
                                                                     CS_PORT_DIRECTION_OUTPUT,
                                                                     leg);
        const cs_resolved_port_t *input_port = nth_directional_port(downstream,
                                                                    CS_PORT_DIRECTION_INPUT,
                                                                    leg);
        if (output_port == NULL || input_port == NULL) {
            PRINTF("determine_junction_rule: leg %d missing\n", (int) leg);
            return CS_MERGE_RULE_NONE;
        }
        if (!junction_pair_matches(output_port, input_port)) {
            PRINTF("determine_junction_rule: leg %d does not line up\n", (int) leg);
            return CS_MERGE_RULE_NONE;
        }
        enum cs_merge_rule leg_rule = classify_junction_leg(output_port, input_port);
        if (leg_rule == CS_MERGE_RULE_NONE) {
            PRINTF("determine_junction_rule: leg %d supports no rule\n", (int) leg);
            return CS_MERGE_RULE_NONE;
        }
        // The junction moves as one thing, so a rule only holds if every leg supports
        // the same one. The first leg proposes it and the rest have to agree.
        if (leg == 0) {
            junction_rule = leg_rule;
        } else if (junction_rule != leg_rule) {
            PRINTF("determine_junction_rule: leg %d disagrees with the earlier legs\n", (int) leg);
            return CS_MERGE_RULE_NONE;
        }
    }
    PRINTF("determine_junction_rule: rule=%d over %d legs\n", junction_rule, (int) output_count);
    return junction_rule;
}

// What an instruction does to the value passing through it, which is what decides
// survivorship. Computed once per item and read by the role assignment.
enum cs_item_role {
    // Both sides pair up one-for-one in the same form: the item only relays value.
    CS_ITEM_ROLE_RELAY = 0,
    // A pair changes value kind or mint, or carries an unread token, and the item names an
    // amount somewhere, so it can display the movement it performs and must survive a collapse.
    CS_ITEM_ROLE_TRANSFORMER,
    // Changes the form of value while declaring no amount at all. It cannot display
    // the movement, so it must not claim survivorship over a counterpart that can.
    CS_ITEM_ROLE_PASS_THROUGH_TRANSFORMER,
};

static bool all_ports_symbolic(const cs_instruction_result_t *item) {
    // Both directions count: such an instruction has no number to put on a screen, which
    // is what disqualifies it from surviving a collapse.
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        if (cs_port_is_active(&item->resolved_ports[p]) && !item->resolved_ports[p].is_symbolic) {
            PRINTF("all_ports_symbolic: port %d names an amount\n", (int) p);
            return false;
        }
    }
    PRINTF("all_ports_symbolic: every port is symbolic\n");
    return true;
}

// Whether value can come out of one leg pair in a different form than it went in, which is
// what separates an instruction that converts value from one that merely passes it on.
static bool legs_change_form(const cs_resolved_port_t *input_port,
                             const cs_resolved_port_t *output_port,
                             size_t leg) {
    UNUSED(leg);  // read only by the trace logs below
    // Lamports in, SPL balance out is the wrap case.
    if (input_port->value_kind != output_port->value_kind) {
        PRINTF("legs_change_form: leg %d changes value kind\n", (int) leg);
        return true;
    }
    const uint8_t *input_mint = NULL;
    const uint8_t *output_mint = NULL;
    enum cs_token_identity input_identity = port_token_identity(input_port, &input_mint);
    enum cs_token_identity output_identity = port_token_identity(output_port, &output_mint);
    // A leg whose token went unread can carry any token, so it cannot keep the form.
    if (input_identity == CS_TOKEN_IDENTITY_UNKNOWN ||
        output_identity == CS_TOKEN_IDENTITY_UNKNOWN) {
        PRINTF("legs_change_form: leg %d states no readable token\n", (int) leg);
        return true;
    }
    // One token in, another out is the swap case.
    if (input_identity == CS_TOKEN_IDENTITY_MINT && output_identity == CS_TOKEN_IDENTITY_MINT &&
        memcmp(input_mint, output_mint, PUBKEY_SIZE) != 0) {
        PRINTF("legs_change_form: leg %d changes mint\n", (int) leg);
        return true;
    }
    PRINTF("legs_change_form: leg %d keeps the same form\n", (int) leg);
    return false;
}

static enum cs_item_role classify_item_role(const cs_instruction_result_t *item) {
    // Unequal leg counts cannot pair. TRANSFORMER is the role that keeps the instruction on screen.
    size_t input_count = count_directional_ports(item, CS_PORT_DIRECTION_INPUT);
    size_t output_count = count_directional_ports(item, CS_PORT_DIRECTION_OUTPUT);
    if (input_count != output_count) {
        PRINTF("classify_item_role: asymmetric leg counts, transformer\n");
        return CS_ITEM_ROLE_TRANSFORMER;
    }

    // One converting leg makes the whole instruction a converter, so the walk stops at
    // the first one it finds.
    bool changes_form = false;
    for (size_t leg = 0; leg < input_count && !changes_form; leg++) {
        const cs_resolved_port_t *input_port = nth_directional_port(item,
                                                                    CS_PORT_DIRECTION_INPUT,
                                                                    leg);
        const cs_resolved_port_t *output_port = nth_directional_port(item,
                                                                     CS_PORT_DIRECTION_OUTPUT,
                                                                     leg);
        if (input_port == NULL || output_port == NULL) {
            PRINTF("classify_item_role: leg %d missing, transformer\n", (int) leg);
            return CS_ITEM_ROLE_TRANSFORMER;
        }
        changes_form = legs_change_form(input_port, output_port, leg);
    }

    if (!changes_form) {
        PRINTF("classify_item_role: every leg relays the same form of value\n");
        return CS_ITEM_ROLE_RELAY;
    }
    // It converts value. Whether it can also state how much decides if it outranks the
    // other side of a merge: a wrap that names no amount has nothing to show.
    if (all_ports_symbolic(item)) {
        PRINTF("classify_item_role: transforms without naming an amount, pass-through\n");
        return CS_ITEM_ROLE_PASS_THROUGH_TRANSFORMER;
    }
    PRINTF("classify_item_role: transforms and names an amount, transformer\n");
    return CS_ITEM_ROLE_TRANSFORMER;
}

// Number of symbolic ports on the side of `item` that faces the junction.
static size_t symbolic_junction_port_count(const cs_instruction_result_t *item, uint8_t direction) {
    // Only the side facing the junction is counted. The far side is what a merge would
    // propagate, not what it has to trust.
    size_t count = 0;
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        if (item->template->ports[p].direction == direction &&
            cs_port_is_active(&item->resolved_ports[p]) && item->resolved_ports[p].is_symbolic) {
            count++;
        }
    }
    PRINTF("symbolic_junction_port_count: direction=%d count=%d\n", direction, (int) count);
    return count;
}

// Decide which of the two instructions keeps its screen and which is folded into it.
// Reports the choice through `consumed_is_downstream`. Returns 0, -1 when neither side
// can be picked.
static int assign_merge_roles(const cs_instruction_result_t *upstream,
                              const cs_instruction_result_t *downstream,
                              enum cs_merge_rule rule,
                              bool *consumed_is_downstream) {
    bool upstream_transforms = (classify_item_role(upstream) == CS_ITEM_ROLE_TRANSFORMER);
    bool downstream_transforms = (classify_item_role(downstream) == CS_ITEM_ROLE_TRANSFORMER);
    PRINTF("assign_merge_roles: rule=%d upstream_transforms=%d downstream_transforms=%d\n",
           rule,
           upstream_transforms,
           downstream_transforms);

    // Exactly one side converting the value means that side is the reason the transaction
    // exists, so it keeps its screen whatever the rule would otherwise have chosen. Two
    // converters, or none, settle it by the rule instead.
    if (upstream_transforms && !downstream_transforms) {
        PRINTF("assign_merge_roles: upstream transforms, it survives\n");
        *consumed_is_downstream = true;
    } else if (downstream_transforms && !upstream_transforms) {
        PRINTF("assign_merge_roles: downstream transforms, it survives\n");
        *consumed_is_downstream = false;
    } else if (rule == CS_MERGE_RULE_EXACT_RELAY) {
        // Both legs named the same amount, so the upstream one added nothing the
        // downstream one does not already say.
        PRINTF("assign_merge_roles: exact relay drops the upstream leg\n");
        *consumed_is_downstream = false;
    } else {
        // Over a symbolic junction, the side naming fewer amounts describes the movement
        // less precisely and is the one worth losing.
        size_t upstream_symbolic = symbolic_junction_port_count(upstream, CS_PORT_DIRECTION_OUTPUT);
        size_t downstream_symbolic = symbolic_junction_port_count(downstream,
                                                                  CS_PORT_DIRECTION_INPUT);
        if (upstream_symbolic > downstream_symbolic) {
            PRINTF("assign_merge_roles: upstream more symbolic, it is consumed\n");
            *consumed_is_downstream = false;
        } else if (downstream_symbolic > upstream_symbolic) {
            PRINTF("assign_merge_roles: downstream more symbolic, it is consumed\n");
            *consumed_is_downstream = true;
        } else if (upstream_symbolic > 0) {
            // Equally vague on both sides: keep the later instruction, matching the exact
            // relay's choice so a chain always collapses towards its end.
            PRINTF("assign_merge_roles: equally symbolic, the upstream leg is consumed\n");
            *consumed_is_downstream = false;
        } else {
            // Unreachable: this rule was chosen because a leg was symbolic, and that leg
            // lies on one of the two sides just counted.
            PRINTF("assign_merge_roles: symbolic junction with no symbolic side, no roles\n");
            return -1;
        }
    }
    return 0;
}

// Whether the instruction about to be folded away can be fully represented by the one
// absorbing it.
static bool consumed_is_symmetric(const cs_instruction_result_t *consumed) {
    // The survivor takes on one far leg per junction leg. If the consumed instruction has
    // more of one than the other, some of its value flow would land nowhere and disappear
    // from the review along with its screen.
    bool symmetric = count_directional_ports(consumed, CS_PORT_DIRECTION_INPUT) ==
                     count_directional_ports(consumed, CS_PORT_DIRECTION_OUTPUT);
    if (!symmetric) {
        PRINTF("consumed_is_symmetric: consumed side is asymmetric, refusing\n");
    }
    return symmetric;
}

// Whether every leg the survivor faces the junction with does nothing but mark an account
// coming into existence.
static bool survivor_is_a_creation_marker(const cs_instruction_result_t *survivor,
                                          bool consumed_is_downstream) {
    // The survivor faces a downstream instruction with its outputs and an upstream one with
    // its inputs, which is the side apply_merge rewrites.
    uint8_t junction_direction = CS_PORT_DIRECTION_INPUT;
    if (consumed_is_downstream) {
        junction_direction = CS_PORT_DIRECTION_OUTPUT;
    }

    size_t leg_count = 0;
    bool every_leg_is_a_marker = true;
    for (size_t p = 0; p < survivor->resolved_port_count; p++) {
        if (survivor->template->ports[p].direction != junction_direction ||
            !cs_port_is_active(&survivor->resolved_ports[p])) {
            continue;
        }
        leg_count++;
        const uint8_t *leg_mint = NULL;
        if (port_token_identity(&survivor->resolved_ports[p], &leg_mint) !=
            CS_TOKEN_IDENTITY_ABSENT) {
            PRINTF("survivor_is_a_creation_marker: leg %d names a token\n", (int) p);
            every_leg_is_a_marker = false;
        }
    }

    // A side with no leg at all states nothing about what the survivor shows, so it is not
    // what this answers. The rule classification leaves both sides non-empty anyway.
    bool is_marker = (leg_count > 0 && every_leg_is_a_marker);
    PRINTF("survivor_is_a_creation_marker: legs=%d marker=%d\n", (int) leg_count, is_marker);
    return is_marker;
}

// ============================================================================
// Known balances and the safe-account set
// ============================================================================

// Whether one cached token account state says its account held no tokens when the
// transaction began. A NULL state is a descriptor the host never sent, and one it withheld
// attests nothing.
static bool attested_state_declares_empty_token_balance(const cs_token_account_t *state) {
    if (state == NULL) {
        PRINTF("attested_state_declares_empty_token_balance: no attested state\n");
        return false;
    }
    if (state->pre_balance != 0) {
        PRINTF("attested_state_declares_empty_token_balance: attested balance is not zero\n");
        return false;
    }
    return true;
}

// Whether one cached token account state says its account had no wrappable lamport excess
// when the transaction began, which is its balance in the native domain.
static bool attested_state_declares_empty_native_balance(const cs_token_account_t *state) {
    if (state == NULL) {
        PRINTF("attested_state_declares_empty_native_balance: no attested state\n");
        return false;
    }
    if (state->native_pre_balance != 0) {
        PRINTF("attested_state_declares_empty_native_balance: attested excess is not zero\n");
        return false;
    }
    return true;
}

// Whether the raw writable list of an instruction can contain the account.
static bool instruction_may_write_account(const cs_instruction_result_t *item,
                                          const uint8_t *account) {
    bool may_write = false;
    if (!item->writable_complete) {
        // An unresolved writable account can be this one, and nothing here can prove otherwise.
        PRINTF("instruction_may_write_account: writable list incomplete, cannot rule it out\n");
        may_write = true;
    } else {
        for (size_t w = 0; w < item->writable_account_count && !may_write; w++) {
            if (memcmp(item->writable_accounts[w], account, PUBKEY_SIZE) == 0) {
                PRINTF("instruction_may_write_account: the account is writable at %d\n", (int) w);
                may_write = true;
            }
        }
    }
    PRINTF("instruction_may_write_account: may_write=%d\n", may_write);
    return may_write;
}

// Whether an instruction could have put value into an account. Answers conservatively:
// only a definite no counts as no deposit.
static bool instruction_may_deposit(const cs_instruction_result_t *item, const uint8_t *account) {
    // The ports and the raw writable list are two independent signals. A port account is
    // normally writable too, so the zero-amount exemption below matters only when the writable
    // list does not contain the account.
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        if (item->template->ports[p].direction != CS_PORT_DIRECTION_OUTPUT ||
            !cs_port_is_active(&item->resolved_ports[p]) ||
            item->resolved_ports[p].account == NULL) {
            continue;
        }
        if (memcmp(item->resolved_ports[p].account, account, PUBKEY_SIZE) == 0 &&
            !port_moves_no_value(&item->resolved_ports[p])) {
            PRINTF("instruction_may_deposit: an output port feeds the account\n");
            return true;
        }
    }
    // The raw list catches what no descriptor declared, whether a misdeclared overlay or
    // a legitimate write to an account the descriptor had no reason to mention.
    bool may_write = instruction_may_write_account(item, account);
    PRINTF("instruction_may_deposit: may_write=%d\n", may_write);
    return may_write;
}

static bool deposit_precedes_instruction(const cs_instruction_result_t *walked_instructions,
                                         size_t instruction_index,
                                         const uint8_t *account) {
    PRINTF("deposit_precedes_instruction: scanning %d earlier instructions\n",
           (int) instruction_index);
    bool deposited = false;
    for (size_t i = 0; i < instruction_index && !deposited; i++) {
        if (instruction_may_deposit(&walked_instructions[i], account)) {
            PRINTF("deposit_precedes_instruction: instruction %d may deposit\n", (int) i);
            deposited = true;
        }
    }
    if (!deposited) {
        PRINTF("deposit_precedes_instruction: no earlier deposit\n");
    }
    return deposited;
}

static void reset_established_balance(const cs_resolved_reset_t *resolved,
                                      const uint8_t **out_amount_le,
                                      size_t *out_amount_size,
                                      uint8_t *out_amount_leaf_kind) {
    // A reset that names no value declares the account emptied, so an absent RESET_VALUE
    // is a zero rather than a missing answer.
    if (resolved->has_amount && resolved->amount_le != NULL) {
        *out_amount_le = resolved->amount_le;
        *out_amount_size = resolved->amount_size;
        *out_amount_leaf_kind = resolved->amount_leaf_kind;
    } else {
        PRINTF("reset_established_balance: absent RESET_VALUE read as zero\n");
        *out_amount_le = G_implicit_zero_reset_le;
        *out_amount_size = sizeof(G_implicit_zero_reset_le);
        *out_amount_leaf_kind = IDL_KIND_U64;
    }
}

// Look up what the device currently knows an account holds in one domain. Returns NULL when
// nothing in the transaction so far has established it there.
static const known_balance_t *known_balance_find(const merge_scratch_t *scratch,
                                                 const value_domain_t *domain) {
    for (size_t b = 0; b < scratch->known_balance_count; b++) {
        if (value_domains_match(&scratch->known_balances[b].domain, domain)) {
            PRINTF("known_balance_find: balance known in this domain\n");
            return &scratch->known_balances[b];
        }
    }
    PRINTF("known_balance_find: no balance known in this domain\n");
    return NULL;
}

// Forget what the device knows about every domain of an account.
static void known_balance_forget(merge_scratch_t *scratch, const uint8_t *account) {
    size_t b = 0;
    while (b < scratch->known_balance_count) {
        if (memcmp(scratch->known_balances[b].domain.account, account, PUBKEY_SIZE) == 0) {
            PRINTF("known_balance_forget: account written, one domain no longer known\n");
            // Order carries no meaning here, so the last entry fills the hole, and the same
            // index is read again because it now holds an entry not yet examined.
            scratch->known_balances[b] = scratch->known_balances[scratch->known_balance_count - 1];
            scratch->known_balance_count--;
        } else {
            b++;
        }
    }
}

// Record what a reset establishes an account holds in one domain, replacing anything known
// there before.
static void known_balance_set(merge_scratch_t *scratch,
                              const value_domain_t *domain,
                              const uint8_t *amount_le,
                              size_t amount_size,
                              uint8_t amount_leaf_kind) {
    // A later reset supersedes an earlier one in the same domain rather than adding an
    // entry, which is what keeps the array within the capacity it was sized to.
    for (size_t b = 0; b < scratch->known_balance_count; b++) {
        if (value_domains_match(&scratch->known_balances[b].domain, domain)) {
            PRINTF("known_balance_set: replacing an earlier reset in this domain\n");
            scratch->known_balances[b].amount_le = amount_le;
            scratch->known_balances[b].amount_size = amount_size;
            scratch->known_balances[b].amount_leaf_kind = amount_leaf_kind;
            return;
        }
    }
    PRINTF("known_balance_set: balance now known in one more domain\n");
    memcpy(&scratch->known_balances[scratch->known_balance_count].domain, domain, sizeof(*domain));
    scratch->known_balances[scratch->known_balance_count].amount_le = amount_le;
    scratch->known_balances[scratch->known_balance_count].amount_size = amount_size;
    scratch->known_balances[scratch->known_balance_count].amount_leaf_kind = amount_leaf_kind;
    scratch->known_balance_count++;
}

static bool known_balance_is_zero(const known_balance_t *known) {
    uint64_t balance = 0;
    if (idl_decode_unsigned_le(known->amount_le,
                               known->amount_size,
                               known->amount_leaf_kind,
                               &balance) != 0) {
        PRINTF("known_balance_is_zero: balance undecodable\n");
        return false;
    }
    PRINTF("known_balance_is_zero: zero=%d\n", balance == 0);
    return balance == 0;
}

// Whether an attested state naming no mint still says the account holds no token where the
// declarer runs.
static bool mintless_attestation_holds(const cs_instruction_result_t *walked_instructions,
                                       size_t declarer_index,
                                       const value_domain_t *domain) {
    const cs_token_account_t *state = cs_token_account_cache_find(domain->account);
    bool holds = false;
    if (domain->value_kind != CS_VALUE_KIND_SPL_TOKEN) {
        PRINTF("mintless_attestation_holds: not a token domain\n");
    } else if (state == NULL || state->has_mint) {
        PRINTF("mintless_attestation_holds: no mintless attested state\n");
    } else if (!attested_state_declares_empty_token_balance(state)) {
        PRINTF("mintless_attestation_holds: attested token balance is not zero\n");
    } else {
        // Such a state seeds no known balance, so a write before the declarer is found by
        // scanning the earlier instructions instead.
        holds = !deposit_precedes_instruction(walked_instructions, declarer_index, domain->account);
        PRINTF("mintless_attestation_holds: holds=%d\n", holds);
    }
    return holds;
}

// Whether the domain of a reset holds nothing just before its declarer runs.
static bool reset_domain_starts_empty(const merge_scratch_t *scratch,
                                      const cs_instruction_result_t *walked_instructions,
                                      size_t declarer_index,
                                      const cs_resolved_reset_t *resolved) {
    bool empty = false;
    value_domain_t domain;
    if (!reset_domain(resolved, &domain)) {
        PRINTF("reset_domain_starts_empty: reset has no domain\n");
    } else {
        // The table starts from the attested zero, loses it at each write, and gets it back
        // from each applied reset, so it gives the balance at this point of the transaction.
        const known_balance_t *known = known_balance_find(scratch, &domain);
        if (known != NULL) {
            empty = known_balance_is_zero(known);
        } else {
            empty = mintless_attestation_holds(walked_instructions, declarer_index, &domain);
        }
    }
    PRINTF("reset_domain_starts_empty: empty=%d\n", empty);
    return empty;
}

// Whether a reset's preconditions hold, and so whether the engine may believe the
// balance it declares. Reads the known balances before the declarer's own writes.
static bool reset_is_applicable(const merge_scratch_t *scratch,
                                const cs_instruction_result_t *walked_instructions,
                                size_t declarer_index,
                                const cs_account_reset_t *reset,
                                const cs_resolved_reset_t *resolved) {
    if (resolved->account == NULL) {
        PRINTF("reset_is_applicable: unresolved reset account\n");
        return false;
    }
    bool applicable = false;
    if (reset->require_pre_balance_zero) {
        // The instruction may silently succeed on an account that already holds tokens, so
        // the account has to hold none when it runs. The streaming contract requires an
        // attested state for every such reset.
        applicable = reset_domain_starts_empty(scratch,
                                               walked_instructions,
                                               declarer_index,
                                               resolved);
        PRINTF("reset_is_applicable: pre-balance-zero reset applies=%d\n", applicable);
    } else if (reset->require_native_pre_balance_zero) {
        // The native-domain counterpart, and the figure must be attested rather than merely
        // absent: an address pre-funded with SOL carries no token state at all, and that is
        // the case this check exists to catch.
        applicable = reset_domain_starts_empty(scratch,
                                               walked_instructions,
                                               declarer_index,
                                               resolved);
        PRINTF("reset_is_applicable: native-pre-balance-zero reset applies=%d\n", applicable);
    } else {
        // Without either flag the instruction cannot silently succeed on an existing
        // account, so its reset needs nothing corroborated.
        PRINTF("reset_is_applicable: reset corroborates nothing, it applies\n");
        applicable = true;
    }
    return applicable;
}

// Decide, before an instruction's writes, which of its resets hold.
static void judge_instruction_resets(cs_instruction_result_t *walked_instructions,
                                     size_t instruction_index,
                                     const merge_scratch_t *scratch) {
    PRINTF("judge_instruction_resets: instruction %d\n", (int) instruction_index);
    for (size_t r = 0; r < walked_instructions[instruction_index].resolved_reset_count; r++) {
        walked_instructions[instruction_index].resolved_resets[r].applicable = reset_is_applicable(
            scratch,
            walked_instructions,
            instruction_index,
            &walked_instructions[instruction_index].template->account_resets[r],
            &walked_instructions[instruction_index].resolved_resets[r]);
    }
}

// Record what one instruction's resets establish, after its writes.
static void record_instruction_resets(const cs_instruction_result_t *item,
                                      size_t instruction_index,
                                      merge_scratch_t *scratch) {
    UNUSED(instruction_index);
    PRINTF("record_instruction_resets: instruction %d\n", (int) instruction_index);
    // Every reset account was written, so all are forgotten before any is set: two resets on
    // one account in two domains must both survive.
    for (size_t r = 0; r < item->resolved_reset_count; r++) {
        if (item->resolved_resets[r].account != NULL) {
            known_balance_forget(scratch, item->resolved_resets[r].account);
        }
    }

    for (size_t r = 0; r < item->resolved_reset_count; r++) {
        value_domain_t domain;
        if (item->resolved_resets[r].account == NULL) {
            // An account the device cannot name is one it can neither record nor forget.
            PRINTF("record_instruction_resets: instruction %d reset %d account unresolved\n",
                   (int) instruction_index,
                   (int) r);
        } else if (item->template->account_resets[r].has_scope) {
            // A scoped reset gives what one program records in its own accounting, not the
            // account balance, so no leg reads it. It is skipped here and not at the use: a
            // leg that reads a figure is not symbolic, so the guard never examines the scope.
            PRINTF("record_instruction_resets: instruction %d reset %d is scoped\n",
                   (int) instruction_index,
                   (int) r);
        } else if (!item->resolved_resets[r].applicable) {
            PRINTF("record_instruction_resets: instruction %d reset %d not applicable\n",
                   (int) instruction_index,
                   (int) r);
        } else if (item->resolved_resets[r].value_unread) {
            // The one input the device failed to obtain must not be replaced by the
            // implicit zero, which is the strongest claim the substructure can make.
            PRINTF("record_instruction_resets: instruction %d reset %d value went unread\n",
                   (int) instruction_index,
                   (int) r);
        } else if (!reset_domain(&item->resolved_resets[r], &domain)) {
            // A reset the device cannot place establishes nothing: there is no domain for a
            // leg to read it from.
            PRINTF("record_instruction_resets: instruction %d reset %d has no domain\n",
                   (int) instruction_index,
                   (int) r);
        } else {
            const uint8_t *amount_le;
            size_t amount_size;
            uint8_t amount_leaf_kind;
            reset_established_balance(&item->resolved_resets[r],
                                      &amount_le,
                                      &amount_size,
                                      &amount_leaf_kind);
            PRINTF("record_instruction_resets: instruction %d reset %d establishes a balance\n",
                   (int) instruction_index,
                   (int) r);
            known_balance_set(scratch, &domain, amount_le, amount_size, amount_leaf_kind);
        }
    }
}

// Writes to `out` the domains that the state attests empty and returns their count.
// The domains borrow pointers from the token account cache, which outlives the merge run.
static size_t attested_empty_domains(const cs_token_account_t *state, value_domain_t out[2]) {
    size_t count = 0;
    if (state == NULL) {
        PRINTF("attested_empty_domains: no attested state\n");
        return 0;
    }
    // Only a state naming a mint places a token claim: an address the chain holds no token
    // state for has no mint, and the domain it would speak for cannot be named.
    if (state->has_mint && attested_state_declares_empty_token_balance(state)) {
        out[count].account = state->account_address;
        out[count].value_kind = CS_VALUE_KIND_SPL_TOKEN;
        out[count].mint = state->mint;
        count++;
    }
    if (attested_state_declares_empty_native_balance(state)) {
        out[count].account = state->account_address;
        out[count].value_kind = CS_VALUE_KIND_NATIVE;
        out[count].mint = G_wrapped_sol_mint;
        count++;
    }
    PRINTF("attested_empty_domains: %d empty domains\n", (int) count);
    return count;
}

// Record a zero balance for every domain an attested state says held nothing when the
// transaction began.
static void seed_attested_empty_balances(merge_scratch_t *scratch) {
    for (size_t i = 0; i < cs_token_account_cache_count(); i++) {
        value_domain_t domains[2];
        size_t domain_count = attested_empty_domains(cs_token_account_cache_at(i), domains);
        for (size_t d = 0; d < domain_count; d++) {
            PRINTF("seed_attested_empty_balances: state %d starts domain %d empty\n",
                   (int) i,
                   (int) d);
            known_balance_set(scratch,
                              &domains[d],
                              G_implicit_zero_reset_le,
                              sizeof(G_implicit_zero_reset_le),
                              IDL_KIND_U64);
        }
    }
}

// Drop every balance one instruction's execution could have changed.
static void forget_written_balances(const cs_instruction_result_t *item, merge_scratch_t *scratch) {
    // A writable list the device could not complete could name any account at all, so no
    // figure it holds survives one.
    if (!item->writable_complete) {
        PRINTF("forget_written_balances: writable list incomplete, nothing stays known\n");
        scratch->known_balance_count = 0;
    } else {
        // The declared ports first, in both directions: a port on an account the host left
        // out of the writable list is still the descriptor saying the balance moved.
        for (size_t p = 0; p < item->resolved_port_count; p++) {
            if (cs_port_is_active(&item->resolved_ports[p]) &&
                item->resolved_ports[p].account != NULL) {
                known_balance_forget(scratch, item->resolved_ports[p].account);
            }
        }
        // Then the raw writable list: the ports list only the movements to show, not every
        // balance that the program changes. An undeclared credit leaves a stale known balance,
        // and a leg that reads it is not symbolic, so the guard does not examine it.
        for (size_t w = 0; w < item->writable_account_count; w++) {
            known_balance_forget(scratch, item->writable_accounts[w]);
        }
    }
}

// Give every whole-balance port an amount where the transaction says what the account
// holds, and mark the rest symbolic. Runs before any merge, so a junction the device can
// read as numbers never reaches the guarded collapse in the first place.
static void resolve_balance_amounts(cs_instruction_result_t *walked_instructions,
                                    size_t count,
                                    merge_scratch_t *scratch) {
    // An attested pre-balance speaks for the account before the first instruction runs, so
    // it is in place before the walk and any instruction writing the account ends it.
    seed_attested_empty_balances(scratch);

    // Walked in execution order: a reset speaks only for the instructions after it, and the
    // steps below are ordered the way one instruction's effects happen. Its legs read first,
    // its writes end what was known next, and its own resets land last.
    for (size_t i = 0; i < count; i++) {
        // Draining an account the device knows the balance of moves a known amount, so
        // the port stops being symbolic and can be compared as a number.
        for (size_t p = 0; p < walked_instructions[i].resolved_port_count; p++) {
            if (walked_instructions[i].template->ports[p].direction != CS_PORT_DIRECTION_INPUT ||
                !cs_port_is_active(&walked_instructions[i].resolved_ports[p]) ||
                walked_instructions[i].resolved_ports[p].amount_kind != CS_AMOUNT_KIND_BALANCE) {
                continue;
            }
            // A leg reads only its own domain: a token account emptied of tokens still
            // holds lamports, so an SPL zero says nothing about what a native leg moves.
            value_domain_t domain;
            const known_balance_t *known = NULL;
            if (port_domain(&walked_instructions[i].resolved_ports[p], &domain)) {
                known = known_balance_find(scratch, &domain);
            }
            if (known == NULL) {
                PRINTF(
                    "resolve_balance_amounts: instruction %d port %d drains an unknown balance\n",
                    (int) i,
                    (int) p);
                walked_instructions[i].resolved_ports[p].is_symbolic = true;
            } else {
                PRINTF("resolve_balance_amounts: instruction %d port %d drains a known balance\n",
                       (int) i,
                       (int) p);
                walked_instructions[i].resolved_ports[p].amount_le = known->amount_le;
                walked_instructions[i].resolved_ports[p].amount_size = known->amount_size;
                walked_instructions[i].resolved_ports[p].amount_leaf_kind = known->amount_leaf_kind;
                walked_instructions[i].resolved_ports[p].is_symbolic = false;
            }
        }

        // Filling an account is the other way round: how much lands there is decided by
        // the instruction, not by what the account held, so such a port stays symbolic.
        for (size_t p = 0; p < walked_instructions[i].resolved_port_count; p++) {
            if (walked_instructions[i].template->ports[p].direction != CS_PORT_DIRECTION_OUTPUT ||
                !cs_port_is_active(&walked_instructions[i].resolved_ports[p]) ||
                walked_instructions[i].resolved_ports[p].amount_kind != CS_AMOUNT_KIND_BALANCE) {
                continue;
            }
            PRINTF("resolve_balance_amounts: instruction %d port %d fills an unknown amount\n",
                   (int) i,
                   (int) p);
            walked_instructions[i].resolved_ports[p].is_symbolic = true;
        }

        // A reset's preconditions describe the account as the instruction finds it, before
        // its own writes change what is known.
        judge_instruction_resets(walked_instructions, i, scratch);

        // Every leg of this instruction has now read what it needed, so what it writes can
        // stop being known.
        forget_written_balances(&walked_instructions[i], scratch);

        // The instruction's own resets land last, so a create-then-reset step leaves the
        // balance known even though its write just cleared it.
        record_instruction_resets(&walked_instructions[i], i, scratch);
    }
}

// Whether the balance a reset declares is zero, which is what the symbolic-junction
// guard requires of the accounts it trusts.
static bool reset_establishes_empty_account(const cs_resolved_reset_t *resolved) {
    // An absent RESET_VALUE declares an emptied account, so it qualifies without reading
    // any bytes.
    if (!resolved->has_amount) {
        return true;
    }
    uint64_t balance = 0;
    if (idl_decode_unsigned_le(resolved->amount_le,
                               resolved->amount_size,
                               resolved->amount_leaf_kind,
                               &balance) != 0) {
        PRINTF("reset_establishes_empty_account: reset value undecodable\n");
        return false;
    }
    PRINTF("reset_establishes_empty_account: leaves the account empty=%d\n", balance == 0);
    return balance == 0;
}

// Whether a reset's own figure lets it vouch for its account at a symbolic junction.
static bool reset_figure_vouches(const cs_account_reset_t *reset,
                                 const cs_resolved_reset_t *resolved) {
    bool vouches = false;
    if (reset->has_scope) {
        // The RESET_VALUE of a scoped reset is not used, its scope limits it instead. A test
        // against a value would deny the guard the entry that the scope exists to give.
        PRINTF("reset_figure_vouches: scoped reset stands on its scope\n");
        vouches = true;
    } else if (resolved->value_unread) {
        PRINTF("reset_figure_vouches: reset has no figure to stand on\n");
        vouches = false;
    } else {
        // With a zero start balance, all value at the junction comes from the merged chain. A
        // non-zero reset serves the numeric path, and gets here only after a write ends it.
        vouches = reset_establishes_empty_account(resolved);
    }
    return vouches;
}

// Enter every domain an attested state starts empty into the safe-account set.
static void add_attested_safe_accounts(merge_scratch_t *scratch) {
    for (size_t i = 0; i < cs_token_account_cache_count(); i++) {
        value_domain_t domains[2];
        size_t domain_count = attested_empty_domains(cs_token_account_cache_at(i), domains);
        for (size_t d = 0; d < domain_count; d++) {
            // The attestation holds from before the first instruction and for every
            // consumer, so the entry precedes any junction and carries no scope.
            memcpy(&scratch->safe_accounts[scratch->safe_account_count].domain,
                   &domains[d],
                   sizeof(domains[d]));
            scratch->safe_accounts[scratch->safe_account_count]
                .declarer_index = ATTESTED_DECLARER_INDEX;
            scratch->safe_accounts[scratch->safe_account_count].scope = NULL;
            scratch->safe_accounts[scratch->safe_account_count].witness_ledger_account = NULL;
            scratch->safe_account_count++;
            PRINTF("add_attested_safe_accounts: state %d vouches for domain %d\n",
                   (int) i,
                   (int) d);
        }
    }
}

// Gather, from every ACCOUNT_RESET in the transaction and every attested empty account, the
// accounts a symbolic junction is allowed to sit on. Built once before the scan and read by
// the guard.
static void build_safe_accounts(const cs_instruction_result_t *walked_instructions,
                                size_t count,
                                merge_scratch_t *scratch) {
    add_attested_safe_accounts(scratch);

    // One account may be reset more than once, and each declaration is recorded on its
    // own: the guard accepts a junction when any single one of them covers it.
    for (size_t i = 0; i < count; i++) {
        for (size_t r = 0; r < walked_instructions[i].resolved_reset_count; r++) {
            if (!walked_instructions[i].resolved_resets[r].applicable) {
                PRINTF("build_safe_accounts: instruction %d reset %d vouches for nothing\n",
                       (int) i,
                       (int) r);
                continue;
            }
            if (!reset_figure_vouches(&walked_instructions[i].template->account_resets[r],
                                      &walked_instructions[i].resolved_resets[r])) {
                PRINTF("build_safe_accounts: instruction %d reset %d figure vouches for nothing\n",
                       (int) i,
                       (int) r);
                continue;
            }
            // A reset vouches inside its own domain only, so one the device cannot place
            // vouches for nothing at all.
            value_domain_t domain;
            if (!reset_domain(&walked_instructions[i].resolved_resets[r], &domain)) {
                PRINTF("build_safe_accounts: instruction %d reset %d has no domain\n",
                       (int) i,
                       (int) r);
                continue;
            }
            memcpy(&scratch->safe_accounts[scratch->safe_account_count].domain,
                   &domain,
                   sizeof(domain));
            scratch->safe_accounts[scratch->safe_account_count].declarer_index = i;
            scratch->safe_accounts[scratch->safe_account_count]
                .witness_ledger_account = walked_instructions[i]
                                              .resolved_resets[r]
                                              .witness_ledger_account;
            if (walked_instructions[i].template->account_resets[r].has_scope) {
                scratch->safe_accounts[scratch->safe_account_count]
                    .scope = &walked_instructions[i].template->account_resets[r].scope;
            } else {
                scratch->safe_accounts[scratch->safe_account_count].scope = NULL;
            }
            scratch->safe_account_count++;
            PRINTF("build_safe_accounts: instruction %d vouches for an account\n", (int) i);
        }
    }
    PRINTF("build_safe_accounts: %d entries\n", (int) scratch->safe_account_count);
}

static bool discriminator_prefix_matches(const cs_reset_consumer_t *scope_consumer,
                                         const cs_instruction_result_t *consumer) {
    bool matches = false;
    // An empty prefix matches every instruction, and keeps NULL out of memcmp.
    if (scope_consumer->discriminator_size == 0) {
        PRINTF("discriminator_prefix_matches: empty prefix matches\n");
        matches = true;
    } else if (consumer->instruction_data_size < scope_consumer->discriminator_size) {
        PRINTF("discriminator_prefix_matches: data of %d bytes shorter than the prefix\n",
               (int) consumer->instruction_data_size);
    } else {
        matches = (memcmp(consumer->instruction_data,
                          scope_consumer->discriminator,
                          scope_consumer->discriminator_size) == 0);
        PRINTF("discriminator_prefix_matches: matches=%d\n", matches);
    }
    return matches;
}

// Whether no instruction strictly between the declarer and the consumer may write the ledger.
static bool ledger_untouched_between(const cs_instruction_result_t *walked_instructions,
                                     const uint8_t *ledger,
                                     size_t declarer_index,
                                     size_t consumer_index) {
    bool untouched = true;
    // A later write to the ledger is a later snapshot, which the consumer reads instead.
    for (size_t k = declarer_index + 1; k < consumer_index && untouched; k++) {
        if (instruction_may_write_account(&walked_instructions[k], ledger)) {
            PRINTF("ledger_untouched_between: instruction %d may write the ledger\n", (int) k);
            untouched = false;
        }
    }
    PRINTF("ledger_untouched_between: untouched=%d\n", untouched);
    return untouched;
}

// Whether the consumer reads, at the WITNESS_CONSUMER slot, the ledger the declarer wrote.
static bool witness_consumer_admits(const cs_reset_consumer_t *witness_consumer,
                                    const uint8_t *witness_ledger_account,
                                    size_t declarer_index,
                                    const cs_instruction_result_t *walked_instructions,
                                    size_t consumer_index) {
    bool admits = false;
    if (witness_ledger_account == NULL) {
        PRINTF("witness_consumer_admits: the declared ledger address is unknown\n");
    } else if (consumer_index <= declarer_index) {
        PRINTF("witness_consumer_admits: consumer %d does not follow declarer %d\n",
               (int) consumer_index,
               (int) declarer_index);
    } else if (witness_consumer->consumer_account_index >=
               walked_instructions[consumer_index].account_count) {
        PRINTF("witness_consumer_admits: slot %d out of range of %d accounts\n",
               witness_consumer->consumer_account_index,
               (int) walked_instructions[consumer_index].account_count);
    } else if (walked_instructions[consumer_index]
                   .accounts[witness_consumer->consumer_account_index] == NULL) {
        PRINTF("witness_consumer_admits: slot %d address is unknown\n",
               witness_consumer->consumer_account_index);
    } else if (memcmp(walked_instructions[consumer_index]
                          .accounts[witness_consumer->consumer_account_index],
                      witness_ledger_account,
                      PUBKEY_SIZE) != 0) {
        PRINTF("witness_consumer_admits: slot %d reads another ledger\n",
               witness_consumer->consumer_account_index);
    } else {
        admits = ledger_untouched_between(walked_instructions,
                                          witness_ledger_account,
                                          declarer_index,
                                          consumer_index);
    }
    PRINTF("witness_consumer_admits: admits=%d\n", admits);
    return admits;
}

// Whether one of the scope's consumer entries admits the consumer.
static bool scope_consumers_admit(const cs_reset_scope_t *scope,
                                  const uint8_t *witness_ledger_account,
                                  size_t declarer_index,
                                  const cs_instruction_result_t *walked_instructions,
                                  size_t consumer_index) {
    bool admits = false;
    // The entries are alternatives, so the first one that admits settles it.
    for (size_t d = 0; d < scope->consumer_count && !admits; d++) {
        if (!discriminator_prefix_matches(&scope->consumers[d],
                                          &walked_instructions[consumer_index])) {
            PRINTF("scope_consumers_admit: entry %d prefix does not match\n", (int) d);
        } else if (scope->has_witness) {
            PRINTF("scope_consumers_admit: entry %d prefix matches, checking witness\n", (int) d);
            admits = witness_consumer_admits(&scope->consumers[d],
                                             witness_ledger_account,
                                             declarer_index,
                                             walked_instructions,
                                             consumer_index);
        } else {
            PRINTF("scope_consumers_admit: consumer matches entry %d\n", (int) d);
            admits = true;
        }
    }
    PRINTF("scope_consumers_admit: admits=%d\n", admits);
    return admits;
}

// Whether a reset's scope lets this consumer rely on it. Some resets only hold for one
// program's own entry points: a ledger snapshot means nothing to any other program,
// which still sees the account's full balance.
static bool reset_scope_admits(const cs_reset_scope_t *scope,
                               const uint8_t *witness_ledger_account,
                               size_t declarer_index,
                               const cs_instruction_result_t *walked_instructions,
                               size_t consumer_index) {
    bool admits = false;
    if (scope == NULL) {
        // An unscoped reset changed the account itself, so it holds for anyone.
        PRINTF("reset_scope_admits: unscoped reset holds for any consumer\n");
        admits = true;
    } else if (!scope->has_program_id) {
        // The program is the whole point of a scope, so one without it narrows to nothing.
        PRINTF("reset_scope_admits: scope carries no program id, admits nothing\n");
    } else if (memcmp(scope->scope_program_id,
                      walked_instructions[consumer_index].template->program_id,
                      PUBKEY_SIZE) != 0) {
        PRINTF("reset_scope_admits: consumer program is out of scope\n");
    } else if (scope->consumer_count == 0 && !scope->has_witness) {
        // Naming the program but no instruction admits all of that program's instructions.
        PRINTF("reset_scope_admits: any instruction of the scoped program\n");
        admits = true;
    } else {
        admits = scope_consumers_admit(scope,
                                       witness_ledger_account,
                                       declarer_index,
                                       walked_instructions,
                                       consumer_index);
    }
    PRINTF("reset_scope_admits: consumer %d admits=%d\n", (int) consumer_index, admits);
    return admits;
}

// Whether one reset declaration vouches for this account, towards the instruction at
// `leg_owner_index` resting a leg on it, at a junction starting on `junction_index`.
static bool safe_account_entry_covers(const safe_account_t *entry,
                                      const value_domain_t *domain,
                                      const cs_instruction_result_t *walked_instructions,
                                      size_t leg_owner_index,
                                      bool owner_reads_balance,
                                      size_t junction_index) {
    if (!value_domains_match(&entry->domain, domain)) {
        return false;
    }
    // A reset declared after the start of the junction says nothing about the balance that the
    // account held before the chain. An attested pre-balance comes before every instruction.
    if (entry->declarer_index != ATTESTED_DECLARER_INDEX &&
        entry->declarer_index > junction_index) {
        PRINTF("safe_account_entry_covers: reset declared at %d is later than junction %d\n",
               (int) entry->declarer_index,
               (int) junction_index);
        return false;
    }
    // A reset lands after its declarer's own legs, so it says nothing about the balance
    // its declarer reads.
    if (owner_reads_balance && entry->declarer_index != ATTESTED_DECLARER_INDEX &&
        entry->declarer_index >= leg_owner_index) {
        PRINTF("safe_account_entry_covers: reset declared at %d does not precede the read at %d\n",
               (int) entry->declarer_index,
               (int) leg_owner_index);
        return false;
    }
    PRINTF("safe_account_entry_covers: reset declared at %d is in time for leg owner %d\n",
           (int) entry->declarer_index,
           (int) leg_owner_index);
    return reset_scope_admits(entry->scope,
                              entry->witness_ledger_account,
                              entry->declarer_index,
                              walked_instructions,
                              leg_owner_index);
}

// Whether anything in the transaction vouches for this account towards one instruction
// resting a symbolic leg on it.
static bool safe_account_admits(const merge_scratch_t *scratch,
                                const value_domain_t *domain,
                                const cs_instruction_result_t *walked_instructions,
                                size_t leg_owner_index,
                                bool owner_reads_balance,
                                size_t junction_index) {
    // The declarations are alternatives, so one that covers the junction is enough.
    for (size_t s = 0; s < scratch->safe_account_count; s++) {
        if (safe_account_entry_covers(&scratch->safe_accounts[s],
                                      domain,
                                      walked_instructions,
                                      leg_owner_index,
                                      owner_reads_balance,
                                      junction_index)) {
            return true;
        }
    }
    PRINTF("safe_account_admits: no reset vouches for this account and leg owner\n");
    return false;
}

// Whether every instruction resting a symbolic leg on this account is vouched for.
static bool guarded_account_is_vouched(const merge_scratch_t *scratch,
                                       const guarded_account_t *guarded,
                                       const cs_instruction_result_t *walked_instructions,
                                       size_t survivor_index,
                                       size_t consumed_index,
                                       size_t junction_index) {
    // Both legs need cover: a scope can allow one instruction and not the other, and either
    // instruction can survive with its whole-balance leg on the review.
    bool vouched = true;
    if (guarded->survivor_owns_leg && !safe_account_admits(scratch,
                                                           &guarded->domain,
                                                           walked_instructions,
                                                           survivor_index,
                                                           guarded->survivor_reads_balance,
                                                           junction_index)) {
        PRINTF("guarded_account_is_vouched: no reset admits the surviving leg\n");
        vouched = false;
    }
    if (guarded->consumed_owns_leg && !safe_account_admits(scratch,
                                                           &guarded->domain,
                                                           walked_instructions,
                                                           consumed_index,
                                                           guarded->consumed_reads_balance,
                                                           junction_index)) {
        PRINTF("guarded_account_is_vouched: no reset admits the consumed leg\n");
        vouched = false;
    }
    return vouched;
}

// Whether one reset declaration vouches for either of the legs resting on this account.
static bool entry_covers_a_leg_owner(const safe_account_t *entry,
                                     const guarded_account_t *guarded,
                                     const cs_instruction_result_t *walked_instructions,
                                     size_t survivor_index,
                                     size_t consumed_index,
                                     size_t junction_index) {
    bool covers = false;
    if (guarded->survivor_owns_leg && safe_account_entry_covers(entry,
                                                                &guarded->domain,
                                                                walked_instructions,
                                                                survivor_index,
                                                                guarded->survivor_reads_balance,
                                                                junction_index)) {
        covers = true;
    }
    if (guarded->consumed_owns_leg && safe_account_entry_covers(entry,
                                                                &guarded->domain,
                                                                walked_instructions,
                                                                consumed_index,
                                                                guarded->consumed_reads_balance,
                                                                junction_index)) {
        covers = true;
    }
    PRINTF("entry_covers_a_leg_owner: covers=%d\n", covers);
    return covers;
}

// Whether one instruction is the very one that vouched for this account. The depositor
// check exempts it: the write it makes to the account *is* the reset that check leans on,
// so counting it as a depositor would leave every create-then-use pair uncollapsible.
static bool declares_admitting_reset(const merge_scratch_t *scratch,
                                     const guarded_account_t *guarded,
                                     const cs_instruction_result_t *walked_instructions,
                                     size_t survivor_index,
                                     size_t consumed_index,
                                     size_t junction_index,
                                     size_t instruction_index) {
    // Reusing the same predicate as the vouching check keeps the two in step: a reset too
    // late or out of scope to vouch for any of these legs is equally too late to exempt its
    // declarer.
    for (size_t s = 0; s < scratch->safe_account_count; s++) {
        if (scratch->safe_accounts[s].declarer_index == instruction_index &&
            entry_covers_a_leg_owner(&scratch->safe_accounts[s],
                                     guarded,
                                     walked_instructions,
                                     survivor_index,
                                     consumed_index,
                                     junction_index)) {
            PRINTF("declares_admitting_reset: instruction %d is the reset declarer\n",
                   (int) instruction_index);
            return true;
        }
    }
    return false;
}

// Record that one of the two instructions needs the domain of `port` vouched for, reading
// the domain off that port. Returns 0, -1 when the list has no room left for a new domain.
static int record_symbolic_leg(const guarded_account_list_t *guarded,
                               size_t *guarded_count,
                               const cs_resolved_port_t *port,
                               uint8_t direction,
                               bool owned_by_survivor) {
    // A leg the device cannot place in a domain is one nothing can vouch for, so it is
    // listed with an unresolved account and the guard refuses over it.
    value_domain_t domain = {0};
    if (!port_domain(port, &domain)) {
        PRINTF("record_symbolic_leg: the leg states no domain\n");
    }
    // Both sides of a junction usually name the same domain, so one reaches this from
    // several ports. The owners gather on the single entry, because the domain has to be
    // vouched for towards every instruction whose leg rests on it.
    size_t slot = *guarded_count;
    for (size_t g = 0; g < *guarded_count && slot == *guarded_count; g++) {
        if (guarded->entries[g].domain.account != NULL && domain.account != NULL &&
            value_domains_match(&guarded->entries[g].domain, &domain)) {
            slot = g;
        }
    }
    if (slot == *guarded_count) {
        if (*guarded_count >= guarded->capacity) {
            PRINTF("record_symbolic_leg: no room left for domain %d\n", (int) *guarded_count);
            return -1;
        }
        memcpy(&guarded->entries[slot].domain, &domain, sizeof(domain));
        guarded->entries[slot].survivor_owns_leg = false;
        guarded->entries[slot].consumed_owns_leg = false;
        guarded->entries[slot].survivor_reads_balance = false;
        guarded->entries[slot].consumed_reads_balance = false;
        (*guarded_count)++;
        PRINTF("record_symbolic_leg: %d domains listed\n", (int) *guarded_count);
    }
    PRINTF("record_symbolic_leg: leg direction=%d\n", direction);
    if (owned_by_survivor) {
        PRINTF("record_symbolic_leg: the survivor owns the leg on domain %d\n", (int) slot);
        guarded->entries[slot].survivor_owns_leg = true;
        if (direction == CS_PORT_DIRECTION_INPUT) {
            guarded->entries[slot].survivor_reads_balance = true;
        }
    } else {
        PRINTF("record_symbolic_leg: the consumed side owns the leg on domain %d\n", (int) slot);
        guarded->entries[slot].consumed_owns_leg = true;
        if (direction == CS_PORT_DIRECTION_INPUT) {
            guarded->entries[slot].consumed_reads_balance = true;
        }
    }
    return 0;
}

// Record the leg that has to be vouched for before the survivor may adopt one symbolic far
// leg of a downstream consumed instruction, if any.
// Returns 0, -1 when the leg cannot be listed.
static int record_downstream_far_leg_bound(const cs_instruction_result_t *consumed,
                                           const cs_resolved_port_t *far_leg,
                                           size_t leg,
                                           const guarded_account_list_t *guarded,
                                           size_t *guarded_count) {
    int rc = 0;
    // Legs pair by position, the same pairing the rewrite reads them with, so this leg's
    // junction side is the junction-facing port at the same index.
    size_t junction_index = nth_directional_port_index(consumed, CS_PORT_DIRECTION_INPUT, leg);
    if (junction_index == SIZE_MAX) {
        // Nothing the device can name feeds this leg, so it is unbounded in its own right
        // rather than assumed harmless.
        PRINTF("record_downstream_far_leg_bound: leg %d faces no junction leg\n", (int) leg);
        rc = record_symbolic_leg(guarded, guarded_count, far_leg, CS_PORT_DIRECTION_OUTPUT, false);
    } else if (consumed->resolved_ports[junction_index].is_symbolic) {
        // A symbolic junction leg is collected as a leg in its own right, so asking for it
        // to be vouched for twice would add nothing.
        PRINTF("record_downstream_far_leg_bound: leg %d is fed by a junction leg already listed\n",
               (int) leg);
    } else {
        // A numeric junction leg does not bound this leg, because the legs of one instruction
        // do not have to balance. The junction must hold only what the chain put there, so that
        // this leg moves exactly that much.
        PRINTF("record_downstream_far_leg_bound: leg %d needs its junction port %d vouched for\n",
               (int) leg,
               (int) junction_index);
        // The consumed instruction reads that junction balance, so a reset scope has to
        // admit it.
        rc = record_symbolic_leg(guarded,
                                 guarded_count,
                                 &consumed->resolved_ports[junction_index],
                                 CS_PORT_DIRECTION_INPUT,
                                 false);
    }
    return rc;
}

// Lists the domains to cover for the consumed legs that the merge copies onto the survivor.
// The domain to cover depends on the direction and is not always that of the leg.
// Returns 0, -1 when a leg cannot be listed.
static int collect_unbounded_propagated_accounts(const cs_instruction_result_t *consumed,
                                                 bool consumed_is_downstream,
                                                 const guarded_account_list_t *guarded,
                                                 size_t *guarded_count) {
    int rc = 0;
    // A known junction balance bounds a drain of the junction, never a fill of it: a reset
    // states what the account starts with, not how much an instruction moves into it. The
    // two directions are bounded by different facts, so each is collected its own way.
    if (consumed_is_downstream) {
        // The consumed instruction drains the junction into its outputs, so a cover of the
        // junction also bounds them. The guard examines only symbolic junction legs, so a
        // numeric junction leg leaves its far leg unbounded.
        size_t far_leg_count = count_directional_ports(consumed, CS_PORT_DIRECTION_OUTPUT);
        for (size_t leg = 0; leg < far_leg_count && rc == 0; leg++) {
            const cs_resolved_port_t *far_leg = nth_directional_port(consumed,
                                                                     CS_PORT_DIRECTION_OUTPUT,
                                                                     leg);
            if (far_leg == NULL) {
                // The leg the count promised is not there, so nothing can be said about
                // what it moves and the collapse is refused over it.
                PRINTF("collect_unbounded_propagated_accounts: far leg %d is missing\n", (int) leg);
                rc = -1;
            } else if (far_leg->is_symbolic) {
                PRINTF(
                    "collect_unbounded_propagated_accounts: far leg %d hands on a whole "
                    "balance\n",
                    (int) leg);
                rc = record_downstream_far_leg_bound(consumed,
                                                     far_leg,
                                                     leg,
                                                     guarded,
                                                     guarded_count);
            }
        }
    } else {
        // The consumed instruction fills the junction and drains its far side, so a reset on
        // the junction bounds neither. The merge keeps the survivor amount on a whole-balance
        // drain of the far account, so each symbolic input needs its own cover.
        for (size_t p = 0; p < consumed->resolved_port_count && rc == 0; p++) {
            if (consumed->template->ports[p].direction == CS_PORT_DIRECTION_INPUT &&
                cs_port_is_active(&consumed->resolved_ports[p]) &&
                consumed->resolved_ports[p].is_symbolic) {
                PRINTF(
                    "collect_unbounded_propagated_accounts: far leg %d drains a whole "
                    "balance\n",
                    (int) p);
                // The consumed instruction is the one reading that balance, so it is the
                // party a reset scope has to admit.
                rc = record_symbolic_leg(guarded,
                                         guarded_count,
                                         &consumed->resolved_ports[p],
                                         CS_PORT_DIRECTION_INPUT,
                                         false);
            }
        }
    }
    return rc;
}

// List the accounts whose balance a collapse would have to take on trust, each with the
// instructions resting a symbolic leg on it, reporting how many through `out_count`.
// Returns 0, -1 when a leg cannot be listed.
static int collect_guarded_accounts(const cs_instruction_result_t *survivor,
                                    const cs_instruction_result_t *consumed,
                                    bool consumed_is_downstream,
                                    const guarded_account_list_t *guarded,
                                    size_t *out_count) {
    // The two instructions face each other, so their junction sides are opposite
    // directions.
    uint8_t survivor_direction = CS_PORT_DIRECTION_INPUT;
    uint8_t consumed_direction = CS_PORT_DIRECTION_OUTPUT;
    if (consumed_is_downstream) {
        survivor_direction = CS_PORT_DIRECTION_OUTPUT;
        consumed_direction = CS_PORT_DIRECTION_INPUT;
    }

    // First the symbolic junction legs of both instructions: a numeric leg needs no cover here.
    // Only the far-side walk below examines a numeric junction leg, on the consumed side.
    int rc = 0;
    *out_count = 0;
    for (size_t p = 0; p < survivor->resolved_port_count && rc == 0; p++) {
        if (survivor->template->ports[p].direction == survivor_direction &&
            cs_port_is_active(&survivor->resolved_ports[p]) &&
            survivor->resolved_ports[p].is_symbolic) {
            rc = record_symbolic_leg(guarded,
                                     out_count,
                                     &survivor->resolved_ports[p],
                                     survivor_direction,
                                     true);
        }
    }
    for (size_t p = 0; p < consumed->resolved_port_count && rc == 0; p++) {
        if (consumed->template->ports[p].direction == consumed_direction &&
            cs_port_is_active(&consumed->resolved_ports[p]) &&
            consumed->resolved_ports[p].is_symbolic) {
            rc = record_symbolic_leg(guarded,
                                     out_count,
                                     &consumed->resolved_ports[p],
                                     consumed_direction,
                                     false);
        }
    }
    // Then the far side the collapse propagates onto the survivor, which faces no junction
    // and so is examined by nothing above.
    if (rc == 0) {
        rc = collect_unbounded_propagated_accounts(consumed,
                                                   consumed_is_downstream,
                                                   guarded,
                                                   out_count);
    }
    PRINTF("collect_guarded_accounts: %d guarded accounts rc=%d\n", (int) *out_count, rc);
    return rc;
}

// True when each symbolic leg of the collapse, at the junction or copied from the consumed far
// side, is on a domain that holds only the value that the merged chain puts there.
// `guarded_accounts` is caller-owned scratch with one entry per port of either instruction.
static bool symbolic_junction_guard(const cs_instruction_result_t *walked_instructions,
                                    const merge_scratch_t *scratch,
                                    size_t survivor_index,
                                    size_t consumed_index,
                                    bool consumed_is_downstream,
                                    const guarded_account_list_t *guarded_accounts) {
    // Scratch is absent only when the run allocated none for want of any port. Nothing
    // symbolic can exist then, but the list is written before it is counted, so refuse
    // rather than hand a null base to the collection below.
    if (guarded_accounts->entries == NULL) {
        PRINTF("symbolic_junction_guard: guarded account scratch missing\n");
        return false;
    }

    // A leg that cannot be listed, for want of room or for want of the leg itself, is
    // exactly what the checks below would have refused the collapse over.
    size_t account_count = 0;
    if (collect_guarded_accounts(&walked_instructions[survivor_index],
                                 &walked_instructions[consumed_index],
                                 consumed_is_downstream,
                                 guarded_accounts,
                                 &account_count) != 0) {
        PRINTF("symbolic_junction_guard: guarded accounts could not be listed\n");
        return false;
    }
    // Nothing symbolic anywhere in this collapse, junction and propagated far side alike,
    // so it takes no balance on trust. An empty list must mean that and not merely that
    // the two instructions met on numbers.
    if (account_count == 0) {
        PRINTF("symbolic_junction_guard: nothing symbolic to vouch for\n");
        return true;
    }

    // The chain begins at whichever of the pair runs first, and a reset has to be in place
    // by then to say anything about the balance that crosses.
    size_t junction_index = survivor_index;
    if (consumed_index < junction_index) {
        junction_index = consumed_index;
    }

    // The depositor walk below must reach the last instruction of the pair: the surviving
    // whole-balance leg runs there, so a deposit up to that index changes the balance it reads.
    size_t chain_end_index = survivor_index;
    if (consumed_index > chain_end_index) {
        chain_end_index = consumed_index;
    }
    PRINTF("symbolic_junction_guard: chain spans instructions %d to %d\n",
           (int) junction_index,
           (int) chain_end_index);

    for (size_t a = 0; a < account_count; a++) {
        // A leg the device cannot place in a domain is one it certainly cannot reason
        // about: nothing can vouch for a claim whose account or token it never read.
        if (guarded_accounts->entries[a].domain.account == NULL) {
            PRINTF("symbolic_junction_guard: guarded leg states no domain\n");
            return false;
        }
        if (!guarded_account_is_vouched(scratch,
                                        &guarded_accounts->entries[a],
                                        walked_instructions,
                                        survivor_index,
                                        consumed_index,
                                        junction_index)) {
            PRINTF("symbolic_junction_guard: account %d is not vouched for\n", (int) a);
            return false;
        }
        // A reset gives the balance only at the time it ran, so refuse when an instruction
        // between then and the drain can deposit into the account. An instruction consumed by
        // another merge still executes, so it is not excused.
        for (size_t i = 0; i < chain_end_index; i++) {
            if (i == survivor_index || i == consumed_index) {
                continue;
            }
            // Whatever the chain already accounts for is, by definition, on the screen.
            if (scratch->states[survivor_index].merged_from[i] ||
                scratch->states[consumed_index].merged_from[i]) {
                continue;
            }
            if (declares_admitting_reset(scratch,
                                         &guarded_accounts->entries[a],
                                         walked_instructions,
                                         survivor_index,
                                         consumed_index,
                                         junction_index,
                                         i)) {
                continue;
            }
            // A deposit is a write, which names no domain, so this reads the account alone.
            if (instruction_may_deposit(&walked_instructions[i],
                                        guarded_accounts->entries[a].domain.account)) {
                PRINTF("symbolic_junction_guard: instruction %d is an unaccounted depositor\n",
                       (int) i);
                return false;
            }
        }
    }
    PRINTF("symbolic_junction_guard: junction is sound\n");
    return true;
}

// ============================================================================
// Applying a merge
// ============================================================================

// Copies the value fields of a port.
static void copy_port_value(cs_resolved_port_t *destination, const cs_resolved_port_t *source) {
    // account_index and instruction_amount_le name the survivor's own slot and leaf, so they stay.
    destination->account = source->account;
    destination->account_display_mint = source->account_display_mint;
    destination->value_kind = source->value_kind;
    destination->amount_kind = source->amount_kind;
    destination->amount_le = source->amount_le;
    destination->amount_size = source->amount_size;
    destination->amount_leaf_kind = source->amount_leaf_kind;
    destination->is_symbolic = source->is_symbolic;
    destination->token_kind = source->token_kind;
    destination->mint = source->mint;
    PRINTF("copy_port_value: value moved onto the survivor slot\n");
}

// Move only how much a port moves and what it is measured in, leaving its account and
// token alone.
static void copy_port_amount_and_value_kind(cs_resolved_port_t *destination,
                                            const cs_resolved_port_t *source) {
    // is_symbolic and value_kind give the meaning of the amount bytes, so they are copied too:
    // lamports and token base units are both raw integers.
    destination->amount_kind = source->amount_kind;
    destination->amount_le = source->amount_le;
    destination->amount_size = source->amount_size;
    destination->amount_leaf_kind = source->amount_leaf_kind;
    destination->is_symbolic = source->is_symbolic;
    destination->value_kind = source->value_kind;
    PRINTF("copy_port_amount_and_value_kind: is_symbolic=%d value_kind=%d\n",
           destination->is_symbolic,
           destination->value_kind);
}

// Move only which token a port moves, leaving its account and amount alone.
static void copy_port_token(cs_resolved_port_t *destination, const cs_resolved_port_t *source) {
    destination->token_kind = source->token_kind;
    destination->mint = source->mint;
    PRINTF("copy_port_token: token_kind=%d\n", destination->token_kind);
}

// Units state of a survivor leg rebuilt from the figure of one port and the token of another,
// which may be the same port.
static enum cs_port_units rewritten_leg_units(const cs_resolved_port_t *survivor_before,
                                              const cs_resolved_port_t *figure_source,
                                              const cs_resolved_port_t *token_source) {
    enum cs_port_units units;
    if (figure_source->units == CS_PORT_UNITS_SPLIT) {
        PRINTF("rewritten_leg_units: the figure already came apart from its token\n");
        units = CS_PORT_UNITS_SPLIT;
    } else if (figure_source != token_source && !tokens_compatible(figure_source, token_source)) {
        PRINTF("rewritten_leg_units: figure and token come from legs of different tokens\n");
        units = CS_PORT_UNITS_SPLIT;
    } else if (survivor_before->units != CS_PORT_UNITS_ORIGINAL) {
        PRINTF("rewritten_leg_units: the leg was already rewritten\n");
        units = CS_PORT_UNITS_REWRITTEN;
    } else if (token_source != survivor_before &&
               !ports_state_same_token(survivor_before, token_source)) {
        PRINTF("rewritten_leg_units: the leg now states another token\n");
        units = CS_PORT_UNITS_REWRITTEN;
    } else {
        PRINTF("rewritten_leg_units: the leg keeps the token it was described with\n");
        units = CS_PORT_UNITS_ORIGINAL;
    }
    return units;
}

// Repoint one junction leg of the survivor at the real counterparty, read from the
// matching far leg of the instruction being folded away. Without this the survivor would
// still name the intermediate account the value merely passed through.
static void rewrite_junction_leg(cs_resolved_port_t *survivor_port,
                                 const cs_resolved_port_t *replacement,
                                 enum cs_merge_rule rule) {
    cs_resolved_port_t survivor_before;
    memcpy(&survivor_before, survivor_port, sizeof(survivor_before));
    const cs_resolved_port_t *figure_source = replacement;
    const cs_resolved_port_t *token_source = replacement;

    if (rule == CS_MERGE_RULE_EXACT_RELAY) {
        // The two legs agreed on the amount, so the far leg is right about everything and
        // can be taken as it stands.
        PRINTF("rewrite_junction_leg: relayed leg replaced whole\n");
        copy_port_value(survivor_port, replacement);
    } else if (survivor_port->is_symbolic) {
        // Over a symbolic junction the sides know different things, so each field is taken
        // from whichever side actually knows it. Here this leg named no amount, so
        // anything the replacement says is an improvement.
        PRINTF("rewrite_junction_leg: symbolic survivor leg adopts the replacement\n");
        survivor_port->account = replacement->account;
        survivor_port->account_display_mint = replacement->account_display_mint;
        copy_port_amount_and_value_kind(survivor_port, replacement);
        if (port_has_token(replacement)) {
            copy_port_token(survivor_port, replacement);
        } else {
            PRINTF("rewrite_junction_leg: symbolic survivor leg keeps its own token\n");
            token_source = &survivor_before;
        }
    } else {
        // This leg does name an amount. Build the result from the replacement, then take
        // back whatever this side knew better: a figure is never surrendered for a whole
        // balance, and a creation placeholder's absent token never erases a real one.
        cs_resolved_port_t merged;
        memcpy(&merged, replacement, sizeof(merged));
        if (merged.is_symbolic) {
            PRINTF("rewrite_junction_leg: concrete survivor amount kept over a symbolic one\n");
            copy_port_amount_and_value_kind(&merged, survivor_port);
            figure_source = &survivor_before;
        }
        if (!port_has_token(&merged) && port_has_token(survivor_port)) {
            PRINTF("rewrite_junction_leg: replacement inherits the survivor token\n");
            copy_port_token(&merged, survivor_port);
            token_source = &survivor_before;
        }
        copy_port_value(survivor_port, &merged);
    }

    survivor_port->units = rewritten_leg_units(&survivor_before, figure_source, token_source);
    PRINTF("rewrite_junction_leg: units=%d\n", survivor_port->units);
}

// Fold the consumed instruction into the survivor.
static void apply_merge(cs_instruction_result_t *survivor,
                        const cs_instruction_result_t *consumed,
                        enum cs_merge_rule rule,
                        bool consumed_is_downstream) {
    // The survivor junction legs and the copied legs of the consumed instruction have the same
    // direction, but are two different sides, so each has its own variable.
    uint8_t survivor_junction_direction = CS_PORT_DIRECTION_INPUT;
    uint8_t consumed_far_side_direction = CS_PORT_DIRECTION_INPUT;
    if (consumed_is_downstream) {
        survivor_junction_direction = CS_PORT_DIRECTION_OUTPUT;
        consumed_far_side_direction = CS_PORT_DIRECTION_OUTPUT;
    }
    // The counts are equal by the time this runs, since a junction pairs its legs and the
    // consumed instruction was checked symmetric. The lower bound only keeps the walk
    // inside both arrays.
    size_t leg_count = count_directional_ports(survivor, survivor_junction_direction);
    size_t replacement_count = count_directional_ports(consumed, consumed_far_side_direction);

    for (size_t leg = 0; leg < leg_count && leg < replacement_count; leg++) {
        // Written through the index rather than the port pointer: the survivor's ports are
        // being modified, not read.
        size_t survivor_port_index = nth_directional_port_index(survivor,
                                                                survivor_junction_direction,
                                                                leg);
        size_t replacement_index = nth_directional_port_index(consumed,
                                                              consumed_far_side_direction,
                                                              leg);
        if (survivor_port_index == SIZE_MAX || replacement_index == SIZE_MAX) {
            PRINTF("apply_merge: leg %d missing, left untouched\n", (int) leg);
            continue;
        }
        rewrite_junction_leg(&survivor->resolved_ports[survivor_port_index],
                             &consumed->resolved_ports[replacement_index],
                             rule);
    }
    PRINTF("apply_merge: %d legs rewritten\n", (int) leg_count);
}

// Whether the downstream instruction touches any account the upstream one feeds, which is
// what ends the forward scan.
static bool touches_upstream_outputs(const cs_instruction_result_t *upstream,
                                     const cs_instruction_result_t *downstream) {
    // An unresolved writable account could be any account at all, including this one.
    if (!downstream->writable_complete) {
        PRINTF("touches_upstream_outputs: writable list incomplete, assuming overlap\n");
        return true;
    }
    // Declared ports first, then the raw writable list, so an undeclared write counts too.
    for (size_t up = 0; up < upstream->resolved_port_count; up++) {
        if (upstream->template->ports[up].direction != CS_PORT_DIRECTION_OUTPUT ||
            !cs_port_is_active(&upstream->resolved_ports[up]) ||
            upstream->resolved_ports[up].account == NULL) {
            continue;
        }
        for (size_t down = 0; down < downstream->resolved_port_count; down++) {
            if (cs_port_is_active(&downstream->resolved_ports[down]) &&
                downstream->resolved_ports[down].account != NULL &&
                memcmp(upstream->resolved_ports[up].account,
                       downstream->resolved_ports[down].account,
                       PUBKEY_SIZE) == 0) {
                PRINTF("touches_upstream_outputs: a port of the next instruction overlaps\n");
                return true;
            }
        }
        for (size_t w = 0; w < downstream->writable_account_count; w++) {
            if (memcmp(upstream->resolved_ports[up].account,
                       downstream->writable_accounts[w],
                       PUBKEY_SIZE) == 0) {
                PRINTF("touches_upstream_outputs: the junction is writable downstream\n");
                return true;
            }
        }
    }
    return false;
}

// ============================================================================
// Scan
// ============================================================================

// Put one pair of instructions through every test a collapse has to pass, and perform it
// if they all hold. Returns true when the pair merged, reporting through
// `consumed_is_downstream` which of the two was folded away.
static bool try_merge_pair(cs_instruction_result_t *walked_instructions,
                           const merge_scratch_t *scratch,
                           size_t upstream_index,
                           size_t downstream_index,
                           const guarded_account_list_t *guarded_accounts,
                           bool *consumed_is_downstream) {
    // Tested before the rule: an excluded port shifts the positions of its direction, so the
    // remaining legs face legs that the descriptor never paired. This also keeps an instruction
    // with an UNRESOLVED port out of every merge.
    if (instruction_lost_a_port(&walked_instructions[upstream_index]) ||
        instruction_lost_a_port(&walked_instructions[downstream_index])) {
        PRINTF("try_merge_pair: instruction %d or %d lost a declared port, refusing\n",
               (int) upstream_index,
               (int) downstream_index);
        return false;
    }

    // The rule comes first because the roles depend on it.
    enum cs_merge_rule rule = determine_junction_rule(&walked_instructions[upstream_index],
                                                      &walked_instructions[downstream_index]);
    if (rule == CS_MERGE_RULE_NONE) {
        return false;
    }
    if (assign_merge_roles(&walked_instructions[upstream_index],
                           &walked_instructions[downstream_index],
                           rule,
                           consumed_is_downstream) != 0) {
        PRINTF("try_merge_pair: no role assignment\n");
        return false;
    }

    // Only now is it known which instruction is about to disappear, which the remaining
    // two checks are both about.
    size_t consumed_index = upstream_index;
    size_t survivor_index = downstream_index;
    if (*consumed_is_downstream) {
        consumed_index = downstream_index;
        survivor_index = upstream_index;
    }
    if (!consumed_is_symmetric(&walked_instructions[consumed_index])) {
        return false;
    }
    // Both rules put the far account on the survivor junction leg. On a creation marker, the
    // screen then shows that account as created. Refusing the merge keeps the consumed
    // instruction, which has the rules about that account.
    if (survivor_is_a_creation_marker(&walked_instructions[survivor_index],
                                      *consumed_is_downstream)) {
        PRINTF("try_merge_pair: instruction %d survives as a creation marker, refusing\n",
               (int) survivor_index);
        return false;
    }
    // Also for an exact relay: equal junction amounts do not bound the copied legs.
    if (!symbolic_junction_guard(walked_instructions,
                                 scratch,
                                 survivor_index,
                                 consumed_index,
                                 *consumed_is_downstream,
                                 guarded_accounts)) {
        PRINTF("try_merge_pair: guard refused instructions %d and %d\n",
               (int) upstream_index,
               (int) downstream_index);
        return false;
    }

    apply_merge(&walked_instructions[survivor_index],
                &walked_instructions[consumed_index],
                rule,
                *consumed_is_downstream);
    PRINTF("try_merge_pair: instruction %d consumed into %d (rule=%d)\n",
           (int) consumed_index,
           (int) survivor_index,
           rule);
    return true;
}

// Hand the consumed instruction's chain history to the survivor.
static void inherit_merge_history(merge_scratch_t *scratch,
                                  size_t count,
                                  size_t survivor_index,
                                  size_t consumed_index) {
    // A later guard has to treat everything the folded instruction stood for as part of the
    // chain, not just the instruction itself, or a chain of three would refuse to close.
    for (size_t i = 0; i < count; i++) {
        if (scratch->states[consumed_index].merged_from[i]) {
            scratch->states[survivor_index].merged_from[i] = true;
        }
    }
    PRINTF("inherit_merge_history: instruction %d now accounts for %d\n",
           (int) survivor_index,
           (int) consumed_index);
}

// Collapse every chain the transaction supports, in one left-to-right pass: each
// instruction with output ports is offered to every later survivor until one of them
// touches its junction.
static void run_merge_scan(cs_instruction_result_t *walked_instructions,
                           size_t count,
                           merge_scratch_t *scratch,
                           const guarded_account_list_t *guarded_accounts) {
    size_t upstream = 0;
    while (upstream < count) {
        // A junction hangs off an output port, so an instruction already folded away or
        // with nothing leaving it can start no chain.
        if (scratch->states[upstream].consumed ||
            count_directional_ports(&walked_instructions[upstream], CS_PORT_DIRECTION_OUTPUT) ==
                0) {
            upstream++;
            continue;
        }

        bool merged_something = false;
        size_t downstream = upstream + 1;
        while (downstream < count) {
            if (scratch->states[downstream].consumed) {
                // A consumed instruction still executes, so its write to the junction stops
                // the scan. An instruction of this chain is the exception, its write is on
                // screen: in transfer, wrap, swap the consumed wrap writes the junction.
                if (!scratch->states[upstream].merged_from[downstream] &&
                    touches_upstream_outputs(&walked_instructions[upstream],
                                             &walked_instructions[downstream])) {
                    PRINTF(
                        "run_merge_scan: folded instruction %d touches the junction, "
                        "stopping the scan\n",
                        (int) downstream);
                    downstream = count;
                } else {
                    PRINTF("run_merge_scan: instruction %d is folded away, skipping it\n",
                           (int) downstream);
                    downstream++;
                }
                continue;
            }

            // Nothing entering means no junction to meet on, though the instruction is
            // still checked below for touching one.
            bool consumed_is_downstream = false;
            bool merged = false;
            if (count_directional_ports(&walked_instructions[downstream], CS_PORT_DIRECTION_INPUT) >
                0) {
                merged = try_merge_pair(walked_instructions,
                                        scratch,
                                        upstream,
                                        downstream,
                                        guarded_accounts,
                                        &consumed_is_downstream);
            }

            if (merged) {
                size_t consumed_index = upstream;
                size_t survivor_index = downstream;
                if (consumed_is_downstream) {
                    consumed_index = downstream;
                    survivor_index = upstream;
                }
                inherit_merge_history(scratch, count, survivor_index, consumed_index);
                scratch->states[consumed_index].consumed = true;
                if (consumed_is_downstream) {
                    // This instruction took on the far leg of what it absorbed, which may
                    // reach a new account, so the search restarts from it. That is how
                    // transfer, wrap and swap collapse into one screen.
                    merged_something = true;
                    downstream = upstream + 1;
                } else {
                    // The upstream instruction is gone; nothing more to chain from it.
                    downstream = count;
                }
            } else if (touches_upstream_outputs(&walked_instructions[upstream],
                                                &walked_instructions[downstream])) {
                // A write to the junction means later instructions cannot carry the same value,
                // so it stops the scan whatever the reason for no merge, a guard refusal included.
                PRINTF("run_merge_scan: instruction %d touches the junction, stopping the scan\n",
                       (int) downstream);
                downstream = count;
            } else {
                downstream++;
            }
        }

        // Staying put re-runs the whole forward scan for an instruction that just grew a new
        // junction. Anything else moves on, and an instruction folded away always does.
        if (!merged_something || scratch->states[upstream].consumed) {
            upstream++;
        }
    }
}

// ============================================================================
// Condition vocabulary (shared by the Annotate and Hide stages)
// ============================================================================

// What one predicate concluded about the port it guards.
enum cs_predicate_result {
    CS_PREDICATE_HOLDS = 0,
    // Evaluated, and the answer is no.
    CS_PREDICATE_FAILS,
    // A needed input, such as an attestation that the host did not send, is missing.
    // It is not FAILS, so that the host cannot exclude a port by not sending an attestation.
    CS_PREDICATE_UNRESOLVED,
};

// HOLDS for a creation marker. UNRESOLVED for a zero amount with an unresolved token reference.
static enum cs_predicate_result port_is_creation_marker(const cs_resolved_port_t *port) {
    enum cs_predicate_result result = CS_PREDICATE_FAILS;
    // A descriptor writes the marker as a zero amount under no token identity, which is the
    // shape port_moves_no_value already tests.
    if (port_moves_no_value(port)) {
        PRINTF("port_is_creation_marker: zero under no token, a creation\n");
        result = CS_PREDICATE_HOLDS;
    } else if (port_amount_is_zero(port) && cs_port_token_is_unread(port)) {
        // Zero, but the port means to name a token and no attestation resolved it. Reading
        // that as the absent token of a marker would answer an unknown as a fact.
        PRINTF("port_is_creation_marker: the token went unread, cannot tell\n");
        result = CS_PREDICATE_UNRESOLVED;
    } else {
        PRINTF("port_is_creation_marker: the port moves value or names a token\n");
    }
    return result;
}

// HOLDS when an instruction before `before_index` creates the target. UNRESOLVED when no
// such instruction creates it but one has an unread port on it.
static enum cs_predicate_result condition_created_in_transaction_result(
    const cs_instruction_result_t *walked_instructions,
    size_t before_index,
    const uint8_t *target) {
    if (target == NULL) {
        PRINTF("condition_created_in_transaction_result: no target\n");
        return CS_PREDICATE_UNRESOLVED;
    }
    // Only earlier instructions count: an account created later does not exist when this one
    // runs. One creation settles the result, even when another port is unread.
    bool created = false;
    bool unknown = false;
    for (size_t i = 0; i < before_index && !created; i++) {
        for (size_t p = 0; p < walked_instructions[i].resolved_port_count && !created; p++) {
            if (walked_instructions[i].resolved_ports[p].account == NULL ||
                memcmp(walked_instructions[i].resolved_ports[p].account, target, PUBKEY_SIZE) !=
                    0) {
                continue;
            }
            if (walked_instructions[i].resolved_ports[p].activation ==
                CS_PORT_ACTIVATION_UNRESOLVED) {
                PRINTF(
                    "condition_created_in_transaction_result: instruction %d lost a port "
                    "on the target\n",
                    (int) i);
                unknown = true;
            } else if (cs_port_is_active(&walked_instructions[i].resolved_ports[p]) &&
                       walked_instructions[i].template->ports[p].direction ==
                           CS_PORT_DIRECTION_OUTPUT) {
                enum cs_predicate_result marker = port_is_creation_marker(
                    &walked_instructions[i].resolved_ports[p]);
                if (marker == CS_PREDICATE_HOLDS) {
                    PRINTF(
                        "condition_created_in_transaction_result: instruction %d creates "
                        "the target\n",
                        (int) i);
                    created = true;
                } else if (marker == CS_PREDICATE_UNRESOLVED) {
                    unknown = true;
                }
            }
        }
    }
    enum cs_predicate_result result = CS_PREDICATE_FAILS;
    if (created) {
        result = CS_PREDICATE_HOLDS;
    } else if (unknown) {
        PRINTF("condition_created_in_transaction_result: no active creation, and one unread\n");
        result = CS_PREDICATE_UNRESOLVED;
    } else {
        PRINTF("condition_created_in_transaction_result: target never created\n");
    }
    return result;
}

// Whether the target account is created by an instruction preceding the asking one.
static bool condition_created_in_transaction(const cs_instruction_result_t *walked_instructions,
                                             size_t instruction_index,
                                             const uint8_t *target) {
    // The hide stage reads two-valued: an unresolved creation is not one, the rule set does
    // not pass, and the instruction keeps its screen.
    bool holds = (condition_created_in_transaction_result(walked_instructions,
                                                          instruction_index,
                                                          target) == CS_PREDICATE_HOLDS);
    PRINTF("condition_created_in_transaction: holds=%d\n", holds);
    return holds;
}

static bool owner_binding_in_effect(const cs_owner_binding_t *binding, size_t instruction_index) {
    bool in_effect = (instruction_index >= binding->first_instruction_in_effect);
    if (!in_effect) {
        PRINTF("owner_binding_in_effect: binding starts at %d, instruction %d does not see it\n",
               (int) binding->first_instruction_in_effect,
               (int) instruction_index);
    }
    return in_effect;
}

// HOLDS when the target is the device signer or a token account bound to it. Never matches the
// fee payer or another signer. UNRESOLVED when no owner binding covers the target.
static enum cs_predicate_result condition_is_device_signer_result(
    const uint8_t *target,
    size_t instruction_index,
    const cs_merge_context_t *context) {
    if (target == NULL || context->device_signer == NULL) {
        PRINTF("condition_is_device_signer_result: no target or no device signer\n");
        return CS_PREDICATE_UNRESOLVED;
    }
    bool owned = (memcmp(target, context->device_signer, PUBKEY_SIZE) == 0);
    bool bound = owned;
    for (size_t b = 0; b < context->owner_binding_count && !owned; b++) {
        if (memcmp(context->owner_bindings[b].token_account, target, PUBKEY_SIZE) != 0) {
            continue;
        }
        if (!owner_binding_in_effect(&context->owner_bindings[b], instruction_index)) {
            continue;
        }
        bound = true;
        owned = (memcmp(context->owner_bindings[b].owner, context->device_signer, PUBKEY_SIZE) ==
                 0);
    }
    enum cs_predicate_result result = CS_PREDICATE_UNRESOLVED;
    if (owned) {
        PRINTF("condition_is_device_signer_result: the device signer owns the target\n");
        result = CS_PREDICATE_HOLDS;
    } else if (bound) {
        PRINTF("condition_is_device_signer_result: an attested owner is somebody else\n");
        result = CS_PREDICATE_FAILS;
    } else {
        // An unbound token account can still belong to the device signer, so this is not FAILS.
        PRINTF("condition_is_device_signer_result: nothing says who owns the target\n");
    }
    return result;
}

// Whether the target is the device signer key itself, never a token account bound to it.
static bool condition_is_device_key(const uint8_t *target, const cs_merge_context_t *context) {
    if (target == NULL || context->device_signer == NULL) {
        PRINTF("condition_is_device_key: no target or no device signer\n");
        return false;
    }
    // A token account bound to the device signer has its own key, held by somebody else or by
    // nobody, so owner bindings are not read.
    bool is_device_key = (memcmp(target, context->device_signer, PUBKEY_SIZE) == 0);
    PRINTF("condition_is_device_key: holds=%d\n", is_device_key);
    return is_device_key;
}

// Whether the target is a transaction signer that the header declares. The first
// num_required_signatures accounts sign; anything past them is a non-signer.
static bool pubkey_is_transaction_signer(const MessageHeader *header, const uint8_t *pubkey) {
    if (header == NULL || pubkey == NULL) {
        PRINTF("pubkey_is_transaction_signer: no header or no pubkey\n");
        return false;
    }
    for (size_t s = 0; s < header->pubkeys_header.num_required_signatures; s++) {
        if (memcmp(header->pubkeys[s].data, pubkey, PUBKEY_SIZE) == 0) {
            PRINTF("pubkey_is_transaction_signer: signer at index %d\n", (int) s);
            return true;
        }
    }
    PRINTF("pubkey_is_transaction_signer: not a signer\n");
    return false;
}

// Whether the target is a transaction signer other than the device signer key, so a co-signer
// or fee payer. Owner bindings are never read.
static bool condition_is_another_signer(const uint8_t *target, const cs_merge_context_t *context) {
    if (target == NULL) {
        PRINTF("condition_is_another_signer: no target\n");
        return false;
    }
    bool is_another_signer = (!condition_is_device_key(target, context) &&
                              pubkey_is_transaction_signer(context->header, target));
    PRINTF("condition_is_another_signer: holds=%d\n", is_another_signer);
    return is_another_signer;
}

// Whether the target appears outside its own instruction: in any other instruction's declared
// ports or in its raw resolved account list, so a reference no port declares still counts.
static bool condition_account_used_elsewhere(const cs_instruction_result_t *walked_instructions,
                                             size_t count,
                                             size_t current_index,
                                             const uint8_t *target) {
    if (target == NULL) {
        PRINTF("condition_account_used_elsewhere: no target\n");
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        if (i == current_index) {
            continue;
        }
        for (size_t p = 0; p < walked_instructions[i].resolved_port_count; p++) {
            // Activation is ignored: an excluded port still references the account, and the
            // result must not depend on the progress of the Annotate stage.
            if (walked_instructions[i].resolved_ports[p].account != NULL &&
                memcmp(walked_instructions[i].resolved_ports[p].account, target, PUBKEY_SIZE) ==
                    0) {
                PRINTF("condition_account_used_elsewhere: a port of instruction %d uses it\n",
                       (int) i);
                return true;
            }
        }
        for (size_t a = 0; a < walked_instructions[i].account_count; a++) {
            if (walked_instructions[i].accounts[a] == NULL) {
                PRINTF("condition_account_used_elsewhere: instruction %d slot %d unknown\n",
                       (int) i,
                       (int) a);
            } else if (memcmp(walked_instructions[i].accounts[a], target, PUBKEY_SIZE) == 0) {
                PRINTF("condition_account_used_elsewhere: instruction %d lists it raw\n", (int) i);
                return true;
            }
        }
    }
    PRINTF("condition_account_used_elsewhere: target used nowhere else\n");
    return false;
}

// Whether an instruction is a candidate to stand in for a hidden one: not the hidden
// instruction itself, still a survivor (not merged away, not hidden), and carrying a
// template so it renders a descriptor.
static bool is_covering_survivor(const bool *survivors,
                                 const cs_instruction_result_t *walked_instructions,
                                 size_t index,
                                 size_t current_index) {
    bool covering = index != current_index && survivors[index] &&
                    walked_instructions[index].template != NULL;
    PRINTF("is_covering_survivor: instruction %d covering=%d\n", (int) index, covering);
    return covering;
}

// Whether the instruction moves value on the account through a live port.
static bool instruction_has_active_port_on(const cs_instruction_result_t *item,
                                           const uint8_t *account) {
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        if (cs_port_is_active(&item->resolved_ports[p]) &&
            item->resolved_ports[p].account != NULL &&
            memcmp(item->resolved_ports[p].account, account, PUBKEY_SIZE) == 0) {
            PRINTF("instruction_has_active_port_on: port %d moves value on the account\n", (int) p);
            return true;
        }
    }
    PRINTF("instruction_has_active_port_on: no port moves value on the account\n");
    return false;
}

static bool instruction_has_active_port_in_domain(const cs_instruction_result_t *item,
                                                  const value_domain_t *domain) {
    for (size_t p = 0; p < item->resolved_port_count; p++) {
        value_domain_t port_value_domain;
        if (cs_port_is_active(&item->resolved_ports[p]) &&
            port_domain(&item->resolved_ports[p], &port_value_domain) &&
            value_domains_match(&port_value_domain, domain)) {
            PRINTF("instruction_has_active_port_in_domain: port %d moves value in the domain\n",
                   (int) p);
            return true;
        }
    }
    PRINTF("instruction_has_active_port_in_domain: no port moves value in the domain\n");
    return false;
}

// Whether an ACCOUNT_PATH field of the instruction shows the account on screen.
static bool instruction_displays_account(const cs_instruction_result_t *item,
                                         const uint8_t *account) {
    for (size_t f = 0; f < item->resolved_count; f++) {
        if (item->template->display_fields[f].source != CS_VALUE_SOURCE_ACCOUNT_PATH) {
            continue;
        }
        const uint8_t *shown_account = cs_account_field_displayed_account(item, f);
        if (shown_account != NULL && memcmp(shown_account, account, PUBKEY_SIZE) == 0) {
            PRINTF("instruction_displays_account: field %d renders the account\n", (int) f);
            return true;
        }
    }
    PRINTF("instruction_displays_account: no field renders the account\n");
    return false;
}

// Whether the instruction lists the account in its raw resolved account list.
static bool instruction_lists_account_raw(const cs_instruction_result_t *item,
                                          const uint8_t *account) {
    for (size_t a = 0; a < item->account_count; a++) {
        if (item->accounts[a] == NULL) {
            PRINTF("instruction_lists_account_raw: raw slot %d unknown\n", (int) a);
        } else if (memcmp(item->accounts[a], account, PUBKEY_SIZE) == 0) {
            PRINTF("instruction_lists_account_raw: raw slot %d lists the account\n", (int) a);
            return true;
        }
    }
    PRINTF("instruction_lists_account_raw: account not in the raw list\n");
    return false;
}

// Whether a survivor is, or folded in, an instruction the reset's scope authorises to consume it.
static bool survivor_folds_scoped_consumer(size_t current_index,
                                           size_t reset_index,
                                           const cs_instruction_result_t *walked_instructions,
                                           size_t count,
                                           const merge_scratch_t *scratch,
                                           size_t survivor_index) {
    // A scope narrows to one program's own entry points; NULL means the reset changed the
    // account itself.
    const cs_reset_scope_t *scope = NULL;
    if (walked_instructions[current_index].template->account_resets[reset_index].has_scope) {
        scope = &walked_instructions[current_index].template->account_resets[reset_index].scope;
    }
    for (size_t k = 0; k < count; k++) {
        if (scratch->states[survivor_index].merged_from[k] &&
            reset_scope_admits(scope,
                               walked_instructions[current_index]
                                   .resolved_resets[reset_index]
                                   .witness_ledger_account,
                               current_index,
                               walked_instructions,
                               k)) {
            PRINTF("survivor_folds_scoped_consumer: survivor %d folded in scoped consumer %d\n",
                   (int) survivor_index,
                   (int) k);
            return true;
        }
    }
    PRINTF("survivor_folds_scoped_consumer: survivor %d folded in no scoped consumer\n",
           (int) survivor_index);
    return false;
}

// Whether a survivor lists the target raw and folded in a consumer the reset's scope authorises.
static bool survivor_consumes_scoped_reset(size_t current_index,
                                           size_t reset_index,
                                           const cs_instruction_result_t *walked_instructions,
                                           size_t count,
                                           const merge_scratch_t *scratch,
                                           size_t survivor_index,
                                           const uint8_t *target) {
    if (!instruction_lists_account_raw(&walked_instructions[survivor_index], target)) {
        PRINTF("survivor_consumes_scoped_reset: survivor %d does not list the account raw\n",
               (int) survivor_index);
        return false;
    }
    PRINTF("survivor_consumes_scoped_reset: survivor %d lists the account raw\n",
           (int) survivor_index);
    return survivor_folds_scoped_consumer(current_index,
                                          reset_index,
                                          walked_instructions,
                                          count,
                                          scratch,
                                          survivor_index);
}

// Whether a survivor port shows the token a hidden port moves.
static bool token_is_covered(const cs_resolved_port_t *hidden_port,
                             const cs_resolved_port_t *visible_port) {
    const uint8_t *hidden_mint = NULL;
    const uint8_t *visible_mint = NULL;
    enum cs_token_identity hidden_identity = port_token_identity(hidden_port, &hidden_mint);
    enum cs_token_identity visible_identity = port_token_identity(visible_port, &visible_mint);
    bool covered = false;
    if (hidden_identity == CS_TOKEN_IDENTITY_ABSENT) {
        PRINTF("token_is_covered: hidden leg claims no token\n");
        covered = true;
    } else if (hidden_identity == CS_TOKEN_IDENTITY_UNKNOWN) {
        PRINTF("token_is_covered: hidden leg states no readable token\n");
    } else if (visible_identity != CS_TOKEN_IDENTITY_MINT) {
        PRINTF("token_is_covered: survivor leg states no mint\n");
    } else {
        covered = (memcmp(hidden_mint, visible_mint, PUBKEY_SIZE) == 0);
        PRINTF("token_is_covered: stated mints agree=%d\n", covered);
    }
    return covered;
}

// Whether a survivor port faithfully re-displays a hidden port's effect on their shared
// account: a concrete amount shown as the same number, under the same token and value kind.
static bool port_effect_is_covered(const cs_resolved_port_t *hidden_port,
                                   const cs_resolved_port_t *visible_port) {
    // A whole-balance hidden leg carries no number, so nothing can be said to re-display it.
    if (hidden_port->is_symbolic) {
        PRINTF("port_effect_is_covered: hidden leg is symbolic, never covered\n");
        return false;
    }
    // The survivor must itself show a concrete amount, or the quantity disappears with the leg.
    if (visible_port->is_symbolic || visible_port->amount_le == NULL) {
        PRINTF("port_effect_is_covered: survivor leg carries no concrete amount\n");
        return false;
    }
    // A hidden leg naming a concrete amount is only covered when the survivor shows the very
    // same number; a hidden leg with no amount bytes puts no quantity constraint on the cover.
    if (hidden_port->amount_le != NULL) {
        uint64_t hidden_amount = 0;
        uint64_t visible_amount = 0;
        if (idl_decode_unsigned_le(hidden_port->amount_le,
                                   hidden_port->amount_size,
                                   hidden_port->amount_leaf_kind,
                                   &hidden_amount) != 0 ||
            idl_decode_unsigned_le(visible_port->amount_le,
                                   visible_port->amount_size,
                                   visible_port->amount_leaf_kind,
                                   &visible_amount) != 0) {
            PRINTF("port_effect_is_covered: amount undecodable\n");
            return false;
        }
        if (hidden_amount != visible_amount) {
            PRINTF("port_effect_is_covered: amounts differ\n");
            return false;
        }
    }
    if (!token_is_covered(hidden_port, visible_port)) {
        PRINTF("port_effect_is_covered: token not re-displayed\n");
        return false;
    }
    if (hidden_port->value_kind != visible_port->value_kind) {
        PRINTF("port_effect_is_covered: value kinds differ\n");
        return false;
    }
    PRINTF("port_effect_is_covered: survivor port re-displays the hidden effect\n");
    return true;
}

// Whether every instruction a survivor accounts for, itself included, executes after the given
// one.
static bool survivor_runs_after_instruction(const merge_scratch_t *scratch,
                                            size_t survivor_index,
                                            size_t instruction_index) {
    for (size_t k = 0; k <= instruction_index; k++) {
        if (scratch->states[survivor_index].merged_from[k]) {
            PRINTF("survivor_runs_after_instruction: survivor %d accounts for instruction %d\n",
                   (int) survivor_index,
                   (int) k);
            return false;
        }
    }
    PRINTF("survivor_runs_after_instruction: survivor %d runs after instruction %d\n",
           (int) survivor_index,
           (int) instruction_index);
    return true;
}

// Whether any survivor re-displays one hidden port's effect on the target.
static bool port_effect_covered_somewhere(const cs_resolved_port_t *hidden_port,
                                          const uint8_t *target,
                                          const bool *survivors,
                                          const cs_instruction_result_t *walked_instructions,
                                          size_t count,
                                          size_t current_index,
                                          const merge_scratch_t *scratch) {
    bool hidden_moves_value = !port_amount_is_zero(hidden_port);
    PRINTF("port_effect_covered_somewhere: hidden_moves_value=%d\n", hidden_moves_value);
    for (size_t j = 0; j < count; j++) {
        if (!is_covering_survivor(survivors, walked_instructions, j, current_index)) {
            continue;
        }
        // The survivor spends what the hidden leg credited only if it runs after it.
        if (hidden_moves_value && !survivor_runs_after_instruction(scratch, j, current_index)) {
            PRINTF("port_effect_covered_somewhere: survivor %d is no hand-off\n", (int) j);
            continue;
        }
        for (size_t p = 0; p < walked_instructions[j].resolved_port_count; p++) {
            if (!cs_port_is_active(&walked_instructions[j].resolved_ports[p]) ||
                walked_instructions[j].resolved_ports[p].account == NULL ||
                memcmp(walked_instructions[j].resolved_ports[p].account, target, PUBKEY_SIZE) !=
                    0) {
                continue;
            }
            if (hidden_moves_value &&
                walked_instructions[j].template->ports[p].direction != CS_PORT_DIRECTION_INPUT) {
                PRINTF(
                    "port_effect_covered_somewhere: survivor %d port %d does not spend the "
                    "target\n",
                    (int) j,
                    (int) p);
            } else if (port_effect_is_covered(hidden_port,
                                              &walked_instructions[j].resolved_ports[p])) {
                PRINTF("port_effect_covered_somewhere: survivor %d re-displays the port\n",
                       (int) j);
                return true;
            }
        }
    }
    PRINTF("port_effect_covered_somewhere: no survivor re-displays this port\n");
    return false;
}

// Whether any survivor authorised by the reset's scope consumes one hidden reset on the target.
static bool reset_effect_covered_somewhere(size_t current_index,
                                           size_t reset_index,
                                           const uint8_t *target,
                                           const bool *survivors,
                                           const cs_instruction_result_t *walked_instructions,
                                           size_t count,
                                           const merge_scratch_t *scratch) {
    value_domain_t reset_value_domain;
    if (!reset_domain(&walked_instructions[current_index].resolved_resets[reset_index],
                      &reset_value_domain)) {
        PRINTF("reset_effect_covered_somewhere: reset has no domain, nothing consumes it\n");
        return false;
    }
    bool is_scoped = walked_instructions[current_index]
                         .template->account_resets[reset_index]
                         .has_scope;
    PRINTF("reset_effect_covered_somewhere: is_scoped=%d\n", is_scoped);
    for (size_t j = 0; j < count; j++) {
        if (!is_covering_survivor(survivors, walked_instructions, j, current_index) ||
            !survivor_folds_scoped_consumer(current_index,
                                            reset_index,
                                            walked_instructions,
                                            count,
                                            scratch,
                                            j)) {
            continue;
        }
        // A raw listing names no domain, so it consumes only a scoped reset, whose scoped
        // consumer is what relied on it.
        if (instruction_has_active_port_in_domain(&walked_instructions[j], &reset_value_domain) ||
            (is_scoped && instruction_lists_account_raw(&walked_instructions[j], target))) {
            PRINTF("reset_effect_covered_somewhere: survivor %d consumes the reset\n", (int) j);
            return true;
        }
    }
    PRINTF("reset_effect_covered_somewhere: no survivor consumes this reset\n");
    return false;
}

// Whether any survivor shows the target with the mint the hidden instruction bound it to.
static bool mint_effect_covered_somewhere(const uint8_t *target,
                                          const uint8_t *expected_mint,
                                          const bool *survivors,
                                          const cs_instruction_result_t *walked_instructions,
                                          size_t count,
                                          size_t current_index) {
    for (size_t j = 0; j < count; j++) {
        if (!is_covering_survivor(survivors, walked_instructions, j, current_index)) {
            continue;
        }
        for (size_t p = 0; p < walked_instructions[j].resolved_port_count; p++) {
            if (cs_port_is_active(&walked_instructions[j].resolved_ports[p]) &&
                walked_instructions[j].resolved_ports[p].account != NULL &&
                memcmp(walked_instructions[j].resolved_ports[p].account, target, PUBKEY_SIZE) ==
                    0 &&
                walked_instructions[j].resolved_ports[p].mint != NULL &&
                memcmp(walked_instructions[j].resolved_ports[p].mint, expected_mint, PUBKEY_SIZE) ==
                    0) {
                PRINTF("mint_effect_covered_somewhere: survivor %d shows the bound mint\n",
                       (int) j);
                return true;
            }
        }
    }
    PRINTF("mint_effect_covered_somewhere: no survivor shows the bound mint\n");
    return false;
}

// Whether any survivor visibly renders the target, which is what a bound owner reduces to on
// screen.
static bool account_displayed_somewhere(const uint8_t *target,
                                        const bool *survivors,
                                        const cs_instruction_result_t *walked_instructions,
                                        size_t count,
                                        size_t current_index) {
    for (size_t j = 0; j < count; j++) {
        if (is_covering_survivor(survivors, walked_instructions, j, current_index) &&
            instruction_displays_account(&walked_instructions[j], target)) {
            PRINTF("account_displayed_somewhere: survivor %d renders the account\n", (int) j);
            return true;
        }
    }
    PRINTF("account_displayed_somewhere: no survivor renders the account\n");
    return false;
}

// Whether some non-hidden survivor stands in for the account on screen: it moves value on it,
// renders it as a field, or lists it raw while folding a consumer its reset scope authorises.
static bool account_represented_by_survivor(const uint8_t *target,
                                            const bool *survivors,
                                            const cs_instruction_result_t *walked_instructions,
                                            size_t count,
                                            size_t current_index,
                                            const merge_scratch_t *scratch) {
    for (size_t j = 0; j < count; j++) {
        if (!is_covering_survivor(survivors, walked_instructions, j, current_index)) {
            continue;
        }
        if (instruction_has_active_port_on(&walked_instructions[j], target) ||
            instruction_displays_account(&walked_instructions[j], target)) {
            PRINTF("account_represented_by_survivor: survivor %d moves value on or renders it\n",
                   (int) j);
            return true;
        }
        for (size_t r = 0; r < walked_instructions[current_index].resolved_reset_count; r++) {
            if (walked_instructions[current_index].resolved_resets[r].account != NULL &&
                memcmp(walked_instructions[current_index].resolved_resets[r].account,
                       target,
                       PUBKEY_SIZE) == 0 &&
                survivor_consumes_scoped_reset(current_index,
                                               r,
                                               walked_instructions,
                                               count,
                                               scratch,
                                               j,
                                               target)) {
                PRINTF(
                    "account_represented_by_survivor: survivor %d stands in via a scoped reset\n",
                    (int) j);
                return true;
            }
        }
    }
    PRINTF("account_represented_by_survivor: no survivor stands in for the account\n");
    return false;
}

// True when a non-hidden survivor shows every effect of the instruction on the target. Any doubt
// returns false: no target, no survivor, a drained target, a symbolic amount, an uncovered
// mint or owner.
static bool condition_account_effects_displayed_elsewhere(
    const uint8_t *target,
    const bool *survivors,
    const cs_instruction_result_t *walked_instructions,
    size_t count,
    size_t current_index,
    const merge_scratch_t *scratch) {
    if (target == NULL) {
        PRINTF("condition_account_effects_displayed_elsewhere: no target\n");
        return false;
    }

    // Every value-flow port the hidden instruction moves on the target must reappear, faithfully
    // re-displayed, on a survivor.
    bool ports_covered = true;
    for (size_t p = 0; p < walked_instructions[current_index].resolved_port_count; p++) {
        if (!cs_port_is_active(&walked_instructions[current_index].resolved_ports[p]) ||
            walked_instructions[current_index].resolved_ports[p].account == NULL ||
            memcmp(walked_instructions[current_index].resolved_ports[p].account,
                   target,
                   PUBKEY_SIZE) != 0) {
            continue;
        }
        // A hidden INPUT sends the value on through a leg no port on the target shows.
        if (walked_instructions[current_index].template->ports[p].direction ==
                CS_PORT_DIRECTION_INPUT &&
            !port_amount_is_zero(&walked_instructions[current_index].resolved_ports[p])) {
            PRINTF("condition_account_effects_displayed_elsewhere: port %d drains the target\n",
                   (int) p);
            ports_covered = false;
        } else if (!port_effect_covered_somewhere(
                       &walked_instructions[current_index].resolved_ports[p],
                       target,
                       survivors,
                       walked_instructions,
                       count,
                       current_index,
                       scratch)) {
            ports_covered = false;
        }
    }

    // Every reset the hidden instruction declares on the target must be consumed by a survivor.
    bool resets_covered = true;
    for (size_t r = 0; r < walked_instructions[current_index].resolved_reset_count; r++) {
        if (walked_instructions[current_index].resolved_resets[r].account == NULL ||
            memcmp(walked_instructions[current_index].resolved_resets[r].account,
                   target,
                   PUBKEY_SIZE) != 0) {
            continue;
        }
        if (!reset_effect_covered_somewhere(current_index,
                                            r,
                                            target,
                                            survivors,
                                            walked_instructions,
                                            count,
                                            scratch)) {
            resets_covered = false;
        }
    }

    // A mint the hidden instruction binds the target to must be shown by a survivor's token.
    bool mint_covered = true;
    if (walked_instructions[current_index].has_resolved_mint_assoc &&
        memcmp(walked_instructions[current_index].mint_assoc_token_account, target, PUBKEY_SIZE) ==
            0) {
        mint_covered = mint_effect_covered_somewhere(
            target,
            walked_instructions[current_index].mint_assoc_mint,
            survivors,
            walked_instructions,
            count,
            current_index);
    }

    // An owner the hidden instruction binds the target to reduces on screen to the account being
    // rendered by a survivor.
    bool owner_covered = true;
    if (walked_instructions[current_index].has_resolved_owner_assoc &&
        memcmp(walked_instructions[current_index].owner_assoc_token_account, target, PUBKEY_SIZE) ==
            0) {
        owner_covered = account_displayed_somewhere(target,
                                                    survivors,
                                                    walked_instructions,
                                                    count,
                                                    current_index);
    }

    bool represented = account_represented_by_survivor(target,
                                                       survivors,
                                                       walked_instructions,
                                                       count,
                                                       current_index,
                                                       scratch);
    PRINTF(
        "condition_account_effects_displayed_elsewhere: instruction %d represented=%d ports=%d "
        "resets=%d mint=%d owner=%d\n",
        (int) current_index,
        represented,
        ports_covered,
        resets_covered,
        mint_covered,
        owner_covered);
    return represented && ports_covered && resets_covered && mint_covered && owner_covered;
}

// Evaluate one HIDE_RULE condition against its resolved target.
static bool hide_condition_holds(uint8_t condition,
                                 const uint8_t *target,
                                 const cs_instruction_result_t *walked_instructions,
                                 size_t count,
                                 size_t instruction_index,
                                 const cs_merge_context_t *context,
                                 const bool *survivors,
                                 const merge_scratch_t *scratch) {
    PRINTF("hide_condition_holds: condition=%d\n", condition);
    bool holds = false;
    switch (condition) {
        case CS_HIDE_CONDITION_CREATED_IN_TRANSACTION:
            holds = condition_created_in_transaction(walked_instructions,
                                                     instruction_index,
                                                     target);
            break;
        case CS_HIDE_CONDITION_IS_SIGNER:
            holds = condition_is_device_key(target, context);
            break;
        case CS_HIDE_CONDITION_ACCOUNT_USED_ELSEWHERE:
            holds = condition_account_used_elsewhere(walked_instructions,
                                                     count,
                                                     instruction_index,
                                                     target);
            break;
        case CS_HIDE_CONDITION_IS_ANOTHER_SIGNER:
            holds = condition_is_another_signer(target, context);
            break;
        case CS_HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE:
            holds = condition_account_effects_displayed_elsewhere(target,
                                                                  survivors,
                                                                  walked_instructions,
                                                                  count,
                                                                  instruction_index,
                                                                  scratch);
            break;
        default:
            PRINTF("hide_condition_holds: unexpected condition %d, stays false\n", condition);
            holds = false;
            break;
    }
    return holds;
}

// ============================================================================
// Intent-less removal
// ============================================================================

// Whether an instruction carries no value flow and no intent, so nothing about it is the
// user's business. Account initialisation is the typical case.
static bool instruction_is_intent_less(const cs_instruction_result_t *item) {
    if (!cs_instruction_template_is_hidden(item->template)) {
        PRINTF("instruction_is_intent_less: the descriptor declares an intent\n");
        return false;
    }
    // A predicate the device could not evaluate leaves an empty port list recording what went
    // unread, not what does not happen, so the reading below is not available.
    if (instruction_is_pinned(item)) {
        PRINTF("instruction_is_intent_less: a port went unread, the instruction is pinned\n");
        return false;
    }
    if (count_directional_ports(item, CS_PORT_DIRECTION_INPUT) != 0 ||
        count_directional_ports(item, CS_PORT_DIRECTION_OUTPUT) != 0) {
        PRINTF("instruction_is_intent_less: the instruction still moves value\n");
        return false;
    }
    PRINTF("instruction_is_intent_less: no value flow and no intent\n");
    return true;
}

// ============================================================================
// Annotate stage
// ============================================================================

// Whether the port's token is the mint a MINT_PREDICATE names. UNRESOLVED when the port
// carries a token reference no attestation covered: it means to name a mint and the device
// could not read which, so the predicate has no subject.
static enum cs_predicate_result mint_predicate_result(const cs_resolved_port_t *resolved_port,
                                                      const uint8_t *mint) {
    enum cs_predicate_result result = CS_PREDICATE_FAILS;
    if (resolved_port->mint != NULL) {
        if (memcmp(resolved_port->mint, mint, PUBKEY_SIZE) == 0) {
            PRINTF("mint_predicate_result: the port's mint is the one named\n");
            result = CS_PREDICATE_HOLDS;
        } else {
            PRINTF("mint_predicate_result: the port names another mint\n");
        }
    } else if (port_token_is_a_reference(resolved_port)) {
        PRINTF("mint_predicate_result: token reference resolved to no mint\n");
        result = CS_PREDICATE_UNRESOLVED;
    } else {
        // A port naming no token, or naming lamports, is not the mint this predicate names,
        // and that is an answer rather than a gap.
        PRINTF("mint_predicate_result: the port names no token this predicate can be\n");
    }
    return result;
}

// Evaluate one ACTIVE_WHEN predicate against the port it guards. `mint` is the 32-byte
// operand of a MINT_PREDICATE, NULL for the port-account conditions.
static enum cs_predicate_result active_when_predicate_result(
    uint8_t opcode,
    const uint8_t *mint,
    const cs_resolved_port_t *resolved_port,
    const cs_instruction_result_t *walked_instructions,
    size_t count,
    size_t instruction_index,
    const cs_merge_context_t *context) {
    PRINTF("active_when_predicate_result: opcode=%d\n", opcode);
    // Every predicate in the vocabulary is about the port's account, directly or through the
    // token it holds. A port that resolved none leaves all of them without a subject.
    if (!resolved_port->resolved || resolved_port->account == NULL) {
        PRINTF("active_when_predicate_result: the port resolved no account\n");
        return CS_PREDICATE_UNRESOLVED;
    }
    enum cs_predicate_result result = CS_PREDICATE_FAILS;
    switch (opcode) {
        case CS_ACTIVE_WHEN_CREATED_IN_TRANSACTION:
            result = condition_created_in_transaction_result(walked_instructions,
                                                             instruction_index,
                                                             resolved_port->account);
            break;
        case CS_ACTIVE_WHEN_IS_SIGNER:
            result = condition_is_device_signer_result(resolved_port->account,
                                                       instruction_index,
                                                       context);
            break;
        case CS_ACTIVE_WHEN_ACCOUNT_USED_ELSEWHERE:
            // Decidable from the signed message alone: it reads the instructions' declared
            // account lists, which no attestation supplies.
            if (condition_account_used_elsewhere(walked_instructions,
                                                 count,
                                                 instruction_index,
                                                 resolved_port->account)) {
                result = CS_PREDICATE_HOLDS;
            }
            break;
        case CS_ACTIVE_WHEN_MINT_PREDICATE:
            result = mint_predicate_result(resolved_port, mint);
            break;
        case CS_ACTIVE_WHEN_IS_ANOTHER_SIGNER:
            // Decidable too: it reads the transaction's signer list.
            if (condition_is_another_signer(resolved_port->account, context)) {
                result = CS_PREDICATE_HOLDS;
            }
            break;
        default:
            PRINTF("active_when_predicate_result: unexpected opcode %d\n", opcode);
            result = CS_PREDICATE_FAILS;
            break;
    }
    return result;
}

// Decode and evaluate one port's ACTIVE_WHEN predicate stream, and settle the port's
// activation. The stream is a sequence of one-byte opcodes; MINT_PREDICATE carries a 32-byte
// operand, the rest none. Returns 0, -1 on a malformed stream.
static int annotate_one_port(cs_resolved_port_t *resolved_port,
                             const cs_value_flow_port_t *template_port,
                             const cs_instruction_result_t *walked_instructions,
                             size_t count,
                             size_t instruction_index,
                             const cs_merge_context_t *context) {
    // The predicates are ANDed: one FAILS makes the port inactive, since no unread predicate
    // can bring it back. UNRESOLVED applies only when no predicate fails.
    size_t offset = 0;
    // A port with no ACTIVE_WHEN keeps the loop below unentered, so it stays active.
    enum cs_port_activation activation = CS_PORT_ACTIVATION_ACTIVE;
    bool saw_unresolved = false;
    // Every predicate reads the port's account, so an unset one leaves them no subject.
    if (!resolved_port->resolved) {
        PRINTF("annotate_one_port: the port's account is unset\n");
        activation = CS_PORT_ACTIVATION_INACTIVE;
    }
    while (offset < template_port->active_when_size && activation != CS_PORT_ACTIVATION_INACTIVE) {
        uint8_t opcode = template_port->active_when[offset];
        offset++;
        const uint8_t *mint = NULL;
        if (opcode == CS_ACTIVE_WHEN_MINT_PREDICATE) {
            // The operand is the mint the port's token must resolve to.
            if (template_port->active_when_size - offset < PUBKEY_SIZE) {
                PRINTF("annotate_one_port: truncated MINT_PREDICATE operand\n");
                return -1;
            }
            mint = &template_port->active_when[offset];
            offset += PUBKEY_SIZE;
        } else if (opcode != CS_ACTIVE_WHEN_CREATED_IN_TRANSACTION &&
                   opcode != CS_ACTIVE_WHEN_IS_SIGNER &&
                   opcode != CS_ACTIVE_WHEN_ACCOUNT_USED_ELSEWHERE &&
                   opcode != CS_ACTIVE_WHEN_IS_ANOTHER_SIGNER) {
            // The opcode fixes the operand length, so an unknown one leaves the rest of the
            // stream unreadable. Refusing beats guessing where the next predicate starts.
            PRINTF("annotate_one_port: unknown ACTIVE_WHEN opcode %d\n", opcode);
            return -1;
        }
        enum cs_predicate_result result = active_when_predicate_result(opcode,
                                                                       mint,
                                                                       resolved_port,
                                                                       walked_instructions,
                                                                       count,
                                                                       instruction_index,
                                                                       context);
        if (result == CS_PREDICATE_FAILS) {
            activation = CS_PORT_ACTIVATION_INACTIVE;
        } else if (result == CS_PREDICATE_UNRESOLVED) {
            saw_unresolved = true;
        }
    }
    if (activation == CS_PORT_ACTIVATION_ACTIVE && saw_unresolved) {
        activation = CS_PORT_ACTIVATION_UNRESOLVED;
    }
    // A predicate that did not hold settles the port on its own: the movement does not
    // happen, so there is no amount to want. Anything else with an unread amount leaves the
    // device holding no figure and no bound, which is what unresolved means.
    if (activation != CS_PORT_ACTIVATION_INACTIVE && resolved_port->amount_unread) {
        PRINTF("annotate_one_port: the port's own amount went unread\n");
        activation = CS_PORT_ACTIVATION_UNRESOLVED;
    }
    resolved_port->activation = activation;
    PRINTF("annotate_one_port: instruction %d activation=%d\n",
           (int) instruction_index,
           activation);
    return 0;
}

// Settle every port's activation, so an excluded port declares no leg for the merge scan or
// the renderer. Returns 0, -1 on a malformed predicate stream.
static int annotate_ports(cs_instruction_result_t *walked_instructions,
                          size_t count,
                          const cs_merge_context_t *context) {
    // Transaction order, ports in declaration order. CREATED_IN_TRANSACTION is the one
    // predicate that reads activation, and it looks strictly backwards, so every port it
    // reads has already settled and no result depends on how far this walk has got.
    for (size_t i = 0; i < count; i++) {
        for (size_t p = 0; p < walked_instructions[i].resolved_port_count; p++) {
            if (annotate_one_port(&walked_instructions[i].resolved_ports[p],
                                  &walked_instructions[i].template->ports[p],
                                  walked_instructions,
                                  count,
                                  i,
                                  context) != 0) {
                PRINTF("annotate_ports: instruction %d port %d predicate stream invalid\n",
                       (int) i,
                       (int) p);
                return -1;
            }
        }
    }
    return 0;
}

// ============================================================================
// Hide stage
// ============================================================================

// Whether every HIDE_RULE sharing `set_index` holds, so the rule set passes. The rules of a
// set are ANDed.
static bool hide_rule_set_passes(const cs_instruction_result_t *walked_instructions,
                                 size_t count,
                                 size_t instruction_index,
                                 uint8_t set_index,
                                 const cs_merge_context_t *context,
                                 const bool *survivors,
                                 const merge_scratch_t *scratch) {
    const cs_instruction_template_t *template = walked_instructions[instruction_index].template;
    for (size_t r = 0; r < template->hide_rule_count; r++) {
        if (template->hide_rules[r].rule_set_index != set_index) {
            continue;
        }
        if (!hide_condition_holds(
                template->hide_rules[r].condition,
                walked_instructions[instruction_index].resolved_hide_rules[r].target,
                walked_instructions,
                count,
                instruction_index,
                context,
                survivors,
                scratch)) {
            PRINTF("hide_rule_set_passes: rule %d of set %d fails\n", (int) r, set_index);
            return false;
        }
    }
    PRINTF("hide_rule_set_passes: set %d passes\n", set_index);
    return true;
}

// Whether an instruction's HIDE_RULEs hide it: the rule sets are ORed, so the first set that
// passes hides it. Each set is evaluated once, at the first rule carrying its index.
static bool instruction_is_hidden(const cs_instruction_result_t *walked_instructions,
                                  size_t count,
                                  size_t instruction_index,
                                  const cs_merge_context_t *context,
                                  const bool *survivors,
                                  const merge_scratch_t *scratch) {
    const cs_instruction_template_t *template = walked_instructions[instruction_index].template;
    for (size_t h = 0; h < template->hide_rule_count; h++) {
        uint8_t set_index = template->hide_rules[h].rule_set_index;
        // Skip a set already reached through an earlier rule, so each set is judged once.
        bool first_of_set = true;
        for (size_t k = 0; k < h; k++) {
            if (template->hide_rules[k].rule_set_index == set_index) {
                first_of_set = false;
            }
        }
        if (first_of_set && hide_rule_set_passes(walked_instructions,
                                                 count,
                                                 instruction_index,
                                                 set_index,
                                                 context,
                                                 survivors,
                                                 scratch)) {
            PRINTF("instruction_is_hidden: instruction %d hidden by set %d\n",
                   (int) instruction_index,
                   set_index);
            return true;
        }
    }
    return false;
}

// Hide every survivor whose HIDE_RULEs pass against the survivors still standing, walking in
// transaction order, and record each hide in the scratch.
static void hide_rules_forward_pass(const cs_instruction_result_t *walked_instructions,
                                    size_t count,
                                    const cs_merge_context_t *context,
                                    merge_scratch_t *scratch,
                                    bool *survivors) {
    PRINTF("hide_rules_forward_pass: entered\n");
    for (size_t i = 0; i < count; i++) {
        if (instruction_is_pinned(&walked_instructions[i])) {
            // HIDE_RULEs read accounts, not the unresolved movement, so they cannot hide it.
            // ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE passes even when all effects are excluded.
            PRINTF("hide_rules_forward_pass: instruction %d is pinned, it keeps its screen\n",
                   (int) i);
        } else if (survivors[i] && walked_instructions[i].template != NULL &&
                   walked_instructions[i].template->hide_rule_count > 0 &&
                   instruction_is_hidden(walked_instructions,
                                         count,
                                         i,
                                         context,
                                         survivors,
                                         scratch)) {
            // A survivor with no template carries no HIDE_RULEs, so nothing can hide it.
            PRINTF("hide_rules_forward_pass: instruction %d hidden\n", (int) i);
            survivors[i] = false;
            scratch->states[i].hidden_by_rules = true;
        }
    }
}

// Bring back every instruction the forward pass hid whose rule sets no longer pass, walking in
// reverse transaction order. Retracts and never hides: an instruction the forward pass left on
// screen stays there.
static void retract_uncovered_hides(const cs_instruction_result_t *walked_instructions,
                                    size_t count,
                                    const cs_merge_context_t *context,
                                    merge_scratch_t *scratch,
                                    bool *survivors) {
    PRINTF("retract_uncovered_hides: entered\n");
    // In reverse order: later survivors are final before a hide is tested again, and earlier
    // ones can only reappear, which does not break a hide.
    for (size_t i = count; i > 0; i--) {
        size_t index = i - 1;
        if (!scratch->states[index].hidden_by_rules) {
            continue;
        }
        // Test all rule sets again: any survivor or rule set can still justify the hide.
        if (instruction_is_hidden(walked_instructions, count, index, context, survivors, scratch)) {
            PRINTF("retract_uncovered_hides: instruction %d keeps its hide\n", (int) index);
        } else {
            PRINTF("retract_uncovered_hides: instruction %d has no surviving witness left\n",
                   (int) index);
            survivors[index] = true;
            scratch->states[index].hidden_by_rules = false;
        }
    }
}

// Drop from the output every merge survivor whose HIDE_RULEs hide it, so its plumbing never
// reaches the screen. Runs after the scan, over survivors, so a merged-away instruction is
// never reconsidered.
static void apply_hide_rules(const cs_instruction_result_t *walked_instructions,
                             size_t count,
                             const cs_merge_context_t *context,
                             merge_scratch_t *scratch,
                             bool *survivors) {
    PRINTF("apply_hide_rules: %d instructions\n", (int) count);
    // ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE relies on a later survivor, which the forward pass can
    // hide after the earlier hide. The reverse pass undoes such hides.
    hide_rules_forward_pass(walked_instructions, count, context, scratch, survivors);
    // A third pass would hide more rather than less: an instruction the retract pass brought
    // back is a witness the forward pass never got to use. Walking to stability would land
    // somewhere else than two passes do, and the device and the host preview would disagree.
    retract_uncovered_hides(walked_instructions, count, context, scratch, survivors);
}

// ============================================================================
// Entry point
// ============================================================================

// Count the ACCOUNT_RESET declarations in the whole transaction.
static size_t total_reset_count(const cs_instruction_result_t *walked_instructions, size_t count) {
    // Sizes both reset-derived maps: each declaration adds at most one safe-account entry
    // and claims at most one known-balance slot.
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        total += walked_instructions[i].resolved_reset_count;
    }
    PRINTF("total_reset_count: %d\n", (int) total);
    return total;
}

// Count the domains the chain-attested states declare empty.
static size_t attested_empty_domain_count(void) {
    // Sizes the same two maps as the resets do: each such domain takes one safe-account
    // entry and one known-balance entry.
    size_t total = 0;
    for (size_t i = 0; i < cs_token_account_cache_count(); i++) {
        value_domain_t domains[2];
        total += attested_empty_domains(cs_token_account_cache_at(i), domains);
    }
    PRINTF("attested_empty_domain_count: %d\n", (int) total);
    return total;
}

// Find the largest number of ports any one instruction declares.
static size_t max_port_count(const cs_instruction_result_t *walked_instructions, size_t count) {
    // Sizes the guard's account scratch: a junction reaches across two instructions, and
    // neither can contribute more accounts than it has ports.
    size_t max = 0;
    for (size_t i = 0; i < count; i++) {
        if (walked_instructions[i].resolved_port_count > max) {
            max = walked_instructions[i].resolved_port_count;
        }
    }
    PRINTF("max_port_count: %d\n", (int) max);
    return max;
}

// Allocate the merge scratch: per-instruction state with its own chain history, the
// safe-account set and the known-balance map, the last two holding `map_capacity` entries
// each. Returns 0, -1 on allocation failure (the caller frees whatever was allocated).
static int merge_scratch_allocate(merge_scratch_t *scratch, size_t count, size_t map_capacity) {
    // The histories are one block rather than an allocation each, so freeing cannot
    // half-succeed and the state array can be handed out with slices already pointing
    // into it.
    if (!APP_MEM_CALLOC((void **) &scratch->states, count * sizeof(*scratch->states)) ||
        !APP_MEM_CALLOC((void **) &scratch->history, count * count * sizeof(*scratch->history))) {
        PRINTF("merge_scratch_allocate: state allocation failed\n");
        return -1;
    }
    // Every instruction starts out accounting for itself, which is what makes the guard
    // skip the two participants of a merge without naming them separately.
    for (size_t i = 0; i < count; i++) {
        scratch->states[i].merged_from = &scratch->history[i * count];
        scratch->states[i].merged_from[i] = true;
    }
    // A transaction with neither a reset nor an attested empty account needs neither map,
    // and asking for zero bytes is not worth doing.
    if (map_capacity > 0 && (!APP_MEM_CALLOC((void **) &scratch->safe_accounts,
                                             map_capacity * sizeof(*scratch->safe_accounts)) ||
                             !APP_MEM_CALLOC((void **) &scratch->known_balances,
                                             map_capacity * sizeof(*scratch->known_balances)))) {
        PRINTF("merge_scratch_allocate: safe-account or known-balance map allocation failed\n");
        return -1;
    }
    return 0;
}

// Release everything one merge run took.
static void merge_scratch_free(merge_scratch_t *scratch) {
    // Reverse order of allocation, and every pointer is tested: an allocation that
    // short-circuited half way leaves some of these NULL.
    PRINTF("merge_scratch_free: releasing the merge scratch\n");
    if (scratch->known_balances != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &scratch->known_balances);
    }
    if (scratch->safe_accounts != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &scratch->safe_accounts);
    }
    if (scratch->history != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &scratch->history);
    }
    if (scratch->states != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &scratch->states);
    }
}

// Run the merge itself, with the scratch already allocated. Returns 0, -1 on failure.
static int merge_engine_run_inner(cs_instruction_result_t *walked_instructions,
                                  size_t count,
                                  merge_scratch_t *scratch,
                                  const guarded_account_list_t *guarded_accounts,
                                  const cs_merge_context_t *context,
                                  bool *survivors) {
    // A run given no transaction facts asks for no display option either.
    bool full_instruction_display = (context != NULL) && context->full_instruction_display;
    PRINTF("merge_engine_run_inner: full_instruction_display=%d\n", full_instruction_display);

    // Annotate runs first because the excluded ports change the balances and the junctions.
    // It also runs under full instruction display: an excluded port moves nothing.
    if (annotate_ports(walked_instructions, count, context) != 0) {
        PRINTF("merge_engine_run_inner: port annotation failed\n");
        return -1;
    }
    if (full_instruction_display) {
        // The balance pass and the safe-account set serve the scan alone, so they go with it.
        PRINTF("merge_engine_run_inner: full instruction display, no collapse\n");
    } else {
        // The order of the next two is forced. Balances have to settle before the scan, because
        // whether a leg reads as a number decides which rule its junction takes; the
        // safe-account set has to exist before the first guard runs.
        resolve_balance_amounts(walked_instructions, count, scratch);
        build_safe_accounts(walked_instructions, count, scratch);
        run_merge_scan(walked_instructions, count, scratch, guarded_accounts);
    }

    // Intent-less instructions drop out here and not before the scan, so the passes above
    // still read their writable accounts and their ACCOUNT_RESETs. They drop out under full
    // instruction display as well: an instruction declaring no intent has no screen to reach.
    for (size_t i = 0; i < count; i++) {
        survivors[i] = !scratch->states[i].consumed &&
                       !instruction_is_intent_less(&walked_instructions[i]);
        PRINTF("merge_engine_run_inner: instruction %d survives=%d\n", (int) i, survivors[i]);
    }

    if (full_instruction_display) {
        PRINTF("merge_engine_run_inner: full instruction display, no hide\n");
    } else {
        // Hide last, over survivors only: a HIDE_RULE reasons about the post-merge account set,
        // and a merged-away instruction has no screen to remove.
        apply_hide_rules(walked_instructions, count, context, scratch, survivors);
    }
    return 0;
}

int cs_merge_engine_run(cs_instruction_result_t *walked_instructions,
                        size_t walked_instructions_count,
                        const cs_merge_context_t *context,
                        bool *survivors) {
    PRINTF("cs_merge_engine_run: %d instructions\n", (int) walked_instructions_count);
    if (walked_instructions == NULL && walked_instructions_count > 0) {
        PRINTF("cs_merge_engine_run: NULL input with non-zero count\n");
        return -1;
    }
    if (survivors == NULL && walked_instructions_count > 0) {
        PRINTF("cs_merge_engine_run: NULL survivors output\n");
        return -1;
    }
    // An empty transaction is not an error, and returning here keeps every allocation
    // below away from a zero size.
    if (walked_instructions_count == 0) {
        PRINTF("cs_merge_engine_run: nothing to merge\n");
        return 0;
    }

    // Zeroed up front so the free path can run over a partly-built scratch.
    merge_scratch_t scratch;
    memset(&scratch, 0, sizeof(scratch));
    guarded_account_list_t guarded_accounts;
    memset(&guarded_accounts, 0, sizeof(guarded_accounts));
    int rc = merge_scratch_allocate(
        &scratch,
        walked_instructions_count,
        total_reset_count(walked_instructions, walked_instructions_count) +
            attested_empty_domain_count());
    if (rc == 0) {
        // Allocated once for the run: each guard call fills it and reads the count back. One
        // call lists at most one entry per port of each of its two instructions.
        guarded_accounts.capacity = 2 *
                                    max_port_count(walked_instructions, walked_instructions_count);
        if (guarded_accounts.capacity > 0 &&
            !APP_MEM_CALLOC((void **) &guarded_accounts.entries,
                            guarded_accounts.capacity * sizeof(*guarded_accounts.entries))) {
            PRINTF("cs_merge_engine_run: guarded account scratch allocation failed\n");
            rc = -1;
        }
    }
    if (rc == 0) {
        rc = merge_engine_run_inner(walked_instructions,
                                    walked_instructions_count,
                                    &scratch,
                                    &guarded_accounts,
                                    context,
                                    survivors);
    }

    if (guarded_accounts.entries != NULL) {
        APP_MEM_FREE_AND_NULL((void **) &guarded_accounts.entries);
    }
    merge_scratch_free(&scratch);

    PRINTF("cs_merge_engine_run: done rc=%d\n", rc);
    return rc;
}
